"""HSM-Backed Hybrid PQC Banking Vault (zero private keys in application RAM)."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass
from typing import Any

from ..backends.registry import BackendBundle, resolve_backends
from ..config import PROTOCOL_VERSION, SUITE_REGISTRY, SuiteSpec, VaultPolicy
from ..envelope import PQCEnvelope, ReplayProtectionCache
from ..exceptions import AuthenticationError, KeyManagementError, PolicyViolationError
from ..interfaces import zeroize
from ..kdf import combine_hybrid_secrets
from ..vault import PublicIdentityBundle
from .pkcs11_adapter import HSMClient, HSMKeyHandle


@dataclass(frozen=True)
class HSMIdentityHandle:
    """Banking identity backed strictly by opaque HSM handles (zero private keys in RAM)."""

    key_id: str
    tenant_id: str
    entity_name: str
    suite_id: str
    created_at_utc: int
    expires_at_utc: int
    kem_classical_handle: HSMKeyHandle
    kem_pqc_handle: HSMKeyHandle
    sig_classical_handle: HSMKeyHandle
    sig_pqc_handle: HSMKeyHandle

    def public_bundle(self) -> PublicIdentityBundle:
        return PublicIdentityBundle(
            key_id=self.key_id,
            entity_name=self.entity_name,
            suite_id=self.suite_id,
            created_at_utc=self.created_at_utc,
            expires_at_utc=self.expires_at_utc,
            kem_classical_pk=self.kem_classical_handle.public_key,
            kem_pqc_pk=self.kem_pqc_handle.public_key,
            sig_classical_pk=self.sig_classical_handle.public_key,
            sig_pqc_pk=self.sig_pqc_handle.public_key,
        )


class HSMBackedPQCVault:
    """Hybrid PQC Vault delegating all private-key operations to an HSMClient."""

    def __init__(self, hsm: HSMClient, policy: VaultPolicy | None = None) -> None:
        self.hsm = hsm
        self.policy = policy or VaultPolicy()
        self.suite: SuiteSpec = SUITE_REGISTRY[self.policy.profile]
        self.backends: BackendBundle = resolve_backends(
            self.suite, require_native=self.policy.require_native_backend
        )
        self.replay_cache = ReplayProtectionCache(
            max_clock_skew_seconds=self.policy.max_clock_skew_seconds,
            max_entries=self.policy.replay_cache_max_entries,
        )

    def generate_identity(
        self,
        *,
        tenant_id: str,
        entity_name: str,
        lifetime_days: int | None = None,
    ) -> HSMIdentityHandle:
        """Generate all four keys inside the HSM; return only opaque handles + public keys."""
        kem_c = self.hsm.generate_kem_keypair(
            tenant_id=tenant_id, algorithm=self.backends.classical_kem.algorithm
        )
        kem_p = self.hsm.generate_kem_keypair(
            tenant_id=tenant_id, algorithm=self.backends.pqc_kem.algorithm
        )
        sig_c = self.hsm.generate_sig_keypair(
            tenant_id=tenant_id, algorithm=self.backends.classical_sig.algorithm
        )
        sig_p = self.hsm.generate_sig_keypair(
            tenant_id=tenant_id, algorithm=self.backends.pqc_sig.algorithm
        )

        now = int(time.time())
        days = lifetime_days if lifetime_days is not None else self.policy.default_key_lifetime_days
        fp = hashlib.sha3_256(
            self.suite.suite_id.encode("utf-8")
            + kem_c.public_key
            + kem_p.public_key
            + sig_c.public_key
            + sig_p.public_key
        ).hexdigest()[:24]
        key_id = f"{entity_name.lower().replace(' ', '-')}-{fp}"

        return HSMIdentityHandle(
            key_id=key_id,
            tenant_id=tenant_id,
            entity_name=entity_name,
            suite_id=self.suite.suite_id,
            created_at_utc=now,
            expires_at_utc=now + days * 86_400,
            kem_classical_handle=kem_c,
            kem_pqc_handle=kem_p,
            sig_classical_handle=sig_c,
            sig_pqc_handle=sig_p,
        )

    def revoke_identity(self, identity: HSMIdentityHandle) -> None:
        """Destroy all four private keys for this identity inside the HSM."""
        for h in (
            identity.kem_classical_handle,
            identity.kem_pqc_handle,
            identity.sig_classical_handle,
            identity.sig_pqc_handle,
        ):
            self.hsm.revoke_key(tenant_id=identity.tenant_id, handle_id=h.handle_id)

    def seal_transaction(
        self,
        *,
        plaintext: bytes,
        sender: HSMIdentityHandle,
        recipient: PublicIdentityBundle,
        transaction_meta: dict[str, Any] | None = None,
        now_utc: int | None = None,
    ) -> PQCEnvelope:
        """Encrypt payload and sign inside the HSM without exposing signing keys."""
        if len(plaintext) > self.policy.max_plaintext_bytes:
            raise PolicyViolationError("Plaintext exceeds maximum allowed size")
        if sender.suite_id != self.suite.suite_id or recipient.suite_id != self.suite.suite_id:
            raise PolicyViolationError("Suite mismatch between HSM vault, sender, and recipient")

        now = int(time.time()) if now_utc is None else now_utc
        if now > recipient.expires_at_utc or now > sender.expires_at_utc:
            raise KeyManagementError("Sender or recipient key has expired")

        message_id = secrets.token_hex(16)
        meta = dict(transaction_meta) if transaction_meta is not None else {}

        encap_c = self.backends.classical_kem.encapsulate(recipient.kem_classical_pk)
        encap_p = self.backends.pqc_kem.encapsulate(recipient.kem_pqc_pk)

        nonce_primary = secrets.token_bytes(self.backends.aead_primary.nonce_length)
        nonce_secondary = (
            secrets.token_bytes(self.backends.aead_secondary.nonce_length)
            if self.backends.aead_secondary is not None
            else None
        )

        header_aad = PQCEnvelope(
            version=PROTOCOL_VERSION,
            suite_id=self.suite.suite_id,
            message_id=message_id,
            timestamp_utc=now,
            sender_key_id=sender.key_id,
            recipient_key_id=recipient.key_id,
            transaction_meta=meta,
            ct_classical=encap_c.ciphertext,
            ct_pqc=encap_p.ciphertext,
            nonce_primary=nonce_primary,
            nonce_secondary=nonce_secondary,
            ciphertext=b"",
            key_commitment=b"",
            sig_classical=b"",
            sig_pqc=b"",
        ).header_aad_bytes()

        ss_c_buf = bytearray(encap_c.shared_secret)
        ss_p_buf = bytearray(encap_p.shared_secret)
        k1_buf: bytearray | None = None
        k2_buf: bytearray | None = None
        kc_buf: bytearray | None = None
        try:
            keys = combine_hybrid_secrets(
                protocol_version=PROTOCOL_VERSION,
                suite_id=self.suite.suite_id,
                ss_classical=bytes(ss_c_buf),
                ss_pqc=bytes(ss_p_buf),
                ct_classical=encap_c.ciphertext,
                ct_pqc=encap_p.ciphertext,
                pk_classical=recipient.kem_classical_pk,
                pk_pqc=recipient.kem_pqc_pk,
                context_aad=header_aad,
            )
            k1_buf = bytearray(keys.primary_aead_key)
            k2_buf = bytearray(keys.secondary_aead_key)
            kc_buf = bytearray(keys.commitment_key)

            ct_layer1 = self.backends.aead_primary.encrypt(
                bytes(k1_buf), nonce_primary, plaintext, header_aad
            )
            if self.backends.aead_secondary is not None and nonce_secondary is not None:
                ciphertext = self.backends.aead_secondary.encrypt(
                    bytes(k2_buf), nonce_secondary, ct_layer1, header_aad + nonce_primary
                )
            else:
                ciphertext = ct_layer1

            key_commitment = hmac.new(
                bytes(kc_buf), header_aad + ciphertext, hashlib.sha3_256
            ).digest()
        finally:
            zeroize(ss_c_buf)
            zeroize(ss_p_buf)
            zeroize(k1_buf)
            zeroize(k2_buf)
            zeroize(kc_buf)

        unsigned_env = PQCEnvelope(
            version=PROTOCOL_VERSION,
            suite_id=self.suite.suite_id,
            message_id=message_id,
            timestamp_utc=now,
            sender_key_id=sender.key_id,
            recipient_key_id=recipient.key_id,
            transaction_meta=meta,
            ct_classical=encap_c.ciphertext,
            ct_pqc=encap_p.ciphertext,
            nonce_primary=nonce_primary,
            nonce_secondary=nonce_secondary,
            ciphertext=ciphertext,
            key_commitment=key_commitment,
            sig_classical=b"",
            sig_pqc=b"",
        )
        transcript = unsigned_env.signing_transcript()

        # Both signatures execute strictly inside the HSM boundary
        sig_c = self.hsm.sign(
            tenant_id=sender.tenant_id,
            handle_id=sender.sig_classical_handle.handle_id,
            message=transcript,
        )
        sig_p = self.hsm.sign(
            tenant_id=sender.tenant_id,
            handle_id=sender.sig_pqc_handle.handle_id,
            message=transcript,
        )

        return PQCEnvelope(
            version=unsigned_env.version,
            suite_id=unsigned_env.suite_id,
            message_id=unsigned_env.message_id,
            timestamp_utc=unsigned_env.timestamp_utc,
            sender_key_id=unsigned_env.sender_key_id,
            recipient_key_id=unsigned_env.recipient_key_id,
            transaction_meta=unsigned_env.transaction_meta,
            ct_classical=unsigned_env.ct_classical,
            ct_pqc=unsigned_env.ct_pqc,
            nonce_primary=unsigned_env.nonce_primary,
            nonce_secondary=unsigned_env.nonce_secondary,
            ciphertext=unsigned_env.ciphertext,
            key_commitment=unsigned_env.key_commitment,
            sig_classical=sig_c,
            sig_pqc=sig_p,
        )

    def open_transaction(
        self,
        *,
        envelope: PQCEnvelope,
        recipient: HSMIdentityHandle,
        expected_sender: PublicIdentityBundle,
        now_utc: int | None = None,
    ) -> bytes:
        """Verify BOTH signatures first, then decapsulate strictly inside the HSM."""
        if envelope.version != PROTOCOL_VERSION or envelope.suite_id != self.suite.suite_id:
            raise PolicyViolationError("Envelope version or cryptographic suite mismatch")
        if envelope.sender_key_id != expected_sender.key_id:
            raise AuthenticationError("Envelope sender_key_id does not match expected sender")
        if envelope.recipient_key_id != recipient.key_id:
            raise KeyManagementError("Envelope recipient_key_id does not match recipient handle")

        now_check = int(time.time()) if now_utc is None else now_utc
        if now_check > recipient.expires_at_utc:
            raise KeyManagementError(f"Recipient HSM key '{recipient.key_id}' has expired")

        transcript = envelope.signing_transcript()
        valid_c = self.backends.classical_sig.verify(
            expected_sender.sig_classical_pk, transcript, envelope.sig_classical
        )
        valid_p = self.backends.pqc_sig.verify(
            expected_sender.sig_pqc_pk, transcript, envelope.sig_pqc
        )
        if not (valid_c and valid_p):
            raise AuthenticationError("Hybrid signature verification failed")

        self.replay_cache.check_and_record(
            envelope.message_id, envelope.timestamp_utc, now_utc=now_utc
        )

        # Decapsulate inside the HSM boundary (private keys never leave hardware)
        ss_c = self.hsm.decapsulate(
            tenant_id=recipient.tenant_id,
            handle_id=recipient.kem_classical_handle.handle_id,
            ciphertext=envelope.ct_classical,
        )
        ss_p = self.hsm.decapsulate(
            tenant_id=recipient.tenant_id,
            handle_id=recipient.kem_pqc_handle.handle_id,
            ciphertext=envelope.ct_pqc,
        )

        ss_c_buf = bytearray(ss_c)
        ss_p_buf = bytearray(ss_p)
        k1_buf: bytearray | None = None
        k2_buf: bytearray | None = None
        kc_buf: bytearray | None = None
        try:
            header_aad = envelope.header_aad_bytes()
            keys = combine_hybrid_secrets(
                protocol_version=envelope.version,
                suite_id=envelope.suite_id,
                ss_classical=bytes(ss_c_buf),
                ss_pqc=bytes(ss_p_buf),
                ct_classical=envelope.ct_classical,
                ct_pqc=envelope.ct_pqc,
                pk_classical=recipient.kem_classical_handle.public_key,
                pk_pqc=recipient.kem_pqc_handle.public_key,
                context_aad=header_aad,
            )
            k1_buf = bytearray(keys.primary_aead_key)
            k2_buf = bytearray(keys.secondary_aead_key)
            kc_buf = bytearray(keys.commitment_key)

            expected_commit = hmac.new(
                bytes(kc_buf), header_aad + envelope.ciphertext, hashlib.sha3_256
            ).digest()
            if not hmac.compare_digest(envelope.key_commitment, expected_commit):
                raise AuthenticationError("Session key commitment verification failed")

            if self.backends.aead_secondary is not None:
                if envelope.nonce_secondary is None:
                    raise AuthenticationError("Missing secondary AEAD nonce")
                inner_ct = self.backends.aead_secondary.decrypt(
                    bytes(k2_buf),
                    envelope.nonce_secondary,
                    envelope.ciphertext,
                    header_aad + envelope.nonce_primary,
                )
            else:
                inner_ct = envelope.ciphertext

            return self.backends.aead_primary.decrypt(
                bytes(k1_buf), envelope.nonce_primary, inner_ct, header_aad
            )
        finally:
            zeroize(ss_c_buf)
            zeroize(ss_p_buf)
            zeroize(k1_buf)
            zeroize(k2_buf)
            zeroize(kc_buf)
