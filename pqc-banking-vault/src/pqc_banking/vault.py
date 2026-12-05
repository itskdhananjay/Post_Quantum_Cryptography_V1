"""High-level BankingPQCVault API, Identity management, and KeyRing rotation."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass
from enum import Enum
from typing import Any

from .backends.registry import BackendBundle, resolve_backends
from .config import PROTOCOL_VERSION, SUITE_REGISTRY, SuiteSpec, VaultPolicy
from .envelope import PQCEnvelope, ReplayProtectionCache
from .exceptions import (
    AuthenticationError,
    KeyManagementError,
    PolicyViolationError,
)
from .interfaces import KeyPair, zeroize
from .kdf import combine_hybrid_secrets


class KeyStatus(str, Enum):
    ACTIVE = "ACTIVE"
    GRACE_DECRYPT_ONLY = "GRACE_DECRYPT_ONLY"
    REVOKED = "REVOKED"


@dataclass(frozen=True)
class PublicIdentityBundle:
    """Shareable public keys for a banking participant (safe to publish in PKI)."""

    key_id: str
    entity_name: str
    suite_id: str
    created_at_utc: int
    expires_at_utc: int
    kem_classical_pk: bytes
    kem_pqc_pk: bytes
    sig_classical_pk: bytes
    sig_pqc_pk: bytes

    def size_report(self) -> dict[str, int]:
        """Return exact byte sizes for capacity planning (DB columns, TLS/MQ buffers)."""
        return {
            "kem_classical_pk_bytes": len(self.kem_classical_pk),
            "kem_pqc_pk_bytes": len(self.kem_pqc_pk),
            "sig_classical_pk_bytes": len(self.sig_classical_pk),
            "sig_pqc_pk_bytes": len(self.sig_pqc_pk),
            "total_public_key_bytes": (
                len(self.kem_classical_pk)
                + len(self.kem_pqc_pk)
                + len(self.sig_classical_pk)
                + len(self.sig_pqc_pk)
            ),
        }


@dataclass(frozen=True)
class BankIdentity:
    """Complete hybrid KEM + hybrid Signature identity (contains private keys)."""

    key_id: str
    entity_name: str
    suite_id: str
    created_at_utc: int
    expires_at_utc: int
    kem_classical: KeyPair
    kem_pqc: KeyPair
    sig_classical: KeyPair
    sig_pqc: KeyPair

    def public_bundle(self) -> PublicIdentityBundle:
        return PublicIdentityBundle(
            key_id=self.key_id,
            entity_name=self.entity_name,
            suite_id=self.suite_id,
            created_at_utc=self.created_at_utc,
            expires_at_utc=self.expires_at_utc,
            kem_classical_pk=self.kem_classical.public_key,
            kem_pqc_pk=self.kem_pqc.public_key,
            sig_classical_pk=self.sig_classical.public_key,
            sig_pqc_pk=self.sig_pqc.public_key,
        )


class KeyRing:
    """Manages key rotation lifecycle (ACTIVE -> GRACE_DECRYPT_ONLY -> REVOKED)."""

    def __init__(self) -> None:
        self._identities: dict[str, BankIdentity] = {}
        self._status: dict[str, KeyStatus] = {}
        self._active_key_id: str | None = None

    def register(self, identity: BankIdentity, *, set_active: bool = True) -> None:
        if set_active and self._active_key_id is not None:
            self._status[self._active_key_id] = KeyStatus.GRACE_DECRYPT_ONLY
        self._identities[identity.key_id] = identity
        self._status[identity.key_id] = KeyStatus.ACTIVE if set_active else KeyStatus.GRACE_DECRYPT_ONLY
        if set_active:
            self._active_key_id = identity.key_id

    def revoke(self, key_id: str) -> None:
        if key_id not in self._identities:
            raise KeyManagementError(f"Unknown key_id '{key_id}'")
        self._status[key_id] = KeyStatus.REVOKED
        if self._active_key_id == key_id:
            self._active_key_id = None

    def get_active(self) -> BankIdentity:
        if self._active_key_id is None:
            raise KeyManagementError("No active key registered in KeyRing")
        return self._identities[self._active_key_id]

    def get_for_decryption(self, key_id: str, *, now_utc: int | None = None) -> BankIdentity:
        if key_id not in self._identities:
            raise KeyManagementError(f"Recipient key_id '{key_id}' not found in KeyRing")
        status = self._status[key_id]
        if status == KeyStatus.REVOKED:
            raise KeyManagementError(f"Key '{key_id}' has been revoked")
        identity = self._identities[key_id]
        now = int(time.time()) if now_utc is None else now_utc
        if now > identity.expires_at_utc:
            raise KeyManagementError(f"Key '{key_id}' has expired")
        return identity

    def status_of(self, key_id: str) -> KeyStatus:
        if key_id not in self._status:
            raise KeyManagementError(f"Unknown key_id '{key_id}'")
        return self._status[key_id]


class BankingPQCVault:
    """Defense-in-depth Hybrid Post-Quantum Cryptography Vault for banking."""

    def __init__(self, policy: VaultPolicy | None = None) -> None:
        self.policy = policy or VaultPolicy()
        self.suite: SuiteSpec = SUITE_REGISTRY[self.policy.profile]
        self.backends: BackendBundle = resolve_backends(
            self.suite, require_native=self.policy.require_native_backend
        )
        self.replay_cache = ReplayProtectionCache(
            max_clock_skew_seconds=self.policy.max_clock_skew_seconds,
            max_entries=self.policy.replay_cache_max_entries,
        )

    @property
    def is_native_production_mode(self) -> bool:
        return self.backends.all_native

    def generate_identity(self, entity_name: str, *, lifetime_days: int | None = None) -> BankIdentity:
        """Generate a complete Hybrid KEM + Hybrid Signature identity."""
        kem_c = self.backends.classical_kem.generate_keypair()
        kem_p = self.backends.pqc_kem.generate_keypair()
        sig_c = self.backends.classical_sig.generate_keypair()
        sig_p = self.backends.pqc_sig.generate_keypair()

        now = int(time.time())
        days = lifetime_days if lifetime_days is not None else self.policy.default_key_lifetime_days
        expires = now + days * 86_400

        # Deterministic SHA3-256 fingerprint of all four public keys
        fp = hashlib.sha3_256(
            self.suite.suite_id.encode("utf-8")
            + kem_c.public_key
            + kem_p.public_key
            + sig_c.public_key
            + sig_p.public_key
        ).hexdigest()[:24]
        key_id = f"{entity_name.lower().replace(' ', '-')}-{fp}"

        return BankIdentity(
            key_id=key_id,
            entity_name=entity_name,
            suite_id=self.suite.suite_id,
            created_at_utc=now,
            expires_at_utc=expires,
            kem_classical=kem_c,
            kem_pqc=kem_p,
            sig_classical=sig_c,
            sig_pqc=sig_p,
        )

    def seal_transaction(
        self,
        *,
        plaintext: bytes,
        sender: BankIdentity,
        recipient: PublicIdentityBundle,
        transaction_meta: dict[str, Any] | None = None,
        now_utc: int | None = None,
    ) -> PQCEnvelope:
        """Encrypt, key-commit, and dual-sign a banking payload (Encrypt-then-Sign)."""
        if len(plaintext) > self.policy.max_plaintext_bytes:
            raise PolicyViolationError(
                f"Plaintext exceeds maximum allowed size ({self.policy.max_plaintext_bytes} bytes)"
            )
        if sender.suite_id != self.suite.suite_id or recipient.suite_id != self.suite.suite_id:
            raise PolicyViolationError("Suite mismatch between vault, sender, and recipient identities")

        now = int(time.time()) if now_utc is None else now_utc
        if now > recipient.expires_at_utc:
            raise KeyManagementError(f"Recipient key '{recipient.key_id}' has expired")
        if now > sender.expires_at_utc:
            raise KeyManagementError(f"Sender key '{sender.key_id}' has expired")

        message_id = secrets.token_hex(16)
        meta = dict(transaction_meta) if transaction_meta is not None else {}

        # 1. Hybrid Key Encapsulation (Classical X25519 + NIST FIPS 203 ML-KEM)
        encap_c = self.backends.classical_kem.encapsulate(recipient.kem_classical_pk)
        encap_p = self.backends.pqc_kem.encapsulate(recipient.kem_pqc_pk)

        # Build canonical AAD first so KDF and all AEAD layers bind identical metadata
        nonce_primary = secrets.token_bytes(self.backends.aead_primary.nonce_length)
        nonce_secondary = (
            secrets.token_bytes(self.backends.aead_secondary.nonce_length)
            if self.backends.aead_secondary is not None
            else None
        )

        # Temporary shell to compute canonical header AAD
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
            # 2. Domain-separated HKDF-SHA512 + SHA3-512 Hybrid Key Combiner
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

            # 3. Authenticated Encryption (Single AEAD in L3, Dual-AEAD Cascade in L5)
            ct_layer1 = self.backends.aead_primary.encrypt(
                bytes(k1_buf), nonce_primary, plaintext, header_aad
            )
            if self.backends.aead_secondary is not None and nonce_secondary is not None:
                ciphertext = self.backends.aead_secondary.encrypt(
                    bytes(k2_buf), nonce_secondary, ct_layer1, header_aad + nonce_primary
                )
            else:
                ciphertext = ct_layer1

            # Key-commitment tag binds ciphertext and AAD to the derived session key
            key_commitment = hmac.new(
                bytes(kc_buf), header_aad + ciphertext, hashlib.sha3_256
            ).digest()
        finally:
            zeroize(ss_c_buf)
            zeroize(ss_p_buf)
            zeroize(k1_buf)
            zeroize(k2_buf)
            zeroize(kc_buf)

        # 4. Encrypt-then-Sign: Dual Hybrid Digital Signature (Classical + PQC)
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
        sig_c = self.backends.classical_sig.sign(sender.sig_classical.secret_key, transcript)
        sig_p = self.backends.pqc_sig.sign(sender.sig_pqc.secret_key, transcript)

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
        recipient: BankIdentity | KeyRing,
        expected_sender: PublicIdentityBundle,
        now_utc: int | None = None,
    ) -> bytes:
        """Verify replay/timestamps, verify BOTH signatures FIRST, then decapsulate & decrypt."""
        if envelope.version != PROTOCOL_VERSION or envelope.suite_id != self.suite.suite_id:
            raise PolicyViolationError("Envelope version or cryptographic suite mismatch")

        if envelope.sender_key_id != expected_sender.key_id:
            raise AuthenticationError("Envelope sender_key_id does not match expected sender")
        if expected_sender.suite_id != self.suite.suite_id:
            raise PolicyViolationError("Expected sender cryptographic suite mismatch")

        # Resolve recipient identity (supports single BankIdentity or rotating KeyRing)
        if isinstance(recipient, KeyRing):
            recipient_id = recipient.get_for_decryption(envelope.recipient_key_id, now_utc=now_utc)
        else:
            if envelope.recipient_key_id != recipient.key_id:
                raise KeyManagementError("Envelope recipient_key_id does not match recipient identity")
            now_check = int(time.time()) if now_utc is None else now_utc
            if now_check > recipient.expires_at_utc:
                raise KeyManagementError(f"Recipient key '{recipient.key_id}' has expired")
            recipient_id = recipient

        if recipient_id.suite_id != self.suite.suite_id:
            raise PolicyViolationError("Recipient identity cryptographic suite mismatch")

        # 1. Verify BOTH signatures BEFORE decapsulation (Verify-then-Decapsulate)
        transcript = envelope.signing_transcript()
        valid_c = self.backends.classical_sig.verify(
            expected_sender.sig_classical_pk, transcript, envelope.sig_classical
        )
        valid_p = self.backends.pqc_sig.verify(
            expected_sender.sig_pqc_pk, transcript, envelope.sig_pqc
        )
        if not (valid_c and valid_p):
            raise AuthenticationError("Hybrid signature verification failed")

        # 2. Enforce timestamp skew & replay protection (after authentication to avoid cache-flooding DoS)
        self.replay_cache.check_and_record(
            envelope.message_id, envelope.timestamp_utc, now_utc=now_utc
        )

        # 3. Hybrid Decapsulation (Classical X25519 + NIST FIPS 203 ML-KEM)
        try:
            ss_c = self.backends.classical_kem.decapsulate(
                recipient_id.kem_classical.secret_key, envelope.ct_classical
            )
            ss_p = self.backends.pqc_kem.decapsulate(
                recipient_id.kem_pqc.secret_key, envelope.ct_pqc
            )
        except ValueError as exc:
            raise AuthenticationError("Hybrid decapsulation failed") from exc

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
                pk_classical=recipient_id.kem_classical.public_key,
                pk_pqc=recipient_id.kem_pqc.public_key,
                context_aad=header_aad,
            )
            k1_buf = bytearray(keys.primary_aead_key)
            k2_buf = bytearray(keys.secondary_aead_key)
            kc_buf = bytearray(keys.commitment_key)

            # Verify key-commitment tag
            expected_commit = hmac.new(
                bytes(kc_buf), header_aad + envelope.ciphertext, hashlib.sha3_256
            ).digest()
            if not hmac.compare_digest(envelope.key_commitment, expected_commit):
                raise AuthenticationError("Session key commitment verification failed")

            # 4. Authenticated Decryption (unwrapping Dual-AEAD Cascade if configured)
            if self.backends.aead_secondary is not None:
                if envelope.nonce_secondary is None:
                    raise AuthenticationError("Missing secondary AEAD nonce for dual-cascade suite")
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
