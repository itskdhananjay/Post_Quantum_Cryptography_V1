"""PKCS#11 v3.2 HSM Adapter and SoftHSM Simulator for non-extractable banking keys.

Security invariant (PCI-DSS / RBI HSM compliance):
Private keys are generated INSIDE the HSM with CKA_SENSITIVE=True and
CKA_EXTRACTABLE=False. No method on HSMClient allows exporting private key bytes.
All signing and decapsulation operations execute inside the hardware boundary
using opaque key handles.
"""

from __future__ import annotations

import secrets
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from ..backends.registry import BackendBundle
from ..exceptions import AuthenticationError, KeyManagementError, PolicyViolationError


@dataclass(frozen=True)
class HSMKeyHandle:
    """Opaque reference to a non-extractable private key stored inside an HSM."""

    handle_id: str
    tenant_id: str
    algorithm: str
    usage: str  # "KEM" or "SIGN"
    public_key: bytes
    created_at_utc: int
    extractable: bool = False
    sensitive: bool = True


@dataclass(frozen=True)
class HSMAuditEntry:
    """Tamper-evident audit record for every HSM cryptographic operation."""

    timestamp_utc: int
    operation: str
    tenant_id: str
    handle_id: str
    algorithm: str
    status: str


class HSMClient(ABC):
    """Abstract Hardware Security Module (HSM) boundary.

    Intentionally omits any `export_secret_key` method so application code
    can never retrieve raw private key bytes.
    """

    @abstractmethod
    def generate_kem_keypair(self, *, tenant_id: str, algorithm: str) -> HSMKeyHandle:
        """Generate a non-extractable KEM keypair inside the HSM."""

    @abstractmethod
    def generate_sig_keypair(self, *, tenant_id: str, algorithm: str) -> HSMKeyHandle:
        """Generate a non-extractable signature keypair inside the HSM."""

    @abstractmethod
    def decapsulate(self, *, tenant_id: str, handle_id: str, ciphertext: bytes) -> bytes:
        """Execute KEM decapsulation inside the HSM; returns only the ephemeral shared secret."""

    @abstractmethod
    def sign(self, *, tenant_id: str, handle_id: str, message: bytes) -> bytes:
        """Execute digital signing inside the HSM; returns only the signature bytes."""

    @abstractmethod
    def revoke_key(self, *, tenant_id: str, handle_id: str) -> None:
        """Destroy / revoke a key handle inside the HSM."""

    @abstractmethod
    def get_audit_log(self) -> list[HSMAuditEntry]:
        """Return immutable audit trail of HSM operations."""


class SoftHSMProvider(HSMClient):
    """In-memory Software HSM simulator enforcing strict non-extractable handles.

    Designed for CI testing, local development, and penetration testing of
    HSM boundaries, tenant isolation, and revocation without physical hardware.
    """

    def __init__(self, backends: BackendBundle) -> None:
        self._backends = backends
        self._lock = threading.Lock()
        # Private key material is encapsulated strictly inside this private store
        self.__vault_secrets: dict[str, bytes] = {}
        self._handles: dict[str, HSMKeyHandle] = {}
        self._revoked: set[str] = set()
        self._audit: list[HSMAuditEntry] = []

    def _record(self, operation: str, tenant_id: str, handle_id: str, algorithm: str, status: str) -> None:
        self._audit.append(
            HSMAuditEntry(
                timestamp_utc=int(time.time()),
                operation=operation,
                tenant_id=tenant_id,
                handle_id=handle_id,
                algorithm=algorithm,
                status=status,
            )
        )

    def _resolve_handle(self, tenant_id: str, handle_id: str, expected_usage: str) -> tuple[HSMKeyHandle, bytes]:
        with self._lock:
            handle = self._handles.get(handle_id)
            if handle is None:
                self._record(expected_usage, tenant_id, handle_id, "UNKNOWN", "DENIED_NOT_FOUND")
                raise KeyManagementError(f"HSM handle '{handle_id}' not found")
            if handle.tenant_id != tenant_id:
                self._record(expected_usage, tenant_id, handle_id, handle.algorithm, "DENIED_TENANT_MISMATCH")
                raise AuthenticationError("HSM access denied: tenant isolation violation")
            if handle_id in self._revoked or handle_id not in self.__vault_secrets:
                self._record(expected_usage, tenant_id, handle_id, handle.algorithm, "DENIED_REVOKED")
                raise KeyManagementError(f"HSM handle '{handle_id}' has been revoked")
            if handle.usage != expected_usage:
                self._record(expected_usage, tenant_id, handle_id, handle.algorithm, "DENIED_WRONG_USAGE")
                raise PolicyViolationError(f"HSM key usage mismatch: expected {expected_usage}")
            return handle, self.__vault_secrets[handle_id]

    def generate_kem_keypair(self, *, tenant_id: str, algorithm: str) -> HSMKeyHandle:
        if algorithm == self._backends.classical_kem.algorithm:
            kp = self._backends.classical_kem.generate_keypair()
        elif algorithm == self._backends.pqc_kem.algorithm:
            kp = self._backends.pqc_kem.generate_keypair()
        else:
            raise PolicyViolationError(f"Unsupported HSM KEM algorithm: {algorithm}")

        handle_id = f"hsm-kem-{secrets.token_hex(12)}"
        handle = HSMKeyHandle(
            handle_id=handle_id,
            tenant_id=tenant_id,
            algorithm=kp.algorithm,
            usage="KEM",
            public_key=kp.public_key,
            created_at_utc=int(time.time()),
            extractable=False,
            sensitive=True,
        )
        with self._lock:
            self._handles[handle_id] = handle
            self.__vault_secrets[handle_id] = kp.secret_key
            self._record("KEYGEN_KEM", tenant_id, handle_id, kp.algorithm, "OK")
        return handle

    def generate_sig_keypair(self, *, tenant_id: str, algorithm: str) -> HSMKeyHandle:
        if algorithm == self._backends.classical_sig.algorithm:
            kp = self._backends.classical_sig.generate_keypair()
        elif algorithm == self._backends.pqc_sig.algorithm:
            kp = self._backends.pqc_sig.generate_keypair()
        else:
            raise PolicyViolationError(f"Unsupported HSM signature algorithm: {algorithm}")

        handle_id = f"hsm-sig-{secrets.token_hex(12)}"
        handle = HSMKeyHandle(
            handle_id=handle_id,
            tenant_id=tenant_id,
            algorithm=kp.algorithm,
            usage="SIGN",
            public_key=kp.public_key,
            created_at_utc=int(time.time()),
            extractable=False,
            sensitive=True,
        )
        with self._lock:
            self._handles[handle_id] = handle
            self.__vault_secrets[handle_id] = kp.secret_key
            self._record("KEYGEN_SIGN", tenant_id, handle_id, kp.algorithm, "OK")
        return handle

    def decapsulate(self, *, tenant_id: str, handle_id: str, ciphertext: bytes) -> bytes:
        handle, secret_key = self._resolve_handle(tenant_id, handle_id, "KEM")
        try:
            if handle.algorithm == self._backends.classical_kem.algorithm:
                ss = self._backends.classical_kem.decapsulate(secret_key, ciphertext)
            else:
                ss = self._backends.pqc_kem.decapsulate(secret_key, ciphertext)
            with self._lock:
                self._record("DECAPSULATE", tenant_id, handle_id, handle.algorithm, "OK")
            return ss
        except ValueError as exc:
            with self._lock:
                self._record("DECAPSULATE", tenant_id, handle_id, handle.algorithm, "FAILED")
            raise AuthenticationError("HSM decapsulation failed") from exc

    def sign(self, *, tenant_id: str, handle_id: str, message: bytes) -> bytes:
        handle, secret_key = self._resolve_handle(tenant_id, handle_id, "SIGN")
        if handle.algorithm == self._backends.classical_sig.algorithm:
            sig = self._backends.classical_sig.sign(secret_key, message)
        else:
            sig = self._backends.pqc_sig.sign(secret_key, message)
        with self._lock:
            self._record("SIGN", tenant_id, handle_id, handle.algorithm, "OK")
        return sig

    def revoke_key(self, *, tenant_id: str, handle_id: str) -> None:
        with self._lock:
            handle = self._handles.get(handle_id)
            if handle is None:
                raise KeyManagementError(f"HSM handle '{handle_id}' not found")
            if handle.tenant_id != tenant_id:
                self._record("REVOKE", tenant_id, handle_id, handle.algorithm, "DENIED_TENANT_MISMATCH")
                raise AuthenticationError("HSM revocation denied: tenant isolation violation")
            self._revoked.add(handle_id)
            self.__vault_secrets.pop(handle_id, None)
            self._record("REVOKE", tenant_id, handle_id, handle.algorithm, "OK")

    def get_audit_log(self) -> list[HSMAuditEntry]:
        with self._lock:
            return list(self._audit)


@dataclass(frozen=True)
class PKCS11Config:
    """Connection parameters for a FIPS 140-3 PKCS#11 v3.2 HSM."""

    library_path: str          # e.g., /usr/lib/softhsm/libsofthsm2.so or Thales libCryptoki2_64.so
    token_label: str           # Partition / token label
    user_pin: str              # Crypto Officer / Crypto User PIN (load from secret manager)
    slot_id: int | None = None


class PKCS11HSMAdapter(HSMClient):
    """Production PKCS#11 v3.2 HSM Adapter (requires `python-pkcs11` and vendor PKCS#11 .so/.dylib).

    Maps banking PQC and classical mechanisms to PKCS#11 v3.2 attributes:
    - CKA_TOKEN = True (persisted inside HSM partition)
    - CKA_SENSITIVE = True (cannot be read in plaintext)
    - CKA_EXTRACTABLE = False (cannot be wrapped/exported)
    """

    # PKCS#11 v3.2 standard mechanism identifiers for NIST PQC & Ed/Montgomery curves
    MECHANISM_MAP: dict[str, str] = {
        "ML-KEM-768": "CKM_ML_KEM",
        "ML-KEM-1024": "CKM_ML_KEM",
        "ML-DSA-65": "CKM_ML_DSA",
        "ML-DSA-87": "CKM_ML_DSA",
        "SLH-DSA-SHA2-256f": "CKM_SLH_DSA",
        "X25519": "CKM_EC_MONTGOMERY_KEY_PAIR_GEN",
        "Ed25519": "CKM_EC_EDWARDS_KEY_PAIR_GEN",
    }

    def __init__(self, config: PKCS11Config) -> None:
        self._config = config
        self._audit: list[HSMAuditEntry] = []
        try:
            import pkcs11  # type: ignore[import-not-found]
        except ImportError as exc:
            raise PolicyViolationError(
                "PKCS11HSMAdapter requires `python-pkcs11` (`pip install python-pkcs11`) "
                "and a vendor PKCS#11 v3.2 shared library (e.g., Thales Luna, AWS CloudHSM, "
                "or SoftHSMv2). Use SoftHSMProvider for local testing."
            ) from exc

        self._pkcs11 = pkcs11
        self._lib = pkcs11.lib(config.library_path)
        self._token = self._lib.get_token(token_label=config.token_label)

    def _open_session(self) -> Any:
        return self._token.open(rw=True, user_pin=self._config.user_pin)

    def generate_kem_keypair(self, *, tenant_id: str, algorithm: str) -> HSMKeyHandle:
        if algorithm not in self.MECHANISM_MAP:
            raise PolicyViolationError(f"Unsupported PKCS#11 KEM algorithm: {algorithm}")
        label = f"{tenant_id}:kem:{algorithm}:{secrets.token_hex(8)}"
        with self._open_session() as session:
            pub, _priv = session.generate_keypair(
                getattr(self._pkcs11.KeyType, "EC_MONTGOMERY" if algorithm == "X25519" else "ML_KEM"),
                label=label,
                store=True,
                private_template={
                    self._pkcs11.Attribute.SENSITIVE: True,
                    self._pkcs11.Attribute.EXTRACTABLE: False,
                    self._pkcs11.Attribute.TOKEN: True,
                },
            )
            pub_bytes = bytes(pub[self._pkcs11.Attribute.VALUE])
        handle = HSMKeyHandle(
            handle_id=label,
            tenant_id=tenant_id,
            algorithm=algorithm,
            usage="KEM",
            public_key=pub_bytes,
            created_at_utc=int(time.time()),
            extractable=False,
            sensitive=True,
        )
        self._audit.append(HSMAuditEntry(int(time.time()), "PKCS11_KEYGEN_KEM", tenant_id, label, algorithm, "OK"))
        return handle

    def generate_sig_keypair(self, *, tenant_id: str, algorithm: str) -> HSMKeyHandle:
        if algorithm not in self.MECHANISM_MAP:
            raise PolicyViolationError(f"Unsupported PKCS#11 signature algorithm: {algorithm}")
        label = f"{tenant_id}:sig:{algorithm}:{secrets.token_hex(8)}"
        with self._open_session() as session:
            pub, _priv = session.generate_keypair(
                getattr(self._pkcs11.KeyType, "EC_EDWARDS" if algorithm == "Ed25519" else "ML_DSA"),
                label=label,
                store=True,
                private_template={
                    self._pkcs11.Attribute.SENSITIVE: True,
                    self._pkcs11.Attribute.EXTRACTABLE: False,
                    self._pkcs11.Attribute.TOKEN: True,
                },
            )
            pub_bytes = bytes(pub[self._pkcs11.Attribute.VALUE])
        handle = HSMKeyHandle(
            handle_id=label,
            tenant_id=tenant_id,
            algorithm=algorithm,
            usage="SIGN",
            public_key=pub_bytes,
            created_at_utc=int(time.time()),
            extractable=False,
            sensitive=True,
        )
        self._audit.append(HSMAuditEntry(int(time.time()), "PKCS11_KEYGEN_SIGN", tenant_id, label, algorithm, "OK"))
        return handle

    def decapsulate(self, *, tenant_id: str, handle_id: str, ciphertext: bytes) -> bytes:
        if not handle_id.startswith(f"{tenant_id}:"):
            raise AuthenticationError("PKCS#11 tenant isolation violation")
        with self._open_session() as session:
            priv = session.get_key(object_class=self._pkcs11.ObjectClass.PRIVATE_KEY, label=handle_id)
            secret = priv.decapsulate(ciphertext)
        self._audit.append(HSMAuditEntry(int(time.time()), "PKCS11_DECAPSULATE", tenant_id, handle_id, "KEM", "OK"))
        return bytes(secret)

    def sign(self, *, tenant_id: str, handle_id: str, message: bytes) -> bytes:
        if not handle_id.startswith(f"{tenant_id}:"):
            raise AuthenticationError("PKCS#11 tenant isolation violation")
        with self._open_session() as session:
            priv = session.get_key(object_class=self._pkcs11.ObjectClass.PRIVATE_KEY, label=handle_id)
            sig = priv.sign(message)
        self._audit.append(HSMAuditEntry(int(time.time()), "PKCS11_SIGN", tenant_id, handle_id, "SIGN", "OK"))
        return bytes(sig)

    def revoke_key(self, *, tenant_id: str, handle_id: str) -> None:
        if not handle_id.startswith(f"{tenant_id}:"):
            raise AuthenticationError("PKCS#11 tenant isolation violation")
        with self._open_session() as session:
            for cls in (self._pkcs11.ObjectClass.PRIVATE_KEY, self._pkcs11.ObjectClass.PUBLIC_KEY):
                for obj in session.get_objects({self._pkcs11.Attribute.CLASS: cls, self._pkcs11.Attribute.LABEL: handle_id}):
                    obj.destroy()
        self._audit.append(HSMAuditEntry(int(time.time()), "PKCS11_REVOKE", tenant_id, handle_id, "ALL", "OK"))

    def get_audit_log(self) -> list[HSMAuditEntry]:
        return list(self._audit)
