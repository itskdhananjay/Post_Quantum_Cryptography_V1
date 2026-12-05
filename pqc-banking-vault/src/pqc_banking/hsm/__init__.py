"""PKCS#11 HSM adapter and HSM-backed PQC Vault for regulated banking."""

from .hsm_vault import HSMBackedPQCVault, HSMIdentityHandle
from .pkcs11_adapter import HSMClient, HSMKeyHandle, PKCS11Config, PKCS11HSMAdapter, SoftHSMProvider

__all__ = [
    "HSMClient",
    "HSMKeyHandle",
    "PKCS11Config",
    "PKCS11HSMAdapter",
    "SoftHSMProvider",
    "HSMIdentityHandle",
    "HSMBackedPQCVault",
]
