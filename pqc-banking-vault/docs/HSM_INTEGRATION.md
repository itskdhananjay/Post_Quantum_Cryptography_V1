# PKCS#11 v3.2 HSM Integration Guide

In regulated banking environments (PCI-DSS, ISO 27001, RBI Cyber Security Framework), long-term private signing and decapsulation keys must **never** reside in application RAM or on disk. The `pqc_banking.hsm` package enforces a strict Hardware Security Module (HSM) boundary.

## Security Invariants Enforced by `HSMClient`
1. **Non-Extractable Keys**: Every key pair generated inside the HSM enforces `CKA_SENSITIVE=True`, `CKA_EXTRACTABLE=False`, and `CKA_TOKEN=True`.
2. **No Export API**: `HSMClient` intentionally has **no** `export_secret_key()` method. `HSMIdentityHandle` holds only public keys and opaque handle IDs.
3. **Tenant Isolation**: Every `sign()`, `decapsulate()`, and `revoke_key()` call verifies `tenant_id` against the handle owner and logs unauthorized attempts (`DENIED_TENANT_MISMATCH`).
4. **Strict Key-Usage Separation**: KEM handles cannot be passed to `sign()`, and signing handles cannot be passed to `decapsulate()`.
5. **Audit Trail**: Every key generation, signature, decapsulation, revocation, and access denial is recorded in `HSMAuditEntry` for SIEM ingestion.

## Supported Mechanisms (PKCS#11 v3.2)
| Algorithm | Purpose | PKCS#11 v3.2 Mechanism |
| :--- | :--- | :--- |
| `ML-KEM-768` / `ML-KEM-1024` | FIPS 203 Post-Quantum KEM | `CKM_ML_KEM` |
| `ML-DSA-65` / `ML-DSA-87` | FIPS 204 Post-Quantum Signature | `CKM_ML_DSA` |
| `SLH-DSA-SHA2-256f` | FIPS 205 Hash-Based Signature | `CKM_SLH_DSA` |
| `X25519` | Classical Hybrid KEM | `CKM_EC_MONTGOMERY_KEY_PAIR_GEN` |
| `Ed25519` | Classical Hybrid Signature | `CKM_EC_EDWARDS_KEY_PAIR_GEN` |

## Wiring a Physical HSM (`PKCS11HSMAdapter`)
```python
import os
from pqc_banking import SecurityProfile, VaultPolicy
from pqc_banking.hsm import HSMBackedPQCVault, PKCS11Config, PKCS11HSMAdapter

hsm = PKCS11HSMAdapter(
    PKCS11Config(
        library_path=os.environ["PKCS11_MODULE_PATH"],  # e.g. /usr/lib/libCryptoki2_64.so
        token_label=os.environ["HSM_TOKEN_LABEL"],      # e.g. BANK_PQC_PROD_PARTITION
        user_pin=os.environ["HSM_CRYPTO_USER_PIN"],     # Loaded from HashiCorp Vault / KMS
    )
)

vault = HSMBackedPQCVault(
    hsm=hsm,
    policy=VaultPolicy(
        profile=SecurityProfile.BANKING_HIGH_NIST_L5,
        require_native_backend=True,
    ),
)
```

## Local Development & CI (`SoftHSMProvider`)
When physical HSM hardware is unavailable in local development or CI pipelines, `SoftHSMProvider` enforces the exact same non-extractable handle interface, tenant isolation, key-usage checks, revocation, and audit logging in memory.
