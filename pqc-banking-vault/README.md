# PQC Banking Vault

A production-structured, crypto-agile **Hybrid Post-Quantum Cryptography (PQC)** library, **PKCS#11 v3.2 HSM adapter**, and **FastAPI microservice** in Python designed for high-assurance banking and interbank messaging systems (SWIFT / ISO 20022 wire transfers, settlement instructions, and encrypted financial records).

Implements **NIST FIPS 203 (ML-KEM)**, **FIPS 204 (ML-DSA)**, and **FIPS 205 (SLH-DSA)** combined with classical **X25519**, **Ed25519**, **HKDF-SHA512 / SHA3-512**, and **Dual-AEAD Cascade (AES-256-GCM + ChaCha20-Poly1305)**.

## Key Features
- **Hybrid Post-Quantum + Classical Defense-in-Depth**: Attackers must break *both* classical ECC (`X25519`/`Ed25519`) and NIST-standardized PQC (`ML-KEM-1024`/`ML-DSA-87`).
- **Domain-Separated Hybrid Key Combiner**: Uses **HKDF-SHA512** salted with a **SHA3-512** transcript hash binding both shared secrets, both ciphertexts, both recipient public keys, protocol version, suite ID, and transaction AAD.
- **Verify-then-Decapsulate & Encrypt-then-Sign**: Verifies both signatures before running lattice decapsulation, protecting against chosen-ciphertext attacks and replay-cache poisoning DoS.
- **PKCS#11 v3.2 HSM Boundary (`pqc_banking.hsm`)**: Non-extractable private keys (`CKA_SENSITIVE=True`, `CKA_EXTRACTABLE=False`), tenant isolation, key-usage enforcement, and SIEM-ready audit logs—plus a `SoftHSMProvider` simulator for CI/testing.
- **FastAPI Microservice Wrapper (`pqc_banking.service`)**: Lets Java, C++, COBOL, and Go core banking systems call `/v1/seal` and `/v1/open` over an internal mTLS network with constant-time Bearer auth, rate limiting, payload caps, and strict security headers.
- **Verified by Adversarial Penetration Testing**: 18 unit and penetration test suites covering official RFC 7748/8032/8439 vectors, FIPS 203 exact sizes & implicit rejection, exhaustive envelope bit-flips, low-order Curve25519 points, HSM isolation, and HTTP security controls.

## Documentation
- [Master Engineering Prompt](PROMPT.md)
- [Cryptographic Architecture & Threat Model](docs/ARCHITECTURE.md)
- [FastAPI Microservice API Reference](docs/MICROSERVICE_API.md)
- [PKCS#11 v3.2 HSM Integration Guide](docs/HSM_INTEGRATION.md)
- [Security Audit & Penetration Test Report](docs/PENETRATION_TEST_REPORT.md)

## Repository Structure
```text
pqc-banking-vault/
├── PROMPT.md                             # Master engineering prompt
├── README.md                             # Project overview & quickstart
├── LICENSE                               # MIT License
├── pyproject.toml                        # Packaging metadata (native, service, hsm extras)
├── requirements.txt                      # Optional production dependencies
├── .gitignore                            # Ignores caches, virtualenvs, and key files
├── .github/workflows/ci.yml              # GitHub Actions CI pipeline (Python 3.11–3.13)
├── docs/
│   ├── ARCHITECTURE.md                   # Cryptographic design & banking hardening roadmap
│   ├── MICROSERVICE_API.md               # FastAPI microservice endpoints & cURL examples
│   ├── HSM_INTEGRATION.md                # PKCS#11 v3.2 HSM integration & key ceremonies
│   └── PENETRATION_TEST_REPORT.md        # Audit findings, remediations & pentest matrix
├── examples/
│   └── banking_wire_transfer_demo.py     # Runnable ISO 20022 wire transfer & attack demo
├── src/pqc_banking/
│   ├── __init__.py
│   ├── config.py                         # Security profiles (L3, L5 Banking High, Stateless Archive)
│   ├── exceptions.py                     # Constant-detail security exceptions
│   ├── interfaces.py                     # Crypto-agility ABCs & zeroize() helper
│   ├── kdf.py                            # HKDF-SHA512 + SHA3-512 hybrid key combiner
│   ├── envelope.py                       # Canonical PQCEnvelope & ReplayProtectionCache
│   ├── vault.py                          # BankingPQCVault & KeyRing rotation manager
│   ├── backends/                         # Native liboqs/OpenSSL + pure-Python FIPS 203/RFC fallbacks
│   ├── hsm/                              # PKCS#11 v3.2 adapter, SoftHSMProvider, HSMBackedPQCVault
│   └── service/                          # FastAPI app, framework-agnostic controller, stdlib HTTP server
└── tests/
    ├── test_pqc_banking.py               # RFC/FIPS vectors, tamper, replay, and rotation tests
    └── test_security_pentest.py          # Adversarial crypto, HSM, and HTTP microservice pentests
```

## Quickstart

### 1. Run All Unit & Penetration Tests Immediately (Zero Dependencies)
```bash
cd pqc-banking-vault
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 examples/banking_wire_transfer_demo.py
```

### 2. Install Production Native Crypto, FastAPI Microservice & PKCS#11 HSM Extras
```bash
brew install liboqs
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[native,service,hsm,dev]"
```

## Uploading to GitHub
```bash
cd /Users/jay_01/Desktop/Gemini-Model/pqc-banking-vault
git init -b main
git add .
git commit -m "Initial commit: Banking-grade Hybrid PQC Vault, PKCS#11 HSM adapter & FastAPI microservice"
git remote add origin https://github.com/<your-username>/pqc-banking-vault.git
git push -u origin main
```
