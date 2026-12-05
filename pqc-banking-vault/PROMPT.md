# Master Engineering Prompt: Banking-Grade Post-Quantum Cryptography (PQC) in Python

Use this prompt with an advanced coding assistant or engineering team to design, implement, and verify a production-structured, crypto-agile Hybrid Post-Quantum Cryptography (PQC) library in Python for high-assurance financial and banking systems.

---

## Prompt

You are a Principal Cryptographic Security Engineer building a production-structured, crypto-agile **Post-Quantum Cryptography (PQC) Vault** in Python for a core banking and interbank messaging system (e.g., wire transfers, ISO 20022 payloads, settlement instructions).

Design and implement a complete, GitHub-ready Python package (`pqc_banking`) that follows **NIST FIPS 203, FIPS 204, and FIPS 205** alongside classical cryptography in a **defense-in-depth hybrid architecture**.

### 1. Cryptographic Standards & Security Profiles
Implement a crypto-agile configuration system supporting three explicit security profiles:
- **`STANDARD_NIST_L3` (NIST Security Level 3)**:
  - Hybrid KEM: `X25519` (RFC 7748) + `ML-KEM-768` (FIPS 203)
  - Hybrid Digital Signature: `Ed25519` + `ML-DSA-65` (FIPS 204)
  - Symmetric AEAD: `AES-256-GCM` (or `ChaCha20-Poly1305`)
- **`BANKING_HIGH_NIST_L5` (NIST Security Level 5 — Default for Banking)**:
  - Hybrid KEM: `X25519` + `ML-KEM-1024` (FIPS 203)
  - Hybrid Digital Signature: `Ed25519` + `ML-DSA-87` (FIPS 204)
  - Defense-in-Depth Dual-AEAD Cascade: independent subkeys derived via HKDF-SHA512 encrypting with `AES-256-GCM` and `ChaCha20-Poly1305` (or single AEAD in L3 mode)
- **`STATELESS_ARCHIVE` (Long-Term Archival / Audit Logs)**:
  - Backup stateless hash-based signatures via `SLH-DSA-SHA2-256f` (FIPS 205) for regulatory archival records that must remain verifiable for 20+ years.

### 2. Hybrid Key Combiner (NIST SP 800-56C / IETF Best Practice)
Never concatenate raw shared secrets directly into a cipher. Implement a domain-separated **HKDF-SHA512** (with SHA3-512 transcript hashing) hybrid combiner that binds:
1. Protocol version & suite identifier (prevents downgrade attacks)
2. Classical shared secret (`ss_classical`) and PQC shared secret (`ss_pqc`)
3. Classical ephemeral public key (`ct_classical`) and PQC ciphertext (`ct_pqc`)
4. Receiver's classical and PQC public keys (prevents key-substitution / unknown key-share attacks)
5. Application context / transaction AAD

Derive strictly separated subkeys for encryption, secondary cascade encryption, and envelope integrity metadata.

### 3. End-to-End 4-Stage PQC Workflow (Verify-then-Decapsulate)
Implement a clean, type-annotated `BankingPQCVault` API enforcing:
1. **Identity & Key Generation (`generate_identity`)**:
   - Generate hybrid KEM keypairs (`X25519` + `ML-KEM`) and hybrid signing keypairs (`Ed25519` + `ML-DSA`), tagged with a deterministic Key ID (SHA3-256 fingerprint), creation timestamp, and expiry timestamp.
   - Support key rotation (`KeyRing`) with `ACTIVE`, `GRACE_DECRYPT_ONLY`, and `REVOKED` states.
2. **Hybrid Encapsulation & Authenticated Sealing (`seal_transaction`)**:
   - Perform classical X25519 ephemeral ECDH and ML-KEM encapsulation against the receiver's public bundle.
   - Derive session keys via the hybrid KDF combiner.
   - Generate a fresh CSPRNG nonce (`secrets.token_bytes`) and bind transaction metadata (sender ID, receiver ID, suite ID, timestamp, unique message ID, transaction reference) as **Associated Authenticated Data (AAD)**.
   - Encrypt payload with AEAD, then sign the canonical envelope transcript using **both** classical and PQC signing keys (**Encrypt-then-Sign**).
3. **Verification, Replay Protection & Decapsulation (`open_transaction`)**:
   - Check timestamp skew window and reject replayed message IDs using a bounded replay cache.
   - **Verify both signatures BEFORE decapsulation** to prevent invalid-ciphertext oracle abuse and unnecessary lattice computation on unauthenticated traffic.
   - Run hybrid decapsulation (relying on ML-KEM implicit rejection on malformed ciphertexts), re-derive session keys, verify AAD, and decrypt.
   - Best-effort zeroization of temporary `bytearray` secret buffers in `finally` blocks.

### 4. Production Banking Constraints & Backend Strategy
- **Crypto-Agility**: Define clean abstract interfaces (`KEMProvider`, `SignatureProvider`, `AEADProvider`) so native C libraries (`liboqs-python`, OpenSSL 3.5+ / `cryptography`) or PKCS#11 HSMs can be plugged in without changing business logic.
- **Native-First with Auditable Fallback**: Automatically use native constant-time `liboqs` (`oqs`) + `cryptography` when installed. Provide a strict `require_native_backend=True` production enforcement flag that refuses to run on non-constant-time pure-Python code in production environments, while including a spec-faithful pure-Python FIPS 203 ML-KEM + RFC 7748 X25519 + RFC 8439 ChaCha20-Poly1305 fallback for zero-dependency development, CI testing, and educational inspection.
- **Payload Sizing Awareness**: Expose key/ciphertext byte metrics (e.g., ML-KEM-768 `pk=1,184 B`, `ct=1,088 B`; ML-KEM-1024 `pk=1,568 B`, `ct=1,568 B`) and enforce strict envelope size caps to prevent DoS/fragmentation issues.
- **CSPRNG Only**: Exclusively use `secrets.token_bytes` / `os.urandom`; never use `random`.
- **Safe Error Handling**: Use constant-detail exceptions (`AuthenticationError`, `ReplayAttackError`, `PolicyViolationError`) that never leak key bytes, padding details, or internal cryptographic state.

### 5. Deliverables & Repository Structure
Package everything into a clean, GitHub-ready repository with:
- `src/pqc_banking/` modular source package
- `tests/test_pqc_banking.py` covering official RFC test vectors, FIPS 203 exact byte sizes, implicit rejection, tamper detection, replay rejection, key rotation, and end-to-end banking transfers
- `examples/banking_wire_transfer_demo.py` demonstrating an end-to-end encrypted & signed interbank wire transfer plus live attack simulations (MITM tampering, replay attack, wrong recipient)
- `docs/ARCHITECTURE.md` documenting the cryptographic design, threat model, and mandatory production hardening checklist (HSMs, FIPS 140-3, third-party audits, PCI-DSS/ISO 27001)
- `README.md`, `pyproject.toml`, `requirements.txt`, `LICENSE`, `.gitignore`, and `.github/workflows/ci.yml`

Run the full test suite and demo script and verify 100% pass rate before finishing.
