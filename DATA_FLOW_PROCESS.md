# End-to-End Data Flow Process

This document details every step of the data flow when a banking system seals, transmits, and opens a transaction using **PQC Banking Vault**.

---

## Stage 1: Identity Provisioning (Inside HSM)
1. An administrator or service calls `POST /v1/identities` with `entity_name`, `tenant_id`, and `lifetime_days`.
2. The HSM generates four non-extractable key pairs (`CKA_SENSITIVE=True`, `CKA_EXTRACTABLE=False`):
   - **Classical KEM**: `X25519` (Public Key: `32 B`)
   - **Post-Quantum KEM**: `ML-KEM-1024` (Public Key: `1,568 B`)
   - **Classical Signature**: `Ed25519` (Public Key: `32 B`)
   - **Post-Quantum Signature**: `ML-DSA-87` (Public Key: `2,592 B` native)
3. The vault computes a deterministic `key_id` from the `SHA3-256` hash of the suite ID and all four public keys.
4. Only `PublicIdentityBundle` and opaque `HSMKeyHandle` references are returned; private keys stay inside the HSM.

---

## Stage 2: Sealing a Transaction (`seal_transaction` — Encrypt-then-Sign)
1. **Policy & Expiry Validation**:
   - Rejects plaintext exceeding `max_plaintext_bytes` (`10 MiB` default).
   - Verifies sender and recipient identities match the vault's `suite_id` and have not expired.
2. **Hybrid Key Encapsulation**:
   - Generates a 128-bit `message_id` and fresh 96-bit AEAD nonces via OS CSPRNG (`secrets.token_bytes`).
   - Runs **X25519** ephemeral ECDH → `(ct_classical: 32 B, ss_classical: 32 B)`.
   - Runs **ML-KEM-1024** encapsulation → `(ct_pqc: 1,568 B, ss_pqc: 32 B)`.
3. **Domain-Separated Hybrid Key Combiner (`kdf.py`)**:
   - Computes `transcript_hash = SHA3-512(version || suite_id || ct_c || ct_p || pk_c || pk_p || header_AAD)`.
   - Runs **HKDF-SHA512** (`extract` salted with `transcript_hash`, `ikm = ss_classical || ss_pqc`) to derive three independent 256-bit keys: `K_AEAD1`, `K_AEAD2`, and `K_Commit`.
4. **Dual-AEAD Cascade Encryption**:
   - Inner layer encrypts plaintext with **AES-256-GCM** using `K_AEAD1` and `header_AAD`.
   - Outer layer encrypts the inner ciphertext with **ChaCha20-Poly1305** using `K_AEAD2` and `header_AAD || nonce_primary`.
   - Computes `key_commitment = HMAC-SHA3-256(K_Commit, header_AAD || ciphertext)`.
   - Zeroizes mutable secret buffers (`ss_c`, `ss_p`, `K_AEAD1`, `K_AEAD2`, `K_Commit`) in a `finally` block.
5. **Dual Hybrid Signing Inside HSM**:
   - Builds the canonical `signing_transcript()` over the AAD, KEM ciphertexts, nonces, ciphertext, and key commitment.
   - The HSM signs the transcript using both **Ed25519** and **ML-DSA-87** (or **SLH-DSA** in archive mode).
6. **Wire Serialization**:
   - Outputs `PQCEnvelope` JSON (`~6.7 KB` to `~12 KB` depending on payload and signature algorithm).

---

## Stage 3: Opening a Transaction (`open_transaction` — Verify-then-Decapsulate)
1. **Structural & Policy Checks (`envelope.py`)**:
   - Enforces maximum envelope size (`16 MiB`), protocol version (`PQC-BANK-V1`), JSON nesting depth (`<= 4`), and metadata size (`<= 16 KiB`).
   - Verifies `suite_id` consistency across vault, envelope, sender, and recipient.
   - Resolves the recipient key via `KeyRing` (allowing `ACTIVE` and `GRACE_DECRYPT_ONLY` keys while blocking `REVOKED` or expired keys).
2. **Verify BOTH Signatures FIRST**:
   - Verifies `sig_classical` AND `sig_pqc` against `expected_sender`'s public keys *before* touching lattice decapsulation or the replay cache.
   - *Why*: Prevents chosen-ciphertext oracle probing and stops unauthenticated floods from poisoning the replay cache.
3. **Timestamp Skew & Replay Check**:
   - Rejects envelopes outside `±300s` UTC clock skew.
   - Checks and records `message_id` in `ReplayProtectionCache` (or Redis/PostgreSQL in clustered deployments), raising `ReplayAttackError` (`HTTP 409`) on duplicates.
4. **Hybrid Decapsulation Inside HSM**:
   - HSM decapsulates `ct_classical` and `ct_pqc` using opaque handles (ML-KEM applies FIPS 203 implicit rejection if malformed).
5. **Key Re-Derivation, Commitment Check & Decryption**:
   - Re-derives `K_AEAD1`, `K_AEAD2`, `K_Commit` via `HKDF-SHA512`.
   - Verifies `key_commitment` in constant time (`hmac.compare_digest`).
   - Unwraps `ChaCha20-Poly1305` → unwraps `AES-256-GCM` (validating `header_AAD`).
   - Zeroizes temporary secret buffers and returns the verified plaintext.
