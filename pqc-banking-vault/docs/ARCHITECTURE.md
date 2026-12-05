# Architecture & Security Design: PQC Banking Vault

## 1. Why Post-Quantum Cryptography Matters for Banking
Financial institutions face an immediate threat known as **Harvest Now, Decrypt Later (HNDL)**. Adversaries can intercept and archive encrypted interbank transfers, SWIFT/ISO 20022 messages, and customer financial records today, then decrypt them once a Cryptographically Relevant Quantum Computer (CRQC) can run Shor's algorithm against RSA or Elliptic Curve Cryptography (ECC). Because banking records and settlement obligations often carry 10–30 year confidentiality and auditability mandates, migrating to **NIST-standardized Post-Quantum Cryptography (PQC)** is required now.

## 2. Elaborated 4-Stage Implementation Process

### Stage 1: Standardized Algorithm Selection (NIST FIPS 203, 204, 205)
Rather than inventing bespoke lattice math, the architecture builds exclusively on NIST-standardized algorithms:
- **Key Encapsulation Mechanism (KEM) — ML-KEM (FIPS 203, formerly CRYSTALS-Kyber)**:
  - `ML-KEM-768` (NIST Level 3, ~AES-192 equivalent): `pk = 1,184 B`, `ct = 1,088 B`, `ss = 32 B`.
  - `ML-KEM-1024` (NIST Level 5, ~AES-256 equivalent — **default for banking high-security**): `pk = 1,568 B`, `ct = 1,568 B`, `ss = 32 B`.
- **Digital Signatures — ML-DSA (FIPS 204, formerly CRYSTALS-Dilithium)**:
  - `ML-DSA-65` (Level 3) and `ML-DSA-87` (Level 5) provide quantum-resistant authentication and non-repudiation for transaction instructions.
- **Stateless Hash-Based Backup — SLH-DSA (FIPS 205, formerly SPHINCS+)**:
  - `SLH-DSA-SHA2-256f` relies solely on hash function security (no lattice assumptions), serving as an archival/fallback signature mechanism.

### Stage 2: Defense-in-Depth Hybrid Architecture
Because PQC lattice assumptions are newer than classical elliptic curves, banking systems should **not** rely solely on PQC or solely on classical crypto. Instead, we use **hybrid constructions** where breaking the system requires simultaneously breaking **both** classical and post-quantum primitives:

1. **Hybrid Key Exchange (`X25519` + `ML-KEM-1024`)**:
   - The sender performs an ephemeral X25519 Diffie-Hellman exchange (`ss_classical`, 32 bytes) and an ML-KEM-1024 encapsulation (`ss_pqc`, 32 bytes).
   - Both secrets are bound together with their public keys, ciphertexts, and protocol suite identifier inside **HKDF-SHA512** (domain-separated via SHA3-512 transcript hashing).
2. **Authenticated Symmetric Encryption (AEAD)**:
   - Symmetric ciphers with 256-bit keys retain 128-bit post-quantum security against Grover's algorithm.
   - In `BANKING_HIGH_NIST_L5` mode, independent keys derived from HKDF-SHA512 power a **Dual-AEAD Cascade** (`AES-256-GCM` + `ChaCha20-Poly1305` when native `cryptography` is installed, or `ChaCha20-Poly1305` with strict AAD binding in zero-dependency mode).
3. **Hybrid Signatures (`Ed25519` + `ML-DSA-87`)**:
   - Every transaction envelope is signed over the canonical transcript (header + KEM ciphertexts + encrypted payload + AAD) using both classical and post-quantum keys (**Encrypt-then-Sign**).

### Stage 3: Runtime Cryptographic Workflow (Verify-then-Decapsulate)
```
Sender (Originating Bank)                         Receiver (Receiving Bank)
─────────────────────────                         ─────────────────────────
1. Fetch Receiver's Public Bundle (pk_x25519, pk_mlkem)
2. X25519 Ephemeral ECDH  ──► (epk, ss_classic)
3. ML-KEM Encapsulate     ──► (ct_pqc, ss_pqc)
4. HKDF-SHA512 Combiner(ss_classic || ss_pqc || transcript)
                          ──► (k_aead_1, k_aead_2)
5. AEAD Encrypt(plaintext, aad=header+tx_meta) ──► ciphertext
6. Hybrid Sign(canonical_envelope) ──► (sig_classic, sig_pqc)
7. Transmit PQCEnvelope ────────────────────────► 8. Check timestamp skew & replay cache
                                                  9. Verify BOTH signatures FIRST
                                                 10. X25519 ECDH + ML-KEM Decapsulate
                                                 11. Re-derive keys via HKDF-SHA512
                                                 12. AEAD Decrypt & verify AAD
                                                 13. Zeroize temporary secret buffers
```

### Stage 4: Production Banking Constraints
- **Larger Key & Ciphertext Sizes**: An ML-KEM-1024 public key is 1,568 bytes (49x larger than X25519's 32 bytes), and an ML-DSA-87 signature is 4,627 bytes. Database schemas (`VARBINARY`/`BYTEA`), API gateways, Kafka/MQ message limits, and TLS buffers must accommodate ~8–12 KB envelopes without fragmentation.
- **Crypto-Agility**: All primitives sit behind abstract interfaces (`KEMProvider`, `SignatureProvider`, `AEADProvider`). Swapping from `liboqs` to OpenSSL 3.5+ or a PKCS#11 HSM requires changing only the backend registration, never banking business logic.
- **Entropy & Replay Protection**: All nonces and seeds come exclusively from the OS CSPRNG (`secrets.token_bytes`). Every envelope includes a unique 128-bit `message_id` and UTC timestamp checked against a sliding skew window and replay cache.

## 3. Honest Reality Check: "Unbreakable" vs. Production Banking Security
No software library alone is mathematically "impossible to break." While `ML-KEM-1024 + X25519 + ML-DSA-87 + Ed25519 + AES-256-GCM` provides the highest NIST-standardized cryptographic strength available today (Level 5), deploying in a real banking system also requires:
1. **Constant-Time Native Primitives**: Always enable `require_native_backend=True` in production so `liboqs` (C) and OpenSSL 3.5+ / `cryptography` (Rust/C) are used. Pure Python cannot guarantee constant-time execution against timing/cache side-channel attacks.
2. **Hardware Security Modules (HSMs)**: Private signing and decapsulation keys must be generated and kept inside FIPS 140-3 Level 3+ HSMs with dual-control key ceremonies.
3. **Independent Audits & Compliance**: Formal third-party cryptographic audit, penetration testing, and compliance with PCI-DSS, ISO 27001, SOC 2, and local central bank guidelines (e.g., RBI Cyber Security Framework).
4. **Key Management & Revocation**: Automated KMS rotation, distributed Redis/PostgreSQL replay caches across cluster nodes, and certificate transparency / PKI pinning for bank public keys.
