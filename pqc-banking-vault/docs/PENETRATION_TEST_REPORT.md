# Security Audit & Penetration Test Report

**Target**: `pqc-banking-vault` v1.0.0 (Core Crypto, PKCS#11 HSM Boundary, FastAPI/HTTP Microservice)  
**Test Suite**: `tests/test_pqc_banking.py` + `tests/test_security_pentest.py` (18 test groups, 100% passing)  
**Date**: 2026-12-05

## 1. Executive Summary
An internal adversarial code audit and automated penetration test suite was executed against the cryptographic primitives, envelope parser, HSM boundary, and HTTP microservice wrapper. **Four hardening findings** were identified during the audit and remediated immediately. All 18 unit and penetration test suites pass with zero failures.

## 2. Audit Findings & Remediations Applied

| ID | Severity | Component | Finding | Remediation Applied |
| :--- | :--- | :--- | :--- | :--- |
| **AUD-01** | High | `backends/native_oqs.py` | `NativeX25519KEMProvider` did not explicitly reject all-zero shared secrets or normalize OpenSSL `ValueError` exceptions into constant-detail `AuthenticationError`. | Added explicit `hmac.compare_digest(ss, b"\x00" * 32)` check and wrapped `ValueError` into `AuthenticationError` in both `encapsulate()` and `decapsulate()`. |
| **AUD-02** | Medium | `envelope.py` | `PQCEnvelope.from_json()` accepted arbitrary JSON nesting depth in `transaction_meta` (DoS risk), unbounded metadata size, and Python `bool` values (`True`/`False`) passing `isinstance(x, int)` for `timestamp_utc`. | Added explicit `not isinstance(ts, bool)` guard, recursive nesting depth cap (max 4 levels), and 16 KiB canonical size cap on `transaction_meta`. |
| **AUD-03** | Medium | `vault.py` | `open_transaction()` did not verify that `expected_sender.suite_id` and `recipient_id.suite_id` matched the vault's configured suite, and allowed raw `ValueError` from malformed KEM ciphertexts to escape instead of `AuthenticationError`. | Added explicit sender/recipient suite consistency checks and wrapped decapsulation `ValueError` into `AuthenticationError`. |
| **AUD-04** | Low | `service/http_server.py` | Needed deterministic HTTP penetration testing in air-gapped/sandboxed CI environments where `socket.bind()` is restricted. | Factored HTTP routing, auth, size-cap, and JSON parsing into `dispatch_http_request()` shared by both the live `ThreadingHTTPServer` and sandboxed tests. |

## 3. Penetration Test Matrix (All Verified)

### A. Cryptographic & Protocol Defenses
- **Official Standard Test Vectors**: Verified against RFC 7748 (X25519), RFC 8032 (Ed25519), RFC 8439 (ChaCha20-Poly1305), and NIST FIPS 203 ML-KEM-768/1024 exact key/ciphertext sizes and implicit rejection.
- **Exhaustive Envelope Bit-Flipping**: Independently mutated all 15 fields of `PQCEnvelope` (`version`, `suite_id`, `message_id`, `timestamp_utc`, `sender_key_id`, `recipient_key_id`, `transaction_meta`, `ct_classical`, `ct_pqc`, `nonce_primary`, `nonce_secondary`, `ciphertext`, `key_commitment`, `sig_classical`, `sig_pqc`); 100% rejected.
- **Algorithm / Suite Downgrade Attack**: Sealing under `STANDARD_NIST_L3` and submitting to a `BANKING_HIGH_NIST_L5` vault rejected (`PolicyViolationError`).
- **Low-Order Curve25519 Point Injection**: Tested all-zero, order-1, and known small-order torsion points; all rejected (`AuthenticationError`).
- **FIPS 203 ML-KEM Modulus Violation**: Crafted public key with 12-bit coefficient `>= 3329`; rejected per FIPS 203 Section 7.2.
- **Replay Cache Poisoning DoS**: Verified that forged unauthenticated envelopes with a victim's `message_id` fail signature verification *before* touching `ReplayProtectionCache`, allowing the legitimate transaction to succeed.

### B. HSM Boundary Defenses
- **Non-Extractability**: Verified `HSMClient` exposes no secret-export API and handles enforce `extractable=False, sensitive=True`.
- **Cross-Tenant Isolation**: Verified Tenant B cannot sign, decapsulate, or revoke Tenant A's HSM handles (`AuthenticationError` + `DENIED_TENANT_MISMATCH` audit record).
- **Key-Usage Separation**: Verified KEM handles cannot be used for signing (`PolicyViolationError`).
- **Revocation**: Verified revoked HSM handles are destroyed and immediately rejected.

### C. HTTP Microservice Defenses
- **Auth Bypass**: Missing or invalid Bearer token returns `401 Unauthorized` with constant-time comparison.
- **Security Headers**: Verified `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, and `Strict-Transport-Security` on responses.
- **DoS & Input Validation**: Verified `413 Payload Too Large` on oversized bodies and `400 Bad Request` on malformed JSON.
- **Cross-Tenant API Abuse & MITM**: Verified `403 Forbidden` with zero Python tracebacks or secret leakage in response bodies.
- **Replay & Rate Limiting**: Verified `409 Conflict` on replayed envelopes and `429 Too Many Requests` under burst traffic.

## 4. Mandatory Controls Before Live Banking Go-Live
1. Enable `require_native_backend=True` with constant-time `liboqs-python` and `cryptography` (OpenSSL 3.5+).
2. Connect `PKCS11HSMAdapter` to a FIPS 140-3 Level 3+ HSM partition.
3. Deploy the FastAPI service exclusively behind internal **mTLS** with a distributed Redis/PostgreSQL replay store.
4. Commission an independent third-party cryptographic and infrastructure penetration test prior to regulatory sign-off (PCI-DSS / ISO 27001 / RBI).
