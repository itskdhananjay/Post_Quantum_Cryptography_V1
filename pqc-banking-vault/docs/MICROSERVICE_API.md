# FastAPI Microservice API Reference

The `pqc_banking.service` module wraps the HSM-backed PQC Vault in a hardened HTTP/JSON microservice so core banking systems written in **Java, C++, COBOL, or Go** can seal and open Post-Quantum encrypted envelopes over an internal mTLS network without reimplementing lattice cryptography in every language.

## Running the Service

```bash
pip install -e ".[native,service,hsm]"
export PQC_API_KEY="<your-256-bit-random-service-key>"
export PQC_SECURITY_PROFILE="BANKING_HIGH_NIST_L5"
export PQC_REQUIRE_NATIVE="true"
uvicorn pqc_banking.service.app:create_fastapi_app --factory --host 127.0.0.1 --port 8443
```

## Security Controls Enforced on Every Request
- **Constant-Time Bearer Authentication**: Validates `Authorization: Bearer <token>` using `hmac.compare_digest` (`401 Unauthorized` on failure). Always deploy behind internal **mTLS** in production.
- **Tenant Isolation**: Every key operation validates `tenant_id` against the HSM key handle owner (`403 Forbidden` on cross-tenant access).
- **Rate Limiting**: Sliding-window per-client limiter (`429 Too Many Requests`).
- **Payload Size Cap**: Rejects bodies exceeding `max_request_bytes` (`413 Payload Too Large`).
- **Mandatory Security Headers**: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Strict-Transport-Security`, `Content-Security-Policy: default-src 'none'`.
- **Constant-Detail Errors**: Responses never leak stack traces, key material, or cryptographic internals.

## Endpoints

| Method | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | No | Liveness check, active suite ID, native/HSM status |
| `POST` | `/v1/identities` | Bearer | Generate non-extractable HSM identity (returns public metadata only) |
| `POST` | `/v1/identities/revoke` | Bearer | Permanently destroy/revoke an HSM identity |
| `POST` | `/v1/seal` | Bearer | Hybrid-encrypt and dual-sign a base64 payload (Encrypt-then-Sign) |
| `POST` | `/v1/open` | Bearer | Verify both signatures, check replay, decapsulate in HSM, and decrypt |
| `GET` | `/v1/audit` | Bearer | Export HSM operation audit trail for SIEM ingestion |

## Request & Response Payloads

### `POST /v1/identities`
```json
{
  "entity_name": "OriginatingBank-IN",
  "tenant_id": "bank-in",
  "lifetime_days": 90
}
```
Returns `201 Created` with `key_id`, `suite_id`, `hsm_non_extractable: true`, and `key_sizes`. Private keys never leave the HSM.

### `POST /v1/seal`
```json
{
  "sender_key_id": "<bank_a_key_id>",
  "recipient_key_id": "<bank_b_key_id>",
  "tenant_id": "bank-in",
  "plaintext_b64": "<base64-encoded-iso20022-payload>",
  "transaction_meta": {"channel": "RTGS-INTERBANK"}
}
```
Returns `200 OK` with `message_id`, `suite_id`, and `envelope_json`.

### `POST /v1/open`
```json
{
  "envelope_json": "<envelope_json_from_seal>",
  "recipient_key_id": "<bank_b_key_id>",
  "expected_sender_key_id": "<bank_a_key_id>",
  "tenant_id": "bank-sg"
}
```
Returns `200 OK` with verified `plaintext_b64`, `sender_key_id`, and `transaction_meta`.

## HTTP Status Codes
- `200` / `201`: Operation succeeded.
- `400`: Malformed JSON, invalid base64, invalid field type, or JSON nesting bomb rejected.
- `401`: Missing or invalid Bearer credentials.
- `403`: Signature verification failed, key revoked, or cross-tenant violation.
- `404`: Unknown `key_id`.
- `409`: Replay attack detected or envelope timestamp outside clock-skew window.
- `413`: Request payload exceeds configured size limit.
- `429`: Client exceeded rate limit.
