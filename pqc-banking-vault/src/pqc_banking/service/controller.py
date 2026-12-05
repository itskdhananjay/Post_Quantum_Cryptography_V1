"""Framework-agnostic banking microservice controller backed by HSMBackedPQCVault.

Enforces:
- Constant-time Bearer API key authentication (`hmac.compare_digest`)
- Per-client sliding-window rate limiting (429 Too Many Requests)
- Strict request payload size caps (413 Payload Too Large)
- HSM non-extractable key boundary (private keys never returned via API)
- Constant-detail error responses (zero stack traces or cryptographic internals)
"""

from __future__ import annotations

import base64
import hmac
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any

from ..config import SecurityProfile, VaultPolicy
from ..envelope import PQCEnvelope
from ..exceptions import (
    AuthenticationError,
    EnvelopeFormatError,
    KeyManagementError,
    PolicyViolationError,
    ReplayAttackError,
)
from ..hsm.hsm_vault import HSMBackedPQCVault, HSMIdentityHandle
from ..hsm.pkcs11_adapter import HSMClient, SoftHSMProvider
from ..vault import PublicIdentityBundle

SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store, no-cache, must-revalidate",
    "Pragma": "no-cache",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "Content-Security-Policy": "default-src 'none'",
    "Referrer-Policy": "no-referrer",
}


@dataclass(frozen=True)
class ServiceConfig:
    """Configuration for the PQC Banking HTTP microservice."""

    api_key: str
    profile: SecurityProfile = SecurityProfile.BANKING_HIGH_NIST_L5
    require_native_backend: bool = False
    max_request_bytes: int = 2 * 1024 * 1024  # 2 MiB HTTP body cap
    rate_limit_requests: int = 60             # Max requests per window
    rate_limit_window_seconds: int = 60


@dataclass(frozen=True)
class ServiceResponse:
    """Normalized HTTP response returned by controller handlers."""

    status_code: int
    body: dict[str, Any]
    headers: dict[str, str]


class _SlidingWindowRateLimiter:
    def __init__(self, max_requests: int, window_seconds: int) -> None:
        self._max = max_requests
        self._window = window_seconds
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, client_key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            q = self._buckets.setdefault(client_key, deque())
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self._max:
                return False
            q.append(now)
            return True


class BankingPQCServiceController:
    """Core request router and security enforcer for the PQC Banking microservice."""

    def __init__(
        self,
        config: ServiceConfig,
        *,
        hsm_client: HSMClient | None = None,
    ) -> None:
        if len(config.api_key) < 16:
            raise PolicyViolationError("Service API key must be at least 16 characters")
        self.config = config
        policy = VaultPolicy(
            profile=config.profile,
            require_native_backend=config.require_native_backend,
        )
        # Resolve backends first to initialize SoftHSMProvider when no physical HSM is attached
        from ..backends.registry import resolve_backends
        from ..config import SUITE_REGISTRY

        suite = SUITE_REGISTRY[config.profile]
        backends = resolve_backends(suite, require_native=config.require_native_backend)
        self.hsm: HSMClient = hsm_client if hsm_client is not None else SoftHSMProvider(backends)
        self.vault = HSMBackedPQCVault(self.hsm, policy=policy)
        self._rate_limiter = _SlidingWindowRateLimiter(
            config.rate_limit_requests, config.rate_limit_window_seconds
        )
        self._lock = threading.Lock()
        self._identities: dict[str, HSMIdentityHandle] = {}
        self._public_directory: dict[str, PublicIdentityBundle] = {}

    def _ok(self, body: dict[str, Any], status_code: int = 200) -> ServiceResponse:
        return ServiceResponse(status_code=status_code, body=body, headers=dict(SECURITY_HEADERS))

    def _err(self, status_code: int, code: str, message: str) -> ServiceResponse:
        return ServiceResponse(
            status_code=status_code,
            body={"error": {"code": code, "message": message}},
            headers=dict(SECURITY_HEADERS),
        )

    def authenticate_and_limit(
        self,
        *,
        authorization_header: str | None,
        client_id: str,
    ) -> ServiceResponse | None:
        """Enforce rate limiting and constant-time Bearer token validation."""
        if not self._rate_limiter.allow(client_id):
            return self._err(429, "RATE_LIMITED", "Too many requests; retry later")

        if not authorization_header or not authorization_header.startswith("Bearer "):
            return self._err(401, "UNAUTHORIZED", "Missing or invalid Bearer credentials")

        provided = authorization_header[len("Bearer ") :].strip()
        if not hmac.compare_digest(provided.encode("utf-8"), self.config.api_key.encode("utf-8")):
            return self._err(401, "UNAUTHORIZED", "Invalid credentials")
        return None

    def handle_health(self) -> ServiceResponse:
        return self._ok(
            {
                "status": "ok",
                "profile": self.config.profile.value,
                "suite_id": self.vault.suite.suite_id,
                "native_crypto": self.vault.backends.all_native,
                "hsm_backed": True,
            }
        )

    def handle_create_identity(self, payload: dict[str, Any]) -> ServiceResponse:
        entity_name = payload.get("entity_name")
        tenant_id = payload.get("tenant_id", "default-bank")
        lifetime_days = payload.get("lifetime_days", 90)
        if not isinstance(entity_name, str) or not entity_name.strip() or len(entity_name) > 64:
            return self._err(400, "INVALID_REQUEST", "entity_name must be a non-empty string (<= 64 chars)")
        if not isinstance(tenant_id, str) or not tenant_id.strip() or len(tenant_id) > 64:
            return self._err(400, "INVALID_REQUEST", "tenant_id must be a non-empty string (<= 64 chars)")
        if isinstance(lifetime_days, bool) or not isinstance(lifetime_days, int) or not (1 <= lifetime_days <= 3650):
            return self._err(400, "INVALID_REQUEST", "lifetime_days must be an integer between 1 and 3650")

        handle = self.vault.generate_identity(
            tenant_id=tenant_id.strip(),
            entity_name=entity_name.strip(),
            lifetime_days=lifetime_days,
        )
        pub = handle.public_bundle()
        with self._lock:
            self._identities[handle.key_id] = handle
            self._public_directory[handle.key_id] = pub

        return self._ok(
            {
                "key_id": pub.key_id,
                "tenant_id": handle.tenant_id,
                "entity_name": pub.entity_name,
                "suite_id": pub.suite_id,
                "created_at_utc": pub.created_at_utc,
                "expires_at_utc": pub.expires_at_utc,
                "hsm_non_extractable": True,
                "key_sizes": pub.size_report(),
            },
            status_code=201,
        )

    def handle_revoke_identity(self, payload: dict[str, Any]) -> ServiceResponse:
        key_id = payload.get("key_id")
        tenant_id = payload.get("tenant_id", "default-bank")
        if not isinstance(key_id, str) or not key_id:
            return self._err(400, "INVALID_REQUEST", "key_id is required")

        with self._lock:
            handle = self._identities.get(key_id)
        if handle is None:
            return self._err(404, "KEY_NOT_FOUND", "Unknown key_id")
        if handle.tenant_id != tenant_id:
            return self._err(403, "FORBIDDEN", "Tenant is not authorized to revoke this key")

        try:
            self.vault.revoke_identity(handle)
        except (KeyManagementError, AuthenticationError):
            return self._err(403, "REVOCATION_FAILED", "Unable to revoke key handle")

        return self._ok({"key_id": key_id, "status": "REVOKED"})

    def handle_seal(self, payload: dict[str, Any]) -> ServiceResponse:
        sender_key_id = payload.get("sender_key_id")
        recipient_key_id = payload.get("recipient_key_id")
        tenant_id = payload.get("tenant_id", "default-bank")
        plaintext_b64 = payload.get("plaintext_b64")
        transaction_meta = payload.get("transaction_meta", {})

        if not all(isinstance(x, str) and x for x in (sender_key_id, recipient_key_id, plaintext_b64)):
            return self._err(
                400,
                "INVALID_REQUEST",
                "sender_key_id, recipient_key_id, and plaintext_b64 are required strings",
            )
        if not isinstance(transaction_meta, dict):
            return self._err(400, "INVALID_REQUEST", "transaction_meta must be a JSON object")

        try:
            plaintext = base64.b64decode(plaintext_b64.encode("ascii"), validate=True)
        except Exception:
            return self._err(400, "INVALID_REQUEST", "plaintext_b64 must be valid base64")

        with self._lock:
            sender = self._identities.get(sender_key_id)
            recipient = self._public_directory.get(recipient_key_id)

        if sender is None or recipient is None:
            return self._err(404, "KEY_NOT_FOUND", "Sender or recipient key_id not registered")
        if sender.tenant_id != tenant_id:
            return self._err(403, "FORBIDDEN", "Tenant is not authorized to sign with sender_key_id")

        try:
            envelope = self.vault.seal_transaction(
                plaintext=plaintext,
                sender=sender,
                recipient=recipient,
                transaction_meta=transaction_meta,
            )
        except PolicyViolationError:
            return self._err(413, "POLICY_VIOLATION", "Payload violates security policy")
        except (KeyManagementError, AuthenticationError):
            return self._err(403, "KEY_ERROR", "Key validation or HSM signing failed")

        return self._ok(
            {
                "message_id": envelope.message_id,
                "suite_id": envelope.suite_id,
                "envelope_json": envelope.to_json(),
            }
        )

    def handle_open(self, payload: dict[str, Any]) -> ServiceResponse:
        envelope_json = payload.get("envelope_json")
        recipient_key_id = payload.get("recipient_key_id")
        expected_sender_key_id = payload.get("expected_sender_key_id")
        tenant_id = payload.get("tenant_id", "default-bank")

        if not all(isinstance(x, str) and x for x in (envelope_json, recipient_key_id, expected_sender_key_id)):
            return self._err(
                400,
                "INVALID_REQUEST",
                "envelope_json, recipient_key_id, and expected_sender_key_id are required strings",
            )

        with self._lock:
            recipient = self._identities.get(recipient_key_id)
            expected_sender = self._public_directory.get(expected_sender_key_id)

        if recipient is None or expected_sender is None:
            return self._err(404, "KEY_NOT_FOUND", "Recipient or sender key_id not registered")
        if recipient.tenant_id != tenant_id:
            return self._err(403, "FORBIDDEN", "Tenant is not authorized to decrypt with recipient_key_id")

        try:
            envelope = PQCEnvelope.from_json(envelope_json, max_bytes=self.config.max_request_bytes)
            plaintext = self.vault.open_transaction(
                envelope=envelope,
                recipient=recipient,
                expected_sender=expected_sender,
            )
        except EnvelopeFormatError:
            return self._err(400, "MALFORMED_ENVELOPE", "Envelope format validation failed")
        except ReplayAttackError:
            return self._err(409, "REPLAY_DETECTED", "Replay attack or expired timestamp rejected")
        except (AuthenticationError, KeyManagementError, PolicyViolationError):
            return self._err(403, "VERIFICATION_FAILED", "Cryptographic verification or decryption failed")

        return self._ok(
            {
                "message_id": envelope.message_id,
                "sender_key_id": envelope.sender_key_id,
                "transaction_meta": envelope.transaction_meta,
                "plaintext_b64": base64.b64encode(plaintext).decode("ascii"),
            }
        )

    def handle_audit(self) -> ServiceResponse:
        entries = [
            {
                "timestamp_utc": e.timestamp_utc,
                "operation": e.operation,
                "tenant_id": e.tenant_id,
                "handle_id": e.handle_id,
                "algorithm": e.algorithm,
                "status": e.status,
            }
            for e in self.hsm.get_audit_log()
        ]
        return self._ok({"count": len(entries), "audit_log": entries})


def generate_service_api_key() -> str:
    """Generate a 256-bit cryptographically random API key for internal banking service auth."""
    return secrets.token_urlsafe(32)
