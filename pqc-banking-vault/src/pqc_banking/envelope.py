"""Cryptographic envelope format, canonical AAD, and replay protection."""

from __future__ import annotations

import base64
import json
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

from .config import PROTOCOL_VERSION
from .exceptions import EnvelopeFormatError, ReplayAttackError


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str, field_name: str) -> bytes:
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:
        raise EnvelopeFormatError(f"Invalid base64 in field '{field_name}'") from exc


def canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    """Deterministic canonical JSON encoding for AAD and signing transcripts."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


@dataclass(frozen=True)
class PQCEnvelope:
    """Self-describing, tamper-evident Hybrid PQC Banking Envelope."""

    version: str
    suite_id: str
    message_id: str
    timestamp_utc: int
    sender_key_id: str
    recipient_key_id: str
    transaction_meta: dict[str, Any]
    ct_classical: bytes
    ct_pqc: bytes
    nonce_primary: bytes
    nonce_secondary: bytes | None
    ciphertext: bytes
    key_commitment: bytes
    sig_classical: bytes
    sig_pqc: bytes

    def header_aad_bytes(self) -> bytes:
        """Canonical Associated Authenticated Data (AAD) bound to every AEAD layer and KDF."""
        return canonical_json_bytes(
            {
                "version": self.version,
                "suite_id": self.suite_id,
                "message_id": self.message_id,
                "timestamp_utc": self.timestamp_utc,
                "sender_key_id": self.sender_key_id,
                "recipient_key_id": self.recipient_key_id,
                "transaction_meta": self.transaction_meta,
            }
        )

    def signing_transcript(self) -> bytes:
        """Canonical byte transcript signed by BOTH classical and PQC signature keys."""
        return canonical_json_bytes(
            {
                "aad": _b64e(self.header_aad_bytes()),
                "ct_classical": _b64e(self.ct_classical),
                "ct_pqc": _b64e(self.ct_pqc),
                "nonce_primary": _b64e(self.nonce_primary),
                "nonce_secondary": _b64e(self.nonce_secondary) if self.nonce_secondary is not None else None,
                "ciphertext": _b64e(self.ciphertext),
                "key_commitment": _b64e(self.key_commitment),
            }
        )

    def to_json(self) -> str:
        """Serialize the envelope to a transport-safe JSON string."""
        payload = {
            "version": self.version,
            "suite_id": self.suite_id,
            "message_id": self.message_id,
            "timestamp_utc": self.timestamp_utc,
            "sender_key_id": self.sender_key_id,
            "recipient_key_id": self.recipient_key_id,
            "transaction_meta": self.transaction_meta,
            "ct_classical": _b64e(self.ct_classical),
            "ct_pqc": _b64e(self.ct_pqc),
            "nonce_primary": _b64e(self.nonce_primary),
            "nonce_secondary": _b64e(self.nonce_secondary) if self.nonce_secondary is not None else None,
            "ciphertext": _b64e(self.ciphertext),
            "key_commitment": _b64e(self.key_commitment),
            "sig_classical": _b64e(self.sig_classical),
            "sig_pqc": _b64e(self.sig_pqc),
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":"))

    @classmethod
    def from_json(cls, raw: str | bytes, *, max_bytes: int = 16 * 1024 * 1024) -> PQCEnvelope:
        """Parse and validate a serialized JSON envelope."""
        raw_bytes = raw.encode("utf-8") if isinstance(raw, str) else raw
        if len(raw_bytes) > max_bytes:
            raise EnvelopeFormatError(f"Envelope exceeds maximum allowed size ({max_bytes} bytes)")
        try:
            data = json.loads(raw_bytes.decode("utf-8"))
        except Exception as exc:
            raise EnvelopeFormatError("Malformed JSON envelope") from exc

        if not isinstance(data, dict):
            raise EnvelopeFormatError("Envelope root must be a JSON object")

        required = {
            "version",
            "suite_id",
            "message_id",
            "timestamp_utc",
            "sender_key_id",
            "recipient_key_id",
            "transaction_meta",
            "ct_classical",
            "ct_pqc",
            "nonce_primary",
            "ciphertext",
            "key_commitment",
            "sig_classical",
            "sig_pqc",
        }
        missing = required - set(data.keys())
        if missing:
            raise EnvelopeFormatError(f"Envelope missing required fields: {sorted(missing)}")

        if data["version"] != PROTOCOL_VERSION:
            raise EnvelopeFormatError(f"Unsupported protocol version: {data['version']}")
        if isinstance(data["timestamp_utc"], bool) or not isinstance(data["timestamp_utc"], int):
            raise EnvelopeFormatError("timestamp_utc must be an integer Unix timestamp")
        if not isinstance(data["transaction_meta"], dict):
            raise EnvelopeFormatError("transaction_meta must be a JSON object")

        # Hardening: prevent JSON nesting bombs and oversized AAD metadata DoS
        def _check_depth(obj: Any, depth: int = 0) -> None:
            if depth > 4:
                raise EnvelopeFormatError("transaction_meta exceeds maximum nesting depth (4)")
            if isinstance(obj, dict):
                for v in obj.values():
                    _check_depth(v, depth + 1)
            elif isinstance(obj, list):
                for item in obj:
                    _check_depth(item, depth + 1)

        _check_depth(data["transaction_meta"])
        if len(canonical_json_bytes(data["transaction_meta"])) > 16_384:
            raise EnvelopeFormatError("transaction_meta exceeds maximum allowed size (16 KiB)")

        ns = data.get("nonce_secondary")
        return cls(
            version=str(data["version"]),
            suite_id=str(data["suite_id"]),
            message_id=str(data["message_id"]),
            timestamp_utc=int(data["timestamp_utc"]),
            sender_key_id=str(data["sender_key_id"]),
            recipient_key_id=str(data["recipient_key_id"]),
            transaction_meta=dict(data["transaction_meta"]),
            ct_classical=_b64d(data["ct_classical"], "ct_classical"),
            ct_pqc=_b64d(data["ct_pqc"], "ct_pqc"),
            nonce_primary=_b64d(data["nonce_primary"], "nonce_primary"),
            nonce_secondary=_b64d(ns, "nonce_secondary") if ns is not None else None,
            ciphertext=_b64d(data["ciphertext"], "ciphertext"),
            key_commitment=_b64d(data["key_commitment"], "key_commitment"),
            sig_classical=_b64d(data["sig_classical"], "sig_classical"),
            sig_pqc=_b64d(data["sig_pqc"], "sig_pqc"),
        )


class ReplayProtectionCache:
    """Thread-safe bounded replay cache with timestamp skew enforcement.

    Note: In multi-node banking clusters, replace or back this cache with a
    shared atomic store (e.g., Redis SETNX with TTL or PostgreSQL unique index).
    """

    def __init__(self, *, max_clock_skew_seconds: int = 300, max_entries: int = 100_000) -> None:
        self._skew = max_clock_skew_seconds
        self._max_entries = max_entries
        self._seen: OrderedDict[str, int] = OrderedDict()
        self._lock = threading.Lock()

    def check_and_record(self, message_id: str, timestamp_utc: int, *, now_utc: int | None = None) -> None:
        """Validate timestamp freshness and reject duplicate message IDs."""
        now = int(time.time()) if now_utc is None else now_utc
        if abs(now - timestamp_utc) > self._skew:
            raise ReplayAttackError(
                f"Envelope timestamp outside allowed clock skew window (+/- {self._skew}s)"
            )

        with self._lock:
            # Prune expired entries from the oldest side
            cutoff = now - self._skew - 1
            while self._seen:
                oldest_id, oldest_ts = next(iter(self._seen.items()))
                if oldest_ts < cutoff:
                    self._seen.popitem(last=False)
                else:
                    break

            if message_id in self._seen:
                raise ReplayAttackError(f"Replay detected for message_id '{message_id}'")

            if len(self._seen) >= self._max_entries:
                self._seen.popitem(last=False)
            self._seen[message_id] = timestamp_utc
