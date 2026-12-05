"""Domain-separated HKDF-SHA512 & SHA3-512 Hybrid KEM Key Combiner.

Follows NIST SP 800-56C Rev. 2 and IETF hybrid KEM combiner principles:
both shared secrets, both ciphertexts/ephemeral public keys, both recipient
public keys, protocol version, and suite ID are cryptographically bound into
the key derivation transcript to prevent downgrade and key-substitution attacks.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass

from .interfaces import zeroize


def _len_prefix(data: bytes) -> bytes:
    """Encode bytes with a 4-byte big-endian length prefix for unambiguous framing."""
    return struct.pack(">I", len(data)) + data


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """RFC 5869 HKDF-Extract using HMAC-SHA512."""
    if not salt:
        salt = b"\x00" * hashlib.sha512().digest_size
    return hmac.new(salt, ikm, hashlib.sha512).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 HKDF-Expand using HMAC-SHA512."""
    hash_len = hashlib.sha512().digest_size
    if length <= 0 or length > 255 * hash_len:
        raise ValueError(f"Invalid HKDF output length: {length}")
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha512).digest()
        okm.extend(t)
        counter += 1
    result = bytes(okm[:length])
    zeroize(okm)
    return result


@dataclass(frozen=True)
class DerivedSessionKeys:
    """Strictly separated session keys derived from the hybrid KEM combiner."""

    primary_aead_key: bytes      # 32 bytes (256-bit)
    secondary_aead_key: bytes    # 32 bytes (256-bit, for dual-AEAD cascade)
    commitment_key: bytes        # 32 bytes (key-commitment tag binding)


def combine_hybrid_secrets(
    *,
    protocol_version: str,
    suite_id: str,
    ss_classical: bytes,
    ss_pqc: bytes,
    ct_classical: bytes,
    ct_pqc: bytes,
    pk_classical: bytes,
    pk_pqc: bytes,
    context_aad: bytes,
) -> DerivedSessionKeys:
    """Derive independent 256-bit session keys from classical + PQC shared secrets."""
    # Transcript hash using SHA3-512 (independent sponge construction from SHA-2/SHA-512)
    transcript = b"".join(
        [
            _len_prefix(protocol_version.encode("utf-8")),
            _len_prefix(suite_id.encode("utf-8")),
            _len_prefix(ct_classical),
            _len_prefix(ct_pqc),
            _len_prefix(pk_classical),
            _len_prefix(pk_pqc),
            _len_prefix(context_aad),
        ]
    )
    transcript_hash = hashlib.sha3_512(transcript).digest()

    # IKM binds both shared secrets; salt binds the SHA3-512 transcript hash
    ikm_buf = bytearray(_len_prefix(ss_classical) + _len_prefix(ss_pqc))
    prk_buf: bytearray | None = None
    try:
        prk_buf = bytearray(hkdf_extract(salt=transcript_hash, ikm=bytes(ikm_buf)))
        prk_bytes = bytes(prk_buf)
        k_primary = hkdf_expand(prk_bytes, b"pqc-bank:aead-primary-key-v1" + transcript_hash, 32)
        k_secondary = hkdf_expand(prk_bytes, b"pqc-bank:aead-secondary-key-v1" + transcript_hash, 32)
        k_commit = hkdf_expand(prk_bytes, b"pqc-bank:key-commitment-v1" + transcript_hash, 32)
        return DerivedSessionKeys(
            primary_aead_key=k_primary,
            secondary_aead_key=k_secondary,
            commitment_key=k_commit,
        )
    finally:
        zeroize(ikm_buf)
        zeroize(prk_buf)
