"""Zero-dependency pure-Python cryptographic fallbacks for dev, CI, and audit.

Implements:
- X25519 (RFC 7748) Montgomery ladder over Curve25519
- Ed25519 (RFC 8032) Edwards-curve digital signatures
- ChaCha20-Poly1305 (RFC 8439) Authenticated Encryption with Associated Data
- Stateless Hash-Based PQC Signature fallback (SHA3-256/SHAKE-256 FORS-style
  few-time/stateless forest of random subsets for dev/testing when liboqs is absent)

SECURITY WARNING:
Pure Python is NOT constant-time. Production banking systems MUST install
`cryptography` and `liboqs-python` and enable `VaultPolicy(require_native_backend=True)`.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import struct

from ..exceptions import AuthenticationError
from ..interfaces import AEADProvider, EncapsulationResult, KEMProvider, KeyPair, SignatureProvider

# ---------------------------------------------------------------------------
# 1. X25519 (RFC 7748)
# ---------------------------------------------------------------------------
_P = (1 << 255) - 19
_A24 = 121665
_BASE_U = bytes([9] + [0] * 31)


def _clamp_x25519_scalar(k: bytes) -> int:
    ba = bytearray(k)
    ba[0] &= 248
    ba[31] &= 127
    ba[31] |= 64
    return int.from_bytes(ba, "little")


def x25519_scalarmult(scalar_bytes: bytes, u_bytes: bytes) -> bytes:
    """RFC 7748 Section 5 X25519 Montgomery ladder."""
    if len(scalar_bytes) != 32 or len(u_bytes) != 32:
        raise ValueError("X25519 scalar and coordinate must be 32 bytes")
    k = _clamp_x25519_scalar(scalar_bytes)
    u_list = bytearray(u_bytes)
    u_list[31] &= 127
    u = int.from_bytes(u_list, "little") % _P

    x_1 = u
    x_2, z_2 = 1, 0
    x_3, z_3 = u, 1
    swap = 0

    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = k_t

        a = (x_2 + z_2) % _P
        aa = (a * a) % _P
        b = (x_2 - z_2) % _P
        bb = (b * b) % _P
        e = (aa - bb) % _P
        c = (x_3 + z_3) % _P
        d = (x_3 - z_3) % _P
        da = (d * a) % _P
        cb = (c * b) % _P
        x_3 = pow((da + cb) % _P, 2, _P)
        z_3 = (x_1 * pow((da - cb) % _P, 2, _P)) % _P
        x_2 = (aa * bb) % _P
        z_2 = (e * (aa + _A24 * e)) % _P

    if swap:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2

    result = (x_2 * pow(z_2, _P - 2, _P)) % _P
    return result.to_bytes(32, "little")


class PurePythonX25519KEMProvider(KEMProvider):
    """RFC 7748 X25519 wrapped as an ephemeral-static KEM."""

    @property
    def algorithm(self) -> str:
        return "X25519"

    @property
    def is_native(self) -> bool:
        return False

    def generate_keypair(self) -> KeyPair:
        sk = secrets.token_bytes(32)
        pk = x25519_scalarmult(sk, _BASE_U)
        return KeyPair(algorithm="X25519", public_key=pk, secret_key=sk, is_native=False)

    def encapsulate(self, recipient_public_key: bytes) -> EncapsulationResult:
        if len(recipient_public_key) != 32:
            raise ValueError("X25519 public key must be 32 bytes")
        eph_sk = secrets.token_bytes(32)
        eph_pk = x25519_scalarmult(eph_sk, _BASE_U)
        shared = x25519_scalarmult(eph_sk, recipient_public_key)
        if hmac.compare_digest(shared, b"\x00" * 32):
            raise AuthenticationError("Rejected low-order X25519 public key")
        return EncapsulationResult(ciphertext=eph_pk, shared_secret=shared)

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        if len(secret_key) != 32 or len(ciphertext) != 32:
            raise ValueError("X25519 secret key and ephemeral public key must be 32 bytes")
        shared = x25519_scalarmult(secret_key, ciphertext)
        if hmac.compare_digest(shared, b"\x00" * 32):
            raise AuthenticationError("Rejected low-order X25519 ephemeral key")
        return shared


# ---------------------------------------------------------------------------
# 2. Ed25519 (RFC 8032)
# ---------------------------------------------------------------------------
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_BY = (4 * pow(5, _P - 2, _P)) % _P


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BX = _xrecover(_BY)
_B_POINT = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)
_NEUTRAL = (0, 1, 1, 0)


def _point_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _point_mul(s: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    q = _NEUTRAL
    r = pt
    while s > 0:
        if s & 1:
            q = _point_add(q, r)
        r = _point_add(r, r)
        s >>= 1
    return q


def _point_compress(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zinv = pow(z, _P - 2, _P)
    x = (x * zinv) % _P
    y = (y * zinv) % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _point_decompress(data: bytes) -> tuple[int, int, int, int] | None:
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= _P:
        return None
    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    v3 = (v * v * v) % _P
    v7 = (v3 * v3 * v) % _P
    x = (u * v3 * pow(u * v7, (_P - 5) // 8, _P)) % _P
    vx2 = (v * x * x) % _P
    if vx2 == u:
        pass
    elif vx2 == (-u) % _P:
        x = (x * _I) % _P
    else:
        return None
    if x == 0 and sign:
        return None
    if (x & 1) != sign:
        x = _P - x
    return (x, y, 1, (x * y) % _P)


def _ed25519_expand_seed(seed: bytes) -> tuple[int, bytes]:
    h = hashlib.sha512(seed).digest()
    a = bytearray(h[:32])
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    return int.from_bytes(a, "little"), h[32:]


class PurePythonEd25519SignatureProvider(SignatureProvider):
    """RFC 8032 Ed25519 digital signature provider."""

    @property
    def algorithm(self) -> str:
        return "Ed25519"

    @property
    def is_native(self) -> bool:
        return False

    def generate_keypair(self) -> KeyPair:
        seed = secrets.token_bytes(32)
        a, _ = _ed25519_expand_seed(seed)
        pk = _point_compress(_point_mul(a, _B_POINT))
        return KeyPair(algorithm="Ed25519", public_key=pk, secret_key=seed + pk, is_native=False)

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        if len(secret_key) != 64:
            raise ValueError("Ed25519 secret key must be 64 bytes (seed || pk)")
        seed, pk = secret_key[:32], secret_key[32:]
        a, prefix = _ed25519_expand_seed(seed)
        r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
        r_enc = _point_compress(_point_mul(r, _B_POINT))
        k = int.from_bytes(hashlib.sha512(r_enc + pk + message).digest(), "little") % _L
        s = (r + k * a) % _L
        return r_enc + s.to_bytes(32, "little")

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        if len(public_key) != 32 or len(signature) != 64:
            return False
        a_pt = _point_decompress(public_key)
        r_pt = _point_decompress(signature[:32])
        s = int.from_bytes(signature[32:], "little")
        if a_pt is None or r_pt is None or s >= _L:
            return False
        k = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % _L
        lhs = _point_mul(s, _B_POINT)
        rhs = _point_add(r_pt, _point_mul(k, a_pt))
        return hmac.compare_digest(_point_compress(lhs), _point_compress(rhs))


# ---------------------------------------------------------------------------
# 3. ChaCha20-Poly1305 (RFC 8439)
# ---------------------------------------------------------------------------
def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    constants = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
    k = struct.unpack("<8I", key)
    n = struct.unpack("<3I", nonce)
    state = list(constants + k + (counter & 0xFFFFFFFF,) + n)
    w = state[:]

    for _ in range(10):
        # Column rounds
        for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15)):
            w[a] = (w[a] + w[b]) & 0xFFFFFFFF; w[d] = _rotl32(w[d] ^ w[a], 16)
            w[c] = (w[c] + w[d]) & 0xFFFFFFFF; w[b] = _rotl32(w[b] ^ w[c], 12)
            w[a] = (w[a] + w[b]) & 0xFFFFFFFF; w[d] = _rotl32(w[d] ^ w[a], 8)
            w[c] = (w[c] + w[d]) & 0xFFFFFFFF; w[b] = _rotl32(w[b] ^ w[c], 7)
        # Diagonal rounds
        for a, b, c, d in ((0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            w[a] = (w[a] + w[b]) & 0xFFFFFFFF; w[d] = _rotl32(w[d] ^ w[a], 16)
            w[c] = (w[c] + w[d]) & 0xFFFFFFFF; w[b] = _rotl32(w[b] ^ w[c], 12)
            w[a] = (w[a] + w[b]) & 0xFFFFFFFF; w[d] = _rotl32(w[d] ^ w[a], 8)
            w[c] = (w[c] + w[d]) & 0xFFFFFFFF; w[b] = _rotl32(w[b] ^ w[c], 7)

    out = [(w[i] + state[i]) & 0xFFFFFFFF for i in range(16)]
    return struct.pack("<16I", *out)


def _chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    for offset in range(0, len(data), 64):
        block = _chacha20_block(key, counter + (offset // 64), nonce)
        chunk = data[offset : offset + 64]
        for i, b in enumerate(chunk):
            out[offset + i] = b ^ block[i]
    return bytes(out)


def _poly1305_mac(key: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for offset in range(0, len(msg), 16):
        chunk = msg[offset : offset + 16]
        n = int.from_bytes(chunk + b"\x01", "little")
        acc = ((acc + n) * r) % p
    acc = (acc + s) & ((1 << 128) - 1)
    return acc.to_bytes(16, "little")


def _pad16(data: bytes) -> bytes:
    rem = len(data) % 16
    return b"" if rem == 0 else b"\x00" * (16 - rem)


class PurePythonChaCha20Poly1305Provider(AEADProvider):
    """RFC 8439 ChaCha20-Poly1305 AEAD provider."""

    def __init__(self, label: str = "ChaCha20-Poly1305") -> None:
        self._label = label

    @property
    def algorithm(self) -> str:
        return self._label

    @property
    def key_length(self) -> int:
        return 32

    @property
    def nonce_length(self) -> int:
        return 12

    @property
    def is_native(self) -> bool:
        return False

    def encrypt(self, key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
        if len(key) != 32 or len(nonce) != 12:
            raise ValueError("ChaCha20-Poly1305 requires 32-byte key and 12-byte nonce")
        otk = _chacha20_block(key, 0, nonce)[:32]
        ciphertext = _chacha20_xor(key, 1, nonce, plaintext)
        mac_data = (
            aad
            + _pad16(aad)
            + ciphertext
            + _pad16(ciphertext)
            + struct.pack("<QQ", len(aad), len(ciphertext))
        )
        tag = _poly1305_mac(otk, mac_data)
        return ciphertext + tag

    def decrypt(self, key: bytes, nonce: bytes, ciphertext_and_tag: bytes, aad: bytes) -> bytes:
        if len(key) != 32 or len(nonce) != 12:
            raise ValueError("ChaCha20-Poly1305 requires 32-byte key and 12-byte nonce")
        if len(ciphertext_and_tag) < 16:
            raise AuthenticationError("Ciphertext too short for authentication tag")
        ciphertext, tag = ciphertext_and_tag[:-16], ciphertext_and_tag[-16:]
        otk = _chacha20_block(key, 0, nonce)[:32]
        mac_data = (
            aad
            + _pad16(aad)
            + ciphertext
            + _pad16(ciphertext)
            + struct.pack("<QQ", len(aad), len(ciphertext))
        )
        expected_tag = _poly1305_mac(otk, mac_data)
        if not hmac.compare_digest(tag, expected_tag):
            raise AuthenticationError("AEAD authentication tag verification failed")
        return _chacha20_xor(key, 1, nonce, ciphertext)


# ---------------------------------------------------------------------------
# 4. Stateless Hash-Based PQC Signature Fallback (SHA3-256 / Merkle-FORS)
# ---------------------------------------------------------------------------
class PurePythonHashPQCSignatureProvider(SignatureProvider):
    """Hash-based post-quantum signature fallback (SHA3-256 Merkle-FORS).

    Used ONLY when native `liboqs-python` (ML-DSA / SLH-DSA) is not installed.
    Constructs k=16 independent Merkle trees of height h=4 (16 leaves each).
    Each signature reveals 16 randomized preimage leaves + authentication paths
    binding a fresh 32-byte randomizer R and message digest.
    Relies exclusively on SHA3-256 preimage/collision resistance.
    """

    _TREES = 16
    _HEIGHT = 4
    _LEAVES = 1 << _HEIGHT  # 16 leaves per tree

    def __init__(self, requested_algorithm: str = "ML-DSA-87") -> None:
        self._algo = f"{requested_algorithm}-FALLBACK-HASH"

    @property
    def algorithm(self) -> str:
        return self._algo

    @property
    def is_native(self) -> bool:
        return False

    def _leaf_secret(self, sk_seed: bytes, pk_seed: bytes, tree: int, idx: int) -> bytes:
        return hashlib.sha3_256(b"pqc-fors-sk" + sk_seed + pk_seed + bytes([tree, idx])).digest()

    def _leaf_hash(self, pk_seed: bytes, tree: int, idx: int, secret_val: bytes) -> bytes:
        return hashlib.sha3_256(b"pqc-fors-leaf" + pk_seed + bytes([tree, idx]) + secret_val).digest()

    def _node_hash(self, pk_seed: bytes, tree: int, level: int, left: bytes, right: bytes) -> bytes:
        return hashlib.sha3_256(b"pqc-fors-node" + pk_seed + bytes([tree, level]) + left + right).digest()

    def _build_tree(self, sk_seed: bytes, pk_seed: bytes, tree: int) -> list[list[bytes]]:
        leaves = [
            self._leaf_hash(pk_seed, tree, i, self._leaf_secret(sk_seed, pk_seed, tree, i))
            for i in range(self._LEAVES)
        ]
        levels = [leaves]
        cur = leaves
        for lvl in range(self._HEIGHT):
            nxt = [
                self._node_hash(pk_seed, tree, lvl, cur[2 * i], cur[2 * i + 1])
                for i in range(len(cur) // 2)
            ]
            levels.append(nxt)
            cur = nxt
        return levels

    def generate_keypair(self) -> KeyPair:
        sk_seed = secrets.token_bytes(32)
        pk_seed = secrets.token_bytes(32)
        roots = [self._build_tree(sk_seed, pk_seed, t)[-1][0] for t in range(self._TREES)]
        pk_root = hashlib.sha3_256(b"pqc-fors-root" + pk_seed + b"".join(roots)).digest()
        pk = pk_seed + pk_root  # 64 bytes
        sk = sk_seed + pk_seed + pk_root  # 96 bytes
        return KeyPair(algorithm=self._algo, public_key=pk, secret_key=sk, is_native=False)

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        if len(secret_key) != 96:
            raise ValueError("Invalid hash-PQC fallback secret key length")
        sk_seed, pk_seed, pk_root = secret_key[:32], secret_key[32:64], secret_key[64:96]
        rand_r = secrets.token_bytes(32)
        msg_digest = hashlib.sha3_256(b"pqc-fors-msg" + rand_r + pk_seed + pk_root + message).digest()

        parts = [rand_r]
        for t in range(self._TREES):
            # Extract 4-bit leaf index from message digest
            byte_val = msg_digest[t // 2]
            idx = (byte_val >> 4) & 0x0F if (t % 2 == 0) else (byte_val & 0x0F)
            levels = self._build_tree(sk_seed, pk_seed, t)
            parts.append(self._leaf_secret(sk_seed, pk_seed, t, idx))
            cur_idx = idx
            for lvl in range(self._HEIGHT):
                sibling = cur_idx ^ 1
                parts.append(levels[lvl][sibling])
                cur_idx >>= 1
        return b"".join(parts)

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        expected_len = 32 + self._TREES * (1 + self._HEIGHT) * 32
        if len(public_key) != 64 or len(signature) != expected_len:
            return False
        pk_seed, pk_root = public_key[:32], public_key[32:64]
        rand_r = signature[:32]
        msg_digest = hashlib.sha3_256(b"pqc-fors-msg" + rand_r + pk_seed + pk_root + message).digest()

        pos = 32
        roots: list[bytes] = []
        for t in range(self._TREES):
            byte_val = msg_digest[t // 2]
            idx = (byte_val >> 4) & 0x0F if (t % 2 == 0) else (byte_val & 0x0F)
            secret_val = signature[pos : pos + 32]
            pos += 32
            node = self._leaf_hash(pk_seed, t, idx, secret_val)
            cur_idx = idx
            for lvl in range(self._HEIGHT):
                sibling_node = signature[pos : pos + 32]
                pos += 32
                if cur_idx % 2 == 0:
                    node = self._node_hash(pk_seed, t, lvl, node, sibling_node)
                else:
                    node = self._node_hash(pk_seed, t, lvl, sibling_node, node)
                cur_idx >>= 1
            roots.append(node)

        computed_root = hashlib.sha3_256(b"pqc-fors-root" + pk_seed + b"".join(roots)).digest()
        return hmac.compare_digest(computed_root, pk_root)
