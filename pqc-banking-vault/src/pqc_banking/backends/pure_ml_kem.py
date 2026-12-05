"""Spec-faithful NIST FIPS 203 ML-KEM (ML-KEM-768 and ML-KEM-1024) in pure Python.

Implements the exact FIPS 203 specification:
- Parameter sets: ML-KEM-768 (k=3, du=10, dv=4) and ML-KEM-1024 (k=4, du=11, dv=5)
- Exact key/ciphertext sizes:
    ML-KEM-768:  pk=1,184 B, sk=2,400 B, ct=1,088 B, ss=32 B
    ML-KEM-1024: pk=1,568 B, sk=3,168 B, ct=1,568 B, ss=32 B
- Full NTT, SampleNTT, SamplePolyCBD, K-PKE, and ML-KEM with FIPS 203 implicit rejection.

SECURITY WARNING:
This pure-Python implementation is provided for zero-dependency testing, auditing,
and development. Python execution is NOT constant-time against timing/cache
side-channel attacks. Production banking deployments MUST install `liboqs-python`
and set `VaultPolicy(require_native_backend=True)`.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

from ..interfaces import EncapsulationResult, KEMProvider, KeyPair

Q = 3329
N = 256
ZETA = 17


def _bit_rev7(i: int) -> int:
    r = 0
    for _ in range(7):
        r = (r << 1) | (i & 1)
        i >>= 1
    return r


# Precomputed NTT twiddle factors per FIPS 203 Section 4.3
_ZETAS = [pow(ZETA, _bit_rev7(i), Q) for i in range(128)]
_ZETAS_BASEMUL = [pow(ZETA, 2 * _bit_rev7(i) + 1, Q) for i in range(128)]
_INV_128 = pow(128, Q - 2, Q)


@dataclass(frozen=True)
class MLKEMParams:
    name: str
    k: int
    eta1: int
    eta2: int
    du: int
    dv: int

    @property
    def pk_size(self) -> int:
        return 384 * self.k + 32

    @property
    def sk_size(self) -> int:
        return 768 * self.k + 96

    @property
    def ct_size(self) -> int:
        return 32 * (self.du * self.k + self.dv)


ML_KEM_768 = MLKEMParams(name="ML-KEM-768", k=3, eta1=2, eta2=2, du=10, dv=4)
ML_KEM_1024 = MLKEMParams(name="ML-KEM-1024", k=4, eta1=2, eta2=2, du=11, dv=5)


def _h(s: bytes) -> bytes:
    return hashlib.sha3_256(s).digest()


def _g(s: bytes) -> tuple[bytes, bytes]:
    digest = hashlib.sha3_512(s).digest()
    return digest[:32], digest[32:]


def _j(s: bytes) -> bytes:
    return hashlib.shake_256(s).digest(32)


def _prf(eta: int, s: bytes, b: int) -> bytes:
    return hashlib.shake_256(s + bytes([b])).digest(64 * eta)


def _compress(d: int, x: int) -> int:
    return (((x << d) + Q // 2) // Q) & ((1 << d) - 1)


def _decompress(d: int, y: int) -> int:
    return ((y * Q) + (1 << (d - 1))) >> d


def _byte_encode(d: int, f: list[int]) -> bytes:
    """FIPS 203 Algorithm 5: ByteEncode_d."""
    bits = 0
    bit_pos = 0
    mask = (1 << d) - 1
    out = bytearray(32 * d)
    out_idx = 0
    for val in f:
        v = (val % Q) if d == 12 else (val & mask)
        bits |= v << bit_pos
        bit_pos += d
        while bit_pos >= 8:
            out[out_idx] = bits & 0xFF
            out_idx += 1
            bits >>= 8
            bit_pos -= 8
    return bytes(out)


def _byte_decode(d: int, data: bytes) -> list[int]:
    """FIPS 203 Algorithm 6: ByteDecode_d."""
    m = Q if d == 12 else (1 << d)
    mask = (1 << d) - 1
    res = [0] * N
    bits = 0
    bit_pos = 0
    in_idx = 0
    for i in range(N):
        while bit_pos < d:
            bits |= data[in_idx] << bit_pos
            in_idx += 1
            bit_pos += 8
        res[i] = (bits & mask) % m
        bits >>= d
        bit_pos -= d
    return res


def _sample_ntt(rho: bytes, j_idx: int, i_idx: int) -> list[int]:
    """FIPS 203 Algorithm 7: SampleNTT via SHAKE-128 XOF."""
    xof_bytes = hashlib.shake_128(rho + bytes([j_idx, i_idx])).digest(840)
    a = [0] * N
    count = 0
    pos = 0
    while count < N:
        if pos + 3 > len(xof_bytes):
            # Extremely unlikely fallback if 840 bytes insufficient
            xof_bytes = hashlib.shake_128(rho + bytes([j_idx, i_idx])).digest(len(xof_bytes) + 336)
        b0, b1, b2 = xof_bytes[pos], xof_bytes[pos + 1], xof_bytes[pos + 2]
        pos += 3
        d1 = b0 + 256 * (b1 & 0x0F)
        d2 = (b1 >> 4) + 16 * b2
        if d1 < Q:
            a[count] = d1
            count += 1
        if d2 < Q and count < N:
            a[count] = d2
            count += 1
    return a


def _sample_poly_cbd(eta: int, data: bytes) -> list[int]:
    """FIPS 203 Algorithm 8: SamplePolyCBD_eta."""
    f = [0] * N
    bits = int.from_bytes(data, "little")
    mask = (1 << eta) - 1
    for i in range(N):
        x = (bits & mask).bit_count()
        bits >>= eta
        y = (bits & mask).bit_count()
        bits >>= eta
        f[i] = (x - y) % Q
    return f


def _ntt(poly: list[int]) -> list[int]:
    """FIPS 203 Algorithm 9: NTT."""
    f = poly[:]
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = _ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = (zeta * f[j + length]) % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length >>= 1
    return f


def _ntt_inv(poly: list[int]) -> list[int]:
    """FIPS 203 Algorithm 10: NTT^-1."""
    f = poly[:]
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = _ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = (zeta * (f[j + length] - t)) % Q
        length <<= 1
    return [(x * _INV_128) % Q for x in f]


def _multiply_ntts(f: list[int], g: list[int]) -> list[int]:
    """FIPS 203 Algorithm 11 & 12: MultiplyNTTs / BaseCaseMultiply."""
    h = [0] * N
    for i in range(128):
        a0, a1 = f[2 * i], f[2 * i + 1]
        b0, b1 = g[2 * i], g[2 * i + 1]
        gamma = _ZETAS_BASEMUL[i]
        h[2 * i] = (a0 * b0 + a1 * b1 * gamma) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def _poly_add(a: list[int], b: list[int]) -> list[int]:
    return [(x + y) % Q for x, y in zip(a, b)]


def _poly_sub(a: list[int], b: list[int]) -> list[int]:
    return [(x - y) % Q for x, y in zip(a, b)]


def _vec_dot_ntt(u: list[list[int]], v: list[list[int]]) -> list[int]:
    acc = [0] * N
    for a, b in zip(u, v):
        acc = _poly_add(acc, _multiply_ntts(a, b))
    return acc


def _kpke_keygen(params: MLKEMParams, d: bytes) -> tuple[bytes, bytes]:
    """FIPS 203 Algorithm 13: K-PKE.KeyGen."""
    rho, sigma = _g(d + bytes([params.k]))
    k = params.k
    a_hat = [[_sample_ntt(rho, j, i) for j in range(k)] for i in range(k)]

    n_ctr = 0
    s = []
    for _ in range(k):
        s.append(_sample_poly_cbd(params.eta1, _prf(params.eta1, sigma, n_ctr)))
        n_ctr += 1
    e = []
    for _ in range(k):
        e.append(_sample_poly_cbd(params.eta1, _prf(params.eta1, sigma, n_ctr)))
        n_ctr += 1

    s_hat = [_ntt(p) for p in s]
    e_hat = [_ntt(p) for p in e]
    t_hat = [_poly_add(_vec_dot_ntt(a_hat[i], s_hat), e_hat[i]) for i in range(k)]

    ek_pke = b"".join(_byte_encode(12, p) for p in t_hat) + rho
    dk_pke = b"".join(_byte_encode(12, p) for p in s_hat)
    return ek_pke, dk_pke


def _kpke_encrypt(params: MLKEMParams, ek_pke: bytes, m: bytes, r_seed: bytes) -> bytes:
    """FIPS 203 Algorithm 14: K-PKE.Encrypt."""
    k = params.k
    t_hat = [_byte_decode(12, ek_pke[384 * i : 384 * (i + 1)]) for i in range(k)]
    rho = ek_pke[384 * k : 384 * k + 32]

    a_hat_t = [[_sample_ntt(rho, i, j) for j in range(k)] for i in range(k)]

    n_ctr = 0
    y = []
    for _ in range(k):
        y.append(_sample_poly_cbd(params.eta1, _prf(params.eta1, r_seed, n_ctr)))
        n_ctr += 1
    e1 = []
    for _ in range(k):
        e1.append(_sample_poly_cbd(params.eta2, _prf(params.eta2, r_seed, n_ctr)))
        n_ctr += 1
    e2 = _sample_poly_cbd(params.eta2, _prf(params.eta2, r_seed, n_ctr))

    y_hat = [_ntt(p) for p in y]
    u = [_poly_add(_ntt_inv(_vec_dot_ntt(a_hat_t[i], y_hat)), e1[i]) for i in range(k)]

    mu = [_decompress(1, bit) for bit in _byte_decode(1, m)]
    v = _poly_add(_poly_add(_ntt_inv(_vec_dot_ntt(t_hat, y_hat)), e2), mu)

    c1 = b"".join(_byte_encode(params.du, [_compress(params.du, x) for x in p]) for p in u)
    c2 = _byte_encode(params.dv, [_compress(params.dv, x) for x in v])
    return c1 + c2


def _kpke_decrypt(params: MLKEMParams, dk_pke: bytes, c: bytes) -> bytes:
    """FIPS 203 Algorithm 15: K-PKE.Decrypt."""
    k = params.k
    c1_len = 32 * params.du * k
    c1, c2 = c[:c1_len], c[c1_len:]

    u = [
        [_decompress(params.du, x) for x in _byte_decode(params.du, c1[32 * params.du * i : 32 * params.du * (i + 1)])]
        for i in range(k)
    ]
    v = [_decompress(params.dv, x) for x in _byte_decode(params.dv, c2)]
    s_hat = [_byte_decode(12, dk_pke[384 * i : 384 * (i + 1)]) for i in range(k)]

    u_hat = [_ntt(p) for p in u]
    w = _poly_sub(v, _ntt_inv(_vec_dot_ntt(s_hat, u_hat)))
    return _byte_encode(1, [_compress(1, x) for x in w])


class PurePythonMLKEMProvider(KEMProvider):
    """Pure-Python FIPS 203 ML-KEM-768 / ML-KEM-1024 provider."""

    def __init__(self, variant: str = "ML-KEM-1024") -> None:
        if variant == "ML-KEM-768":
            self._params = ML_KEM_768
        elif variant == "ML-KEM-1024":
            self._params = ML_KEM_1024
        else:
            raise ValueError(f"Unsupported ML-KEM variant: {variant}")

    @property
    def algorithm(self) -> str:
        return self._params.name

    @property
    def is_native(self) -> bool:
        return False

    def generate_keypair(self) -> KeyPair:
        d = secrets.token_bytes(32)
        z = secrets.token_bytes(32)
        ek_pke, dk_pke = _kpke_keygen(self._params, d)
        ek = ek_pke
        dk = dk_pke + ek + _h(ek) + z
        return KeyPair(
            algorithm=self.algorithm,
            public_key=ek,
            secret_key=dk,
            is_native=False,
        )

    def encapsulate(self, recipient_public_key: bytes) -> EncapsulationResult:
        if len(recipient_public_key) != self._params.pk_size:
            raise ValueError(
                f"{self.algorithm} public key must be {self._params.pk_size} bytes, got {len(recipient_public_key)}"
            )
        # FIPS 203 Section 7.2 encapsulation key modulus check
        for i in range(self._params.k):
            chunk = recipient_public_key[384 * i : 384 * (i + 1)]
            if _byte_encode(12, _byte_decode(12, chunk)) != chunk:
                raise ValueError(f"Invalid {self.algorithm} public key encoding (modulus check failed)")

        m = secrets.token_bytes(32)
        k_shared, r_seed = _g(m + _h(recipient_public_key))
        ct = _kpke_encrypt(self._params, recipient_public_key, m, r_seed)
        return EncapsulationResult(ciphertext=ct, shared_secret=k_shared)

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        p = self._params
        if len(secret_key) != p.sk_size:
            raise ValueError(f"{self.algorithm} secret key must be {p.sk_size} bytes")
        if len(ciphertext) != p.ct_size:
            raise ValueError(f"{self.algorithm} ciphertext must be {p.ct_size} bytes")

        dk_pke = secret_key[: 384 * p.k]
        ek_pke = secret_key[384 * p.k : 768 * p.k + 32]
        h_ek = secret_key[768 * p.k + 32 : 768 * p.k + 64]
        z = secret_key[768 * p.k + 64 : 768 * p.k + 96]

        m_prime = _kpke_decrypt(p, dk_pke, ciphertext)
        k_prime, r_prime = _g(m_prime + h_ek)
        k_bar = _j(z + ciphertext)
        c_prime = _kpke_encrypt(p, ek_pke, m_prime, r_prime)

        # FIPS 203 implicit rejection: return K_bar if re-encryption mismatches
        if hmac.compare_digest(ciphertext, c_prime):
            return k_prime
        return k_bar
