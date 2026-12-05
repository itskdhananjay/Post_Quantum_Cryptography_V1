"""Production native constant-time cryptographic backends via liboqs & cryptography.

Uses:
- `oqs` (Open Quantum Safe liboqs-python): ML-KEM-768, ML-KEM-1024, ML-DSA-65,
  ML-DSA-87, SLH-DSA-SHA2-256f (FIPS 203 / 204 / 205).
- `cryptography` (OpenSSL/Rust): X25519, Ed25519, AES-256-GCM, ChaCha20-Poly1305.
"""

from __future__ import annotations

from ..exceptions import AuthenticationError
from ..interfaces import AEADProvider, EncapsulationResult, KEMProvider, KeyPair, SignatureProvider


def is_oqs_available() -> bool:
    try:
        import oqs  # noqa: F401
        return True
    except Exception:
        return False


def is_cryptography_available() -> bool:
    try:
        import cryptography  # noqa: F401
        return True
    except Exception:
        return False


class NativeOQSKEMProvider(KEMProvider):
    """Native liboqs FIPS 203 ML-KEM provider."""

    def __init__(self, algorithm: str) -> None:
        import oqs

        self._oqs = oqs
        # Handle liboqs algorithm naming (ML-KEM-768 / ML-KEM-1024)
        self._algo = algorithm
        if algorithm not in oqs.get_enabled_kem_mechanisms():
            raise ValueError(f"liboqs does not support KEM mechanism: {algorithm}")

    @property
    def algorithm(self) -> str:
        return self._algo

    @property
    def is_native(self) -> bool:
        return True

    def generate_keypair(self) -> KeyPair:
        with self._oqs.KeyEncapsulation(self._algo) as kem:
            pk = kem.generate_keypair()
            sk = kem.export_secret_key()
            return KeyPair(algorithm=self._algo, public_key=pk, secret_key=sk, is_native=True)

    def encapsulate(self, recipient_public_key: bytes) -> EncapsulationResult:
        with self._oqs.KeyEncapsulation(self._algo) as kem:
            ct, ss = kem.encap_secret(recipient_public_key)
            return EncapsulationResult(ciphertext=ct, shared_secret=ss)

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        with self._oqs.KeyEncapsulation(self._algo, secret_key=secret_key) as kem:
            return kem.decap_secret(ciphertext)


class NativeOQSSignatureProvider(SignatureProvider):
    """Native liboqs FIPS 204 ML-DSA / FIPS 205 SLH-DSA provider."""

    _ALIASES: dict[str, list[str]] = {
        "ML-DSA-65": ["ML-DSA-65", "Dilithium3"],
        "ML-DSA-87": ["ML-DSA-87", "Dilithium5"],
        "SLH-DSA-SHA2-256f": ["SLH-DSA-SHA2-256f", "SPHINCS+-SHA2-256f-simple"],
    }

    def __init__(self, algorithm: str) -> None:
        import oqs

        self._oqs = oqs
        enabled = set(oqs.get_enabled_sig_mechanisms())
        candidates = self._ALIASES.get(algorithm, [algorithm])
        selected = next((c for c in candidates if c in enabled), None)
        if selected is None:
            raise ValueError(f"liboqs does not support signature mechanism: {algorithm}")
        self._algo = selected

    @property
    def algorithm(self) -> str:
        return self._algo

    @property
    def is_native(self) -> bool:
        return True

    def generate_keypair(self) -> KeyPair:
        with self._oqs.Signature(self._algo) as sig:
            pk = sig.generate_keypair()
            sk = sig.export_secret_key()
            return KeyPair(algorithm=self._algo, public_key=pk, secret_key=sk, is_native=True)

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        with self._oqs.Signature(self._algo, secret_key=secret_key) as sig:
            return sig.sign(message)

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        with self._oqs.Signature(self._algo) as sig:
            return bool(sig.verify(message, signature, public_key))


class NativeX25519KEMProvider(KEMProvider):
    """Native OpenSSL/cryptography X25519 ephemeral-static KEM."""

    @property
    def algorithm(self) -> str:
        return "X25519"

    @property
    def is_native(self) -> bool:
        return True

    def generate_keypair(self) -> KeyPair:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

        priv = X25519PrivateKey.generate()
        sk = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        pk = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return KeyPair(algorithm="X25519", public_key=pk, secret_key=sk, is_native=True)

    def encapsulate(self, recipient_public_key: bytes) -> EncapsulationResult:
        import hmac
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        try:
            eph = X25519PrivateKey.generate()
            peer = X25519PublicKey.from_public_bytes(recipient_public_key)
            ss = eph.exchange(peer)
        except ValueError as exc:
            raise AuthenticationError("Rejected invalid or low-order X25519 public key") from exc
        if hmac.compare_digest(ss, b"\x00" * 32):
            raise AuthenticationError("Rejected low-order X25519 public key")
        ct = eph.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return EncapsulationResult(ciphertext=ct, shared_secret=ss)

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        import hmac
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

        try:
            priv = X25519PrivateKey.from_private_bytes(secret_key)
            peer = X25519PublicKey.from_public_bytes(ciphertext)
            ss = priv.exchange(peer)
        except ValueError as exc:
            raise AuthenticationError("Rejected invalid or low-order X25519 ephemeral key") from exc
        if hmac.compare_digest(ss, b"\x00" * 32):
            raise AuthenticationError("Rejected low-order X25519 ephemeral key")
        return ss


class NativeEd25519SignatureProvider(SignatureProvider):
    """Native OpenSSL/cryptography Ed25519 signature provider."""

    @property
    def algorithm(self) -> str:
        return "Ed25519"

    @property
    def is_native(self) -> bool:
        return True

    def generate_keypair(self) -> KeyPair:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

        priv = Ed25519PrivateKey.generate()
        sk = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        pk = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return KeyPair(algorithm="Ed25519", public_key=pk, secret_key=sk, is_native=True)

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        return Ed25519PrivateKey.from_private_bytes(secret_key).sign(message)

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
            return True
        except (InvalidSignature, ValueError):
            return False


class NativeAEADProvider(AEADProvider):
    """Native OpenSSL/cryptography AES-256-GCM or ChaCha20-Poly1305 AEAD provider."""

    def __init__(self, algorithm: str) -> None:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

        if algorithm == "AES-256-GCM":
            self._cls = AESGCM
        elif algorithm == "ChaCha20-Poly1305":
            self._cls = ChaCha20Poly1305
        else:
            raise ValueError(f"Unsupported native AEAD algorithm: {algorithm}")
        self._algo = algorithm

    @property
    def algorithm(self) -> str:
        return self._algo

    @property
    def key_length(self) -> int:
        return 32

    @property
    def nonce_length(self) -> int:
        return 12

    @property
    def is_native(self) -> bool:
        return True

    def encrypt(self, key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
        return self._cls(key).encrypt(nonce, plaintext, aad)

    def decrypt(self, key: bytes, nonce: bytes, ciphertext_and_tag: bytes, aad: bytes) -> bytes:
        from cryptography.exceptions import InvalidTag

        try:
            return self._cls(key).decrypt(nonce, ciphertext_and_tag, aad)
        except InvalidTag as exc:
            raise AuthenticationError("Native AEAD authentication tag verification failed") from exc
