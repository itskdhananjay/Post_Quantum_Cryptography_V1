"""Crypto-agility abstract interfaces and memory hygiene helpers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass(frozen=True)
class KeyPair:
    """Immutable public/secret key pair."""

    algorithm: str
    public_key: bytes
    secret_key: bytes
    is_native: bool


@dataclass(frozen=True)
class EncapsulationResult:
    """Output of a KEM encapsulation operation."""

    ciphertext: bytes
    shared_secret: bytes


class KEMProvider(ABC):
    """Abstract Key Encapsulation Mechanism (KEM) provider."""

    @property
    @abstractmethod
    def algorithm(self) -> str:
        """Canonical algorithm identifier (e.g., 'ML-KEM-1024', 'X25519')."""

    @property
    @abstractmethod
    def is_native(self) -> bool:
        """True if backed by constant-time native C/Rust/HSM implementation."""

    @abstractmethod
    def generate_keypair(self) -> KeyPair:
        """Generate a fresh key pair using OS CSPRNG."""

    @abstractmethod
    def encapsulate(self, recipient_public_key: bytes) -> EncapsulationResult:
        """Encapsulate a fresh shared secret for recipient_public_key."""

    @abstractmethod
    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        """Decapsulate ciphertext with secret_key to recover the shared secret."""


class SignatureProvider(ABC):
    """Abstract Digital Signature provider."""

    @property
    @abstractmethod
    def algorithm(self) -> str:
        """Canonical algorithm identifier (e.g., 'ML-DSA-87', 'Ed25519')."""

    @property
    @abstractmethod
    def is_native(self) -> bool:
        """True if backed by constant-time native C/Rust/HSM implementation."""

    @abstractmethod
    def generate_keypair(self) -> KeyPair:
        """Generate a fresh signing/verification key pair using OS CSPRNG."""

    @abstractmethod
    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        """Sign message with secret_key."""

    @abstractmethod
    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        """Verify signature over message with public_key."""


class AEADProvider(ABC):
    """Abstract Authenticated Encryption with Associated Data (AEAD) provider."""

    @property
    @abstractmethod
    def algorithm(self) -> str:
        """Canonical algorithm identifier (e.g., 'AES-256-GCM', 'ChaCha20-Poly1305')."""

    @property
    @abstractmethod
    def key_length(self) -> int:
        """Required key length in bytes (32 for 256-bit security)."""

    @property
    @abstractmethod
    def nonce_length(self) -> int:
        """Required nonce length in bytes (12 for 96-bit nonces)."""

    @property
    @abstractmethod
    def is_native(self) -> bool:
        """True if backed by constant-time native C/Rust/HSM implementation."""

    @abstractmethod
    def encrypt(self, key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
        """Encrypt plaintext with authentication over aad; returns ciphertext || tag."""

    @abstractmethod
    def decrypt(self, key: bytes, nonce: bytes, ciphertext_and_tag: bytes, aad: bytes) -> bytes:
        """Verify tag and decrypt; raises AuthenticationError on failure."""


def zeroize(buf: bytearray | None) -> None:
    """Best-effort overwrite of mutable secret buffers in Python memory.

    Note: Python's immutable `bytes` objects cannot be overwritten in-place.
    Production banking deployments should keep long-term private keys inside
    FIPS 140-3 HSMs or C/Rust secure memory enclaves.
    """
    if buf is None:
        return
    for i in range(len(buf)):
        buf[i] = 0
