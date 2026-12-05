"""Crypto-agility backend resolver (native-first with auditable pure-Python fallback)."""

from __future__ import annotations

import warnings
from dataclasses import dataclass

from ..config import SuiteSpec
from ..exceptions import PolicyViolationError
from ..interfaces import AEADProvider, KEMProvider, SignatureProvider
from .classical_fallback import (
    PurePythonChaCha20Poly1305Provider,
    PurePythonEd25519SignatureProvider,
    PurePythonHashPQCSignatureProvider,
    PurePythonX25519KEMProvider,
)
from .native_oqs import (
    NativeAEADProvider,
    NativeEd25519SignatureProvider,
    NativeOQSKEMProvider,
    NativeOQSSignatureProvider,
    NativeX25519KEMProvider,
    is_cryptography_available,
    is_oqs_available,
)
from .pure_ml_kem import PurePythonMLKEMProvider


@dataclass(frozen=True)
class BackendBundle:
    """Resolved cryptographic providers for a security suite."""

    classical_kem: KEMProvider
    pqc_kem: KEMProvider
    classical_sig: SignatureProvider
    pqc_sig: SignatureProvider
    aead_primary: AEADProvider
    aead_secondary: AEADProvider | None

    @property
    def all_native(self) -> bool:
        providers = [
            self.classical_kem,
            self.pqc_kem,
            self.classical_sig,
            self.pqc_sig,
            self.aead_primary,
        ]
        if self.aead_secondary is not None:
            providers.append(self.aead_secondary)
        return all(p.is_native for p in providers)


def resolve_backends(suite: SuiteSpec, *, require_native: bool = False) -> BackendBundle:
    """Resolve the strongest available providers for the requested suite."""
    has_crypto = is_cryptography_available()
    has_oqs = is_oqs_available()

    if require_native and (not has_crypto or not has_oqs):
        missing = []
        if not has_crypto:
            missing.append("cryptography")
        if not has_oqs:
            missing.append("liboqs-python (oqs)")
        raise PolicyViolationError(
            "Production policy `require_native_backend=True` cannot be satisfied. "
            f"Missing constant-time native packages: {', '.join(missing)}. "
            "Install them via `pip install cryptography liboqs-python`."
        )

    classical_kem: KEMProvider = (
        NativeX25519KEMProvider() if has_crypto else PurePythonX25519KEMProvider()
    )
    classical_sig: SignatureProvider = (
        NativeEd25519SignatureProvider() if has_crypto else PurePythonEd25519SignatureProvider()
    )
    aead_primary: AEADProvider = (
        NativeAEADProvider(suite.aead_primary)
        if has_crypto
        else PurePythonChaCha20Poly1305Provider("ChaCha20-Poly1305-Primary")
    )
    aead_secondary: AEADProvider | None = None
    if suite.aead_secondary is not None:
        aead_secondary = (
            NativeAEADProvider(suite.aead_secondary)
            if has_crypto
            else PurePythonChaCha20Poly1305Provider("ChaCha20-Poly1305-Cascade")
        )

    pqc_kem: KEMProvider = (
        NativeOQSKEMProvider(suite.pqc_kem) if has_oqs else PurePythonMLKEMProvider(suite.pqc_kem)
    )
    pqc_sig: SignatureProvider = (
        NativeOQSSignatureProvider(suite.pqc_sig)
        if has_oqs
        else PurePythonHashPQCSignatureProvider(suite.pqc_sig)
    )

    bundle = BackendBundle(
        classical_kem=classical_kem,
        pqc_kem=pqc_kem,
        classical_sig=classical_sig,
        pqc_sig=pqc_sig,
        aead_primary=aead_primary,
        aead_secondary=aead_secondary,
    )

    if not bundle.all_native:
        warnings.warn(
            "PQC Banking Vault is running with pure-Python fallback primitives "
            "(not constant-time). Suitable for development, testing, and auditing only. "
            "For production banking, install `cryptography` and `liboqs-python` and set "
            "`VaultPolicy(require_native_backend=True)`.",
            UserWarning,
            stacklevel=2,
        )

    return bundle
