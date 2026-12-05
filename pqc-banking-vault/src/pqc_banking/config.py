"""Security profiles and operational constraints for PQC Banking Vault."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


PROTOCOL_VERSION = "PQC-BANK-V1"


class SecurityProfile(str, Enum):
    """Pre-configured NIST-aligned crypto-agility profiles."""

    STANDARD_NIST_L3 = "STANDARD_NIST_L3"
    BANKING_HIGH_NIST_L5 = "BANKING_HIGH_NIST_L5"
    STATELESS_ARCHIVE = "STATELESS_ARCHIVE"


@dataclass(frozen=True)
class SuiteSpec:
    """Algorithm suite definition for a given security profile."""

    suite_id: str
    profile: SecurityProfile
    classical_kem: str
    pqc_kem: str
    classical_sig: str
    pqc_sig: str
    aead_primary: str
    aead_secondary: str | None
    nist_level: int


SUITE_REGISTRY: dict[SecurityProfile, SuiteSpec] = {
    SecurityProfile.STANDARD_NIST_L3: SuiteSpec(
        suite_id="HYBRID-X25519-MLKEM768-ED25519-MLDSA65-AEAD",
        profile=SecurityProfile.STANDARD_NIST_L3,
        classical_kem="X25519",
        pqc_kem="ML-KEM-768",
        classical_sig="Ed25519",
        pqc_sig="ML-DSA-65",
        aead_primary="AES-256-GCM",
        aead_secondary=None,
        nist_level=3,
    ),
    SecurityProfile.BANKING_HIGH_NIST_L5: SuiteSpec(
        suite_id="HYBRID-X25519-MLKEM1024-ED25519-MLDSA87-DUALAEAD",
        profile=SecurityProfile.BANKING_HIGH_NIST_L5,
        classical_kem="X25519",
        pqc_kem="ML-KEM-1024",
        classical_sig="Ed25519",
        pqc_sig="ML-DSA-87",
        aead_primary="AES-256-GCM",
        aead_secondary="ChaCha20-Poly1305",
        nist_level=5,
    ),
    SecurityProfile.STATELESS_ARCHIVE: SuiteSpec(
        suite_id="HYBRID-X25519-MLKEM1024-ED25519-SLHDSA256F-DUALAEAD",
        profile=SecurityProfile.STATELESS_ARCHIVE,
        classical_kem="X25519",
        pqc_kem="ML-KEM-1024",
        classical_sig="Ed25519",
        pqc_sig="SLH-DSA-SHA2-256f",
        aead_primary="AES-256-GCM",
        aead_secondary="ChaCha20-Poly1305",
        nist_level=5,
    ),
}


@dataclass(frozen=True)
class VaultPolicy:
    """Operational and security enforcement policy for BankingPQCVault."""

    profile: SecurityProfile = SecurityProfile.BANKING_HIGH_NIST_L5
    require_native_backend: bool = False
    max_clock_skew_seconds: int = 300
    replay_cache_max_entries: int = 100_000
    max_plaintext_bytes: int = 10 * 1024 * 1024  # 10 MiB cap against DoS
    max_envelope_bytes: int = 16 * 1024 * 1024   # 16 MiB envelope cap
    default_key_lifetime_days: int = 90
