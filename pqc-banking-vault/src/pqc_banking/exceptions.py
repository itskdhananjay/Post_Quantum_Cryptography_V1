"""Constant-detail security exceptions for PQC Banking Vault.

Security rule: Exceptions intentionally avoid leaking secret key material,
internal padding details, or oracle-distinguishing information.
"""


class PQCBankingError(Exception):
    """Base exception for all PQC Banking Vault errors."""


class PolicyViolationError(PQCBankingError):
    """Raised when a security policy (e.g., native backend requirement, size cap) is violated."""


class AuthenticationError(PQCBankingError):
    """Raised when signature verification, AEAD tag validation, or AAD binding fails."""


class ReplayAttackError(PQCBankingError):
    """Raised when a replayed message ID or out-of-window timestamp is detected."""


class KeyManagementError(PQCBankingError):
    """Raised on revoked, expired, unknown, or mismatched cryptographic keys."""


class EnvelopeFormatError(PQCBankingError):
    """Raised when a serialized cryptographic envelope is malformed or unsupported."""
