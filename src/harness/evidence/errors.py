"""Exceptions raised by the evidence package (P3-04, ADR 0005)."""

__all__ = ["EvidenceCollectionError", "EvidenceError", "EvidenceSchemaError"]


class EvidenceError(Exception):
    """Base error for evidence package failures; every failure is fail-closed."""


class EvidenceSchemaError(EvidenceError):
    """Raised when a package, or the schema itself, violates the evidence contract."""


class EvidenceCollectionError(EvidenceError):
    """Raised when git, ``verify.sh`` or the filesystem cannot supply trustworthy evidence.

    Messages carry only the failure kind, never argv, raw output or exception chains, so
    paths and credentials in a child process's output cannot leak through tracebacks.
    """
