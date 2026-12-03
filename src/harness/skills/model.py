"""Data model of the skill and manifest contract (P3-07, ADR 0008).

Every check in ``harness.skills`` reports ``Finding`` values drawn from one exhaustive
``Code`` catalog. The severity of a finding is derived from its code, so a finding cannot
disagree with the catalog. This module performs no I/O.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Final

CONTRACT_VERSION: Final = "1.0.0"
"""Contract version; bump it whenever any verdict of the validator changes."""

MANIFEST_FILE: Final = "manifest.json"
"""Name of the optional manifest at the root of a skills tree."""


class Severity(StrEnum):
    """``CRITICAL`` findings block; ``WARNING`` findings are reported and never block."""

    CRITICAL = "critical"
    WARNING = "warning"


class Code(StrEnum):
    """The single catalog of finding codes."""

    ROOT_INVALID = "root-invalid"
    IO_ERROR = "io-error"
    INTERNAL_ERROR = "internal-error"
    TREE_TOO_LARGE = "tree-too-large"
    SYMLINK = "symlink"
    SPECIAL_FILE = "special-file"
    SHADOW_FILE = "shadow-file"
    UNSCANNABLE_FILE = "unscannable-file"
    FILE_TOO_LARGE = "file-too-large"
    LAYOUT_UNEXPECTED_ENTRY = "layout-unexpected-entry"
    LAYOUT_HIDDEN_ENTRY = "layout-hidden-entry"
    LAYOUT_INVALID_NAME = "layout-invalid-name"
    LAYOUT_TOO_DEEP = "layout-too-deep"
    LAYOUT_TOO_MANY_FILES = "layout-too-many-files"
    SKILL_MD_MISSING = "skill-md-missing"
    REFERENCE_ESCAPES_SKILL = "reference-escapes-skill"
    FRONTMATTER_MISSING = "frontmatter-missing"
    FRONTMATTER_TOO_LARGE = "frontmatter-too-large"
    FRONTMATTER_SYNTAX = "frontmatter-syntax"
    FRONTMATTER_UNSUPPORTED_CONSTRUCT = "frontmatter-unsupported-construct"
    FRONTMATTER_DUPLICATE_KEY = "frontmatter-duplicate-key"
    FRONTMATTER_UNKNOWN_KEY = "frontmatter-unknown-key"
    FRONTMATTER_MISSING_KEY = "frontmatter-missing-key"
    FRONTMATTER_INVALID_TYPE = "frontmatter-invalid-type"
    NAME_INVALID = "name-invalid"
    NAME_MISMATCH = "name-mismatch"
    DESCRIPTION_INVALID = "description-invalid"
    FIELD_INVALID = "field-invalid"
    LITERAL_CREDENTIAL = "literal-secret"
    DANGEROUS_EXEC = "dangerous-exec"
    DYNAMIC_CODE_EXECUTION = "dynamic-code-execution"
    CRYPTO_MINING = "crypto-mining"
    HIDDEN_UNICODE = "hidden-unicode"
    MANIFEST_INVALID_JSON = "manifest-invalid-json"
    MANIFEST_DUPLICATE_KEY = "manifest-duplicate-key"
    MANIFEST_UNKNOWN_KEY = "manifest-unknown-key"
    MANIFEST_MISSING_KEY = "manifest-missing-key"
    MANIFEST_INVALID_FIELD = "manifest-invalid-field"
    MANIFEST_DUPLICATE_ENTRY = "manifest-duplicate-entry"
    MANIFEST_UNPINNED_REF = "manifest-unpinned-ref"
    MANIFEST_INSECURE_URL = "manifest-insecure-url"
    MANIFEST_PATH_TRAVERSAL = "manifest-path-traversal"
    REFERENCE_MISSING = "reference-missing"
    METADATA_OVER_BUDGET = "metadata-over-token-budget"
    BODY_OVER_BUDGET = "body-over-token-budget"
    SKILL_MD_OVER_LINE_BUDGET = "skill-md-over-line-budget"
    SUSPICIOUS_NETWORK = "suspicious-network"
    POTENTIAL_EXFILTRATION = "potential-exfiltration"


_WARNING_CODES: Final = frozenset(
    {
        Code.REFERENCE_MISSING,
        Code.METADATA_OVER_BUDGET,
        Code.BODY_OVER_BUDGET,
        Code.SKILL_MD_OVER_LINE_BUDGET,
        Code.SUSPICIOUS_NETWORK,
        Code.POTENTIAL_EXFILTRATION,
    }
)

SEVERITY: Final[MappingProxyType[Code, Severity]] = MappingProxyType(
    {code: Severity.WARNING if code in _WARNING_CODES else Severity.CRITICAL for code in Code}
)
"""Severity of every code; a code that is not an explicit warning blocks (fail closed)."""


class EntryKind(StrEnum):
    """Kind of a filesystem entry, as seen without following symlinks."""

    FILE = "file"
    DIRECTORY = "directory"
    SYMLINK = "symlink"
    OTHER = "other"


def _require_type(owner: str, field: str, value: object, expected: type[object]) -> None:
    if type(value) is not expected:
        actual = type(value).__name__
        raise TypeError(f"{owner}.{field} must be {expected.__name__}, got {actual}")


def _require_text(owner: str, field: str, value: object) -> None:
    _require_type(owner, field, value, str)
    if type(value) is str and not value.strip():
        raise ValueError(f"{owner}.{field} must not be blank")


@dataclass(frozen=True, slots=True, kw_only=True)
class Finding:
    """One problem found by the validator.

    ``path`` is POSIX and relative to the validated root (the root itself is ``"."``).
    ``line`` is the 1-based absolute line in that file, or ``None`` when no line applies.
    """

    code: Code
    path: str
    line: int | None
    message: str

    def __post_init__(self) -> None:
        _require_type("Finding", "code", self.code, Code)
        _require_text("Finding", "path", self.path)
        _require_text("Finding", "message", self.message)
        if self.line is not None:
            _require_type("Finding", "line", self.line, int)
            if self.line < 1:
                raise ValueError("Finding.line must be at least 1")

    @property
    def severity(self) -> Severity:
        """Severity derived from the code, so the two can never disagree."""
        return SEVERITY[self.code]

    def render(self) -> str:
        """Return the one-line human form, for example ``skills: CRITICAL [code] a/b:3: msg``."""
        location = self.path if self.line is None else f"{self.path}:{self.line}"
        label = f"{self.severity.value.upper()} [{self.code.value}]"
        return f"skills: {label} {location}: {self.message}"

    def to_dict(self) -> dict[str, str | int | None]:
        """Return a JSON-safe mapping."""
        return {
            "code": self.code.value,
            "severity": self.severity.value,
            "path": self.path,
            "line": self.line,
            "message": self.message,
        }


def _finding_key(finding: Finding) -> tuple[str, int, str, str]:
    return (finding.path, finding.line or 0, finding.code.value, finding.message)


@dataclass(frozen=True, slots=True, kw_only=True)
class Report:
    """Result of validating a skills tree: sorted skill names and sorted, unique findings."""

    skills: tuple[str, ...]
    findings: tuple[Finding, ...]

    @property
    def critical(self) -> tuple[Finding, ...]:
        """Findings that block."""
        return tuple(f for f in self.findings if f.severity is Severity.CRITICAL)

    @property
    def warnings(self) -> tuple[Finding, ...]:
        """Findings that are reported but never block."""
        return tuple(f for f in self.findings if f.severity is Severity.WARNING)

    @property
    def ok(self) -> bool:
        """``True`` when no finding is critical."""
        return not self.critical

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-safe mapping."""
        return {
            "contract_version": CONTRACT_VERSION,
            "ok": self.ok,
            "skills": list(self.skills),
            "findings": [finding.to_dict() for finding in self.findings],
        }


def make_report(skills: Iterable[str], findings: Iterable[Finding]) -> Report:
    """Build a ``Report`` with sorted skills and deduplicated, sorted findings."""
    return Report(
        skills=tuple(sorted(set(skills))),
        findings=tuple(sorted(set(findings), key=_finding_key)),
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class TreeEntry:
    """One entry of a directory snapshot.

    ``path`` is POSIX relative to the root and never ``"."``; ``size`` is the ``lstat`` size
    for files and ``0`` for everything else.
    """

    path: str
    kind: EntryKind
    size: int

    def __post_init__(self) -> None:
        _require_type("TreeEntry", "path", self.path, str)
        _require_type("TreeEntry", "kind", self.kind, EntryKind)
        _require_type("TreeEntry", "size", self.size, int)
        if not self.path or self.path == "." or self.size < 0:
            raise ValueError("TreeEntry needs a relative path and a non-negative size")
