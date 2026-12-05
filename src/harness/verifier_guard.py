"""Verifier integrity guard: fail-closed checks that the quality gates were not weakened (P3-02).

``scripts/verify.sh`` resolves ``BASE``, writes a snapshot of it to a temporary directory and
calls this module twice:

- ``static`` before lint: ``[tool.ruff]``, ``[tool.mypy]`` and ``[tool.pytest]`` in
  ``pyproject.toml`` were not weakened against ``BASE``; every other ``[tool.*]`` table and
  ``[build-system]`` are unchanged (``exclude-newer`` may only move to a date outside the
  cooldown); ``uv.lock`` takes every package from a ``BASE`` registry and host and does not
  downgrade the gate tools; no shadow configuration file or interpreter start-up hook exists
  anywhere in the tree; no symlink escapes the repository or points at a protected path; no
  Python source gained a file-wide suppression (``# ruff:``, ``# flake8:`` or ``# mypy:``
  directive, or a PEP 484 ignore comment before the first statement) that its ``BASE``
  version lacks; no compiled module (``.pyc``, ``.so``, ...) or ``__pycache__`` entry is
  tracked in git; and the committed test floor did not decrease.
- ``tests`` after pytest: the JUnit report (strict UTF-8, no DTD) shows zero failures,
  errors and skips, pytest exited 0, and the number of passed tests reaches the floor, read
  from the snapshot ``verify.sh`` took before pytest when ``--floor`` is given.

The module uses only the standard library, never starts a process and imports nothing from
``harness``, so CI can run ``main``'s copy of it in isolation (``python -I -S
verifier_guard.py``: ``-S`` skips ``site``, so no ``.pth`` path or ``sitecustomize`` runs)
against a pull request. All git calls live in ``scripts/verify.sh``. Every unreadable or
malformed input fails closed. See ``docs/architecture/ADR/0003-verifier-integrity-guard.md``.
"""

import argparse
import io
import json
import os
import posixpath
import stat
import sys
import tokenize
import tomllib
import unicodedata
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Final
from urllib.parse import urlsplit

__all__ = [
    "ADDOPTS_TIGHTEN_OK",
    "BASE_TREE_DIR",
    "COMPILED_SUFFIXES",
    "DEPENDENCY_FILES",
    "EXCLUDE_NEWER_COOLDOWN",
    "FLOOR_PATH",
    "GATE_TOOLS",
    "GUARDED_TABLES",
    "GUARD_VERSION",
    "LINT_DIRECTIVE_TOOLS",
    "LOCK_PATH",
    "MAX_JUNIT_BYTES",
    "MAX_SOURCE_BYTES",
    "MONOTONE_LIST_KEYS",
    "MYPY_DIRECTIVE_TOOL",
    "PINNED_TABLES",
    "PROTECTED_DIRS",
    "PROTECTED_FILES",
    "SHADOW_CONFIG_NAMES",
    "SILENCER_KEYS",
    "SOURCE_SUFFIXES",
    "STARTUP_HOOK_MODULES",
    "SYMLINK_SENSITIVE_DIRS",
    "SYMLINK_SENSITIVE_FILES",
    "TIGHTEN_BOOLS",
    "GuardError",
    "GuardInputError",
    "JUnitTotals",
    "Suppression",
    "Violation",
    "ViolationCode",
    "canonical_name",
    "canonical_path",
    "check_floor_monotonic",
    "check_test_results",
    "diff_lockfile",
    "diff_pinned_config",
    "diff_tool_config",
    "find_compiled_artifacts",
    "find_file_suppressions",
    "find_shadow_configs",
    "find_startup_hooks",
    "find_unsafe_symlinks",
    "is_protected_path",
    "load_lockfile",
    "load_pyproject",
    "main",
    "parse_floor",
    "parse_index_symlinks",
    "parse_junit",
    "protected_changes",
    "run_static",
    "run_tests",
    "scan_file_suppressions",
]

GUARD_VERSION: Final[str] = "4"
"""Version of the guard rules; bump it whenever a verdict for some input changes."""

FLOOR_PATH: Final[str] = "tests/TEST_FLOOR"
"""Committed minimum number of passing tests, relative to the repository root."""

LOCK_PATH: Final[str] = "uv.lock"
"""The lockfile ``uv run`` installs from, relative to the repository root."""

MAX_JUNIT_BYTES: Final[int] = 16 * 1024 * 1024
"""Largest JUnit report the guard will parse."""

MAX_FLOOR_DIGITS: Final[int] = 9
"""Longest accepted floor, in digits."""

ASCII_DIGITS: Final[frozenset[str]] = frozenset("0123456789")
INDEX_META_FIELDS: Final[int] = 3
SYMLINK_MODE: Final[bytes] = b"120000"

EXIT_OK: Final[int] = 0
EXIT_VIOLATION: Final[int] = 1
EXIT_INPUT_ERROR: Final[int] = 2


def canonical_name(name: str) -> str:
    """Return ``name`` folded for comparison: NFC, then casefold, then NFC again.

    APFS and most macOS volumes are case-insensitive and normalization-insensitive, so two
    spellings that fold to the same string can name the same file.
    """
    return unicodedata.normalize("NFC", unicodedata.normalize("NFC", name).casefold())


class GuardError(Exception):
    """Base error of the guard; ``code`` is a stable, machine-readable reason."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


class GuardInputError(GuardError):
    """An input is unreadable or malformed; the guard fails closed with exit code 2."""


def canonical_path(path: str) -> str:
    """Return the folded, normalized form of a repository-relative POSIX path.

    Raises ``GuardInputError`` when ``path`` is not exactly a ``str``, is empty, contains NUL
    or a backslash, is absolute, or escapes the repository through ``..``. The repository
    root itself is ``"."``.
    """
    if type(path) is not str:
        raise GuardInputError("invalid_path", f"expected str, got {type(path).__name__}")
    if not path or "\x00" in path or "\\" in path:
        raise GuardInputError("invalid_path", f"empty, NUL or backslash in {path!r}")
    normalized = posixpath.normpath(unicodedata.normalize("NFC", path))
    if normalized.startswith("/"):
        raise GuardInputError("invalid_path", f"absolute path {path!r}")
    if normalized == ".." or normalized.startswith("../"):
        raise GuardInputError("invalid_path", f"path {path!r} escapes the repository")
    return canonical_name(normalized)


def _canonical_set(paths: Iterable[str]) -> frozenset[str]:
    return frozenset(canonical_path(path) for path in paths)


PROTECTED_FILES: Final[frozenset[str]] = _canonical_set(
    (
        "scripts/verify.sh",
        "scripts/install-hooks.sh",
        "src/harness/verifier_guard.py",
        "src/harness/path_gate.py",
        FLOOR_PATH,
    )
)
"""Gate files no agent may edit, in canonical form (``harness.path_gate`` hard-blocks them)."""

PROTECTED_DIRS: Final[frozenset[str]] = _canonical_set((".githooks", ".github/workflows"))
"""Gate directories no agent may edit, in canonical form, without a trailing slash."""

SYMLINK_SENSITIVE_FILES: Final[frozenset[str]] = PROTECTED_FILES | _canonical_set(
    ("pyproject.toml", "uv.lock", ".python-version")
)
"""Files a symlink inside the repository must never point at."""

SYMLINK_SENSITIVE_DIRS: Final[frozenset[str]] = PROTECTED_DIRS | _canonical_set((".git",))
"""Directories a symlink inside the repository must never point into."""

SHADOW_CONFIG_NAMES: Final[frozenset[str]] = frozenset(
    canonical_name(name)
    for name in (
        "ruff.toml",
        ".ruff.toml",
        "mypy.ini",
        ".mypy.ini",
        "pytest.ini",
        ".pytest.ini",
        "pytest.toml",
        ".pytest.toml",
        "setup.cfg",
        "tox.ini",
        ".flake8",
        ".coveragerc",
    )
)
"""Configuration files that could override ``pyproject.toml``; forbidden at any depth."""

STARTUP_HOOK_MODULES: Final[frozenset[str]] = frozenset(
    canonical_name(name) for name in ("sitecustomize", "usercustomize")
)
"""Modules ``site`` imports at interpreter start-up; forbidden at any depth, in any form.

uv installs the project in editable mode through a ``.pth`` file that puts ``src/`` on
``sys.path``, so a ``src/sitecustomize.py`` would run inside mypy, pytest and any guard
started without ``-S``. Files (``.py``, ``.pyc``, extension modules) and packages match.
"""

DEPENDENCY_FILES: Final[frozenset[str]] = _canonical_set(
    ("pyproject.toml", LOCK_PATH, ".python-version")
)
"""Files that choose the toolchain; a change is announced to reviewers as a notice."""

ROOT_PYPROJECT: Final[str] = "pyproject.toml"
PRUNED_ROOT_DIRS: Final[frozenset[str]] = frozenset(
    canonical_name(name)
    for name in (".git", ".venv", ".mypy_cache", ".ruff_cache", ".pytest_cache")
)
PRUNED_ANY_DIRS: Final[frozenset[str]] = frozenset({canonical_name("__pycache__")})

GUARDED_TABLES: Final[tuple[tuple[str, ...], ...]] = (
    ("tool", "ruff"),
    ("tool", "mypy"),
    ("tool", "pytest"),
)
"""``pyproject.toml`` tables whose changes against ``BASE`` must only tighten the gates."""

PINNED_TABLES: Final[tuple[tuple[str, ...], ...]] = (("build-system",), ("tool",))
"""Tables that must equal ``BASE``, except the ``GUARDED_TABLES`` below ``tool``.

They choose the build backend, the package sources and every other tool's configuration,
so any change fails closed. The one allowed change is ``[tool.uv] exclude-newer``.
"""

EXCLUDE_NEWER_KEY: Final[tuple[str, ...]] = ("tool", "uv", "exclude-newer")
EXCLUDE_NEWER_COOLDOWN: Final[timedelta] = timedelta(days=7)
"""``exclude-newer`` must lie at least this far in the past when it changes (AGENTS.md)."""

GATE_TOOLS: Final[tuple[str, ...]] = ("mypy", "pytest", "ruff")
"""Packages that run the gates; ``uv.lock`` must keep exactly one, never older than ``BASE``."""

SILENCER_KEYS: Final[frozenset[str]] = frozenset(
    {
        "exclude",
        "extend-exclude",
        "force-exclude",
        "ignore",
        "extend-ignore",
        "per-file-ignores",
        "extend-per-file-ignores",
        "disable_error_code",
        "ignore_missing_imports",
        "ignore_errors",
        "follow_imports",
        "follow_imports_for_stubs",
        "overrides",
        "extend",
    }
)
"""Keys that exclude or silence checks; keys starting with ``allow_`` are silencers too."""

MONOTONE_LIST_KEYS: Final[frozenset[str]] = frozenset(
    {"select", "extend-select", "addopts", "filterwarnings"}
)
"""Lists whose ``BASE`` entries must all survive."""

GROWABLE_LIST_KEYS: Final[frozenset[str]] = frozenset({"select", "extend-select"})
"""Monotone lists that may also gain any entry."""

ADDOPTS_TIGHTEN_OK: Final[frozenset[str]] = frozenset(
    {"--strict-markers", "--strict-config", "-ra"}
)
"""The only entries pytest ``addopts`` may gain."""

TIGHTEN_BOOLS: Final[frozenset[str]] = frozenset(
    {
        "strict",
        "strict_equality",
        "strict_bytes",
        "no_implicit_reexport",
        "extra_checks",
        "local_partial_types",
        "check_untyped_defs",
        "xfail_strict",
    }
)
"""Booleans that only tighten when true; ``warn_*`` and ``disallow_*`` keys are too."""

ADDABLE_KEYS: Final[frozenset[str]] = frozenset({"extend-select"})
"""Non-boolean keys that may be added where ``BASE`` lacks them."""

SOURCE_SUFFIXES: Final[frozenset[str]] = frozenset({".py", ".pyi", ".ipynb"})
"""Suffixes, in canonical form, of the files ruff and mypy read by default."""

COMPILED_SUFFIXES: Final[frozenset[str]] = frozenset({".pyc", ".pyo", ".so", ".pyd", ".dylib"})
"""Suffixes, in canonical form, of compiled files that must never be tracked.

Python imports an extension module (``mod.cpython-312-darwin.so``, ``mod.abi3.so``,
``mod.pyd``) before ``mod.py``, and loads a ``__pycache__`` file compiled with an unchecked
hash without looking at the source, so either runs code nobody reviewed while ruff and mypy
check the ``.py`` next to it.
"""

PYCACHE_DIR: Final[str] = canonical_name("__pycache__")

LINT_DIRECTIVE_TOOLS: Final[frozenset[str]] = frozenset({"ruff", "flake8"})
"""Comment prefixes ruff obeys as file-wide or range directives; any such comment counts."""

MYPY_DIRECTIVE_TOOL: Final[str] = "mypy"
"""Prefix of mypy's inline configuration comments, which apply to the whole file."""

MAX_SOURCE_BYTES: Final[int] = 16 * 1024 * 1024
"""Largest source file the suppression scan will read."""

BASE_TREE_DIR: Final[str] = "tree"
"""Directory below ``--base-dir`` holding the ``BASE`` copy of every source file."""

_TYPE_WORD: Final[str] = "type"
_IGNORE_WORD: Final[str] = "ignore"
_PREAMBLE_TOKENS: Final[frozenset[int]] = frozenset(
    {
        tokenize.ENCODING,
        tokenize.COMMENT,
        tokenize.NL,
        tokenize.NEWLINE,
        tokenize.INDENT,
        tokenize.DEDENT,
        tokenize.ENDMARKER,
    }
)
_UTF8_ENCODINGS: Final[frozenset[str]] = frozenset({"utf-8", "utf-8-sig"})


class ViolationCode(StrEnum):
    """Machine-readable reason a guard check failed."""

    CONFIG_WEAKENED = "config_weakened"
    CONFIG_UNRECOGNIZED_CHANGE = "config_unrecognized_change"
    SHADOW_CONFIG = "shadow_config"
    STARTUP_HOOK = "startup_hook"
    TOOLCHAIN_CHANGED = "toolchain_changed"
    UNSAFE_SYMLINK = "unsafe_symlink"
    COMPILED_ARTIFACT = "compiled_artifact"
    FILE_SUPPRESSION = "file_suppression"
    FLOOR_INVALID = "floor_invalid"
    FLOOR_DECREASED = "floor_decreased"
    TESTS_EXIT_CODE = "tests_exit_code"
    TESTS_FAILED = "tests_failed"
    TESTS_ERRORED = "tests_errored"
    TESTS_SKIPPED = "tests_skipped"
    TESTS_BELOW_FLOOR = "tests_below_floor"


@dataclass(frozen=True, slots=True, kw_only=True)
class Violation:
    """One failed guard check."""

    code: ViolationCode
    path: str
    detail: str

    def render(self) -> str:
        """Return the single-line message ``verify.sh`` prints to stderr."""
        return f"verifier-guard: FAIL [{self.code}] {self.path}: {self.detail}"


@dataclass(frozen=True, slots=True, kw_only=True)
class JUnitTotals:
    """Totals of a pytest JUnit report; every field is a non-negative ``int`` (never ``bool``)."""

    tests: int
    failures: int
    errors: int
    skipped: int

    def __post_init__(self) -> None:
        """Reject mistyped or negative totals and totals that leave a negative pass count."""
        for field in ("tests", "failures", "errors", "skipped"):
            value: object = getattr(self, field)
            if type(value) is not int:
                raise TypeError(f"JUnitTotals.{field} must be int, got {type(value).__name__}")
            if value < 0:
                raise ValueError(f"JUnitTotals.{field} must not be negative")
        if self.passed < 0:
            raise ValueError("JUnitTotals failures, errors and skipped exceed tests")

    @property
    def passed(self) -> int:
        """Tests that neither failed, errored nor were skipped."""
        return self.tests - self.failures - self.errors - self.skipped


# --- paths -------------------------------------------------------------------------------------


def _within(path: str, directory: str) -> bool:
    return path == directory or path.startswith(directory + "/")


def _is_ancestor(path: str, targets: Iterable[str]) -> bool:
    return path == "." or any(target.startswith(path + "/") for target in targets)


def _guards(path: str, files: frozenset[str], dirs: frozenset[str]) -> bool:
    return (
        path in files
        or any(_within(path, directory) for directory in dirs)
        or _is_ancestor(path, files | dirs)
    )


def is_protected_path(path: object) -> bool:
    """Return whether editing ``path`` touches a protected gate path; never raises.

    A path is protected when it is a protected file, lies inside a protected directory, or
    is an ancestor of one (renaming ``scripts/`` moves ``scripts/verify.sh``). Invalid input
    is protected, so callers fail closed.
    """
    if type(path) is not str:
        return True
    try:
        return _guards(canonical_path(path), PROTECTED_FILES, PROTECTED_DIRS)
    except Exception:
        return True


def protected_changes(changed: Iterable[str]) -> tuple[str, ...]:
    """Return the entries of ``changed`` that touch protected paths, sorted."""
    return tuple(sorted({path for path in changed if is_protected_path(path)}))


# --- floor -------------------------------------------------------------------------------------


def _strict_uint(text: object, field: str) -> int:
    """Parse a non-negative decimal written only with ASCII digits and no sign or space."""
    if type(text) is not str or not text or not set(text) <= ASCII_DIGITS:
        raise GuardInputError("invalid_number", f"{field} must be ASCII digits, got {text!r}")
    if len(text) > 1 and text.startswith("0"):
        raise GuardInputError("invalid_number", f"{field} has leading zeros: {text!r}")
    return int(text)


def parse_floor(text: str) -> int:
    """Parse the floor file: ASCII digits, no leading zero, at least 1, one optional newline."""
    if type(text) is not str:
        raise GuardInputError(ViolationCode.FLOOR_INVALID, "floor must be text")
    body = text.removesuffix("\n")
    if len(body) > MAX_FLOOR_DIGITS:
        raise GuardInputError(ViolationCode.FLOOR_INVALID, f"floor is too long: {body!r}")
    try:
        value = _strict_uint(body, "floor")
    except GuardInputError as exc:
        raise GuardInputError(ViolationCode.FLOOR_INVALID, exc.detail) from exc
    if value < 1:
        raise GuardInputError(ViolationCode.FLOOR_INVALID, "floor must be at least 1")
    return value


def check_floor_monotonic(base_floor: int | None, head_floor: int) -> tuple[Violation, ...]:
    """Fail when the floor at ``HEAD`` is lower than at ``BASE`` (``None``: no floor at BASE)."""
    if base_floor is not None and type(base_floor) is not int:
        raise GuardInputError("invalid_number", "base floor must be int or None")
    if type(head_floor) is not int:
        raise GuardInputError("invalid_number", "head floor must be int")
    if base_floor is not None and head_floor < base_floor:
        return (
            Violation(
                code=ViolationCode.FLOOR_DECREASED,
                path=FLOOR_PATH,
                detail=f"floor decreased from {base_floor} to {head_floor}",
            ),
        )
    return ()


# --- pyproject.toml ----------------------------------------------------------------------------


def load_pyproject(data: bytes) -> dict[str, object]:
    """Parse ``pyproject.toml`` bytes; invalid UTF-8 or TOML raises ``GuardInputError``."""
    try:
        return dict(tomllib.loads(data.decode("utf-8")))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise GuardInputError("invalid_pyproject", str(exc)) from exc


class _Table:
    """Marker for a TOML table in a flattened view, so removing an empty table is visible."""

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _Table)

    def __hash__(self) -> int:
        return 0

    def __repr__(self) -> str:
        return "<table>"


_TABLE: Final = _Table()
_OPAQUE_DICT_KEYS: Final[frozenset[str]] = frozenset(
    {"per-file-ignores", "extend-per-file-ignores"}
)

KeyPath = tuple[str, ...]


def _flatten(value: object, prefix: KeyPath, out: dict[KeyPath, object]) -> None:
    if isinstance(value, dict) and (not prefix or prefix[-1] not in _OPAQUE_DICT_KEYS):
        out[prefix] = _TABLE
        for key, item in value.items():
            _flatten(item, (*prefix, str(key)), out)
    else:
        out[prefix] = value


def _guarded_view(document: Mapping[str, object]) -> dict[KeyPath, object]:
    view: dict[KeyPath, object] = {}
    for table in GUARDED_TABLES:
        node: object = document
        for key in table:
            node = node.get(key) if isinstance(node, dict) else None
        if node is not None:
            _flatten(node, table, view)
    return view


def _dotted(path: KeyPath) -> str:
    return ".".join(path)


def _is_silencer(key: str) -> bool:
    return key in SILENCER_KEYS or key.startswith("allow_")


def _is_tighten_bool(key: str) -> bool:
    return key in TIGHTEN_BOOLS or key.startswith(("warn_", "disallow_"))


def _str_items(value: object) -> frozenset[str] | None:
    if isinstance(value, list) and all(type(item) is str for item in value):
        return frozenset(value)
    return None


def _silencer_narrowed(base: object, head: object) -> bool:
    """Return whether ``head`` silences no more than ``base`` (a pure narrowing)."""
    base_items, head_items = _str_items(base), _str_items(head)
    if base_items is not None and head_items is not None:
        return head_items <= base_items
    if isinstance(base, dict) and isinstance(head, dict):
        for pattern, rules in head.items():
            base_rules = _str_items(base.get(pattern))
            head_rules = _str_items(rules)
            if base_rules is None or head_rules is None or not head_rules <= base_rules:
                return False
        return True
    return False


def _weakened(path: KeyPath, detail: str) -> Violation:
    return Violation(
        code=ViolationCode.CONFIG_WEAKENED,
        path=ROOT_PYPROJECT,
        detail=f"[{_dotted(path[:-1])}] {path[-1]}: {detail}",
    )


def _unrecognized(path: KeyPath, detail: str) -> Violation:
    return Violation(
        code=ViolationCode.CONFIG_UNRECOGNIZED_CHANGE,
        path=ROOT_PYPROJECT,
        detail=f"[{_dotted(path[:-1])}] {path[-1]}: {detail}; change the guard first",
    )


def _diff_added(path: KeyPath, head: object) -> Violation | None:
    key = path[-1]
    if _is_silencer(key):
        return _weakened(path, "silencer added")
    if head is True and _is_tighten_bool(key):
        return None
    if key in ADDABLE_KEYS and _str_items(head) is not None:
        return None
    return _unrecognized(path, "key added")


def _diff_list(path: KeyPath, base: object, head: object) -> Violation | None:
    key = path[-1]
    base_items, head_items = _str_items(base), _str_items(head)
    if base_items is None or head_items is None:
        return _unrecognized(path, "value changed")
    missing = base_items - head_items
    if missing:
        return _weakened(path, f"lost {sorted(missing)}")
    extra = head_items - base_items
    if key in GROWABLE_LIST_KEYS:
        return None
    if key == "addopts" and extra <= ADDOPTS_TIGHTEN_OK:
        return None
    return _unrecognized(path, f"entries added or reordered {sorted(extra)}")


def _diff_changed(path: KeyPath, base: object, head: object) -> Violation | None:
    key = path[-1]
    if _is_silencer(key):
        return None if _silencer_narrowed(base, head) else _weakened(path, "silencer widened")
    if type(base) is bool and type(head) is bool:
        if base:
            return _weakened(path, "strict flag disabled")
        return None if _is_tighten_bool(key) else _unrecognized(path, "flag enabled")
    if key in MONOTONE_LIST_KEYS:
        return _diff_list(path, base, head)
    return _unrecognized(path, f"value changed from {base!r} to {head!r}")


def diff_tool_config(
    base: Mapping[str, object], head: Mapping[str, object]
) -> tuple[Violation, ...]:
    """Compare the guarded tables of two parsed ``pyproject.toml`` documents.

    Allowed: equal values, removing or narrowing a silencer, enabling a tightening boolean,
    adding entries to ``select``/``extend-select`` or the strict ``addopts`` flags. Removing
    a key, adding or widening a silencer, or disabling a strict boolean is
    ``config_weakened``. Anything else is ``config_unrecognized_change``: the guard fails
    closed on changes it does not understand.
    """
    base_view, head_view = _guarded_view(base), _guarded_view(head)
    violations: list[Violation] = []
    for path in sorted(base_view.keys() | head_view.keys()):
        in_base, in_head = path in base_view, path in head_view
        found: Violation | None
        if in_base and not in_head:
            found = None if _is_silencer(path[-1]) else _weakened(path, "removed")
        elif in_head and not in_base:
            found = _diff_added(path, head_view[path])
        elif base_view[path] == head_view[path]:
            found = None
        else:
            found = _diff_changed(path, base_view[path], head_view[path])
        if found is not None:
            violations.append(found)
    return tuple(violations)


def _pinned_view(document: Mapping[str, object]) -> dict[KeyPath, object]:
    view: dict[KeyPath, object] = {}
    guarded_tools = {table[1] for table in GUARDED_TABLES if table[0] == "tool"}
    for table in PINNED_TABLES:
        node = document.get(table[0])
        if table == ("tool",) and isinstance(node, dict):
            for name, item in node.items():
                if str(name) not in guarded_tools:
                    _flatten(item, ("tool", str(name)), view)
        elif node is not None:
            _flatten(node, table, view)
    return view


def _parse_timestamp(value: object) -> datetime | None:
    if type(value) is not str:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _check_exclude_newer(head: object, now: datetime) -> Violation | None:
    if head is None:
        return _weakened(EXCLUDE_NEWER_KEY, "supply-chain cooldown removed")
    cutoff = _parse_timestamp(head)
    if cutoff is None:
        return _unrecognized(EXCLUDE_NEWER_KEY, f"not an RFC 3339 timestamp: {head!r}")
    if cutoff > now - EXCLUDE_NEWER_COOLDOWN:
        return _weakened(
            EXCLUDE_NEWER_KEY,
            f"{head} is less than {EXCLUDE_NEWER_COOLDOWN.days} days before {now:%Y-%m-%d}",
        )
    return None


def diff_pinned_config(
    base: Mapping[str, object], head: Mapping[str, object], *, now: datetime
) -> tuple[Violation, ...]:
    """Require ``[build-system]`` and the unguarded ``[tool.*]`` tables to equal ``BASE``.

    ``[tool.uv] exclude-newer`` may change to a timestamp at least ``EXCLUDE_NEWER_COOLDOWN``
    before ``now``; removing it, or moving it closer, is ``config_weakened``. Any other
    difference, including a new table such as ``[tool.uv.sources]``, is
    ``config_unrecognized_change``.
    """
    if type(now) is not datetime or now.tzinfo is None:
        raise GuardInputError("invalid_input", "now must be a timezone-aware datetime")
    base_view, head_view = _pinned_view(base), _pinned_view(head)
    violations: list[Violation] = []
    for path in sorted(base_view.keys() | head_view.keys()):
        base_value, head_value = base_view.get(path), head_view.get(path)
        if path in base_view and path in head_view and base_value == head_value:
            continue
        if path == EXCLUDE_NEWER_KEY:
            found = _check_exclude_newer(head_value, now)
        elif path not in head_view:
            found = _unrecognized(path, "removed")
        elif path not in base_view:
            found = _unrecognized(path, "key added")
        else:
            found = _unrecognized(path, f"value changed from {base_value!r} to {head_value!r}")
        if found is not None:
            violations.append(found)
    return tuple(violations)


# --- uv.lock -----------------------------------------------------------------------------------


def load_lockfile(data: bytes) -> tuple[dict[str, object], ...]:
    """Parse ``uv.lock`` bytes into its ``[[package]]`` entries, failing closed.

    Every entry must have a ``str`` name and version and a table ``source``.
    """
    try:
        document = tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise GuardInputError("invalid_lock", str(exc)) from exc
    packages = document.get("package")
    if not isinstance(packages, list) or not packages:
        raise GuardInputError("invalid_lock", "no [[package]] entries")
    entries: list[dict[str, object]] = []
    for package in packages:
        if (
            not isinstance(package, dict)
            or type(package.get("name")) is not str
            or type(package.get("version")) is not str
            or not isinstance(package.get("source"), dict)
        ):
            raise GuardInputError("invalid_lock", f"malformed [[package]] entry {package!r:.80}")
        entries.append(package)
    return tuple(entries)


def _registry(source: object) -> str | None:
    if isinstance(source, dict) and source.keys() == {"registry"}:
        registry = source["registry"]
        return registry if type(registry) is str else None
    return None


def _artifacts(package: Mapping[str, object]) -> list[object]:
    artifacts: list[object] = []
    sdist = package.get("sdist")
    if sdist is not None:
        artifacts.append(sdist)
    wheels = package.get("wheels")
    if wheels is not None:
        artifacts.extend(wheels if isinstance(wheels, list) else [wheels])
    return artifacts


def _artifact_host(artifact: object) -> str | None:
    """Return the host of an ``https`` artifact URL, else ``None``."""
    url = artifact.get("url") if isinstance(artifact, dict) else None
    if type(url) is not str:
        return None
    parts = urlsplit(url)
    return parts.netloc if parts.scheme == "https" and parts.netloc else None


def _release(version: str) -> tuple[int, ...] | None:
    parts = version.split(".")
    if not all(part and set(part) <= ASCII_DIGITS for part in parts):
        return None
    return tuple(int(part) for part in parts)


def _toolchain(name: str, detail: str) -> Violation:
    return Violation(
        code=ViolationCode.TOOLCHAIN_CHANGED, path=LOCK_PATH, detail=f"{name}: {detail}"
    )


def _check_package_source(
    package: Mapping[str, object],
    base_packages: Sequence[Mapping[str, object]],
    registries: frozenset[str],
    hosts: frozenset[str],
) -> Violation | None:
    name, source = str(package["name"]), package["source"]
    registry = _registry(source)
    if registry is None:
        trusted = any(base["name"] == name and base["source"] == source for base in base_packages)
        return None if trusted else _toolchain(name, f"source {source!r} is not a BASE registry")
    if registry not in registries:
        return _toolchain(name, f"registry {registry!r} is not used at BASE")
    for artifact in _artifacts(package):
        host = _artifact_host(artifact)
        if host is None or host not in hosts:
            return _toolchain(name, f"artifact not served over https from a BASE host: {host!r}")
    return None


def _check_gate_tool(
    name: str,
    base_packages: Sequence[Mapping[str, object]],
    head_packages: Sequence[Mapping[str, object]],
) -> Violation | None:
    base_entries = [package for package in base_packages if package["name"] == name]
    head_entries = [package for package in head_packages if package["name"] == name]
    if len(base_entries) != 1:
        raise GuardInputError("invalid_base_lock", f"BASE must lock exactly one {name}")
    if len(head_entries) != 1:
        return _toolchain(name, f"locked {len(head_entries)} times, expected exactly once")
    base_version, head_version = str(base_entries[0]["version"]), str(head_entries[0]["version"])
    if head_version == base_version:
        return None
    base_release, head_release = _release(base_version), _release(head_version)
    if base_release is None or head_release is None:
        return _toolchain(name, f"version {base_version} -> {head_version} is not plain X.Y.Z")
    if head_release < base_release:
        return _toolchain(name, f"downgraded from {base_version} to {head_version}")
    return None


def diff_lockfile(
    base: Sequence[Mapping[str, object]], head: Sequence[Mapping[str, object]]
) -> tuple[Violation, ...]:
    """Require ``uv.lock`` to keep the toolchain it had at ``BASE``.

    Every package must come from a registry ``BASE`` already uses, with every artifact URL on
    ``https`` and on a host ``BASE`` already uses, or keep exactly the non-registry source it
    had at ``BASE`` (the editable project itself). Each of ``GATE_TOOLS`` must be locked
    exactly once and never at a lower version. Anything else is ``toolchain_changed``.
    """
    registries = frozenset(
        registry for package in base if (registry := _registry(package["source"])) is not None
    )
    hosts = frozenset(
        host
        for package in base
        for artifact in _artifacts(package)
        if (host := _artifact_host(artifact)) is not None
    )
    violations: list[Violation] = []
    for package in head:
        found = _check_package_source(package, base, registries, hosts)
        if found is not None:
            violations.append(found)
    for name in GATE_TOOLS:
        found = _check_gate_tool(name, base, head)
        if found is not None:
            violations.append(found)
    return tuple(violations)


# --- working tree ------------------------------------------------------------------------------


def _raise_walk_error(error: OSError) -> None:
    raise GuardInputError("unreadable_tree", str(error))


def _walk(root: Path) -> Iterable[tuple[str, list[str], list[str]]]:
    """Walk ``root`` without following symlinks, pruning tool caches and the git directory."""
    root_text = os.fspath(root)
    for dirpath, dirnames, filenames in os.walk(
        root_text, topdown=True, onerror=_raise_walk_error, followlinks=False
    ):
        dirnames.sort()
        filenames.sort()
        yield dirpath, list(dirnames), filenames
        at_root = dirpath == root_text
        dirnames[:] = [
            name
            for name in dirnames
            if canonical_name(name) not in PRUNED_ANY_DIRS
            and not (at_root and canonical_name(name) in PRUNED_ROOT_DIRS)
            and not os.path.islink(os.path.join(dirpath, name))
        ]


def _relative(root: Path, dirpath: str, name: str) -> str:
    return Path(os.path.relpath(os.path.join(dirpath, name), os.fspath(root))).as_posix()


def find_shadow_configs(root: Path) -> tuple[Violation, ...]:
    """Return every shadow configuration file, directory or symlink below ``root``.

    Names are compared in canonical form, so ``MYPY.INI`` and NFD spellings match. A
    ``pyproject.toml`` anywhere but the repository root is a shadow configuration too.
    """
    root_text = os.fspath(root)
    violations: list[Violation] = []
    for dirpath, dirnames, filenames in _walk(root):
        for name in (*dirnames, *filenames):
            folded = canonical_name(name)
            root_pyproject = dirpath == root_text and name == ROOT_PYPROJECT
            if folded in SHADOW_CONFIG_NAMES or (folded == ROOT_PYPROJECT and not root_pyproject):
                violations.append(
                    Violation(
                        code=ViolationCode.SHADOW_CONFIG,
                        path=_relative(root, dirpath, name),
                        detail="configuration file could override pyproject.toml",
                    )
                )
    return tuple(violations)


def find_startup_hooks(root: Path) -> tuple[Violation, ...]:
    """Return every ``sitecustomize``/``usercustomize`` module or package below ``root``.

    The module name is the part of the canonical file name before the first dot, so
    ``SiteCustomize.py``, ``sitecustomize.pyc``, ``sitecustomize.cpython-312-darwin.so`` and a
    ``sitecustomize/`` package all match.
    """
    violations: list[Violation] = []
    for dirpath, dirnames, filenames in _walk(root):
        for name in (*dirnames, *filenames):
            if canonical_name(name).split(".", 1)[0] in STARTUP_HOOK_MODULES:
                violations.append(
                    Violation(
                        code=ViolationCode.STARTUP_HOOK,
                        path=_relative(root, dirpath, name),
                        detail="interpreter start-up hook would run inside the gate tools",
                    )
                )
    return tuple(violations)


def _index_entries(data: bytes) -> list[tuple[bytes, str]]:
    """Return ``(mode, path)`` for every entry of ``git ls-files -s -z`` output, failing closed."""
    entries: list[tuple[bytes, str]] = []
    for entry in data.split(b"\x00"):
        if not entry:
            continue
        meta, separator, raw_path = entry.partition(b"\t")
        fields = meta.split(b" ")
        if not separator or not raw_path or len(fields) != INDEX_META_FIELDS:
            raise GuardInputError("invalid_index", f"malformed index entry {entry[:80]!r}")
        entries.append((fields[0], os.fsdecode(raw_path)))
    return entries


def parse_index_symlinks(data: bytes) -> tuple[str, ...]:
    """Return the paths ``git ls-files -s -z`` lists with mode ``120000`` (symlinks), sorted."""
    return tuple(sorted({path for mode, path in _index_entries(data) if mode == SYMLINK_MODE}))


def _is_compiled(path: str) -> bool:
    folded = canonical_name(path)
    return PYCACHE_DIR in folded.split("/") or any(
        folded.endswith(suffix) for suffix in COMPILED_SUFFIXES
    )


def find_compiled_artifacts(data: bytes) -> tuple[Violation, ...]:
    """Return a violation for every tracked compiled file or ``__pycache__`` entry.

    ``data`` is ``git ls-files -s -z`` output. Only the index counts: Python writes
    ``__pycache__`` files on its own, so untracked ones on disk stay pruned from the tree
    walks, and ``verify.sh`` points ``PYTHONPYCACHEPREFIX`` outside the tree so that the gate
    tools neither read nor write them. Names are compared in canonical form.
    """
    return tuple(
        Violation(
            code=ViolationCode.COMPILED_ARTIFACT,
            path=path,
            detail="tracked compiled file could run instead of the reviewed source",
        )
        for path in sorted({path for _, path in _index_entries(data) if _is_compiled(path)})
    )


def _unsafe(path: str, detail: str) -> Violation:
    return Violation(code=ViolationCode.UNSAFE_SYMLINK, path=path, detail=detail)


def _check_link(root_real: str, link: str, rel: str) -> Violation | None:
    if not os.path.islink(link):
        return _unsafe(rel, "tracked as a symlink but not a symlink in the working tree")
    try:
        target = os.readlink(link)
        os.stat(link)
    except (OSError, ValueError) as exc:
        return _unsafe(rel, f"unresolvable symlink: {type(exc).__name__}")
    resolved = canonical_name(os.path.realpath(link))
    folded_root = canonical_name(root_real)
    if resolved == folded_root:
        return _unsafe(rel, f"points at the repository root ({target!r})")
    if not resolved.startswith(folded_root + "/"):
        return _unsafe(rel, f"points outside the repository ({target!r})")
    inside = canonical_path(resolved[len(folded_root) + 1 :])
    if _guards(inside, SYMLINK_SENSITIVE_FILES, SYMLINK_SENSITIVE_DIRS):
        return _unsafe(rel, f"points at a protected path ({target!r})")
    return None


def find_unsafe_symlinks(root: Path, tracked_symlinks: Iterable[str]) -> tuple[Violation, ...]:
    """Return every symlink in the working tree or the index that is unsafe.

    A symlink is unsafe when it cannot be resolved, resolves outside ``root`` or to ``root``
    itself, or resolves to, into or above a protected or sensitive path. Comparisons use the
    canonical (NFC, casefolded) form, so case and normalization variants cannot evade them.
    """
    root_real = os.path.realpath(root)
    links: dict[str, str] = {}
    for dirpath, dirnames, filenames in _walk(root):
        for name in (*dirnames, *filenames):
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                links[_relative(root, dirpath, name)] = full
    violations: list[Violation] = []
    for rel in tracked_symlinks:
        try:
            canonical_path(rel)
        except GuardInputError as exc:
            violations.append(_unsafe(rel, exc.detail))
            continue
        links.setdefault(rel, os.path.join(os.fspath(root), rel))
    for rel in sorted(links):
        found = _check_link(root_real, links[rel], rel)
        if found is not None:
            violations.append(found)
    return tuple(violations)


# --- file-wide suppressions --------------------------------------------------------------------


@dataclass(frozen=True, slots=True, order=True, kw_only=True)
class Suppression:
    """One file-wide suppression: its position and its normalized directive text."""

    cell: int
    line: int
    directive: str

    @property
    def location(self) -> str:
        """``line N``, or ``cell C, line N`` inside a notebook (``cell`` is 0 elsewhere)."""
        prefix = f"cell {self.cell}, " if self.cell else ""
        return f"{prefix}line {self.line}"


def _skip_space(text: str, index: int) -> int:
    while index < len(text) and text[index].isspace():
        index += 1
    return index


def _word(text: str, index: int) -> tuple[str, int]:
    end = index
    while end < len(text) and (text[end].isalnum() or text[end] == "_"):
        end += 1
    return text[index:end].casefold(), end


def _directive_tool(text: str, hash_index: int) -> tuple[str, str] | None:
    """Return ``(tool, rest)`` when ``text`` reads ``# <tool> : <rest>`` from ``hash_index``.

    Whitespace is optional around the tool name and the tool name is casefolded, a superset
    of the spellings ruff, flake8 and mypy accept.
    """
    tool, end = _word(text, _skip_space(text, hash_index + 1))
    colon = _skip_space(text, end)
    if not tool or colon >= len(text) or text[colon] != ":":
        return None
    return tool, text[colon + 1 :]


def _normalized(text: str) -> str:
    return " ".join(text.casefold().split())


def _is_ignore_comment(rest: str) -> bool:
    return _word(rest, _skip_space(rest, 0))[0] == _IGNORE_WORD


def _comment_directive(comment: str, *, preamble: bool) -> str | None:
    """Return the file-wide directive in one comment, normalized, or ``None``.

    Every ``#`` in the comment is a candidate, so a directive after other comment text still
    counts. A PEP 484 ignore comment counts only in the preamble, before the first statement,
    where mypy applies it to the whole file.
    """
    index = comment.find("#")
    while index != -1:
        found = _directive_tool(comment, index)
        if found is not None:
            tool, rest = found
            if tool in LINT_DIRECTIVE_TOOLS or (
                preamble and tool == _TYPE_WORD and _is_ignore_comment(rest)
            ):
                return _normalized(comment[index:])
        index = comment.find("#", index + 1)
    return None


def _tokenized_directives(text: str) -> list[tuple[int, str]] | None:
    """Return the directives in real comments, or ``None`` when ``text`` does not tokenize."""
    found: list[tuple[int, str]] = []
    preamble = True
    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type == tokenize.COMMENT:
                directive = _comment_directive(token.string, preamble=preamble)
                if directive is not None:
                    found.append((token.start[0], directive))
            elif token.type not in _PREAMBLE_TOKENS:
                preamble = False
    except (tokenize.TokenError, SyntaxError, ValueError):
        return None
    return found


def _raw_directives(text: str) -> list[tuple[int, str]]:
    """Read every line as a comment; the fallback for text that does not tokenize."""
    found: list[tuple[int, str]] = []
    preamble = True
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        directive = _comment_directive(line, preamble=preamble and stripped.startswith("#"))
        if directive is not None:
            found.append((number, directive))
        if stripped and not stripped.startswith("#"):
            preamble = False
    return found


def _mypy_directives(text: str) -> list[tuple[int, str]]:
    """Return ``# mypy:`` lines; mypy reads them from raw lines, even inside a string."""
    found: list[tuple[int, str]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        if stripped.startswith("#"):
            tool = _directive_tool(stripped, 0)
            if tool is not None and tool[0] == MYPY_DIRECTIVE_TOOL:
                found.append((number, _normalized(stripped)))
    return found


def _scan_text(text: str, cell: int, *, tokens: bool) -> set[Suppression]:
    lint = _tokenized_directives(text) if tokens else None
    if lint is None:
        lint = _raw_directives(text)
    return {
        Suppression(cell=cell, line=line, directive=directive)
        for line, directive in (*lint, *_mypy_directives(text))
    }


def _source_texts(data: bytes) -> set[str]:
    """Return the text ruff reads (UTF-8) and the text mypy reads (the coding cookie)."""
    texts = {data.decode("utf-8", errors="replace").removeprefix("﻿")}
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
        texts.add(data.decode(encoding).removeprefix("﻿"))
    except (SyntaxError, LookupError, UnicodeDecodeError):
        texts.add(data.decode("latin-1"))
    return texts


def _notebook_cells(data: bytes) -> list[str] | None:
    """Return the source of every code cell, or ``None`` when ``data`` is no notebook."""
    try:
        document: object = json.loads(data)
    except (ValueError, RecursionError):
        return None
    cells = document.get("cells") if isinstance(document, dict) else None
    if not isinstance(cells, list):
        return None
    sources: list[str] = []
    for cell in cells:
        if not isinstance(cell, dict):
            return None
        if cell.get("cell_type", "code") != "code":
            continue
        source = cell.get("source", "")
        if isinstance(source, list) and all(type(part) is str for part in source):
            sources.append("".join(source))
        elif type(source) is str:
            sources.append(source)
        else:
            return None
    return sources


def scan_file_suppressions(data: bytes, *, notebook: bool = False) -> tuple[Suppression, ...]:
    """Return every file-wide suppression in one source file, sorted.

    Found are ``# ruff:`` and ``# flake8:`` directives in a comment (file exemptions and
    range directives, whatever follows the colon), ``# mypy:`` inline configuration on any
    raw line (mypy reads those even inside a string), and a PEP 484 ignore comment before
    the first statement. Matching is case-insensitive and whitespace-tolerant, a superset of
    what the tools accept. Source that does not tokenize is scanned line by line. A notebook
    is scanned cell by cell; one that is not valid JSON is scanned as raw text.
    """
    if type(data) is not bytes:
        raise GuardInputError("invalid_input", "source must be bytes")
    found: set[Suppression] = set()
    cells = _notebook_cells(data) if notebook else None
    if cells is not None:
        for number, cell in enumerate(cells, start=1):
            found |= _scan_text(cell, number, tokens=True)
    else:
        for text in _source_texts(data):
            found |= _scan_text(text, 0, tokens=not notebook)
    return tuple(sorted(found))


def _source_suffix(name: str) -> str | None:
    folded = canonical_name(name)
    return next((suffix for suffix in SOURCE_SUFFIXES if folded.endswith(suffix)), None)


def _read_source(path: Path, rel: str) -> bytes | None:
    """Read one source file; ``None`` for a dangling symlink, which ``unsafe_symlink`` reports."""
    try:
        info = os.stat(path)
    except OSError as exc:
        if os.path.islink(path):
            return None
        raise GuardInputError("unreadable_tree", f"cannot stat {rel}: {exc}") from exc
    if not stat.S_ISREG(info.st_mode):
        raise GuardInputError("unreadable_tree", f"{rel} is not a regular file")
    if info.st_size > MAX_SOURCE_BYTES:
        raise GuardInputError("unreadable_tree", f"{rel} is {info.st_size} bytes")
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_SOURCE_BYTES + 1)
    except OSError as exc:
        raise GuardInputError("unreadable_tree", f"cannot read {rel}: {exc}") from exc
    if len(data) > MAX_SOURCE_BYTES:
        raise GuardInputError("unreadable_tree", f"{rel} grew past {MAX_SOURCE_BYTES} bytes")
    return data


def _baseline(base_tree: Path, rel: str, *, notebook: bool) -> Counter[str]:
    base_path = base_tree / rel
    if os.path.islink(base_path) or not os.path.lexists(base_path):
        return Counter()
    data = _read_source(base_path, f"BASE {rel}")
    if data is None:
        return Counter()
    return Counter(found.directive for found in scan_file_suppressions(data, notebook=notebook))


def find_file_suppressions(root: Path, base_tree: Path) -> tuple[Violation, ...]:
    """Return every file-wide suppression a source file has beyond its ``BASE`` version.

    Every ``.py``, ``.pyi`` and ``.ipynb`` file below ``root`` (tracked or not, suffix in any
    case) is scanned with ``scan_file_suppressions`` and compared with ``base_tree/<path>``,
    the ``BASE`` copy. A directive may appear as often as at ``BASE``, anywhere in the file;
    each extra occurrence, including a widened directive, is ``file_suppression``. A new or
    renamed file has an empty baseline. ``base_tree`` must be a directory.
    """
    if os.path.islink(base_tree) or not os.path.isdir(base_tree):
        raise GuardInputError("unreadable_input", f"BASE source tree {base_tree} is missing")
    violations: list[Violation] = []
    for dirpath, _dirnames, filenames in _walk(root):
        for name in filenames:
            suffix = _source_suffix(name)
            if suffix is None:
                continue
            rel = _relative(root, dirpath, name)
            data = _read_source(Path(dirpath, name), rel)
            if data is None:
                continue
            notebook = suffix == ".ipynb"
            allowed = _baseline(base_tree, rel, notebook=notebook)
            for found in scan_file_suppressions(data, notebook=notebook):
                if allowed[found.directive] > 0:
                    allowed[found.directive] -= 1
                    continue
                violations.append(
                    Violation(
                        code=ViolationCode.FILE_SUPPRESSION,
                        path=rel,
                        detail=f"{found.location}: {found.directive!r} is not in BASE",
                    )
                )
    return tuple(violations)


# --- JUnit -------------------------------------------------------------------------------------


def _declared_encoding(text: str) -> str | None:
    """Return the ``encoding`` of the XML declaration, casefolded, or ``None`` without one."""
    if not text.startswith("<?xml"):
        return None
    end = text.find("?>")
    if end == -1:
        raise GuardInputError("invalid_junit", "unterminated XML declaration")
    declaration = text[:end]
    index = declaration.find("encoding")
    if index == -1:
        return None
    index = _skip_space(declaration, index + len("encoding"))
    if index >= len(declaration) or declaration[index] != "=":
        raise GuardInputError("invalid_junit", "malformed encoding declaration")
    index = _skip_space(declaration, index + 1)
    quote = declaration[index] if index < len(declaration) else ""
    close = declaration.find(quote, index + 1) if quote in {'"', "'"} else -1
    if close == -1:
        raise GuardInputError("invalid_junit", "malformed encoding declaration")
    return declaration[index + 1 : close].casefold()


def _report_text(data: bytes) -> str:
    """Decode a report as strict UTF-8, the only encoding the DTD check below can read.

    expat detects UTF-16 and UTF-32 from the byte pattern even in text fed as ``str``, so a
    NUL (every ASCII character in those encodings carries one) or a declaration naming
    another encoding is rejected before parsing.
    """
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise GuardInputError("invalid_junit", "report is not valid UTF-8") from exc
    if "\x00" in text:
        raise GuardInputError("invalid_junit", "report contains a NUL character")
    encoding = _declared_encoding(text.removeprefix("\ufeff"))
    if encoding is not None and encoding not in _UTF8_ENCODINGS:
        raise GuardInputError("invalid_junit", f"report declares encoding {encoding!r}")
    return text


def _parse_xml(data: bytes) -> ET.Element:
    # The report is written by our own pytest run into a fresh mktemp directory. Documents
    # with a DOCTYPE are rejected outright, so no entity can expand (no XXE, no billion laughs).
    # The check reads the decoded text, the same characters the parser sees.
    text = _report_text(data)
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise GuardInputError("invalid_junit", "DOCTYPE or ENTITY declarations are not allowed")
    parser: ET.XMLPullParser[ET.Element] = ET.XMLPullParser(events=("start",))
    root: ET.Element | None = None
    try:
        parser.feed(text)
        parser.close()
        for event in parser.read_events():
            element: object = event[-1]
            if root is None and isinstance(element, ET.Element):
                root = element
    except ET.ParseError as exc:
        raise GuardInputError("invalid_junit", str(exc)) from exc
    if root is None:
        raise GuardInputError("invalid_junit", "empty document")
    return root


def _count_cases(cases: Sequence[ET.Element], tag: str) -> int:
    return sum(1 for case in cases if case.find(tag) is not None)


def parse_junit(path: Path) -> JUnitTotals:
    """Read a pytest JUnit report and return its cross-checked totals.

    The root must be ``<testsuites>`` with exactly one ``<testsuite>``. Each attribute must
    be plain ASCII digits and must equal the number of ``<testcase>`` elements (for
    ``tests``) or of test cases carrying that child (``failure``, ``error``, ``skipped``).
    """
    try:
        size = path.stat().st_size
        if size > MAX_JUNIT_BYTES:
            raise GuardInputError("invalid_junit", f"report is {size} bytes")
        data = path.read_bytes()
    except OSError as exc:
        raise GuardInputError("invalid_junit", f"cannot read report: {exc}") from exc
    root = _parse_xml(data)
    suites = list(root)
    if root.tag != "testsuites" or len(suites) != 1 or suites[0].tag != "testsuite":
        raise GuardInputError("invalid_junit", "expected <testsuites> with one <testsuite>")
    suite = suites[0]
    cases = suite.findall("testcase")
    counted = {
        "tests": len(cases),
        "failures": _count_cases(cases, "failure"),
        "errors": _count_cases(cases, "error"),
        "skipped": _count_cases(cases, "skipped"),
    }
    declared = {field: _strict_uint(suite.get(field), field) for field in counted}
    if declared != counted:
        raise GuardInputError("invalid_junit", f"declared {declared} but counted {counted}")
    try:
        return JUnitTotals(**declared)
    except (TypeError, ValueError) as exc:
        raise GuardInputError("invalid_junit", str(exc)) from exc


def check_test_results(
    totals: JUnitTotals, *, pytest_exit: int, floor: int
) -> tuple[Violation, ...]:
    """Require exit 0, no failures, errors or skips, and at least ``floor`` passed tests."""
    if type(totals) is not JUnitTotals:
        raise GuardInputError("invalid_input", "totals must be JUnitTotals")
    if type(pytest_exit) is not int or type(floor) is not int:
        raise GuardInputError("invalid_input", "pytest_exit and floor must be int, not bool")
    checks: tuple[tuple[bool, ViolationCode, str], ...] = (
        (pytest_exit != 0, ViolationCode.TESTS_EXIT_CODE, f"pytest exited {pytest_exit}"),
        (totals.failures > 0, ViolationCode.TESTS_FAILED, f"{totals.failures} failed"),
        (totals.errors > 0, ViolationCode.TESTS_ERRORED, f"{totals.errors} errored"),
        (totals.skipped > 0, ViolationCode.TESTS_SKIPPED, f"{totals.skipped} skipped or xfailed"),
        (
            totals.passed < floor,
            ViolationCode.TESTS_BELOW_FLOOR,
            f"{totals.passed} passed, floor is {floor}",
        ),
    )
    return tuple(
        Violation(code=code, path="tests", detail=detail)
        for failed, code, detail in checks
        if failed
    )


# --- entry points ------------------------------------------------------------------------------


def _read_floor(path: Path) -> int | Violation:
    try:
        return parse_floor(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        detail = f"cannot read floor: {type(exc).__name__}"
    except GuardInputError as exc:
        detail = exc.detail
    return Violation(code=ViolationCode.FLOOR_INVALID, path=FLOOR_PATH, detail=detail)


def _read_bytes(path: Path, what: str) -> bytes:
    try:
        return path.read_bytes()
    except OSError as exc:
        raise GuardInputError("unreadable_input", f"cannot read {what}: {exc}") from exc


def run_static(
    *, repo: Path, base_dir: Path, index: Path, changed: Path, now: datetime | None = None
) -> tuple[Violation, ...]:
    """Run every check that needs no test run.

    ``base_dir`` holds ``pyproject.toml`` and ``uv.lock`` from ``BASE`` (both required),
    ``TEST_FLOOR`` when ``BASE`` has one, and ``tree/`` (required) with the ``BASE`` copy of
    every ``.py``, ``.pyi`` and ``.ipynb`` file. ``index`` is ``git ls-files -s -z`` output.
    ``changed`` is ``git diff --name-only -z BASE HEAD`` output, used only for the reviewer
    notice. ``now`` (default: the current UTC time) dates the ``exclude-newer`` cooldown.
    """
    del changed  # read by main() for the non-blocking notice
    base = load_pyproject(_read_bytes(base_dir / ROOT_PYPROJECT, "BASE pyproject.toml"))
    head = load_pyproject(_read_bytes(repo / ROOT_PYPROJECT, "pyproject.toml"))
    base_lock = load_lockfile(_read_bytes(base_dir / LOCK_PATH, "BASE uv.lock"))
    head_lock = load_lockfile(_read_bytes(repo / LOCK_PATH, "uv.lock"))
    index_data = _read_bytes(index, "git index listing")
    tracked = parse_index_symlinks(index_data)
    violations = [
        *find_shadow_configs(repo),
        *find_startup_hooks(repo),
        *find_unsafe_symlinks(repo, tracked),
        *find_compiled_artifacts(index_data),
        *find_file_suppressions(repo, base_dir / BASE_TREE_DIR),
        *diff_tool_config(base, head),
        *diff_pinned_config(base, head, now=datetime.now(UTC) if now is None else now),
        *diff_lockfile(base_lock, head_lock),
    ]
    head_floor = _read_floor(repo / FLOOR_PATH)
    base_floor_file = base_dir / "TEST_FLOOR"
    base_floor = _read_floor(base_floor_file) if base_floor_file.exists() else None
    if isinstance(base_floor, Violation):
        raise GuardInputError("invalid_base_floor", base_floor.detail)
    if isinstance(head_floor, Violation):
        violations.append(head_floor)
    else:
        violations.extend(check_floor_monotonic(base_floor, head_floor))
    return tuple(violations)


def run_tests(
    *, repo: Path, junit: Path, pytest_exit: int, floor_file: Path | None = None
) -> tuple[Violation, ...]:
    """Check the JUnit report and pytest's exit status against the committed floor.

    ``floor_file`` is the copy of ``tests/TEST_FLOOR`` that ``verify.sh`` took before pytest,
    so code under test cannot lower the floor it is judged by. Without it the floor is read
    from ``repo``, which CI's trusted job checked out clean.
    """
    floor = _read_floor(repo / FLOOR_PATH if floor_file is None else floor_file)
    if isinstance(floor, Violation):
        return (floor,)
    return check_test_results(parse_junit(junit), pytest_exit=pytest_exit, floor=floor)


def _uint_argument(text: str) -> int:
    try:
        return _strict_uint(text, "--pytest-exit")
    except GuardInputError as exc:
        raise argparse.ArgumentTypeError(exc.detail) from exc


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="verifier_guard", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    static = commands.add_parser("static", help="config, shadow config, symlink and floor checks")
    static.add_argument("--repo", type=Path, required=True)
    static.add_argument("--base-dir", type=Path, required=True)
    static.add_argument("--index", type=Path, required=True)
    static.add_argument("--changed", type=Path, required=True)
    tests = commands.add_parser("tests", help="JUnit and floor checks")
    tests.add_argument("--repo", type=Path, required=True)
    tests.add_argument("--junit", type=Path, required=True)
    tests.add_argument("--pytest-exit", type=_uint_argument, required=True)
    tests.add_argument(
        "--floor", type=Path, help="snapshot of tests/TEST_FLOOR taken before pytest ran"
    )
    return parser


def _is_dependency_file(path: str) -> bool:
    try:
        return canonical_path(path) in DEPENDENCY_FILES
    except GuardInputError:
        return False


def _notice_protected_changes(changed: Path, base_dir: Path) -> None:
    names = [os.fsdecode(raw) for raw in _read_bytes(changed, "changed paths").split(b"\x00")]
    for path in protected_changes(name for name in names if name):
        print(f"verifier-guard: NOTICE protected path changed vs BASE: {path}", file=sys.stderr)
    for path in sorted({name for name in names if _is_dependency_file(name)}):
        print(f"verifier-guard: NOTICE dependency file changed vs BASE: {path}", file=sys.stderr)
    if not (base_dir / "TEST_FLOOR").exists():
        print(
            f"verifier-guard: NOTICE BASE has no {FLOOR_PATH}; bootstrap floor 0",
            file=sys.stderr,
        )


def _dispatch(args: argparse.Namespace) -> tuple[Violation, ...]:
    if args.command == "static":
        _notice_protected_changes(args.changed, args.base_dir)
        return run_static(
            repo=args.repo, base_dir=args.base_dir, index=args.index, changed=args.changed
        )
    return run_tests(
        repo=args.repo, junit=args.junit, pytest_exit=args.pytest_exit, floor_file=args.floor
    )


def _report(line: str) -> None:
    print(line, file=sys.stderr)


def main(argv: Sequence[str] | None = None) -> int:
    """Run one guard stage; return 0 when clean, 1 on violations, 2 on unusable input."""
    args = _parser().parse_args(argv)
    report = _report
    try:
        violations = _dispatch(args)
    except GuardError as exc:
        report(f"verifier-guard: FAIL [{exc.code}] {exc.detail}")
        return EXIT_INPUT_ERROR
    except Exception as exc:
        report(f"verifier-guard: FAIL [internal_error] {type(exc).__name__}: {exc}")
        return EXIT_INPUT_ERROR
    for violation in violations:
        report(violation.render())
    if violations:
        return EXIT_VIOLATION
    report(f"verifier-guard: OK {args.command} (guard v{GUARD_VERSION})")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
