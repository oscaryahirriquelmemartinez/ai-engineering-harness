"""Deterministic redaction of secrets, PII, internal paths and raw tracebacks (P3-04).

Every string that enters an evidence package passes through ``Redactor.redact_text`` before
the package is validated, digested or written. Rules run in a fixed order:

1. ``traceback``: each Python ``Traceback (most recent call last):`` block keeps only a
   frame count and its final exception line (which the later rules still redact).
2. ``path``: caller-supplied absolute paths (the repository root) become fixed placeholders.
3. ``secret``: private-key blocks, well-known token formats, JWTs, ``Bearer``/``Basic``
   credentials, URL userinfo and ``key=value`` assignments to secret-looking names.
4. ``email``: e-mail addresses (PII).
5. ``path``: temporary directories and per-user home directories.

Placeholders (``[REDACTED:<kind>]``, ``<repo>``, ``<tmp>``, ``<user>``) never match a rule,
so redaction is idempotent: ``redact_text(redact_text(s)) == redact_text(s)``. Nothing is
random and nothing depends on the clock or the environment, so equal inputs give equal
output. ``find_unredacted`` lets a reader reject a package that still holds a match.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Final

__all__ = [
    "REDACTION_KINDS",
    "RedactionCounts",
    "RedactionResult",
    "Redactor",
    "find_unredacted",
]

REDACTION_KINDS: Final[tuple[str, ...]] = ("secret", "email", "path", "traceback")
"""Every redaction category, in the order reported by ``RedactionCounts.to_dict``."""

SECRET_PLACEHOLDER: Final[str] = "[REDACTED:secret]"  # noqa: S105
EMAIL_PLACEHOLDER: Final[str] = "[REDACTED:email]"
TMP_PLACEHOLDER: Final[str] = "<tmp>"
USER_PLACEHOLDER: Final[str] = "<user>"
REPO_PLACEHOLDER: Final[str] = "<repo>"

_MIN_KNOWN_PATH_PARTS: Final[int] = 2

_PRIVATE_KEY: Final[re.Pattern[str]] = re.compile(
    r"-----BEGIN[ A-Z0-9]*PRIVATE KEY-----.*?(?:-----END[ A-Z0-9]*PRIVATE KEY-----|\Z)",
    re.DOTALL,
)
_TOKEN_FORMATS: Final[tuple[re.Pattern[str], ...]] = tuple(
    re.compile(pattern)
    for pattern in (
        r"\bgh[pousr]_[A-Za-z0-9]{30,}",
        r"\bgithub_pat_[A-Za-z0-9_]{30,}",
        r"\bglpat-[A-Za-z0-9_-]{20,}",
        r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}",
        r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}",
        r"\bhf_[A-Za-z0-9]{20,}",
        r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        r"\bxox[abprs]-[A-Za-z0-9-]{10,}",
        r"\bAIza[0-9A-Za-z_-]{35}",
        r"\bnpm_[A-Za-z0-9]{36}",
        r"\bpypi-[A-Za-z0-9_-]{50,}",
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    )
)
_AUTH_HEADER: Final[re.Pattern[str]] = re.compile(
    r"(?i)(?:"
    r"\b(?P<scheme1>bearer|basic)(?P<ws1>\s+)(?!\[REDACTED)[A-Za-z0-9._~+/=-]{12,}"
    r"|\b(?P<scheme2>authorization\s*:\s*(?:token|apikey))(?P<ws2>\s+)(?!\[REDACTED)[A-Za-z0-9._~+/=-]{12,}"
    r"|\b(?P<scheme3>token|apikey)(?P<ws3>\s+)(?!\[REDACTED)(?=[A-Za-z0-9._~+/=-]*[0-9._~+/=-])[A-Za-z0-9._~+/=-]{12,}"
    r")"
)
_URL_USERINFO: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b([a-z][a-z0-9+.-]*://)(?!\[REDACTED)[^/\s:@]+:[^/\s@]+@"
)
_ASSIGNMENT_FIELD_PATTERN: Final[str] = (
    r"[A-Za-z0-9_.-]*(?:api[_-]?key|secret|token|passw(?:or)?d|pwd|credential|"
    r"private[_-]?key|access[_-]?key)[A-Za-z0-9_.-]*"
)
_SECRET_ASSIGNMENT_QUOTED: Final[re.Pattern[str]] = re.compile(
    rf"(?i)(?<![A-Za-z0-9])"
    rf"(?P<key>(?:\"{_ASSIGNMENT_FIELD_PATTERN}\"|'{_ASSIGNMENT_FIELD_PATTERN}'|{_ASSIGNMENT_FIELD_PATTERN}))"
    rf"(?P<sep>\s*[:=]\s*)"
    rf"(?:"
    rf"\"(?!\[REDACTED)(?!<(?:repo|tmp|user)>)(?!\d+\")(?P<dval>(?:\\.|[^\"\\\r\n]){{8,}})\""
    rf"|'(?!\[REDACTED)(?!<(?:repo|tmp|user)>)(?!\d+')(?P<sval>(?:\\.|[^'\\\r\n]){{8,}})'"
    rf")"
)
_SECRET_ASSIGNMENT_UNQUOTED: Final[re.Pattern[str]] = re.compile(
    rf"(?i)(?<![A-Za-z0-9])"
    rf"(?P<key>{_ASSIGNMENT_FIELD_PATTERN})"
    rf"(?P<sep>\s*[:=]\s*)(?P<quote>[\"']?)"
    rf"(?!\[REDACTED)(?!\d+(?:[\s\"',;)]|$))"
    rf"(?P<val>[^\s\"'\[<,;)]{{8,}})"
)
_EMAIL: Final[re.Pattern[str]] = re.compile(
    r"(?<![\w.+%-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b"
)
_TMP_PATH: Final[re.Pattern[str]] = re.compile(
    r"(?<![\w./~-])(?:/private)?/(?:var/folders|tmp)(?:/[^\s'\"`<>|:;,()\[\]{}]*)?"
)
_HOME_PATH: Final[re.Pattern[str]] = re.compile(
    r"(?<![\w./~-])(/(?:Users|home)/)[A-Za-z0-9._-]+"
    r"|(?i:\b([A-Z]:\\Users\\))(?:[A-Za-z0-9._-]+(?:\s+[A-Za-z0-9._-]+){1,2}(?=\\)|[A-Za-z0-9._-]+)"
)
_TRACEBACK_HEADER: Final[re.Pattern[str]] = re.compile(
    r"^(?P<prefix>.*?)Traceback \(most recent call last\):\s*$"
)
_FRAME: Final[re.Pattern[str]] = re.compile(r'^\s*File "')


@dataclass(frozen=True, slots=True)
class RedactionCounts:
    """How many matches each rule replaced; never the replaced values themselves."""

    secret: int = 0
    email: int = 0
    path: int = 0
    traceback: int = 0

    def __add__(self, other: RedactionCounts) -> RedactionCounts:
        return RedactionCounts(
            secret=self.secret + other.secret,
            email=self.email + other.email,
            path=self.path + other.path,
            traceback=self.traceback + other.traceback,
        )

    @property
    def total(self) -> int:
        """Total number of replacements across every kind."""
        return self.secret + self.email + self.path + self.traceback

    def to_dict(self) -> dict[str, int]:
        """JSON-safe counts keyed by ``REDACTION_KINDS``."""
        return {
            "secret": self.secret,
            "email": self.email,
            "path": self.path,
            "traceback": self.traceback,
        }


@dataclass(frozen=True, slots=True)
class RedactionResult:
    """Redacted text together with the counts of what was replaced."""

    text: str
    counts: RedactionCounts


def _redact_tracebacks(text: str) -> tuple[str, int]:
    lines = text.split("\n")
    out: list[str] = []
    blocks = 0
    index = 0
    while index < len(lines):
        header = _TRACEBACK_HEADER.match(lines[index])
        if header is None:
            out.append(lines[index])
            index += 1
            continue
        prefix = header.group("prefix")
        body_start = prefix + " "
        index += 1
        frames = 0
        while index < len(lines) and lines[index].startswith(body_start):
            if _FRAME.match(lines[index][len(prefix) :]):
                frames += 1
            index += 1
        out.append(f"{prefix}[traceback redacted: {frames} frame(s)]")
        blocks += 1
    return "\n".join(out), blocks


def _sub_count(
    pattern: re.Pattern[str], replacement: str | Callable[[re.Match[str]], str], text: str
) -> tuple[str, int]:
    return pattern.subn(replacement, text)


def _auth_header_replacement(match: re.Match[str]) -> str:
    scheme = match.group("scheme1") or match.group("scheme2") or match.group("scheme3") or ""
    ws = match.group("ws1") or match.group("ws2") or match.group("ws3") or ""
    return f"{scheme}{ws}{SECRET_PLACEHOLDER}"


def _replace_quoted_secret(match: re.Match[str]) -> str:
    quote = '"' if match.group("dval") is not None else "'"
    return f"{match.group('key')}{match.group('sep')}{quote}{SECRET_PLACEHOLDER}{quote}"


def _replace_unquoted_secret(match: re.Match[str]) -> str:
    return f"{match.group('key')}{match.group('sep')}{match.group('quote')}{SECRET_PLACEHOLDER}"


def _home_replacement(match: re.Match[str]) -> str:
    root = match.group(1) or match.group(2)
    return f"{root}{USER_PLACEHOLDER}"


def _normalize_known_paths(known_paths: Mapping[str, str]) -> tuple[tuple[str, str], ...]:
    pairs: dict[str, str] = {}
    for path, placeholder in known_paths.items():
        if type(path) is not str or type(placeholder) is not str or not placeholder:
            raise TypeError("known_paths must map absolute path strings to placeholders")
        if not os.path.isabs(path):
            raise ValueError(f"known path must be absolute: {path!r}")
        normalized = os.path.normpath(path)
        parts = [part for part in normalized.replace("\\", "/").split("/") if part]
        if len(parts) < _MIN_KNOWN_PATH_PARTS:
            raise ValueError("known path is too broad to redact safely")
        pairs[normalized] = placeholder
    # Longest first, so a nested known path wins over its parent.
    return tuple(sorted(pairs.items(), key=lambda item: (-len(item[0]), item[0])))


class Redactor:
    """Applies the fixed redaction rules, plus exact replacements for ``known_paths``.

    ``known_paths`` maps absolute directories (for example the repository root, and its
    resolved form) to placeholders such as ``<repo>``. Paths with fewer than two components
    are refused, because replacing ``/`` or ``/Users`` would erase every path.
    """

    def __init__(self, known_paths: Mapping[str, str] | None = None) -> None:
        self._known = _normalize_known_paths(known_paths or {})

    @classmethod
    def for_repository(cls, repo_root: str | os.PathLike[str]) -> Redactor:
        """Redactor that maps ``repo_root`` (as given and fully resolved) to ``<repo>``."""
        given = os.path.abspath(os.fspath(repo_root))
        return cls({given: REPO_PLACEHOLDER, os.path.realpath(given): REPO_PLACEHOLDER})

    def redact_text(self, text: str) -> RedactionResult:
        """Return ``text`` with every rule applied once, in the documented order."""
        if type(text) is not str:
            raise TypeError("redact_text expects a str")
        text, tracebacks = _redact_tracebacks(text)
        paths = 0
        for known, placeholder in self._known:
            paths += text.count(known)
            text = text.replace(known, placeholder)
        secrets = 0
        text, found = _sub_count(_PRIVATE_KEY, SECRET_PLACEHOLDER, text)
        secrets += found
        for pattern in _TOKEN_FORMATS:
            text, found = _sub_count(pattern, SECRET_PLACEHOLDER, text)
            secrets += found
        text, found = _sub_count(_AUTH_HEADER, _auth_header_replacement, text)
        secrets += found
        text, found = _sub_count(_URL_USERINFO, rf"\1{SECRET_PLACEHOLDER}@", text)
        secrets += found
        text, found = _sub_count(_SECRET_ASSIGNMENT_QUOTED, _replace_quoted_secret, text)
        secrets += found
        text, found = _sub_count(_SECRET_ASSIGNMENT_UNQUOTED, _replace_unquoted_secret, text)
        secrets += found
        text, emails = _sub_count(_EMAIL, EMAIL_PLACEHOLDER, text)
        text, found = _sub_count(_TMP_PATH, TMP_PLACEHOLDER, text)
        paths += found
        text, found = _sub_count(_HOME_PATH, _home_replacement, text)
        paths += found
        return RedactionResult(
            text=text,
            counts=RedactionCounts(secret=secrets, email=emails, path=paths, traceback=tracebacks),
        )

    def redact_tree(self, value: object) -> tuple[object, RedactionCounts]:
        """Redact every string (values only, never keys) in decoded JSON ``value``."""
        if type(value) is str:
            result = self.redact_text(value)
            return result.text, result.counts
        if type(value) is list:
            items: list[object] = []
            total = RedactionCounts()
            for item in value:
                redacted, counts = self.redact_tree(item)
                items.append(redacted)
                total += counts
            return items, total
        if type(value) is dict:
            mapping: dict[str, object] = {}
            total = RedactionCounts()
            for key, item in value.items():
                if type(key) is not str:
                    raise TypeError("JSON object keys must be strings")
                redacted, counts = self.redact_tree(item)
                mapping[key] = redacted
                total += counts
            return mapping, total
        if value is None or type(value) in (bool, int, float):
            return value, RedactionCounts()
        raise TypeError(f"cannot redact non-JSON value of type {type(value).__name__}")


def _strings(value: object, path: str) -> Iterable[tuple[str, str]]:
    if type(value) is str:
        yield path, value
    elif type(value) is list:
        for index, item in enumerate(value):
            yield from _strings(item, f"{path}/{index}")
    elif type(value) is dict:
        for key in sorted(value):
            yield from _strings(value[key], f"{path}/{key}")


def find_unredacted(value: object) -> tuple[str, ...]:
    """Return the JSON Pointers of strings that the default ``Redactor`` would still change."""
    redactor = Redactor()
    return tuple(
        path or "/" for path, text in _strings(value, "") if redactor.redact_text(text).counts.total
    )
