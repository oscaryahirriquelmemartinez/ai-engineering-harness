"""SKILL.md frontmatter parser, schema, reference and layout checks (P3-07, ADR 0008).

The parser is a strict stdlib reader for a small YAML subset. Its principle: accept only
input whose meaning under YAML 1.2 (and 1.1) is exactly what this parser produces, and
reject everything else, fail closed. Parse errors stop parsing and raise
``FrontmatterError``; ``check_skill_md`` turns them into one critical finding. Schema
problems are collected, all of them. This module performs no I/O.
"""

import posixpath
import re
import unicodedata
from collections.abc import Mapping, Sequence, Set
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final
from urllib.parse import unquote

from harness.skills.model import MANIFEST_FILE, Code, EntryKind, Finding, TreeEntry

SKILL_FILE: Final = "SKILL.md"
ALLOWED_KEYS: Final = frozenset(
    {"name", "description", "license", "compatibility", "metadata", "allowed-tools"}
)
REQUIRED_KEYS: Final = ("name", "description")
NAME_MAX_CHARS: Final = 64
DESCRIPTION_MAX_CHARS: Final = 1024
COMPATIBILITY_MAX_CHARS: Final = 500
FIELD_MAX_CHARS: Final = 1024
METADATA_MAX_ENTRIES: Final = 32
METADATA_KEY_MAX_CHARS: Final = 64
FRONTMATTER_MAX_BYTES: Final = 8192
SKILL_MD_MAX_BYTES: Final = 65_536
MAX_FILE_BYTES: Final = 1_048_576
CHARS_PER_TOKEN: Final = 4
METADATA_TOKEN_BUDGET: Final = 100
BODY_TOKEN_BUDGET: Final = 5000
SKILL_MD_LINE_BUDGET: Final = 500
ALLOWED_SKILL_DIRS: Final = frozenset({"scripts", "references", "assets"})
ALLOWED_SKILL_FILES: Final = frozenset({SKILL_FILE, "LICENSE", "LICENSE.md", "LICENSE.txt"})
MAX_SKILL_DEPTH: Final = 3
MAX_FILES_PER_SKILL: Final = 128

FrontmatterValue = str | None | Mapping[str, str | None]

_DELIMITER: Final = "---"
_HIDDEN_MESSAGE: Final = "hidden entries are not allowed"
_NESTED_INDENT: Final = 2
_NAME_RE: Final = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_KEY_RE: Final = re.compile(r"([A-Za-z0-9_][A-Za-z0-9_.-]{0,63}):(?: (.*))?")
_ENTRY_NAME_RE: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,254}")
_ESCAPES: Final = MappingProxyType({"\\": "\\", '"': '"', "/": "/", "n": "\n", "t": "\t"})
_UNSUPPORTED_KEY_STARTS: Final = "[{&*!\"'%"
_UNSUPPORTED_VALUE_STARTS: Final = "&*![{|>%#"
_SYNTAX_VALUE_STARTS: Final = "@`"
_PLAIN_BAD_STARTS: Final = "-?:,]}"
_RESERVED_SCALARS: Final = frozenset(
    {"true", "false", "yes", "no", "on", "off", "y", "n", "null", "~", "=", "<<"}
)
_NON_PRINTABLE: Final = frozenset({"\ufffe", "\uffff"})
_BREAK_CATEGORIES: Final = frozenset({"Cc", "Zl", "Zp"})
_NON_STRING_PATTERNS: Final = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"[-+]?(?:0x[0-9a-f_]+|0o[0-7_]+|0b[01_]+|[0-9][0-9_]*)",
        r"[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+(?:\.[0-9_]*)?",
        r"[-+]?(?:[0-9][0-9_]*\.[0-9_]*|\.[0-9][0-9_]*)(?:e[-+]?[0-9]+)?",
        r"[-+]?[0-9][0-9_]*e[-+]?[0-9]+",
        r"[-+]?\.(?:inf|nan)",
        r"[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}(?:[t ].*)?",
    )
)
_LINK_RE: Final = re.compile(
    r"\]\(\s{0,8}(?:<(?P<angle>[^<>\n]{1,2048})>|(?P<bare>[^()\s<>]{1,2048}))"
    r"(?:\s{1,8}(?:\"[^\"\n]{0,512}\"|'[^'\n]{0,512}'))?\s{0,8}\)"
)
_SCHEME_RE: Final = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")
_LOCAL_SCHEME_RE: Final = re.compile(r"(?:file|[A-Za-z]):", re.IGNORECASE)
_OPTIONAL_LIMITS: Final = (
    ("license", FIELD_MAX_CHARS),
    ("compatibility", COMPATIBILITY_MAX_CHARS),
    ("allowed-tools", FIELD_MAX_CHARS),
)
_IGNORED_KINDS: Final = frozenset({EntryKind.SYMLINK, EntryKind.OTHER})


class FrontmatterError(ValueError):
    """A frontmatter problem that stops parsing, with its finding ``code`` and ``line``."""

    def __init__(self, code: Code, line: int | None, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.line = line


@dataclass(frozen=True, slots=True, kw_only=True)
class RawFrontmatter:
    """Parsed frontmatter before schema checks.

    ``lines`` maps each top-level key to its line; nested keys use ``parent/child``.
    """

    fields: Mapping[str, FrontmatterValue]
    lines: Mapping[str, int]
    body: str
    body_line: int


@dataclass(frozen=True, slots=True, kw_only=True)
class SkillFrontmatter:
    """Validated frontmatter of one skill."""

    name: str
    description: str
    license: str | None
    compatibility: str | None
    allowed_tools: str | None
    metadata: tuple[tuple[str, str], ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class SkillDocument:
    """Validated SKILL.md: frontmatter, body and the 1-based line the body starts on."""

    frontmatter: SkillFrontmatter
    body: str
    body_line: int


@dataclass(frozen=True, slots=True, kw_only=True)
class SkillCheck:
    """Result of ``check_skill_md``; ``document`` is ``None`` when any finding is critical."""

    document: SkillDocument | None
    findings: tuple[Finding, ...]


def estimate_tokens(text: str) -> int:
    """Return ``ceil(len(text) / CHARS_PER_TOKEN)``, a deterministic token heuristic."""
    return -(-len(text) // CHARS_PER_TOKEN)


def is_valid_skill_name(name: object) -> bool:
    """Return ``True`` for 1 to 64 ASCII lowercase words joined by single hyphens."""
    return (
        type(name) is str
        and 0 < len(name) <= NAME_MAX_CHARS
        and _NAME_RE.fullmatch(name) is not None
    )


def _error(code: Code, line: int | None, message: str) -> FrontmatterError:
    return FrontmatterError(code, line, message)


def _unsupported(line: int, what: str) -> FrontmatterError:
    return _error(Code.FRONTMATTER_UNSUPPORTED_CONSTRUCT, line, f"unsupported YAML: {what}")


def _syntax(line: int, what: str) -> FrontmatterError:
    return _error(Code.FRONTMATTER_SYNTAX, line, f"invalid frontmatter: {what}")


def _is_forbidden_char(char: str) -> bool:
    return char in _NON_PRINTABLE or unicodedata.category(char) in _BREAK_CATEGORIES


def _is_non_string(value: str) -> bool:
    if value.lower() in _RESERVED_SCALARS:
        return True
    return any(pattern.fullmatch(value) for pattern in _NON_STRING_PATTERNS)


def _parse_quoted(value: str, line: int) -> str:
    quote = value[0]
    out: list[str] = []
    index = 1
    while index < len(value):
        char = value[index]
        if char == quote:
            if quote == "'" and value[index + 1 : index + 2] == "'":
                out.append("'")
                index += 2
                continue
            if value[index + 1 :]:
                raise _unsupported(line, "text after a closing quote")
            return "".join(out)
        if char == "\\" and quote == '"':
            replacement = _ESCAPES.get(value[index + 1 : index + 2])
            if replacement is None:
                raise _unsupported(line, "escape other than backslash, quote, slash, n or t")
            out.append(replacement)
            index += 2
            continue
        out.append(char)
        index += 1
    raise _unsupported(line, "unterminated or multi-line quoted scalar")


def _parse_plain(value: str, line: int) -> str:
    if " #" in value:
        raise _unsupported(line, "trailing comment after a plain scalar")
    if value[0] in _PLAIN_BAD_STARTS or ": " in value or value.endswith(":"):
        raise _syntax(line, "plain scalar starts or ends with an indicator or contains ': '")
    if _is_non_string(value):
        raise _error(
            Code.FRONTMATTER_INVALID_TYPE,
            line,
            f"plain scalar {value!r} is not a string in YAML; quote it",
        )
    return value


def _parse_scalar(value: str, line: int) -> str:
    first = value[0]
    if first in "\"'":
        return _parse_quoted(value, line)
    if first in _UNSUPPORTED_VALUE_STARTS:
        raise _unsupported(line, f"value starting with {first!r}")
    if first in _SYNTAX_VALUE_STARTS:
        raise _syntax(line, f"value starting with {first!r}")
    return _parse_plain(value, line)


def _split_entry(content: str, line: int) -> tuple[str, str]:
    if content in {"-", "?"} or content.startswith(("- ", "? ")):
        raise _unsupported(line, "sequence or explicit key")
    if content[0] in _UNSUPPORTED_KEY_STARTS or content.startswith(("<<", "...")):
        raise _unsupported(line, "flow, anchor, alias, tag, quoted key, merge key or directive")
    match = _KEY_RE.fullmatch(content)
    if match is None:
        raise _syntax(line, "expected 'key: value'")
    key = match.group(1)
    if _is_non_string(key):
        raise _error(Code.FRONTMATTER_INVALID_TYPE, line, f"key {key!r} is not a string in YAML")
    return key, (match.group(2) or "").strip(" ")


class _Builder:
    """Accumulates top-level and nested entries line by line."""

    def __init__(self) -> None:
        self.fields: dict[str, FrontmatterValue] = {}
        self.lines: dict[str, int] = {}
        self._open_key: str | None = None
        self._nested: dict[str, str | None] | None = None

    def feed(self, raw: str, line: int) -> None:
        if any(_is_forbidden_char(char) for char in raw):
            raise _syntax(line, "control, line-separator and non-printable characters")
        content = raw.strip(" ")
        if not content or content.startswith("#"):
            return
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0:
            self._top(content, line)
        elif indent == _NESTED_INDENT:
            self._nest(content, line)
        else:
            raise _unsupported(line, "indentation other than 0 or 2 spaces")

    def _top(self, content: str, line: int) -> None:
        key, raw_value = _split_entry(content, line)
        if key in self.fields:
            raise _error(Code.FRONTMATTER_DUPLICATE_KEY, line, f"duplicate key {key!r}")
        self.lines[key] = line
        self._nested = None
        if raw_value:
            self.fields[key] = _parse_scalar(raw_value, line)
            self._open_key = None
        else:
            self.fields[key] = None
            self._open_key = key

    def _nest(self, content: str, line: int) -> None:
        if self._open_key is None:
            raise _unsupported(line, "indented line that does not follow a 'key:' line")
        key, raw_value = _split_entry(content, line)
        if self._nested is None:
            self._nested = {}
            self.fields[self._open_key] = self._nested
        if key in self._nested:
            raise _error(Code.FRONTMATTER_DUPLICATE_KEY, line, f"duplicate nested key {key!r}")
        self.lines[f"{self._open_key}/{key}"] = line
        self._nested[key] = _parse_scalar(raw_value, line) if raw_value else None

    def freeze(self) -> Mapping[str, FrontmatterValue]:
        frozen: dict[str, FrontmatterValue] = {}
        for key, value in self.fields.items():
            frozen[key] = MappingProxyType(dict(value)) if isinstance(value, Mapping) else value
        return MappingProxyType(frozen)


def _find_closing(lines: Sequence[str]) -> int:
    for index in range(1, len(lines)):
        if lines[index] == _DELIMITER:
            return index
    raise _error(Code.FRONTMATTER_MISSING, None, "closing '---' line not found")


def parse_frontmatter(text: str) -> RawFrontmatter:
    """Parse the leading ``---`` block of ``text``; raise ``FrontmatterError`` on any problem."""
    lines = text.split("\n")
    if lines[0] != _DELIMITER:
        raise _error(Code.FRONTMATTER_MISSING, 1, "the first line must be exactly '---'")
    closing = _find_closing(lines)
    block = lines[1:closing]
    if len("\n".join(block).encode("utf-8", "replace")) > FRONTMATTER_MAX_BYTES:
        raise _error(
            Code.FRONTMATTER_TOO_LARGE,
            1,
            f"frontmatter exceeds {FRONTMATTER_MAX_BYTES} bytes",
        )
    builder = _Builder()
    for offset, raw in enumerate(block):
        builder.feed(raw, offset + 2)
    return RawFrontmatter(
        fields=builder.freeze(),
        lines=MappingProxyType(dict(builder.lines)),
        body="\n".join(lines[closing + 1 :]),
        body_line=closing + 2,
    )


class _Schema:
    """Collects every schema problem of a parsed frontmatter."""

    def __init__(self, raw: RawFrontmatter, *, directory_name: str, path: str) -> None:
        self._raw = raw
        self._directory = directory_name
        self._path = path
        self.findings: list[Finding] = []
        self.strings: dict[str, str] = {}
        self.metadata: tuple[tuple[str, str], ...] = ()

    def _add(self, code: Code, key: str, message: str) -> None:
        line = self._raw.lines.get(key)
        self.findings.append(Finding(code=code, path=self._path, line=line, message=message))

    def _string(self, key: str) -> str | None:
        if key not in self._raw.fields:
            return None
        value = self._raw.fields[key]
        if type(value) is str:
            self.strings[key] = value
            return value
        self._add(Code.FRONTMATTER_INVALID_TYPE, key, f"{key!r} must be a string")
        return None

    def run(self) -> None:
        self._check_keys()
        self._check_name()
        self._check_description()
        self._check_optional()
        self._check_metadata()

    def _check_keys(self) -> None:
        for key in self._raw.fields:
            if key not in ALLOWED_KEYS:
                self._add(Code.FRONTMATTER_UNKNOWN_KEY, key, f"unknown key {key!r}")
        for key in REQUIRED_KEYS:
            if key not in self._raw.fields:
                self._add(Code.FRONTMATTER_MISSING_KEY, key, f"missing required key {key!r}")

    def _check_name(self) -> None:
        name = self._string("name")
        if name is None:
            return
        if not is_valid_skill_name(name):
            rule = f"1 to {NAME_MAX_CHARS} lowercase ASCII letters or digits joined by hyphens"
            self._add(Code.NAME_INVALID, "name", f"name must be {rule}")
        elif name != self._directory:
            self._add(Code.NAME_MISMATCH, "name", f"name {name!r} differs from its directory")

    def _check_description(self) -> None:
        description = self._string("description")
        if description is None:
            return
        if not description.strip() or len(description) > DESCRIPTION_MAX_CHARS:
            self._add(
                Code.DESCRIPTION_INVALID,
                "description",
                f"description must be 1 to {DESCRIPTION_MAX_CHARS} characters and not blank",
            )

    def _check_optional(self) -> None:
        for key, limit in _OPTIONAL_LIMITS:
            text = self._string(key)
            if text is None:
                continue
            if not text.strip():
                self._add(Code.FIELD_INVALID, key, f"{key!r} must not be blank")
            elif len(text) > limit:
                self._add(Code.FIELD_INVALID, key, f"{key!r} exceeds {limit} characters")

    def _check_metadata(self) -> None:
        if "metadata" not in self._raw.fields:
            return
        value = self._raw.fields["metadata"]
        if not isinstance(value, Mapping):
            self._add(
                Code.FRONTMATTER_INVALID_TYPE,
                "metadata",
                "'metadata' must be a mapping of strings",
            )
            return
        if len(value) > METADATA_MAX_ENTRIES:
            self._add(
                Code.FIELD_INVALID,
                "metadata",
                f"'metadata' has more than {METADATA_MAX_ENTRIES} entries",
            )
        pairs: list[tuple[str, str]] = []
        for key, item in value.items():
            line_key = f"metadata/{key}"
            if len(key) > METADATA_KEY_MAX_CHARS:
                self._add(Code.FIELD_INVALID, line_key, f"metadata key {key!r} is too long")
            if item is None:
                self._add(Code.FRONTMATTER_INVALID_TYPE, line_key, f"metadata {key!r} is empty")
            elif len(item) > FIELD_MAX_CHARS:
                self._add(Code.FIELD_INVALID, line_key, f"metadata {key!r} value is too long")
            else:
                pairs.append((key, item))
        self.metadata = tuple(pairs)


def _line_count(text: str) -> int:
    if not text:
        return 0
    return text.count("\n") + (0 if text.endswith("\n") else 1)


def _budget_findings(
    raw: RawFrontmatter, text: str, path: str, strings: Mapping[str, str]
) -> list[Finding]:
    findings: list[Finding] = []
    if "name" in strings and "description" in strings:
        tokens = estimate_tokens(strings["name"] + strings["description"])
        if tokens > METADATA_TOKEN_BUDGET:
            message = f"name and description take about {tokens} tokens"
            findings.append(
                Finding(
                    code=Code.METADATA_OVER_BUDGET,
                    path=path,
                    line=raw.lines.get("name"),
                    message=f"{message} (budget {METADATA_TOKEN_BUDGET})",
                )
            )
    body_tokens = estimate_tokens(raw.body)
    if body_tokens > BODY_TOKEN_BUDGET:
        findings.append(
            Finding(
                code=Code.BODY_OVER_BUDGET,
                path=path,
                line=raw.body_line,
                message=f"body takes about {body_tokens} tokens (budget {BODY_TOKEN_BUDGET})",
            )
        )
    lines = _line_count(text)
    if lines > SKILL_MD_LINE_BUDGET:
        findings.append(
            Finding(
                code=Code.SKILL_MD_OVER_LINE_BUDGET,
                path=path,
                line=SKILL_MD_LINE_BUDGET + 1,
                message=f"SKILL.md has {lines} lines (budget {SKILL_MD_LINE_BUDGET})",
            )
        )
    return findings


def check_skill_md(text: str, *, directory_name: str, path: str) -> SkillCheck:
    """Validate one SKILL.md; never raises on content."""
    try:
        raw = parse_frontmatter(text)
    except FrontmatterError as error:
        finding = Finding(code=error.code, path=path, line=error.line, message=str(error))
        return SkillCheck(document=None, findings=(finding,))
    schema = _Schema(raw, directory_name=directory_name, path=path)
    schema.run()
    findings = list(schema.findings)
    findings.extend(_budget_findings(raw, text, path, schema.strings))
    if schema.findings:
        return SkillCheck(document=None, findings=tuple(findings))
    frontmatter = SkillFrontmatter(
        name=schema.strings["name"],
        description=schema.strings["description"],
        license=schema.strings.get("license"),
        compatibility=schema.strings.get("compatibility"),
        allowed_tools=schema.strings.get("allowed-tools"),
        metadata=schema.metadata,
    )
    document = SkillDocument(frontmatter=frontmatter, body=raw.body, body_line=raw.body_line)
    return SkillCheck(document=document, findings=tuple(findings))


def _target_code(target: str, files: Set[str]) -> Code | None:
    if _LOCAL_SCHEME_RE.match(target):
        return Code.REFERENCE_ESCAPES_SKILL
    if _SCHEME_RE.match(target) or target.startswith("#"):
        return None
    local = unquote(target.split("#", 1)[0].split("?", 1)[0])
    normalized = posixpath.normpath(local) if local else "."
    if normalized == ".":
        return None
    if "\\" in local or normalized == ".." or normalized.startswith(("/", "../")):
        return Code.REFERENCE_ESCAPES_SKILL
    return None if normalized in files else Code.REFERENCE_MISSING


def _reference_finding(target: str, line: int, files: Set[str], path: str) -> Finding | None:
    code = _target_code(target, files)
    if code is None:
        return None
    if code is Code.REFERENCE_ESCAPES_SKILL:
        reason = "points outside the skill directory"
    else:
        reason = "does not exist in the skill"
    return Finding(code=code, path=path, line=line, message=f"link target {target[:80]!r} {reason}")


def check_references(
    document: SkillDocument,
    *,
    files: Set[str],
    path: str,
) -> tuple[Finding, ...]:
    """Check markdown link and image targets of the body against the skill's ``files``."""
    findings: list[Finding] = []
    for offset, text in enumerate(document.body.split("\n")):
        for match in _LINK_RE.finditer(text):
            target = match.group("angle") or match.group("bare")
            finding = _reference_finding(target, document.body_line + offset, files, path)
            if finding is not None:
                findings.append(finding)
    return tuple(findings)


def _fold(name: str) -> str:
    return unicodedata.normalize("NFC", name).casefold()


def _root_entry_issue(entry: TreeEntry) -> tuple[Code, str] | None:
    name = entry.path
    if name.startswith("."):
        return Code.LAYOUT_HIDDEN_ENTRY, _HIDDEN_MESSAGE
    if entry.kind is EntryKind.DIRECTORY:
        if is_valid_skill_name(name):
            return None
        return Code.LAYOUT_INVALID_NAME, "skill directory name is not a valid skill name"
    if entry.kind is EntryKind.FILE and name == MANIFEST_FILE:
        return None
    return Code.LAYOUT_UNEXPECTED_ENTRY, "only skill directories and manifest.json fit the root"


def _check_root_entry(entry: TreeEntry) -> list[Finding]:
    issue = _root_entry_issue(entry)
    if issue is None:
        return []
    code, message = issue
    return [Finding(code=code, path=entry.path, line=None, message=message)]


def _structure_issue(entry: TreeEntry, segments: Sequence[str]) -> tuple[Code, str] | None:
    name = segments[-1]
    if name.startswith("."):
        return Code.LAYOUT_HIDDEN_ENTRY, _HIDDEN_MESSAGE
    if _ENTRY_NAME_RE.fullmatch(name) is None:
        return Code.LAYOUT_INVALID_NAME, "entry name must match [A-Za-z0-9][A-Za-z0-9._-]*"
    if len(segments) == 1 and not _allowed_top_level(entry, name):
        return Code.LAYOUT_UNEXPECTED_ENTRY, "not an allowed top-level skill entry"
    if len(segments) > MAX_SKILL_DEPTH:
        return Code.LAYOUT_TOO_DEEP, f"nesting deeper than {MAX_SKILL_DEPTH} levels"
    return None


def _structure_finding(entry: TreeEntry, segments: Sequence[str]) -> Finding | None:
    issue = _structure_issue(entry, segments)
    if issue is None:
        return None
    code, message = issue
    return Finding(code=code, path=entry.path, line=None, message=message)


def _allowed_top_level(entry: TreeEntry, name: str) -> bool:
    if entry.kind is EntryKind.FILE:
        return name in ALLOWED_SKILL_FILES or _fold(name) == _fold(SKILL_FILE)
    return entry.kind is EntryKind.DIRECTORY and name in ALLOWED_SKILL_DIRS


def _size_finding(entry: TreeEntry, segments: Sequence[str]) -> Finding | None:
    is_skill_md = list(segments) == [SKILL_FILE]
    limit = SKILL_MD_MAX_BYTES if is_skill_md else MAX_FILE_BYTES
    if entry.size <= limit:
        return None
    return Finding(
        code=Code.FILE_TOO_LARGE,
        path=entry.path,
        line=None,
        message=f"file is {entry.size} bytes (limit {limit})",
    )


def _shadow_findings(entries: Sequence[TreeEntry]) -> list[Finding]:
    findings: list[Finding] = []
    groups: dict[tuple[str, str], list[TreeEntry]] = {}
    for entry in entries:
        segments = entry.path.split("/")
        folded = _fold(segments[-1])
        if folded == _fold(SKILL_FILE):
            if len(segments) > 1 and list(segments[1:]) != [SKILL_FILE]:
                findings.append(
                    Finding(
                        code=Code.SHADOW_FILE,
                        path=entry.path,
                        line=None,
                        message="entry shadows SKILL.md under another spelling or location",
                    )
                )
            continue
        groups.setdefault((entry.path.rpartition("/")[0], folded), []).append(entry)
    for group in groups.values():
        findings.extend(
            Finding(
                code=Code.SHADOW_FILE,
                path=entry.path,
                line=None,
                message="sibling names collide after Unicode normalization and case folding",
            )
            for entry in group[1:]
        )
    return findings


def _is_under(directories: Sequence[str], relative: str) -> bool:
    return any(relative.startswith(f"{directory}/") for directory in directories)


def _check_skill(name: str, entries: Sequence[TreeEntry]) -> list[Finding]:
    findings: list[Finding] = []
    flagged: list[str] = []
    file_count = 0
    for entry in entries:
        relative = entry.path[len(name) + 1 :]
        segments = relative.split("/")
        if entry.kind is EntryKind.FILE:
            file_count += 1
            size_finding = _size_finding(entry, segments)
            if size_finding is not None:
                findings.append(size_finding)
        if _is_under(flagged, relative):
            continue
        finding = _structure_finding(entry, segments)
        if finding is not None:
            findings.append(finding)
            if entry.kind is EntryKind.DIRECTORY:
                flagged.append(relative)
    if file_count > MAX_FILES_PER_SKILL:
        findings.append(
            Finding(
                code=Code.LAYOUT_TOO_MANY_FILES,
                path=name,
                line=None,
                message=f"skill has {file_count} files (limit {MAX_FILES_PER_SKILL})",
            )
        )
    skill_md = f"{name}/{SKILL_FILE}"
    if not any(e.path == skill_md and e.kind is EntryKind.FILE for e in entries):
        findings.append(
            Finding(
                code=Code.SKILL_MD_MISSING,
                path=name,
                line=None,
                message="the skill directory has no SKILL.md file",
            )
        )
    return findings


def check_tree_layout(entries: Sequence[TreeEntry]) -> tuple[Finding, ...]:
    """Check the directory layout of a skills root from a snapshot (no filesystem access)."""
    findings: list[Finding] = []
    skill_dirs: set[str] = set()
    children: dict[str, list[TreeEntry]] = {}
    ordered = sorted(entries, key=lambda item: item.path)
    for entry in ordered:
        if entry.kind in _IGNORED_KINDS:
            continue
        parts = entry.path.split("/")
        if len(parts) == 1:
            findings.extend(_check_root_entry(entry))
            if entry.kind is EntryKind.DIRECTORY and not entry.path.startswith("."):
                skill_dirs.add(entry.path)
        else:
            children.setdefault(parts[0], []).append(entry)
    for name in sorted(skill_dirs):
        findings.extend(_check_skill(name, children.get(name, [])))
    findings.extend(_shadow_findings([e for e in ordered if e.path.split("/")[0] in skill_dirs]))
    return tuple(findings)
