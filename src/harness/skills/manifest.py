"""Fail-closed validator for ``manifest.json`` and tree integrity (P3-07, ADR 0008).

The manifest pins external skill and plugin sources: ``https`` URLs and full 40-character
commit SHAs only. Parsing rejects duplicate keys at any depth and non-finite numbers. This
module performs no I/O; ``check_tree_integrity`` works on a snapshot.
"""

import json
import re
import unicodedata
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final
from urllib.parse import urlsplit

from harness.skills.frontmatter import DESCRIPTION_MAX_CHARS, is_valid_skill_name
from harness.skills.model import MANIFEST_FILE, Code, EntryKind, Finding, TreeEntry
from harness.skills.scanner import find_secrets

MANIFEST_MAX_BYTES: Final = 262_144
MANIFEST_SCHEMA_VERSION: Final = 1
MAX_SOURCES: Final = 256
SOURCE_KINDS: Final = frozenset({"skill", "plugin"})
SHADOW_MANIFEST_NAMES: Final = frozenset({"manifest.json", "plugin.json", "marketplace.json"})

_URL_MAX_CHARS: Final = 2048
_TOP_KEYS: Final = frozenset({"schema_version", "sources"})
_SOURCE_REQUIRED: Final = frozenset({"name", "kind", "url", "sha"})
_SOURCE_ALLOWED: Final = frozenset({*_SOURCE_REQUIRED, "path", "description"})
_SHA_RE: Final = re.compile(r"[0-9a-f]{40}")
_URL_SCHEME_RE: Final = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,20}://")
_HTTPS_PREFIX: Final = "https://"


@dataclass(frozen=True, slots=True, kw_only=True)
class ManifestSource:
    """One pinned external source."""

    name: str
    kind: str
    url: str
    sha: str
    path: str | None
    description: str | None


@dataclass(frozen=True, slots=True, kw_only=True)
class Manifest:
    """A validated manifest."""

    schema_version: int
    sources: tuple[ManifestSource, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class ManifestCheck:
    """Result of ``check_manifest``; ``manifest`` is ``None`` when any finding exists."""

    manifest: Manifest | None
    findings: tuple[Finding, ...]


class _DuplicateKeyError(ValueError):
    def __init__(self, key: str) -> None:
        super().__init__(f"duplicate key {key!r}")


def _reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateKeyError(key)
        result[key] = value
    return result


def _reject_constant(name: str) -> object:
    raise ValueError(f"non-finite number {name} is not allowed")


def _fold(name: str) -> str:
    return unicodedata.normalize("NFC", name).casefold()


def is_pinned_sha(value: object) -> bool:
    """Return ``True`` only for exactly 40 lowercase hexadecimal characters."""
    return type(value) is str and _SHA_RE.fullmatch(value) is not None


def is_https_url(value: object) -> bool:
    """Return ``True`` for a printable ASCII ``https://`` URL with a host and no userinfo."""
    if type(value) is not str or not value.startswith(_HTTPS_PREFIX):
        return False
    if len(value) > _URL_MAX_CHARS or not value.isascii():
        return False
    if not all(char.isprintable() and not char.isspace() for char in value):
        return False
    try:
        parts = urlsplit(value)
    except ValueError:
        return False
    return bool(parts.hostname) and "@" not in parts.netloc


def is_safe_relative_path(value: object) -> bool:
    """Return ``True`` for a non-empty relative POSIX path without ``..``, backslash or NUL."""
    if type(value) is not str or not value or value.startswith("/"):
        return False
    if "\\" in value or "\x00" in value:
        return False
    return ".." not in value.split("/")


def _walk_strings(value: object) -> Iterator[str]:
    stack: list[object] = [value]
    while stack:
        item = stack.pop()
        if type(item) is str:
            yield item
        elif type(item) is list:
            stack.extend(item)
        elif type(item) is dict:
            stack.extend(item.values())


class _Validator:
    """Collects every schema problem of a parsed manifest."""

    def __init__(self, path: str) -> None:
        self._path = path
        self.findings: list[Finding] = []

    def _add(self, code: Code, message: str) -> None:
        self.findings.append(Finding(code=code, path=self._path, line=None, message=message))

    def _keys(
        self,
        obj: Mapping[str, object],
        *,
        allowed: frozenset[str],
        required: frozenset[str],
        where: str,
    ) -> None:
        for key in sorted(obj):
            if key not in allowed:
                self._add(Code.MANIFEST_UNKNOWN_KEY, f"{where}: unknown key {key!r}")
        for key in sorted(required):
            if key not in obj:
                self._add(Code.MANIFEST_MISSING_KEY, f"{where}: missing key {key!r}")

    def validate(self, data: object) -> None:
        if type(data) is not dict:
            self._add(Code.MANIFEST_INVALID_JSON, "the top-level value must be an object")
            return
        self._keys(data, allowed=_TOP_KEYS, required=_TOP_KEYS, where="manifest")
        if "schema_version" in data:
            version = data["schema_version"]
            if type(version) is not int or version != MANIFEST_SCHEMA_VERSION:
                self._add(
                    Code.MANIFEST_INVALID_FIELD,
                    f"schema_version must be the integer {MANIFEST_SCHEMA_VERSION}",
                )
        if "sources" in data:
            self._sources(data["sources"])
        self._schemes(data)

    def _sources(self, sources: object) -> None:
        if type(sources) is not list:
            self._add(Code.MANIFEST_INVALID_FIELD, "sources must be a list")
            return
        if len(sources) > MAX_SOURCES:
            self._add(Code.MANIFEST_INVALID_FIELD, f"sources has more than {MAX_SOURCES} entries")
            return
        names: set[str] = set()
        for index, source in enumerate(sources):
            self._source(source, f"sources[{index}]")
            name = source.get("name") if type(source) is dict else None
            if type(name) is str:
                if name in names:
                    self._add(Code.MANIFEST_DUPLICATE_ENTRY, f"duplicate source name {name!r}")
                names.add(name)

    def _source(self, source: object, where: str) -> None:
        if type(source) is not dict:
            self._add(Code.MANIFEST_INVALID_FIELD, f"{where} must be an object")
            return
        self._keys(source, allowed=_SOURCE_ALLOWED, required=_SOURCE_REQUIRED, where=where)
        if "name" in source and not is_valid_skill_name(source["name"]):
            self._add(Code.MANIFEST_INVALID_FIELD, f"{where}: name is not a valid skill name")
        if "kind" in source and source["kind"] not in SOURCE_KINDS:
            self._add(Code.MANIFEST_INVALID_FIELD, f"{where}: kind must be skill or plugin")
        self._url(source, where)
        self._sha(source, where)
        self._path_field(source, where)
        self._description(source, where)

    def _url(self, source: Mapping[str, object], where: str) -> None:
        if "url" not in source or is_https_url(source["url"]):
            return
        if type(source["url"]) is str:
            message = f"{where}: url must be an https URL with a host and without credentials"
            self._add(Code.MANIFEST_INSECURE_URL, message)
        else:
            self._add(Code.MANIFEST_INVALID_FIELD, f"{where}: url must be a string")

    def _sha(self, source: Mapping[str, object], where: str) -> None:
        if "sha" not in source or is_pinned_sha(source["sha"]):
            return
        if type(source["sha"]) is str:
            message = f"{where}: sha must be a full 40-character lowercase commit SHA"
            self._add(Code.MANIFEST_UNPINNED_REF, message)
        else:
            self._add(Code.MANIFEST_INVALID_FIELD, f"{where}: sha must be a string")

    def _path_field(self, source: Mapping[str, object], where: str) -> None:
        if "path" not in source or is_safe_relative_path(source["path"]):
            return
        if type(source["path"]) is str:
            message = f"{where}: path must be a non-empty relative path without '..'"
            self._add(Code.MANIFEST_PATH_TRAVERSAL, message)
        else:
            self._add(Code.MANIFEST_INVALID_FIELD, f"{where}: path must be a string")

    def _description(self, source: Mapping[str, object], where: str) -> None:
        if "description" not in source:
            return
        text = source["description"]
        if type(text) is not str or not text.strip() or len(text) > DESCRIPTION_MAX_CHARS:
            message = f"{where}: description must be 1 to {DESCRIPTION_MAX_CHARS} characters"
            self._add(Code.MANIFEST_INVALID_FIELD, message)

    def _schemes(self, data: object) -> None:
        for text in _walk_strings(data):
            if _URL_SCHEME_RE.match(text) and not text.startswith(_HTTPS_PREFIX):
                self._add(Code.MANIFEST_INSECURE_URL, "a string value uses a non-https URL scheme")


def _parse_failure(
    code: Code, path: str, line: int | None, message: str
) -> tuple[object, list[Finding]]:
    return None, [Finding(code=code, path=path, line=line, message=message)]


def _parse(text: str, path: str) -> tuple[object, list[Finding]]:
    try:
        data: object = json.loads(
            text,
            object_pairs_hook=_reject_duplicates,
            parse_constant=_reject_constant,
        )
    except _DuplicateKeyError as error:
        return _parse_failure(Code.MANIFEST_DUPLICATE_KEY, path, None, str(error))
    except json.JSONDecodeError as error:
        message = f"invalid JSON: {error.msg}"
        return _parse_failure(Code.MANIFEST_INVALID_JSON, path, error.lineno, message)
    except (ValueError, RecursionError) as error:
        message = f"invalid JSON ({type(error).__name__})"
        return _parse_failure(Code.MANIFEST_INVALID_JSON, path, None, message)
    return data, []


def _build(data: dict[str, Any]) -> Manifest:
    sources = tuple(
        ManifestSource(
            name=item["name"],
            kind=item["kind"],
            url=item["url"],
            sha=item["sha"],
            path=item.get("path"),
            description=item.get("description"),
        )
        for item in data["sources"]
    )
    return Manifest(schema_version=data["schema_version"], sources=sources)


def check_manifest(text: str, *, path: str) -> ManifestCheck:
    """Validate ``manifest.json`` text; never raises on content."""
    data, findings = _parse(text, path)
    if not findings:
        validator = _Validator(path)
        validator.validate(data)
        findings = validator.findings
    findings.extend(find_secrets(text, path=path))
    if findings or type(data) is not dict:
        return ManifestCheck(manifest=None, findings=tuple(findings))
    return ManifestCheck(manifest=_build(data), findings=())


def check_tree_integrity(entries: Sequence[TreeEntry]) -> tuple[Finding, ...]:
    """Flag symlinks, special files and shadow manifests in a snapshot."""
    findings: list[Finding] = []
    for entry in sorted(entries, key=lambda item: item.path):
        name = entry.path.rpartition("/")[2]
        if entry.kind is EntryKind.SYMLINK:
            findings.append(_integrity(Code.SYMLINK, entry, "symbolic links are not allowed"))
        elif entry.kind is EntryKind.OTHER:
            findings.append(_integrity(Code.SPECIAL_FILE, entry, "special files are not allowed"))
        is_root_manifest = entry.path == MANIFEST_FILE and entry.kind is EntryKind.FILE
        if _fold(name) in SHADOW_MANIFEST_NAMES and not is_root_manifest:
            message = "entry shadows a manifest file under another spelling or location"
            findings.append(_integrity(Code.SHADOW_FILE, entry, message))
    return tuple(findings)


def _integrity(code: Code, entry: TreeEntry, message: str) -> Finding:
    return Finding(code=code, path=entry.path, line=None, message=message)
