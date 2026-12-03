"""Skill and manifest contract (P3-07, ADR 0008).

``validate_skills_tree`` checks a skills directory (each subdirectory is one skill, plus an
optional ``manifest.json``) against the contract and returns a deterministic ``Report``. It
never raises and never follows symlinks. This is the only module of the package that touches
the filesystem; ``model``, ``frontmatter``, ``scanner`` and ``manifest`` are pure.

Run it from the command line with ``python -m harness.skills ROOT`` (exit 0 when no finding
is critical, 1 otherwise, 2 for usage errors).
"""

import argparse
import json
import os
import stat
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from harness.skills.frontmatter import (
    MAX_FILE_BYTES,
    MAX_SKILL_DEPTH,
    SKILL_FILE,
    SKILL_MD_MAX_BYTES,
    FrontmatterError,
    RawFrontmatter,
    SkillCheck,
    SkillDocument,
    SkillFrontmatter,
    check_references,
    check_skill_md,
    check_tree_layout,
    estimate_tokens,
    is_valid_skill_name,
    parse_frontmatter,
)
from harness.skills.manifest import (
    MANIFEST_MAX_BYTES,
    Manifest,
    ManifestCheck,
    ManifestSource,
    check_manifest,
    check_tree_integrity,
    is_https_url,
    is_pinned_sha,
    is_safe_relative_path,
)
from harness.skills.model import (
    CONTRACT_VERSION,
    MANIFEST_FILE,
    SEVERITY,
    Code,
    EntryKind,
    Finding,
    Report,
    Severity,
    TreeEntry,
    make_report,
)
from harness.skills.scanner import RULES, ScanRule, find_secrets, scan_text

__all__ = [
    "CONTRACT_VERSION",
    "MANIFEST_FILE",
    "MANIFEST_MAX_BYTES",
    "MAX_TREE_ENTRIES",
    "RULES",
    "SEVERITY",
    "SKILL_FILE",
    "Code",
    "EntryKind",
    "Finding",
    "FrontmatterError",
    "Manifest",
    "ManifestCheck",
    "ManifestSource",
    "RawFrontmatter",
    "Report",
    "ScanRule",
    "Severity",
    "SkillCheck",
    "SkillDocument",
    "SkillFrontmatter",
    "TreeEntry",
    "TreeTooLargeError",
    "check_manifest",
    "check_references",
    "check_skill_md",
    "check_tree_integrity",
    "check_tree_layout",
    "estimate_tokens",
    "find_secrets",
    "is_https_url",
    "is_pinned_sha",
    "is_safe_relative_path",
    "is_valid_skill_name",
    "main",
    "make_report",
    "parse_frontmatter",
    "scan_text",
    "snapshot_tree",
    "validate_skills_tree",
]

MAX_TREE_ENTRIES: Final = 4096
"""Largest number of entries ``snapshot_tree`` accepts before ``TreeTooLargeError``."""

_MAX_SNAPSHOT_DEPTH: Final = 1 + MAX_SKILL_DEPTH + 1
_OPEN_FLAGS: Final = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


class TreeTooLargeError(Exception):
    """The tree has more than ``MAX_TREE_ENTRIES`` entries."""


def _classify(child: os.DirEntry[str]) -> tuple[EntryKind, int]:
    if child.is_symlink():
        return EntryKind.SYMLINK, 0
    if child.is_dir(follow_symlinks=False):
        return EntryKind.DIRECTORY, 0
    if child.is_file(follow_symlinks=False):
        return EntryKind.FILE, child.stat(follow_symlinks=False).st_size
    return EntryKind.OTHER, 0


def snapshot_tree(root: Path) -> tuple[TreeEntry, ...]:
    """List ``root`` recursively without following symlinks, sorted by path.

    Directories deeper than the layout allows are listed but not entered. Raises ``OSError``
    on filesystem errors and ``TreeTooLargeError`` past ``MAX_TREE_ENTRIES`` entries.
    """
    entries: list[TreeEntry] = []
    pending: list[tuple[str, str]] = [("", os.fspath(root))]
    while pending:
        prefix, directory = pending.pop()
        with os.scandir(directory) as scanner:
            children = sorted(scanner, key=lambda child: child.name)
        for child in children:
            relative = f"{prefix}/{child.name}" if prefix else child.name
            kind, size = _classify(child)
            entries.append(TreeEntry(path=relative, kind=kind, size=size))
            if len(entries) > MAX_TREE_ENTRIES:
                raise TreeTooLargeError(f"more than {MAX_TREE_ENTRIES} entries")
            if kind is EntryKind.DIRECTORY and relative.count("/") + 1 < _MAX_SNAPSHOT_DEPTH:
                pending.append((relative, child.path))
    return tuple(sorted(entries, key=lambda entry: entry.path))


def _finding(code: Code, path: str, message: str) -> Finding:
    return Finding(code=code, path=path, line=None, message=message)


def _single(code: Code, message: str) -> Report:
    return make_report((), (_finding(code, ".", message),))


def _io_message(error: OSError) -> str:
    return f"I/O error ({type(error).__name__})"


def _read_capped(path: Path, cap: int) -> bytes:
    descriptor = os.open(path, _OPEN_FLAGS)
    with os.fdopen(descriptor, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise OSError("not a regular file")
        return handle.read(cap + 1)


def _read_text(root: Path, relative: str, cap: int) -> tuple[str | None, list[Finding]]:
    try:
        data = _read_capped(root.joinpath(*relative.split("/")), cap)
    except OSError as error:
        return None, [_finding(Code.IO_ERROR, relative, _io_message(error))]
    if len(data) > cap:
        return None, [_finding(Code.FILE_TOO_LARGE, relative, f"file exceeds {cap} bytes")]
    if b"\x00" in data:
        return None, [_finding(Code.UNSCANNABLE_FILE, relative, "binary file (NUL byte)")]
    try:
        return data.decode("utf-8"), []
    except UnicodeDecodeError:
        return None, [_finding(Code.UNSCANNABLE_FILE, relative, "file is not valid UTF-8")]


def _check_root(root: Path) -> Report | None:
    try:
        mode = os.lstat(root).st_mode
    except (FileNotFoundError, NotADirectoryError):
        return _single(Code.ROOT_INVALID, "root does not exist")
    except OSError as error:
        return _single(Code.IO_ERROR, _io_message(error))
    if stat.S_ISLNK(mode):
        return _single(Code.SYMLINK, "root is a symbolic link")
    if not stat.S_ISDIR(mode):
        return _single(Code.ROOT_INVALID, "root is not a directory")
    return None


def _is_skill_dir(entry: TreeEntry) -> bool:
    is_root_level = "/" not in entry.path
    return entry.kind is EntryKind.DIRECTORY and is_root_level and not entry.path.startswith(".")


def _skill_names(entries: Sequence[TreeEntry]) -> list[str]:
    return sorted(entry.path for entry in entries if _is_skill_dir(entry))


def _scan_skill_file(
    root: Path, entry: TreeEntry, skill: str, relative: str, files: set[str]
) -> list[Finding]:
    is_skill_md = relative == SKILL_FILE
    cap = SKILL_MD_MAX_BYTES if is_skill_md else MAX_FILE_BYTES
    if entry.size > cap:
        return []
    text, problems = _read_text(root, entry.path, cap)
    if text is None:
        return problems
    findings = list(scan_text(text, path=entry.path))
    if is_skill_md:
        check = check_skill_md(text, directory_name=skill, path=entry.path)
        findings.extend(check.findings)
        if check.document is not None:
            findings.extend(check_references(check.document, files=files, path=entry.path))
    return findings


def _scan_manifest(root: Path, entry: TreeEntry) -> list[Finding]:
    if entry.size > MANIFEST_MAX_BYTES:
        message = f"manifest exceeds {MANIFEST_MAX_BYTES} bytes"
        return [_finding(Code.FILE_TOO_LARGE, entry.path, message)]
    text, problems = _read_text(root, entry.path, MANIFEST_MAX_BYTES)
    if text is None:
        return problems
    return list(check_manifest(text, path=entry.path).findings)


def _scan_files(root: Path, entries: Sequence[TreeEntry]) -> list[Finding]:
    files: dict[str, set[str]] = {name: set() for name in _skill_names(entries)}
    for entry in entries:
        top, _, rest = entry.path.partition("/")
        if rest and entry.kind is EntryKind.FILE and top in files:
            files[top].add(rest)
    findings: list[Finding] = []
    for entry in entries:
        if entry.kind is not EntryKind.FILE:
            continue
        top, _, rest = entry.path.partition("/")
        if rest and top in files:
            findings.extend(_scan_skill_file(root, entry, top, rest, files[top]))
        elif entry.path == MANIFEST_FILE:
            findings.extend(_scan_manifest(root, entry))
    return findings


def _validate(root: object) -> Report:
    if not isinstance(root, Path):
        return _single(Code.ROOT_INVALID, "root must be a pathlib.Path")
    early = _check_root(root)
    if early is not None:
        return early
    try:
        entries = snapshot_tree(root)
    except TreeTooLargeError:
        return _single(Code.TREE_TOO_LARGE, f"the tree has more than {MAX_TREE_ENTRIES} entries")
    except OSError as error:
        return _single(Code.IO_ERROR, _io_message(error))
    findings = [*check_tree_integrity(entries), *check_tree_layout(entries)]
    findings.extend(_scan_files(root, entries))
    return make_report(_skill_names(entries), findings)


def validate_skills_tree(root: object) -> Report:
    """Validate the skills directory ``root`` (a ``Path``); never raises."""
    try:
        return _validate(root)
    except Exception as error:
        return _single(Code.INTERNAL_ERROR, f"internal error ({type(error).__name__})")


def main(argv: Sequence[str] | None = None) -> int:
    """Command-line entry point: exit 0 when no finding is critical, otherwise 1."""
    parser = argparse.ArgumentParser(
        prog="python -m harness.skills",
        description="Validate a skills directory against the skill and manifest contract.",
    )
    parser.add_argument("root", metavar="ROOT", type=Path, help="skills directory to validate")
    parser.add_argument("--json", action="store_true", dest="as_json", help="print a JSON report")
    args = parser.parse_args(argv)
    report = validate_skills_tree(args.root)
    for finding in report.findings:
        print(finding.render(), file=sys.stderr)
    if args.as_json:
        print(json.dumps(report.to_dict(), sort_keys=True))
    else:
        counts = f"{len(report.critical)} critical, {len(report.warnings)} warning(s)"
        print(f"skills: {len(report.skills)} skill(s), {counts}")
    return 0 if report.ok else 1
