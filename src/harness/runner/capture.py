"""Redacted capture of agent output and atomic, private JSON writes (P3-05 into P3-04).

Output passes three steps before it can reach an ``AgentRunRecord``: literal removal of every
credential or passthrough value the run received, the P3-04 ``Redactor`` (with the
repository and run root mapped to ``<repo>`` and ``<run>``), and P3-04 normalization and
truncation. ``AgentRunRecord`` then refuses to exist if ``find_unredacted`` still finds
anything. Files are written with ``mkstemp`` (mode 0600), ``fsync`` and ``os.replace``.

Records go under a *records root*: the repository root by default, or an optional, separate
``records_root`` (``check_records_root``) so audit records never touch the audited worktree.
"""

import contextlib
import json
import os
import re
import tempfile
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Final

from harness.evidence.package import normalize_output
from harness.evidence.redaction import SECRET_PLACEHOLDER, RedactionCounts, Redactor
from harness.runner.model import RUN_ID_PATTERN, AgentRunRecord, RunnerError

__all__ = [
    "AGENT_RUNS_DIR",
    "MAX_RECORD_OUTPUT_CHARS",
    "RUN_PLACEHOLDER",
    "check_records_root",
    "count_tokens",
    "redact_output",
    "write_json_atomic",
    "write_run_record",
]

AGENT_RUNS_DIR: Final[Path] = Path("evidence") / "agent-runs"
"""Where run records are written, relative to the repository root."""
MAX_RECORD_OUTPUT_CHARS: Final[int] = 100_000
"""Characters of each stream kept in a record (the tail is kept)."""
RUN_PLACEHOLDER: Final[str] = "<run>"
_FILE_MODE: Final[int] = 0o600
_USAGE_KEYS: Final[tuple[str, ...]] = ("input_tokens", "output_tokens")
_CACHE_USAGE_KEYS: Final[tuple[str, ...]] = (
    "cache_creation_input_tokens",
    "cache_read_input_tokens",
)
"""Optional ``claude`` usage keys: prompt-cache tokens are processed tokens and are charged."""
_TRUNCATION_NOTE: Final[str] = "[... {count} characters truncated ...]\n"


def redact_output(
    raw: bytes,
    *,
    secrets: Iterable[str],
    repo_root: Path,
    run_root: Path,
) -> tuple[str, bool, RedactionCounts]:
    """Return redacted, normalized text, whether it was cut, and what was redacted."""
    text = raw.decode("utf-8", errors="replace")
    literal = 0
    for value in sorted(set(secrets), key=lambda item: (-len(item), item)):
        if value:
            literal += text.count(value)
            text = text.replace(value, SECRET_PLACEHOLDER)
    known = {
        str(repo_root): "<repo>",
        os.path.realpath(repo_root): "<repo>",
        str(run_root): RUN_PLACEHOLDER,
        os.path.realpath(run_root): RUN_PLACEHOLDER,
    }
    result = Redactor(known).redact_text(normalize_output(text))
    text = result.text
    cut = len(text) > MAX_RECORD_OUTPUT_CHARS
    if cut:
        dropped = len(text) - MAX_RECORD_OUTPUT_CHARS
        text = _TRUNCATION_NOTE.format(count=dropped) + text[-MAX_RECORD_OUTPUT_CHARS:]
    counts = result.counts + RedactionCounts(secret=literal)
    return text, cut, counts


def _usage_sum(usage: dict[str, object]) -> int | None:
    """Sum the required and the present cache keys; any mistyped or negative one voids it."""
    keys = (*_USAGE_KEYS, *(k for k in _CACHE_USAGE_KEYS if k in usage))
    total = 0
    for key in keys:
        value = usage.get(key)
        if type(value) is not int or value < 0:
            return None
        total += value
    return total


def _usage_total(node: object) -> int | None:
    if type(node) is dict:
        usage = node.get("usage")
        if type(usage) is dict:
            found = _usage_sum(usage)
            if found is not None:
                return found
        for value in node.values():
            found = _usage_total(value)
            if found is not None:
                return found
    return None


_JSON_LINE: Final[re.Pattern[str]] = re.compile(r"^\s*\{.*\}\s*$")


def count_tokens(stdout: bytes) -> int | None:
    """Sum the reported ``usage`` of agent output: one JSON document or JSON lines.

    Each ``usage`` object needs integer ``input_tokens`` and ``output_tokens``; the
    ``claude`` prompt-cache keys ``cache_creation_input_tokens`` and
    ``cache_read_input_tokens`` are added when present (they are processed tokens, and
    leaving them out would under-charge the budget). A present key that is not an ``int >= 0``
    voids that usage object.

    The whole output is first read as one JSON document (``claude --output-format json``,
    on one line or pretty-printed); otherwise each JSON line is read (``claude
    --output-format stream-json``, ``codex exec --json``). Returns ``None`` when no usage is
    reported, so the caller can charge the full budget instead.
    """
    text = stdout.decode("utf-8", errors="replace")
    try:
        document: object = json.loads(text)
    except ValueError:
        document = None
    if type(document) is dict:
        return _usage_total(document)
    total: int | None = None
    for line in text.splitlines():
        if _JSON_LINE.match(line) is None:
            continue
        try:
            parsed: object = json.loads(line)
        except ValueError:
            continue
        found = _usage_total(parsed)
        if found is not None and found >= 0:
            total = (total or 0) + found
    return total


def write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    """Write ``payload`` as canonical JSON via a 0600 temp file, ``fsync`` and ``os.replace``."""
    text = json.dumps(payload, sort_keys=True, ensure_ascii=True, indent=2) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, _FILE_MODE)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    finally:
        with contextlib.suppress(OSError):
            tmp_path.unlink()


def check_records_root(value: object, owner: str) -> Path | None:
    """Validate an optional records root: ``None``, or an absolute, existing, real directory.

    The path must already be its own resolved form: a symlink in any component is refused,
    so records cannot be redirected after configuration. Raises ``ValueError`` otherwise.
    """
    if value is None:
        return None
    if not isinstance(value, Path) or not value.is_absolute():
        raise ValueError(f"{owner}.records_root must be an absolute pathlib.Path or None")
    if os.path.realpath(value) != os.path.normpath(value) or not value.is_dir():
        raise ValueError(f"{owner}.records_root must be an existing directory without symlinks")
    return value


def write_run_record(record: AgentRunRecord, repo_root: Path) -> Path:
    """Write ``record`` to ``<repo_root>/evidence/agent-runs/<run_id>.json`` and return it.

    ``repo_root`` is the records root: the repository root or a configured ``records_root``.
    The real path of the directory must be exactly ``<realpath(repo_root)>/evidence/agent-runs``
    (no symlink may redirect it); the file is written atomically with mode 0600.
    """
    if type(record) is not AgentRunRecord:
        raise TypeError("write_run_record expects an AgentRunRecord")
    if RUN_ID_PATTERN.fullmatch(record.run_id) is None:
        raise RunnerError("refusing to write a record with an invalid run id")
    if not isinstance(repo_root, Path) or not repo_root.is_absolute():
        raise RunnerError("the records root must be an absolute path")
    directory = repo_root / AGENT_RUNS_DIR
    expected = os.path.join(os.path.realpath(repo_root), *AGENT_RUNS_DIR.parts)
    if os.path.lexists(directory) and os.path.realpath(directory) != expected:
        raise RunnerError("evidence/agent-runs resolves outside the records root")
    path = directory / f"{record.run_id}.json"
    try:
        directory.mkdir(parents=True, exist_ok=True)
        if directory.is_symlink() or os.path.realpath(directory) != expected:
            raise RunnerError("evidence/agent-runs must be a real directory in the records root")
        write_json_atomic(path, record.to_dict())
    except OSError as exc:
        raise RunnerError(f"cannot write run record ({type(exc).__name__})") from None
    return path
