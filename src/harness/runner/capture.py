"""Redacted capture of agent output and atomic, private JSON writes (P3-05 into P3-04).

Output passes three steps before it can reach an ``AgentRunRecord``: literal removal of every
credential or passthrough value the run received, the P3-04 ``Redactor`` (with the
repository and run root mapped to ``<repo>`` and ``<run>``), and P3-04 normalization and
truncation. ``AgentRunRecord`` then refuses to exist if ``find_unredacted`` still finds
anything. Files are written with ``mkstemp`` (mode 0600), ``fsync`` and ``os.replace``.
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


def _usage_total(node: object) -> int | None:
    if type(node) is dict:
        usage = node.get("usage")
        if type(usage) is dict and all(type(usage.get(k)) is int for k in _USAGE_KEYS):
            return sum(int(usage[k]) for k in _USAGE_KEYS)
        for value in node.values():
            found = _usage_total(value)
            if found is not None:
                return found
    return None


_JSON_LINE: Final[re.Pattern[str]] = re.compile(r"^\s*\{.*\}\s*$")


def count_tokens(stdout: bytes) -> int | None:
    """Sum ``usage.input_tokens + usage.output_tokens`` over JSON lines of agent output.

    Covers ``claude --output-format json``/``stream-json`` and ``codex exec --json``. Returns
    ``None`` when no usage is reported, so the caller can charge the full budget instead.
    """
    total: int | None = None
    for line in stdout.decode("utf-8", errors="replace").splitlines():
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


def write_run_record(record: AgentRunRecord, repo_root: Path) -> Path:
    """Write ``record`` to ``<repo_root>/evidence/agent-runs/<run_id>.json`` and return it."""
    if type(record) is not AgentRunRecord:
        raise TypeError("write_run_record expects an AgentRunRecord")
    if RUN_ID_PATTERN.fullmatch(record.run_id) is None:
        raise RunnerError("refusing to write a record with an invalid run id")
    path = repo_root / AGENT_RUNS_DIR / f"{record.run_id}.json"
    try:
        write_json_atomic(path, record.to_dict())
    except OSError as exc:
        raise RunnerError(f"cannot write run record ({type(exc).__name__})") from None
    return path
