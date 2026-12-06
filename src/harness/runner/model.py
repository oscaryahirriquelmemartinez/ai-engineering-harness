"""Data model of the P3-05 agent CLI runner (ADR 0006 part 2).

Every type is a frozen, slotted, keyword-only dataclass whose ``__post_init__`` rejects
mistyped or inconsistent values. ``AgentRunRecord`` additionally refuses to exist while any
of its strings would still be changed by the P3-04 ``Redactor``, so an unredacted record can
never be logged or written.
"""

import math
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final, cast

from harness.agents import ArgvEvaluation
from harness.evidence.package import FileChange
from harness.evidence.redaction import RedactionCounts, find_unredacted
from harness.policy import POLICY_VERSION, Decision

__all__ = [
    "DEFAULT_GRACE_SECONDS",
    "DEFAULT_MAX_OUTPUT_BYTES",
    "MAX_GRACE_SECONDS",
    "MAX_OUTPUT_BYTES",
    "MAX_TIMEOUT_SECONDS",
    "RECORD_SCHEMA_VERSION",
    "RUN_ID_PATTERN",
    "AgentRunRecord",
    "CleanupReport",
    "ProcessOutcome",
    "RunLimits",
    "RunStatus",
    "RunnerError",
]

RECORD_SCHEMA_VERSION: Final[str] = "1.0.0"
"""Version of ``AgentRunRecord.to_dict()``."""
MAX_TIMEOUT_SECONDS: Final[float] = 3600.0
"""Longest wall-clock limit one agent process may get."""
DEFAULT_GRACE_SECONDS: Final[float] = 5.0
"""Time between ``SIGTERM`` and ``SIGKILL`` of the process group."""
MAX_GRACE_SECONDS: Final[float] = 60.0
DEFAULT_MAX_OUTPUT_BYTES: Final[int] = 4 * 1024 * 1024
"""Bytes kept per stream; more output kills the process group (``OUTPUT_LIMIT``)."""
MAX_OUTPUT_BYTES: Final[int] = 64 * 1024 * 1024
RUN_ID_PATTERN: Final[re.Pattern[str]] = re.compile(r"[0-9a-f]{32}")
"""A run id: 32 lowercase hex characters, never a path component like ``..``."""


class RunnerError(Exception):
    """A run was refused or could not be set up; the message never holds argv or output."""


class RunStatus(StrEnum):
    """How an agent process ended."""

    COMPLETED = "completed"
    NONZERO_EXIT = "nonzero_exit"
    TIMED_OUT = "timed_out"
    CANCELLED = "cancelled"
    OUTPUT_LIMIT = "output_limit"
    BUDGET_EXCEEDED = "budget_exceeded"
    SPAWN_FAILED = "spawn_failed"


def _seconds(owner: str, name: str, value: object, maximum: float) -> float:
    if type(value) not in (int, float):
        raise TypeError(f"{owner}.{name} must be a number of seconds")
    seconds = float(cast(float, value))
    if not math.isfinite(seconds) or not 0.0 < seconds <= maximum:
        raise ValueError(f"{owner}.{name} must be finite, > 0 and <= {maximum:g}")
    return seconds


def _count(owner: str, name: str, value: object, *, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:
        raise ValueError(f"{owner}.{name} must be an int >= {minimum}")
    return value


@dataclass(frozen=True, slots=True, kw_only=True)
class RunLimits:
    """Per-invocation limits. ``timeout_seconds`` and ``max_tokens`` have no default."""

    timeout_seconds: float
    max_tokens: int
    grace_seconds: float = DEFAULT_GRACE_SECONDS
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES

    def __post_init__(self) -> None:
        """Reject missing, non-finite, non-positive or excessive limits."""
        _seconds("RunLimits", "timeout_seconds", self.timeout_seconds, MAX_TIMEOUT_SECONDS)
        _seconds("RunLimits", "grace_seconds", self.grace_seconds, MAX_GRACE_SECONDS)
        _count("RunLimits", "max_tokens", self.max_tokens, minimum=1)
        _count("RunLimits", "max_output_bytes", self.max_output_bytes, minimum=1)
        if self.max_output_bytes > MAX_OUTPUT_BYTES:
            raise ValueError(f"RunLimits.max_output_bytes must be <= {MAX_OUTPUT_BYTES}")

    def to_dict(self) -> dict[str, Any]:
        """JSON-safe view."""
        return {
            "timeout_seconds": float(self.timeout_seconds),
            "grace_seconds": float(self.grace_seconds),
            "max_tokens": self.max_tokens,
            "max_output_bytes": self.max_output_bytes,
        }


@dataclass(frozen=True, slots=True, kw_only=True)
class ProcessOutcome:
    """Raw result of one confined process; ``stdout``/``stderr`` are not yet redacted."""

    status: RunStatus
    exit_code: int | None
    signal: int | None
    stdout: bytes
    stderr: bytes
    stdout_truncated: bool
    stderr_truncated: bool
    duration_seconds: float
    group_killed: bool

    def __post_init__(self) -> None:
        """Reject inconsistent outcomes."""
        if type(self.status) is not RunStatus:
            raise TypeError("ProcessOutcome.status must be a RunStatus")
        if type(self.stdout) is not bytes or type(self.stderr) is not bytes:
            raise TypeError("ProcessOutcome output must be bytes")
        if self.exit_code is not None and self.signal is not None:
            raise ValueError("ProcessOutcome cannot have both an exit code and a signal")
        if self.status is RunStatus.COMPLETED and self.exit_code != 0:
            raise ValueError("ProcessOutcome COMPLETED needs exit code 0")
        if self.duration_seconds < 0:
            raise ValueError("ProcessOutcome.duration_seconds must not be negative")


@dataclass(frozen=True, slots=True, kw_only=True)
class CleanupReport:
    """What the ``finally`` cleanup of one sandbox achieved; ``errors`` are fixed codes."""

    run_root_removed: bool
    worktree_pruned: bool
    errors: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """Reject mistyped reports."""
        if type(self.run_root_removed) is not bool or type(self.worktree_pruned) is not bool:
            raise TypeError("CleanupReport flags must be bool")
        if type(self.errors) is not tuple or any(type(e) is not str for e in self.errors):
            raise TypeError("CleanupReport.errors must be a tuple of str")

    @property
    def clean(self) -> bool:
        """Whether nothing of the sandbox is left behind."""
        return self.run_root_removed and self.worktree_pruned and not self.errors

    def to_dict(self) -> dict[str, Any]:
        """JSON-safe view."""
        return {
            "run_root_removed": self.run_root_removed,
            "worktree_pruned": self.worktree_pruned,
            "errors": list(self.errors),
        }


@dataclass(frozen=True, slots=True, kw_only=True)
class AgentRunRecord:
    """Redacted, structured receipt of one agent run (P3-04 capture, schema 1.0.0).

    It holds the argv receipt (which never contains argument values), the policy decisions
    (including the lease that satisfied rule 3), the redacted and truncated output, the
    diff the agent left, and the cleanup report. Construction fails if any string would
    still be changed by the default ``Redactor``.
    """

    run_id: str
    status: RunStatus
    exit_code: int | None
    signal: int | None
    duration_seconds: float
    limits: RunLimits
    evaluation: ArgvEvaluation
    decisions: tuple[Decision, ...]
    stdout: str
    stderr: str
    stdout_truncated: bool
    stderr_truncated: bool
    redactions: RedactionCounts
    tokens_used: int
    tokens_measured: bool
    base_sha: str
    head_after: str | None
    diff: tuple[FileChange, ...]
    cleanup: CleanupReport

    def __post_init__(self) -> None:
        """Reject mistyped records and any record that still holds a redactable string."""
        if type(self.run_id) is not str or RUN_ID_PATTERN.fullmatch(self.run_id) is None:
            raise ValueError("AgentRunRecord.run_id must be 32 lowercase hex characters")
        if type(self.status) is not RunStatus:
            raise TypeError("AgentRunRecord.status must be a RunStatus")
        if type(self.limits) is not RunLimits or type(self.evaluation) is not ArgvEvaluation:
            raise TypeError("AgentRunRecord.limits/evaluation have the wrong type")
        if type(self.decisions) is not tuple or any(
            type(d) is not Decision for d in self.decisions
        ):
            raise TypeError("AgentRunRecord.decisions must be a tuple of Decision")
        if type(self.cleanup) is not CleanupReport:
            raise TypeError("AgentRunRecord.cleanup must be a CleanupReport")
        _count("AgentRunRecord", "tokens_used", self.tokens_used)
        leaks = find_unredacted(self.to_dict())
        if leaks:
            raise ValueError(f"AgentRunRecord holds unredacted text at {', '.join(leaks)}")

    @property
    def timed_out(self) -> bool:
        """Whether the wall-clock limit ended the run."""
        return self.status is RunStatus.TIMED_OUT

    @property
    def approval_source(self) -> str:
        """What satisfied rule 3 for ``invoke_agent_cli`` (``none`` if not Level 3)."""
        sources = {d.approval_source for d in self.evaluation.decisions} - {"none"}
        return sources.pop() if len(sources) == 1 else "none"

    @property
    def lease_id(self) -> str | None:
        """The plan lease that satisfied rule 3, if any."""
        ids = {d.lease_id for d in self.evaluation.decisions if d.lease_id is not None}
        return ids.pop() if len(ids) == 1 else None

    def to_dict(self) -> dict[str, Any]:
        """Canonical JSON-safe view, written to ``evidence/agent-runs/<run_id>.json``."""
        return {
            "schema_version": RECORD_SCHEMA_VERSION,
            "policy_version": POLICY_VERSION,
            "run_id": self.run_id,
            "status": self.status.value,
            "timed_out": self.timed_out,
            "exit_code": self.exit_code,
            "signal": self.signal,
            "duration_seconds": round(float(self.duration_seconds), 3),
            "limits": self.limits.to_dict(),
            "approval_source": self.approval_source,
            "lease_id": self.lease_id,
            "argv": self.evaluation.to_dict(),
            "decisions": [decision.to_dict() for decision in self.decisions],
            "output": {
                "stdout": self.stdout,
                "stderr": self.stderr,
                "stdout_truncated": self.stdout_truncated,
                "stderr_truncated": self.stderr_truncated,
                "redactions": self.redactions.to_dict(),
            },
            "tokens_used": self.tokens_used,
            "tokens_measured": self.tokens_measured,
            "base_sha": self.base_sha,
            "head_after": self.head_after,
            "diff": [change.to_dict() for change in self.diff],
            "cleanup": self.cleanup.to_dict(),
        }
