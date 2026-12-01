"""Persistent JSON attempt ledger, atomic writes, session locking and resume rules (P3-03).

All filesystem operations fail closed and are authorized through ``harness.policy.evaluate``
under the Level 2 (``AutonomyLevel.EXECUTE_LOCAL``) ceiling defined in ADR 0004.
"""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from types import TracebackType
from typing import Any, Final

from harness.actions import Action
from harness.autonomy import AutonomyLevel
from harness.policy import Decision, Verdict, evaluate

__all__ = [
    "DEFAULT_STOP_FILENAME",
    "LEDGER_SCHEMA_VERSION",
    "MAX_LOOP_AUTONOMY",
    "AttemptOutcome",
    "AttemptRecord",
    "LedgerCorruptionError",
    "LedgerError",
    "LoopLedger",
    "LoopStatus",
    "PlanBinding",
    "PlanBindingError",
    "PolicyDeniedError",
    "SessionLock",
    "SessionLockError",
    "StepRecord",
    "StepStateError",
    "StepStatus",
    "authorize_loop_action",
    "load_ledger",
    "save_ledger_atomic",
]

LEDGER_SCHEMA_VERSION: Final[str] = "1"
"""Schema version persisted in every JSON attempt ledger."""
DEFAULT_STOP_FILENAME: Final[str] = "stop.md"
"""Default sentinel filename that halts the loop when present."""
MAX_LOOP_AUTONOMY: Final[AutonomyLevel] = AutonomyLevel.EXECUTE_LOCAL
"""Hard autonomy ceiling for the P3-03 loop controller (Level 2 only)."""

_LOCK_FILE_MODE: Final[int] = 0o600
_LOCK_TOKEN_BYTES: Final[int] = 16


class LedgerError(Exception):
    """Base error for persistent loop state failures."""


class LedgerCorruptionError(LedgerError):
    """Raised when a ledger file or payload violates schema or type invariants."""


class PlanBindingError(LedgerError):
    """Raised when a ledger does not match the expected plan binding."""


class StepStateError(LedgerError):
    """Raised on invalid step transitions, such as re-dispatching a completed step."""


class SessionLockError(LedgerError):
    """Raised when a loop session lock is already held or cannot be acquired."""


class PolicyDeniedError(LedgerError):
    """Raised when ``harness.policy.evaluate`` does not allow a loop action."""

    def __init__(self, decision: Decision) -> None:
        super().__init__(f"policy denied {decision.action}: {decision.reason}")
        self.decision = decision


class StepStatus(StrEnum):
    """Lifecycle status of an individual plan step inside the ledger."""

    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"


class AttemptOutcome(StrEnum):
    """Result recorded after a single fresh-context loop iteration."""

    PASSED = "passed"
    FAILED = "failed"
    BLOCKED = "blocked"


class LoopStatus(StrEnum):
    """Overall status of a loop run persisted on disk."""

    RUNNING = "running"
    COMPLETED = "completed"
    STOPPED = "stopped"
    HALTED = "halted"


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _parse_utc_timestamp(value: object, field: str) -> datetime:
    if type(value) is not str or not value.strip():
        raise LedgerCorruptionError(f"{field} must be a non-empty ISO-8601 timestamp string")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise LedgerCorruptionError(f"{field} is not a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise LedgerCorruptionError(f"{field} must include timezone information")
    return parsed


def _require_non_empty_str(value: object, field: str) -> str:
    if type(value) is not str or not value.strip():
        raise LedgerCorruptionError(f"{field} must be a non-empty string")
    return value


def _require_str(value: object, field: str) -> str:
    if type(value) is not str:
        raise LedgerCorruptionError(f"{field} must be a string")
    return value


def _require_optional_non_empty_str(value: object, field: str) -> str | None:
    if value is None:
        return None
    return _require_non_empty_str(value, field)


def _require_int(value: object, field: str, *, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:
        raise LedgerCorruptionError(f"{field} must be an int >= {minimum}")
    return value


def _require_dict(value: object, field: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise LedgerCorruptionError(f"{field} must be a JSON object")
    out: dict[str, object] = {}
    for key, item in value.items():
        if type(key) is not str:
            raise LedgerCorruptionError(f"{field} keys must be strings")
        out[key] = item
    return out


def _require_list(value: object, field: str) -> list[object]:
    if not isinstance(value, list):
        raise LedgerCorruptionError(f"{field} must be a JSON array")
    return list(value)


def authorize_loop_action(
    action: Action,
    granted: AutonomyLevel = MAX_LOOP_AUTONOMY,
) -> Decision:
    """Evaluate ``action`` via P3-01 under the P3-03 Level 2 ceiling.

    Never allows ``granted`` above ``MAX_LOOP_AUTONOMY`` and never passes ``human_approved=True``.
    Raises ``PolicyDeniedError`` unless the verdict is ``Verdict.ALLOW``.
    """
    if type(granted) is not AutonomyLevel:
        decision = evaluate(action, granted, human_approved=False)
        raise PolicyDeniedError(decision)
    if granted > MAX_LOOP_AUTONOMY:
        raise ValueError(
            f"P3-03 loop controller is Level 2 only (max {MAX_LOOP_AUTONOMY.name}), "
            f"got {granted.name}"
        )
    decision = evaluate(action, granted, human_approved=False)
    if decision.verdict is not Verdict.ALLOW:
        raise PolicyDeniedError(decision)
    return decision


@dataclass(frozen=True, slots=True)
class PlanBinding:
    """Immutable link tying a ledger to a single plan identifier and content digest."""

    plan_id: str
    plan_hash: str

    def __post_init__(self) -> None:
        _require_non_empty_str(self.plan_id, "binding.plan_id")
        _require_non_empty_str(self.plan_hash, "binding.plan_hash")

    def to_dict(self) -> dict[str, str]:
        """Serialize binding into a JSON-safe dictionary."""
        return {"plan_id": self.plan_id, "plan_hash": self.plan_hash}

    @classmethod
    def from_dict(cls, raw: object) -> PlanBinding:
        """Parse and validate a ``PlanBinding`` from decoded JSON."""
        data = _require_dict(raw, "binding")
        return cls(
            plan_id=_require_non_empty_str(data.get("plan_id"), "binding.plan_id"),
            plan_hash=_require_non_empty_str(data.get("plan_hash"), "binding.plan_hash"),
        )


@dataclass(frozen=True, slots=True)
class StepRecord:
    """Persistent execution state for one step of the bound plan."""

    step_id: str
    status: StepStatus = StepStatus.PENDING
    completed_commit: str | None = None
    attempts: int = 0

    def __post_init__(self) -> None:
        _require_non_empty_str(self.step_id, "step.step_id")
        if type(self.status) is not StepStatus:
            raise LedgerCorruptionError("step.status must be a StepStatus")
        _require_optional_non_empty_str(self.completed_commit, "step.completed_commit")
        _require_int(self.attempts, "step.attempts", minimum=0)
        if self.status is not StepStatus.COMPLETED and self.completed_commit is not None:
            raise LedgerCorruptionError("only completed steps may record completed_commit")

    def to_dict(self) -> dict[str, Any]:
        """Serialize step state into a JSON-safe dictionary."""
        return {
            "step_id": self.step_id,
            "status": self.status.value,
            "completed_commit": self.completed_commit,
            "attempts": self.attempts,
        }

    @classmethod
    def from_dict(cls, raw: object) -> StepRecord:
        """Parse and validate a ``StepRecord`` from decoded JSON."""
        data = _require_dict(raw, "step")
        raw_status = _require_non_empty_str(data.get("status"), "step.status")
        try:
            status = StepStatus(raw_status)
        except ValueError as exc:
            raise LedgerCorruptionError(f"unknown step.status: {raw_status!r}") from exc
        return cls(
            step_id=_require_non_empty_str(data.get("step_id"), "step.step_id"),
            status=status,
            completed_commit=_require_optional_non_empty_str(
                data.get("completed_commit"),
                "step.completed_commit",
            ),
            attempts=_require_int(data.get("attempts"), "step.attempts", minimum=0),
        )


@dataclass(frozen=True, slots=True)
class AttemptRecord:
    """Immutable receipt of one fresh-context iteration inside the loop."""

    iteration: int
    step_id: str
    started_at: str
    finished_at: str
    outcome: AttemptOutcome
    tokens_used: int
    head_sha: str
    state_fingerprint: str
    policy_decisions: tuple[dict[str, Any], ...] = ()
    summary: str = ""

    def __post_init__(self) -> None:
        _require_int(self.iteration, "attempt.iteration", minimum=1)
        _require_non_empty_str(self.step_id, "attempt.step_id")
        started = _parse_utc_timestamp(self.started_at, "attempt.started_at")
        finished = _parse_utc_timestamp(self.finished_at, "attempt.finished_at")
        if finished < started:
            raise LedgerCorruptionError("attempt.finished_at cannot precede attempt.started_at")
        if type(self.outcome) is not AttemptOutcome:
            raise LedgerCorruptionError("attempt.outcome must be an AttemptOutcome")
        _require_int(self.tokens_used, "attempt.tokens_used", minimum=0)
        _require_non_empty_str(self.head_sha, "attempt.head_sha")
        _require_non_empty_str(self.state_fingerprint, "attempt.state_fingerprint")
        _require_str(self.summary, "attempt.summary")
        if type(self.policy_decisions) is not tuple:
            raise LedgerCorruptionError("attempt.policy_decisions must be a tuple")
        for receipt in self.policy_decisions:
            _require_dict(receipt, "attempt.policy_decisions[]")

    def to_dict(self) -> dict[str, Any]:
        """Serialize attempt receipt into a JSON-safe dictionary."""
        return {
            "iteration": self.iteration,
            "step_id": self.step_id,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "outcome": self.outcome.value,
            "tokens_used": self.tokens_used,
            "head_sha": self.head_sha,
            "state_fingerprint": self.state_fingerprint,
            "policy_decisions": [dict(receipt) for receipt in self.policy_decisions],
            "summary": self.summary,
        }

    @classmethod
    def from_dict(cls, raw: object) -> AttemptRecord:
        """Parse and validate an ``AttemptRecord`` from decoded JSON."""
        data = _require_dict(raw, "attempt")
        raw_outcome = _require_non_empty_str(data.get("outcome"), "attempt.outcome")
        try:
            outcome = AttemptOutcome(raw_outcome)
        except ValueError as exc:
            raise LedgerCorruptionError(f"unknown attempt.outcome: {raw_outcome!r}") from exc
        raw_decisions = _require_list(
            data.get("policy_decisions", []),
            "attempt.policy_decisions",
        )
        decisions = tuple(
            _require_dict(item, "attempt.policy_decisions[]") for item in raw_decisions
        )
        return cls(
            iteration=_require_int(data.get("iteration"), "attempt.iteration", minimum=1),
            step_id=_require_non_empty_str(data.get("step_id"), "attempt.step_id"),
            started_at=_require_non_empty_str(data.get("started_at"), "attempt.started_at"),
            finished_at=_require_non_empty_str(data.get("finished_at"), "attempt.finished_at"),
            outcome=outcome,
            tokens_used=_require_int(data.get("tokens_used"), "attempt.tokens_used", minimum=0),
            head_sha=_require_non_empty_str(data.get("head_sha"), "attempt.head_sha"),
            state_fingerprint=_require_non_empty_str(
                data.get("state_fingerprint"),
                "attempt.state_fingerprint",
            ),
            policy_decisions=decisions,
            summary=_require_str(data.get("summary", ""), "attempt.summary"),
        )


@dataclass(frozen=True, slots=True)
class LoopLedger:
    """Versioned, immutable attempt ledger bound to a plan."""

    binding: PlanBinding
    steps: tuple[StepRecord, ...]
    created_at: str
    updated_at: str
    status: LoopStatus = LoopStatus.RUNNING
    attempts: tuple[AttemptRecord, ...] = ()
    schema_version: str = LEDGER_SCHEMA_VERSION

    def __post_init__(self) -> None:
        self._validate_metadata()
        step_ids = self._validate_steps()
        self._validate_attempts(step_ids)

    def _validate_metadata(self) -> None:
        if self.schema_version != LEDGER_SCHEMA_VERSION:
            raise LedgerCorruptionError(
                f"unsupported ledger schema_version: {self.schema_version!r}"
            )
        if type(self.binding) is not PlanBinding:
            raise LedgerCorruptionError("ledger.binding must be a PlanBinding")
        if type(self.status) is not LoopStatus:
            raise LedgerCorruptionError("ledger.status must be a LoopStatus")
        created = _parse_utc_timestamp(self.created_at, "ledger.created_at")
        updated = _parse_utc_timestamp(self.updated_at, "ledger.updated_at")
        if updated < created:
            raise LedgerCorruptionError("ledger.updated_at cannot precede ledger.created_at")

    def _validate_steps(self) -> set[str]:
        if type(self.steps) is not tuple or not self.steps:
            raise LedgerCorruptionError("ledger.steps must be a non-empty tuple of StepRecord")
        step_ids: set[str] = set()
        for step in self.steps:
            if type(step) is not StepRecord:
                raise LedgerCorruptionError("ledger.steps must contain StepRecord instances")
            if step.step_id in step_ids:
                raise LedgerCorruptionError(f"duplicate step_id in ledger: {step.step_id!r}")
            step_ids.add(step.step_id)
        return step_ids

    def _validate_attempts(self, step_ids: set[str]) -> None:
        if type(self.attempts) is not tuple:
            raise LedgerCorruptionError("ledger.attempts must be a tuple of AttemptRecord")
        for expected_iter, attempt in enumerate(self.attempts, start=1):
            if type(attempt) is not AttemptRecord:
                raise LedgerCorruptionError("ledger.attempts must contain AttemptRecord instances")
            if attempt.iteration != expected_iter:
                raise LedgerCorruptionError(
                    f"attempt iteration sequence broken: expected {expected_iter}, "
                    f"got {attempt.iteration}"
                )
            if attempt.step_id not in step_ids:
                raise LedgerCorruptionError(
                    f"attempt references unknown step_id {attempt.step_id!r}"
                )

    @property
    def total_iterations(self) -> int:
        """Total iterations recorded in this ledger."""
        return len(self.attempts)

    @property
    def total_tokens(self) -> int:
        """Cumulative token usage across all recorded attempts."""
        return sum(attempt.tokens_used for attempt in self.attempts)

    @property
    def completed_step_ids(self) -> frozenset[str]:
        """Set of step identifiers already marked ``COMPLETED``."""
        return frozenset(step.step_id for step in self.steps if step.status is StepStatus.COMPLETED)

    def assert_plan_binding(self, expected: PlanBinding) -> None:
        """Fail closed if this ledger is bound to a different plan or hash."""
        if self.binding != expected:
            raise PlanBindingError(
                f"ledger bound to {self.binding.plan_id}@{self.binding.plan_hash}, "
                f"expected {expected.plan_id}@{expected.plan_hash}"
            )

    def next_dispatchable_step(self) -> StepRecord | None:
        """Return the first non-completed step, never re-dispatching completed steps."""
        for step in self.steps:
            if step.status is not StepStatus.COMPLETED:
                return step
        return None

    def with_status(self, status: LoopStatus, *, updated_at: str) -> LoopLedger:
        """Return a new ledger with an updated overall ``LoopStatus``."""
        return LoopLedger(
            binding=self.binding,
            steps=self.steps,
            created_at=self.created_at,
            updated_at=updated_at,
            status=status,
            attempts=self.attempts,
            schema_version=self.schema_version,
        )

    def reconcile_git_log(
        self,
        verified_commits: Mapping[str, str],
        *,
        updated_at: str,
    ) -> LoopLedger:
        """Reconcile ledger step completion against verified commits from ``git log``.

        Resume rule: persisted ledger state plus ``git log`` win over recollection.
        Any step with a verified commit in ``git log`` is promoted to ``COMPLETED``;
        already completed steps are never reverted.
        """
        changed = False
        reconciled: list[StepRecord] = []
        for step in self.steps:
            commit_sha = verified_commits.get(step.step_id)
            if commit_sha is not None and step.status is not StepStatus.COMPLETED:
                reconciled.append(
                    StepRecord(
                        step_id=step.step_id,
                        status=StepStatus.COMPLETED,
                        completed_commit=commit_sha,
                        attempts=step.attempts,
                    )
                )
                changed = True
            else:
                reconciled.append(step)
        if not changed:
            return self
        return LoopLedger(
            binding=self.binding,
            steps=tuple(reconciled),
            created_at=self.created_at,
            updated_at=updated_at,
            status=self.status,
            attempts=self.attempts,
            schema_version=self.schema_version,
        )

    def record_attempt(
        self,
        attempt: AttemptRecord,
        *,
        updated_at: str,
        mark_step_status: StepStatus | None = None,
    ) -> LoopLedger:
        """Append ``attempt`` and update the target step without re-dispatching completed steps."""
        expected_iteration = len(self.attempts) + 1
        if attempt.iteration != expected_iteration:
            raise LedgerCorruptionError(
                f"expected attempt.iteration={expected_iteration}, got {attempt.iteration}"
            )
        found = False
        updated_steps: list[StepRecord] = []
        for step in self.steps:
            if step.step_id != attempt.step_id:
                updated_steps.append(step)
                continue
            found = True
            if step.status is StepStatus.COMPLETED:
                raise StepStateError(
                    f"step {step.step_id!r} is already completed and must never be re-dispatched"
                )
            next_status = _resolve_step_status(attempt.outcome, mark_step_status)
            completed_commit = attempt.head_sha if next_status is StepStatus.COMPLETED else None
            updated_steps.append(
                StepRecord(
                    step_id=step.step_id,
                    status=next_status,
                    completed_commit=completed_commit,
                    attempts=step.attempts + 1,
                )
            )
        if not found:
            raise StepStateError(f"unknown step_id {attempt.step_id!r}")
        all_done = all(step.status is StepStatus.COMPLETED for step in updated_steps)
        next_loop_status = LoopStatus.COMPLETED if all_done else self.status
        return LoopLedger(
            binding=self.binding,
            steps=tuple(updated_steps),
            created_at=self.created_at,
            updated_at=updated_at,
            status=next_loop_status,
            attempts=(*self.attempts, attempt),
            schema_version=self.schema_version,
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full ledger into a deterministic, JSON-safe dictionary."""
        return {
            "schema_version": self.schema_version,
            "binding": self.binding.to_dict(),
            "status": self.status.value,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "steps": [step.to_dict() for step in self.steps],
            "attempts": [attempt.to_dict() for attempt in self.attempts],
        }

    @classmethod
    def from_dict(cls, raw: object) -> LoopLedger:
        """Parse and validate a ``LoopLedger`` from decoded JSON, failing closed."""
        data = _require_dict(raw, "ledger")
        schema_version = _require_non_empty_str(
            data.get("schema_version"),
            "ledger.schema_version",
        )
        raw_status = _require_non_empty_str(data.get("status"), "ledger.status")
        try:
            status = LoopStatus(raw_status)
        except ValueError as exc:
            raise LedgerCorruptionError(f"unknown ledger.status: {raw_status!r}") from exc
        raw_steps = _require_list(data.get("steps"), "ledger.steps")
        raw_attempts = _require_list(data.get("attempts", []), "ledger.attempts")
        return cls(
            schema_version=schema_version,
            binding=PlanBinding.from_dict(data.get("binding")),
            status=status,
            created_at=_require_non_empty_str(data.get("created_at"), "ledger.created_at"),
            updated_at=_require_non_empty_str(data.get("updated_at"), "ledger.updated_at"),
            steps=tuple(StepRecord.from_dict(item) for item in raw_steps),
            attempts=tuple(AttemptRecord.from_dict(item) for item in raw_attempts),
        )


def _resolve_step_status(
    outcome: AttemptOutcome,
    override: StepStatus | None,
) -> StepStatus:
    if override is not None:
        return override
    if outcome is AttemptOutcome.PASSED:
        return StepStatus.COMPLETED
    if outcome is AttemptOutcome.FAILED:
        return StepStatus.FAILED
    return StepStatus.IN_PROGRESS


def save_ledger_atomic(
    path: Path,
    ledger: LoopLedger,
    *,
    granted: AutonomyLevel = MAX_LOOP_AUTONOMY,
) -> Decision:
    """Persist ``ledger`` atomically via temporary file + ``os.fsync`` + ``os.replace``.

    Authorized through ``harness.policy.evaluate(Action.EDIT_FILES, granted)``.
    """
    decision = authorize_loop_action(Action.EDIT_FILES, granted)
    payload = json.dumps(ledger.to_dict(), indent=2, sort_keys=True) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise
    return decision


def load_ledger(
    path: Path,
    *,
    expected_binding: PlanBinding | None = None,
    granted: AutonomyLevel = MAX_LOOP_AUTONOMY,
) -> LoopLedger:
    """Load and validate a persisted ledger, failing closed on corruption or binding mismatch."""
    authorize_loop_action(Action.READ_REPOSITORY, granted)
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise LedgerCorruptionError(f"cannot read ledger at {path}: {exc}") from exc
    try:
        parsed: object = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise LedgerCorruptionError(f"corrupt JSON ledger at {path}: {exc.msg}") from exc
    ledger = LoopLedger.from_dict(parsed)
    if expected_binding is not None:
        ledger.assert_plan_binding(expected_binding)
    return ledger


class SessionLock:
    """Exclusive atomic lockfile preventing concurrent loop runs against the same ledger."""

    def __init__(
        self,
        lock_path: Path,
        plan_id: str,
        *,
        now_iso: Callable[[], str] = _utc_now_iso,
        granted: AutonomyLevel = MAX_LOOP_AUTONOMY,
    ) -> None:
        self._lock_path = lock_path
        self._plan_id = _require_non_empty_str(plan_id, "lock.plan_id")
        self._now_iso = now_iso
        self._granted = granted
        self._token = secrets.token_hex(_LOCK_TOKEN_BYTES)
        self._acquired = False

    def acquire(self) -> Decision:
        """Atomically create the lockfile or raise ``SessionLockError`` if already held."""
        decision = authorize_loop_action(Action.EDIT_FILES, self._granted)
        self._lock_path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        try:
            fd = os.open(self._lock_path, flags, _LOCK_FILE_MODE)
        except FileExistsError as exc:
            raise SessionLockError(f"session lock already held: {self._lock_path}") from exc
        payload = json.dumps(
            {
                "plan_id": self._plan_id,
                "pid": os.getpid(),
                "acquired_at": self._now_iso(),
                "token": self._token,
            },
            sort_keys=True,
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload + "\n")
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            with contextlib.suppress(OSError):
                self._lock_path.unlink()
            raise
        self._acquired = True
        return decision

    def release(self) -> None:
        """Release the lockfile only if this instance still owns its token."""
        if not self._acquired:
            return
        try:
            raw: object = json.loads(self._lock_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            self._acquired = False
            return
        if isinstance(raw, dict) and raw.get("token") == self._token:
            with contextlib.suppress(OSError):
                self._lock_path.unlink()
        self._acquired = False

    def __enter__(self) -> SessionLock:
        self.acquire()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.release()
