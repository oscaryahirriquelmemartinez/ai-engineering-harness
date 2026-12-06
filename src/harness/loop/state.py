"""Persistent JSON attempt ledger, atomic writes, session locking and resume rules (P3-03).

All filesystem operations fail closed and are authorized through ``harness.policy.evaluate``
under the Level 2 (``AutonomyLevel.EXECUTE_LOCAL``) ceiling defined in ADR 0004.

Boundaries are strict: decoded JSON must carry exactly the expected keys, ``bool`` is never
accepted as ``int``, timestamps must be timezone-aware, ``NaN``/``Infinity`` and duplicate
keys are rejected, and every persisted P3-01 decision receipt must rebuild into a valid
``harness.policy.Decision`` whose ``to_dict()`` reproduces it exactly.
"""

from __future__ import annotations

import contextlib
import dataclasses
import json
import os
import secrets
import tempfile
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from types import TracebackType
from typing import Any, Final, cast, get_args

from harness.actions import Action
from harness.autonomy import AutonomyLevel
from harness.policy import ApprovalSource, Decision, PolicyRule, Verdict, evaluate

__all__ = [
    "DEFAULT_STOP_FILENAME",
    "LEDGER_SCHEMA_VERSION",
    "MAX_LOOP_AUTONOMY",
    "POLICY_RULES",
    "AttemptOutcome",
    "AttemptRecord",
    "LedgerCorruptionError",
    "LedgerError",
    "LedgerNotFoundError",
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
    "decision_from_dict",
    "load_ledger",
    "save_ledger_atomic",
]

LEDGER_SCHEMA_VERSION: Final[str] = "1"
"""Schema version persisted in every JSON attempt ledger."""
DEFAULT_STOP_FILENAME: Final[str] = "stop.md"
"""Default sentinel filename that halts the loop when present."""
MAX_LOOP_AUTONOMY: Final[AutonomyLevel] = AutonomyLevel.EXECUTE_LOCAL
"""Hard autonomy ceiling for the P3-03 loop controller (Level 2 only)."""
POLICY_RULES: Final[tuple[PolicyRule, ...]] = (
    "forbidden",
    "ceiling",
    "approval",
    "allow",
    "invalid_input",
    "internal_error",
)
"""Every ``harness.policy.PolicyRule`` value, used to parse persisted decision receipts."""

_LOCK_FILE_MODE: Final[int] = 0o600
_LOCK_TOKEN_BYTES: Final[int] = 16

_BINDING_KEYS: Final[frozenset[str]] = frozenset({"plan_id", "plan_hash"})
_STEP_KEYS: Final[frozenset[str]] = frozenset({"step_id", "status", "completed_commit", "attempts"})
_ATTEMPT_KEYS: Final[frozenset[str]] = frozenset(
    {
        "iteration",
        "step_id",
        "started_at",
        "finished_at",
        "outcome",
        "tokens_used",
        "head_sha",
        "state_fingerprint",
        "policy_decisions",
        "summary",
    }
)
_LEDGER_KEYS: Final[frozenset[str]] = frozenset(
    {"schema_version", "binding", "status", "created_at", "updated_at", "steps", "attempts"}
)
_LEGACY_DECISION_KEYS: Final[frozenset[str]] = frozenset(
    {
        "action",
        "verdict",
        "granted",
        "granted_level",
        "required",
        "required_level",
        "human_approved",
        "rule",
        "reason",
        "missing_requirements",
        "policy_version",
        "schema_version",
    }
)
_DECISION_KEYS: Final[frozenset[str]] = _LEGACY_DECISION_KEYS | {"approval_source", "lease_id"}
_LEGACY_DECISION_SCHEMA: Final[str] = "1"


class LedgerError(Exception):
    """Base error for persistent loop state failures."""


class LedgerCorruptionError(LedgerError):
    """Raised when a ledger file or payload violates schema or type invariants."""


class LedgerNotFoundError(LedgerError):
    """Raised when no ledger exists at the configured path."""


class PlanBindingError(LedgerError):
    """Raised when a ledger does not match the expected plan binding."""


class StepStateError(LedgerError):
    """Raised on invalid step transitions, such as re-dispatching a completed step."""


class SessionLockError(LedgerError):
    """Raised when a loop session lock is already held, lost or cannot be acquired."""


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


def _require_bool(value: object, field: str) -> bool:
    if type(value) is not bool:
        raise LedgerCorruptionError(f"{field} must be a bool")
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
    if type(value) is not dict:
        raise LedgerCorruptionError(f"{field} must be a JSON object")
    out: dict[str, object] = {}
    for key, item in value.items():
        if type(key) is not str:
            raise LedgerCorruptionError(f"{field} keys must be strings")
        out[key] = item
    return out


def _require_keys(raw: object, field: str, expected: frozenset[str]) -> dict[str, object]:
    data = _require_dict(raw, field)
    missing = sorted(expected - data.keys())
    unknown = sorted(data.keys() - expected)
    if missing or unknown:
        raise LedgerCorruptionError(f"{field} keys mismatch: missing={missing}, unknown={unknown}")
    return data


def _require_list(value: object, field: str) -> list[object]:
    if type(value) is not list:
        raise LedgerCorruptionError(f"{field} must be a JSON array")
    return list(value)


def _parse_enum[E: StrEnum](enum_type: type[E], value: object, field: str) -> E:
    raw = _require_non_empty_str(value, field)
    try:
        return enum_type(raw)
    except ValueError as exc:
        raise LedgerCorruptionError(f"unknown {field}: {raw!r}") from exc


def _parse_level(value: object, field: str) -> AutonomyLevel | None:
    if value is None:
        return None
    name = _require_non_empty_str(value, field)
    try:
        return AutonomyLevel[name]
    except KeyError as exc:
        raise LedgerCorruptionError(f"unknown {field}: {name!r}") from exc


def _parse_rule(value: object) -> PolicyRule:
    for rule in POLICY_RULES:
        if value == rule:
            return rule
    raise LedgerCorruptionError(f"unknown decision.rule: {value!r}")


def decision_from_dict(raw: object) -> Decision:
    """Rebuild a P3-01 ``Decision`` from its ``to_dict()`` form, failing closed.

    The receipt must carry exactly the ``Decision.to_dict()`` keys, satisfy every ``Decision``
    invariant, and serialize back to exactly ``raw``; anything else is corruption. A receipt
    of decision schema ``"1"`` (written before plan-level leases existed) carries neither
    ``approval_source`` nor ``lease_id``; its source is derived (``"human"`` exactly for an
    allowed Level 3 action) and it must still round-trip on its own keys.
    """
    legacy = type(raw) is dict and raw.get("schema_version") == _LEGACY_DECISION_SCHEMA
    data = _require_keys(raw, "decision", _LEGACY_DECISION_KEYS if legacy else _DECISION_KEYS)
    for level_key in ("granted_level", "required_level"):
        # ``True == 1`` and ``1.0 == 1``: pin the exact type before the round-trip comparison.
        if data[level_key] is not None and type(data[level_key]) is not int:
            raise LedgerCorruptionError(f"decision.{level_key} must be an int or null")
    action_raw = data["action"]
    try:
        decision = Decision(
            action=None if action_raw is None else _parse_enum(Action, action_raw, "action"),
            verdict=_parse_enum(Verdict, data["verdict"], "decision.verdict"),
            granted=_parse_level(data["granted"], "decision.granted"),
            required=_parse_level(data["required"], "decision.required"),
            reason=_require_str(data["reason"], "decision.reason"),
            missing_requirements=tuple(
                _require_str(item, "decision.missing_requirements[]")
                for item in _require_list(
                    data["missing_requirements"], "decision.missing_requirements"
                )
            ),
            human_approved=_require_bool(data["human_approved"], "decision.human_approved"),
            rule=_parse_rule(data["rule"]),
            approval_source=_legacy_source(data) if legacy else _parse_source(data),
            lease_id=None
            if legacy
            else _require_optional_non_empty_str(data["lease_id"], "decision.lease_id"),
            policy_version=_require_str(data["policy_version"], "decision.policy_version"),
            schema_version=_require_str(data["schema_version"], "decision.schema_version"),
        )
    except (TypeError, ValueError) as exc:
        raise LedgerCorruptionError(f"invalid policy decision receipt: {exc}") from exc
    canonical = decision.to_dict()
    if legacy:
        canonical = {key: value for key, value in canonical.items() if key in data}
    if canonical != data:
        raise LedgerCorruptionError("policy decision receipt is not canonical")
    return decision


def _parse_source(data: dict[str, object]) -> ApprovalSource:
    value = data["approval_source"]
    for source in get_args(ApprovalSource):
        if value == source and type(value) is str:
            return cast(ApprovalSource, source)
    raise LedgerCorruptionError(f"unknown decision.approval_source: {value!r}")


def _legacy_source(data: dict[str, object]) -> ApprovalSource:
    """Schema 1 receipts predate leases: only human approval could satisfy rule 3."""
    level_3 = data["required_level"] == int(AutonomyLevel.EXTERNAL_SIDE_EFFECTS)
    allowed = data["rule"] == "allow"
    return "human" if allowed and level_3 and data["human_approved"] is True else "none"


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
        data = _require_keys(raw, "binding", _BINDING_KEYS)
        return cls(
            plan_id=_require_non_empty_str(data["plan_id"], "binding.plan_id"),
            plan_hash=_require_non_empty_str(data["plan_hash"], "binding.plan_hash"),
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
        if self.status is StepStatus.COMPLETED and self.completed_commit is None:
            raise LedgerCorruptionError("completed steps must record completed_commit")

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
        data = _require_keys(raw, "step", _STEP_KEYS)
        return cls(
            step_id=_require_non_empty_str(data["step_id"], "step.step_id"),
            status=_parse_enum(StepStatus, data["status"], "step.status"),
            completed_commit=_require_optional_non_empty_str(
                data["completed_commit"],
                "step.completed_commit",
            ),
            attempts=_require_int(data["attempts"], "step.attempts", minimum=0),
        )


@dataclass(frozen=True, slots=True)
class AttemptRecord:
    """Immutable receipt of one fresh-context iteration inside the loop.

    ``policy_decisions`` holds the P3-01 receipts for every read, write and execution the
    controller authorized for this iteration; ``to_dict()`` serializes them with
    ``Decision.to_dict()`` so P3-04 can consume them from ``LoopLedger.to_dict()``.
    """

    iteration: int
    step_id: str
    started_at: str
    finished_at: str
    outcome: AttemptOutcome
    tokens_used: int
    head_sha: str
    state_fingerprint: str
    policy_decisions: tuple[Decision, ...] = ()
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
            if type(receipt) is not Decision:
                raise LedgerCorruptionError("attempt.policy_decisions must hold Decision receipts")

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
            "policy_decisions": [receipt.to_dict() for receipt in self.policy_decisions],
            "summary": self.summary,
        }

    @classmethod
    def from_dict(cls, raw: object) -> AttemptRecord:
        """Parse and validate an ``AttemptRecord`` from decoded JSON."""
        data = _require_keys(raw, "attempt", _ATTEMPT_KEYS)
        raw_decisions = _require_list(data["policy_decisions"], "attempt.policy_decisions")
        return cls(
            iteration=_require_int(data["iteration"], "attempt.iteration", minimum=1),
            step_id=_require_non_empty_str(data["step_id"], "attempt.step_id"),
            started_at=_require_non_empty_str(data["started_at"], "attempt.started_at"),
            finished_at=_require_non_empty_str(data["finished_at"], "attempt.finished_at"),
            outcome=_parse_enum(AttemptOutcome, data["outcome"], "attempt.outcome"),
            tokens_used=_require_int(data["tokens_used"], "attempt.tokens_used", minimum=0),
            head_sha=_require_non_empty_str(data["head_sha"], "attempt.head_sha"),
            state_fingerprint=_require_non_empty_str(
                data["state_fingerprint"],
                "attempt.state_fingerprint",
            ),
            policy_decisions=tuple(decision_from_dict(item) for item in raw_decisions),
            summary=_require_str(data["summary"], "attempt.summary"),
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

    @classmethod
    def new(cls, binding: PlanBinding, step_ids: Iterable[str], *, created_at: str) -> LoopLedger:
        """Return a fresh ``RUNNING`` ledger with every step ``PENDING``."""
        return cls(
            binding=binding,
            steps=tuple(StepRecord(step_id=step_id) for step_id in step_ids),
            created_at=created_at,
            updated_at=created_at,
        )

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
        all_done = all(step.status is StepStatus.COMPLETED for step in self.steps)
        if self.status is LoopStatus.COMPLETED and not all_done:
            raise LedgerCorruptionError("ledger.status is completed but some steps are not")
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
        if type(expected) is not PlanBinding:
            raise TypeError("expected binding must be a PlanBinding")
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
        return dataclasses.replace(self, status=status, updated_at=updated_at)

    def mark_step_in_progress(self, step_id: str, *, updated_at: str) -> LoopLedger:
        """Return a ledger with ``step_id`` marked ``IN_PROGRESS`` before it is dispatched.

        Raises ``StepStateError`` for an unknown or already ``COMPLETED`` step.
        """
        updated: list[StepRecord] = []
        found = False
        for step in self.steps:
            if step.step_id != step_id:
                updated.append(step)
                continue
            found = True
            if step.status is StepStatus.COMPLETED:
                raise StepStateError(
                    f"step {step_id!r} is already completed and must never be re-dispatched"
                )
            updated.append(dataclasses.replace(step, status=StepStatus.IN_PROGRESS))
        if not found:
            raise StepStateError(f"unknown step_id {step_id!r}")
        return dataclasses.replace(self, steps=tuple(updated), updated_at=updated_at)

    def reconcile_git_log(
        self,
        verified_commits: Mapping[str, str],
        *,
        updated_at: str,
    ) -> LoopLedger:
        """Reconcile ledger step completion against verified commits from ``git log``.

        Resume rule: persisted ledger state plus ``git log`` win over recollection.
        Any step with a verified commit in ``git log`` is promoted to ``COMPLETED``;
        already completed steps are never reverted. Commits for unknown steps are ignored.
        """
        if not isinstance(verified_commits, Mapping):
            raise TypeError("verified_commits must be a Mapping[str, str]")
        for step_id, commit in verified_commits.items():
            if type(step_id) is not str or not step_id.strip():
                raise ValueError("verified_commits keys must be non-empty step ids")
            if type(commit) is not str or not commit.strip():
                raise ValueError(f"verified commit for {step_id!r} must be a non-empty string")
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
        return dataclasses.replace(self, steps=tuple(reconciled), updated_at=updated_at)

    def record_attempt(
        self,
        attempt: AttemptRecord,
        *,
        updated_at: str,
        mark_step_status: StepStatus | None = None,
    ) -> LoopLedger:
        """Append ``attempt`` and update the target step without re-dispatching completed steps."""
        if type(attempt) is not AttemptRecord:
            raise TypeError("attempt must be an AttemptRecord")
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
        return dataclasses.replace(
            self,
            steps=tuple(updated_steps),
            updated_at=updated_at,
            status=LoopStatus.COMPLETED if all_done else self.status,
            attempts=(*self.attempts, attempt),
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
        data = _require_keys(raw, "ledger", _LEDGER_KEYS)
        schema_version = _require_non_empty_str(data["schema_version"], "ledger.schema_version")
        if schema_version != LEDGER_SCHEMA_VERSION:
            raise LedgerCorruptionError(f"unsupported ledger schema_version: {schema_version!r}")
        raw_steps = _require_list(data["steps"], "ledger.steps")
        raw_attempts = _require_list(data["attempts"], "ledger.attempts")
        return cls(
            schema_version=schema_version,
            binding=PlanBinding.from_dict(data["binding"]),
            status=_parse_enum(LoopStatus, data["status"], "ledger.status"),
            created_at=_require_non_empty_str(data["created_at"], "ledger.created_at"),
            updated_at=_require_non_empty_str(data["updated_at"], "ledger.updated_at"),
            steps=tuple(StepRecord.from_dict(item) for item in raw_steps),
            attempts=tuple(AttemptRecord.from_dict(item) for item in raw_attempts),
        )


def _resolve_step_status(
    outcome: AttemptOutcome,
    override: StepStatus | None,
) -> StepStatus:
    if override is not None:
        if type(override) is not StepStatus:
            raise TypeError("mark_step_status must be a StepStatus or None")
        return override
    if outcome is AttemptOutcome.PASSED:
        return StepStatus.COMPLETED
    if outcome is AttemptOutcome.FAILED:
        return StepStatus.FAILED
    return StepStatus.IN_PROGRESS


def _fsync_directory(directory: Path) -> None:
    """Flush the directory entry so a completed ``os.replace`` survives a crash."""
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        with contextlib.suppress(OSError):
            os.fsync(fd)
    finally:
        os.close(fd)


def save_ledger_atomic(
    path: Path,
    ledger: LoopLedger,
    *,
    granted: AutonomyLevel = MAX_LOOP_AUTONOMY,
    exclusive: bool = False,
) -> Decision:
    """Persist ``ledger`` atomically via temporary file + ``os.fsync`` + ``os.replace``.

    The temporary file is created with ``tempfile.mkstemp`` in the target directory, so the
    final swap never crosses filesystems. With ``exclusive=True`` the swap uses ``os.link``,
    which refuses to clobber an existing ledger (``LedgerError``). Authorized through
    ``harness.policy.evaluate(Action.EDIT_FILES, granted)`` before anything is written.
    """
    decision = authorize_loop_action(Action.EDIT_FILES, granted)
    if type(ledger) is not LoopLedger:
        raise TypeError("ledger must be a LoopLedger")
    if type(exclusive) is not bool:
        raise TypeError("exclusive must be a bool")
    payload = json.dumps(ledger.to_dict(), indent=2, sort_keys=True, allow_nan=False) + "\n"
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
        if exclusive:
            try:
                os.link(tmp_path, path)
            except FileExistsError as exc:
                raise LedgerError(f"ledger already exists at {path}") from exc
        else:
            os.replace(tmp_path, path)
    finally:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
    _fsync_directory(path.parent)
    return decision


def _reject_json_constant(name: str) -> object:
    raise LedgerCorruptionError(f"non-finite JSON number {name} is not allowed in a ledger")


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise LedgerCorruptionError(f"duplicate JSON key {key!r} in ledger")
        out[key] = value
    return out


def load_ledger(
    path: Path,
    *,
    expected_binding: PlanBinding | None = None,
    granted: AutonomyLevel = MAX_LOOP_AUTONOMY,
) -> LoopLedger:
    """Load and validate a persisted ledger, failing closed on corruption or binding mismatch.

    Raises ``LedgerNotFoundError`` when ``path`` does not exist, ``LedgerCorruptionError`` for
    unreadable, non-UTF-8, malformed or schema-violating content, and ``PlanBindingError`` when
    the ledger belongs to another ``(plan_id, plan_hash)``.
    """
    authorize_loop_action(Action.READ_REPOSITORY, granted)
    try:
        raw_bytes = path.read_bytes()
    except FileNotFoundError as exc:
        raise LedgerNotFoundError(f"no ledger at {path}") from exc
    except OSError as exc:
        raise LedgerCorruptionError(f"cannot read ledger at {path}: {exc}") from exc
    try:
        raw_text = raw_bytes.decode("utf-8")
        parsed: object = json.loads(
            raw_text,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except UnicodeDecodeError as exc:
        raise LedgerCorruptionError(f"corrupt JSON ledger at {path}: not UTF-8") from exc
    except json.JSONDecodeError as exc:
        raise LedgerCorruptionError(f"corrupt JSON ledger at {path}: {exc.msg}") from exc
    ledger = LoopLedger.from_dict(parsed)
    if expected_binding is not None:
        ledger.assert_plan_binding(expected_binding)
    return ledger


class SessionLock:
    """Exclusive atomic lockfile preventing concurrent loop runs against the same ledger.

    ``acquire`` creates the lockfile with ``O_CREAT | O_EXCL`` and writes a random ownership
    token. ``verify_held`` and ``release`` re-read the lockfile and act only when it still
    carries this instance's token, so a lock replaced by another process is never removed.
    """

    def __init__(
        self,
        lock_path: Path,
        plan_id: str,
        *,
        now_iso: Callable[[], str] = _utc_now_iso,
        granted: AutonomyLevel = MAX_LOOP_AUTONOMY,
    ) -> None:
        if not isinstance(lock_path, Path):
            raise TypeError("lock_path must be a pathlib.Path")
        self._lock_path = lock_path
        self._plan_id = _require_non_empty_str(plan_id, "lock.plan_id")
        self._now_iso = now_iso
        self._granted = granted
        self._token = secrets.token_hex(_LOCK_TOKEN_BYTES)
        self._acquired = False

    @property
    def path(self) -> Path:
        """Location of the lockfile."""
        return self._lock_path

    @property
    def held(self) -> bool:
        """Whether this instance believes it holds the lock (see ``verify_held``)."""
        return self._acquired

    def acquire(self) -> Decision:
        """Atomically create the lockfile or raise ``SessionLockError`` if already held."""
        decision = authorize_loop_action(Action.EDIT_FILES, self._granted)
        if self._acquired:
            raise SessionLockError(f"session lock already acquired by this owner: {self.path}")
        self._lock_path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        try:
            fd = os.open(self._lock_path, flags, _LOCK_FILE_MODE)
        except FileExistsError as exc:
            raise SessionLockError(f"session lock already held: {self._lock_path}") from exc
        try:
            payload = json.dumps(
                {
                    "plan_id": self._plan_id,
                    "pid": os.getpid(),
                    "acquired_at": self._now_iso(),
                    "token": self._token,
                },
                sort_keys=True,
            )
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

    def _owns_lockfile(self) -> bool:
        try:
            raw: object = json.loads(self._lock_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        return type(raw) is dict and raw.get("token") == self._token

    def verify_held(self) -> None:
        """Raise ``SessionLockError`` unless the lockfile still carries this owner's token."""
        if not self._acquired or not self._owns_lockfile():
            raise SessionLockError(f"session lock lost or not owned: {self._lock_path}")

    def release(self) -> bool:
        """Remove the lockfile only if it still carries this owner's token.

        Returns ``True`` when the lockfile was removed and ``False`` when this instance did
        not hold it or another owner replaced it, in which case it is left untouched.
        """
        if not self._acquired:
            return False
        self._acquired = False
        authorize_loop_action(Action.EDIT_FILES, self._granted)
        if not self._owns_lockfile():
            return False
        try:
            self._lock_path.unlink()
        except FileNotFoundError:
            return False
        return True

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
