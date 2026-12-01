"""Pure circuit breaker with injected clock and Level 2 loop controller (P3-03, ADR 0004).

``check_circuit_breaker`` is a pure function with zero filesystem I/O. It evaluates trip
conditions in a fixed, deterministic order:

1. ``stop_file``
2. ``max_iterations``
3. ``token_budget``
4. ``wall_time_budget``
5. ``stagnation``
6. ``no_progress``
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Final, Protocol

from harness.actions import Action
from harness.autonomy import AutonomyLevel
from harness.loop.state import (
    MAX_LOOP_AUTONOMY,
    AttemptRecord,
    LedgerCorruptionError,
    LoopLedger,
    LoopStatus,
    PlanBinding,
    SessionLock,
    StepRecord,
    StepStatus,
    authorize_loop_action,
    load_ledger,
    save_ledger_atomic,
)
from harness.policy import Decision, Verdict, evaluate

__all__ = [
    "DEFAULT_MAX_ITERATIONS",
    "DEFAULT_MAX_NO_PROGRESS_ATTEMPTS",
    "DEFAULT_MAX_STAGNANT_ATTEMPTS",
    "DEFAULT_MAX_TOKENS",
    "BreakerConfig",
    "BreakerReason",
    "BreakerStatus",
    "Clock",
    "IterationPlan",
    "LoopConfig",
    "LoopController",
    "StepExecutor",
    "SystemClock",
    "check_circuit_breaker",
    "stop_file_exists",
]

DEFAULT_MAX_ITERATIONS: Final[int] = 10
DEFAULT_MAX_TOKENS: Final[int] = 100_000
DEFAULT_MAX_STAGNANT_ATTEMPTS: Final[int] = 3
DEFAULT_MAX_NO_PROGRESS_ATTEMPTS: Final[int] = 3

_MIN_STAGNANT_ATTEMPTS: Final[int] = 2


class Clock(Protocol):
    """Injectable clock boundary so circuit-breaker evaluation stays pure and deterministic."""

    def now(self) -> datetime:
        """Return the current timezone-aware UTC datetime."""
        ...


class SystemClock:
    """Production clock backed by ``datetime.now(UTC)``."""

    def now(self) -> datetime:
        """Return current UTC timestamp."""
        return datetime.now(UTC)


class BreakerReason(StrEnum):
    """Deterministic cause explaining why the circuit breaker halted the loop."""

    STOP_FILE = "stop_file"
    MAX_ITERATIONS = "max_iterations"
    TOKEN_BUDGET = "token_budget"  # noqa: S105
    WALL_TIME_BUDGET = "wall_time_budget"
    STAGNATION = "stagnation"
    NO_PROGRESS = "no_progress"


def _require_positive_int(value: object, field: str, *, minimum: int = 1) -> None:
    if type(value) is not int or value < minimum:
        raise ValueError(f"{field} must be an int >= {minimum}")


@dataclass(frozen=True, slots=True)
class BreakerConfig:
    """Validated thresholds governing when the loop circuit breaker trips."""

    max_iterations: int = DEFAULT_MAX_ITERATIONS
    max_tokens: int = DEFAULT_MAX_TOKENS
    max_stagnant_attempts: int = DEFAULT_MAX_STAGNANT_ATTEMPTS
    max_no_progress_attempts: int = DEFAULT_MAX_NO_PROGRESS_ATTEMPTS
    max_elapsed_seconds: float | None = None

    def __post_init__(self) -> None:
        _require_positive_int(self.max_iterations, "max_iterations", minimum=1)
        _require_positive_int(self.max_tokens, "max_tokens", minimum=1)
        _require_positive_int(
            self.max_stagnant_attempts,
            "max_stagnant_attempts",
            minimum=_MIN_STAGNANT_ATTEMPTS,
        )
        _require_positive_int(
            self.max_no_progress_attempts,
            "max_no_progress_attempts",
            minimum=1,
        )
        if self.max_elapsed_seconds is not None:
            if type(self.max_elapsed_seconds) not in (int, float):
                raise ValueError("max_elapsed_seconds must be a finite number > 0 or None")
            elapsed = float(self.max_elapsed_seconds)
            if not math.isfinite(elapsed) or elapsed <= 0.0:
                raise ValueError("max_elapsed_seconds must be a finite number > 0 or None")


@dataclass(frozen=True, slots=True)
class BreakerStatus:
    """Structured outcome of a pure circuit-breaker evaluation."""

    tripped: bool
    reason: BreakerReason | None
    detail: str
    checked_at: str
    iterations_used: int
    tokens_used: int
    consecutive_stagnant: int
    consecutive_no_progress: int
    elapsed_seconds: float

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe snapshot for structured logs and P3-04 evidence."""
        return {
            "tripped": self.tripped,
            "reason": self.reason.value if self.reason is not None else None,
            "detail": self.detail,
            "checked_at": self.checked_at,
            "iterations_used": self.iterations_used,
            "tokens_used": self.tokens_used,
            "consecutive_stagnant": self.consecutive_stagnant,
            "consecutive_no_progress": self.consecutive_no_progress,
            "elapsed_seconds": self.elapsed_seconds,
        }


def _count_consecutive_stagnant(ledger: LoopLedger) -> int:
    if not ledger.attempts:
        return 0
    latest = ledger.attempts[-1]
    target = (latest.step_id, latest.state_fingerprint)
    streak = 0
    for attempt in reversed(ledger.attempts):
        if (attempt.step_id, attempt.state_fingerprint) != target:
            break
        streak += 1
    return streak


def _count_consecutive_no_progress(ledger: LoopLedger) -> int:
    if not ledger.attempts:
        return 0
    latest = ledger.attempts[-1]
    if latest.outcome.value == "passed":
        return 0
    latest_sha = latest.head_sha
    streak = 0
    for attempt in reversed(ledger.attempts):
        if attempt.outcome.value == "passed" or attempt.head_sha != latest_sha:
            break
        streak += 1
    return streak


def _elapsed_seconds(ledger: LoopLedger, now: datetime) -> float:
    if now.tzinfo is None:
        raise ValueError("clock.now() must return a timezone-aware datetime")
    created = datetime.fromisoformat(ledger.created_at)
    if created.tzinfo is None:
        raise LedgerCorruptionError("ledger.created_at must include timezone information")
    return max(0.0, (now - created).total_seconds())


def check_circuit_breaker(
    ledger: LoopLedger,
    config: BreakerConfig,
    *,
    stop_file_present: bool,
    clock: Clock,
) -> BreakerStatus:
    """Evaluate all stop conditions purely against ``ledger`` and ``clock``.

    Returns a ``BreakerStatus`` without mutating state or performing disk I/O.
    """
    now = clock.now()
    checked_at = now.astimezone(UTC).isoformat()
    iterations_used = ledger.total_iterations
    tokens_used = ledger.total_tokens
    stagnant = _count_consecutive_stagnant(ledger)
    no_progress = _count_consecutive_no_progress(ledger)
    elapsed = _elapsed_seconds(ledger, now)

    reason: BreakerReason | None = None
    detail = "within all budgets and progress thresholds"

    if stop_file_present:
        reason = BreakerReason.STOP_FILE
        detail = "stop file detected; halting loop"
    elif iterations_used >= config.max_iterations:
        reason = BreakerReason.MAX_ITERATIONS
        detail = f"reached iteration cap ({iterations_used}/{config.max_iterations})"
    elif tokens_used >= config.max_tokens:
        reason = BreakerReason.TOKEN_BUDGET
        detail = f"reached token budget ({tokens_used}/{config.max_tokens})"
    elif config.max_elapsed_seconds is not None and elapsed >= config.max_elapsed_seconds:
        reason = BreakerReason.WALL_TIME_BUDGET
        detail = f"reached wall-time budget ({elapsed:.1f}s/{config.max_elapsed_seconds:.1f}s)"
    elif stagnant >= config.max_stagnant_attempts:
        reason = BreakerReason.STAGNATION
        detail = (
            f"stagnation detected: {stagnant} identical consecutive fingerprints "
            f"(limit {config.max_stagnant_attempts})"
        )
    elif no_progress >= config.max_no_progress_attempts:
        reason = BreakerReason.NO_PROGRESS
        detail = (
            f"no progress detected: {no_progress} non-passing attempts at unchanged HEAD "
            f"(limit {config.max_no_progress_attempts})"
        )

    return BreakerStatus(
        tripped=reason is not None,
        reason=reason,
        detail=detail,
        checked_at=checked_at,
        iterations_used=iterations_used,
        tokens_used=tokens_used,
        consecutive_stagnant=stagnant,
        consecutive_no_progress=no_progress,
        elapsed_seconds=elapsed,
    )


def stop_file_exists(
    stop_file: Path,
    *,
    granted: AutonomyLevel = MAX_LOOP_AUTONOMY,
) -> bool:
    """Check whether ``stop_file`` exists, authorized as ``Action.READ_REPOSITORY``."""
    authorize_loop_action(Action.READ_REPOSITORY, granted)
    return stop_file.exists()


@dataclass(frozen=True, slots=True)
class LoopConfig:
    """Configuration for ``LoopController``; strictly capped at Level 2 autonomy."""

    ledger_path: Path
    stop_file_path: Path
    lock_path: Path
    breaker: BreakerConfig = BreakerConfig()
    granted: AutonomyLevel = MAX_LOOP_AUTONOMY

    def __post_init__(self) -> None:
        if type(self.granted) is not AutonomyLevel:
            raise TypeError("LoopConfig.granted must be an AutonomyLevel")
        if self.granted > MAX_LOOP_AUTONOMY:
            raise ValueError(
                f"LoopConfig.granted cannot exceed {MAX_LOOP_AUTONOMY.name}; "
                f"got {self.granted.name}"
            )


@dataclass(frozen=True, slots=True)
class IterationPlan:
    """Decision snapshot produced before dispatching a fresh-context iteration."""

    should_run: bool
    next_step: StepRecord | None
    breaker_status: BreakerStatus
    policy_decisions: tuple[Decision, ...]
    ledger: LoopLedger


class StepExecutor(Protocol):
    """Fresh-context callback executing exactly one step and returning an ``AttemptRecord``."""

    def __call__(
        self,
        step: StepRecord,
        iteration: int,
        decisions: tuple[Decision, ...],
    ) -> AttemptRecord:
        """Run ``step`` for ``iteration`` with no hidden in-memory carryover."""
        ...


class LoopController:
    """Level 2 persistent-state loop controller enforcing P3-01, atomic state and resumption."""

    def __init__(self, config: LoopConfig, *, clock: Clock | None = None) -> None:
        self._config = config
        self._clock: Clock = clock if clock is not None else SystemClock()

    def _now_iso(self) -> str:
        return self._clock.now().astimezone(UTC).isoformat()

    def prepare_next_iteration(
        self,
        expected_binding: PlanBinding,
        *,
        git_completed_commits: Mapping[str, str] | None = None,
    ) -> IterationPlan:
        """Load, reconcile, evaluate circuit breaker and check P3-01 before dispatching."""
        decisions: list[Decision] = [
            authorize_loop_action(Action.READ_REPOSITORY, self._config.granted),
        ]
        ledger = load_ledger(
            self._config.ledger_path,
            expected_binding=expected_binding,
            granted=self._config.granted,
        )
        if git_completed_commits:
            reconciled = ledger.reconcile_git_log(
                git_completed_commits,
                updated_at=self._now_iso(),
            )
            if reconciled is not ledger:
                decisions.append(
                    save_ledger_atomic(
                        self._config.ledger_path,
                        reconciled,
                        granted=self._config.granted,
                    )
                )
                ledger = reconciled

        has_stop = stop_file_exists(self._config.stop_file_path, granted=self._config.granted)
        status = check_circuit_breaker(
            ledger,
            self._config.breaker,
            stop_file_present=has_stop,
            clock=self._clock,
        )
        if status.tripped:
            target = (
                LoopStatus.STOPPED
                if status.reason is BreakerReason.STOP_FILE
                else LoopStatus.HALTED
            )
            updated = ledger.with_status(target, updated_at=status.checked_at)
            decisions.append(
                save_ledger_atomic(
                    self._config.ledger_path,
                    updated,
                    granted=self._config.granted,
                )
            )
            return IterationPlan(
                should_run=False,
                next_step=None,
                breaker_status=status,
                policy_decisions=tuple(decisions),
                ledger=updated,
            )

        next_step = ledger.next_dispatchable_step()
        if next_step is None:
            completed = ledger.with_status(LoopStatus.COMPLETED, updated_at=status.checked_at)
            if completed.status is not ledger.status:
                decisions.append(
                    save_ledger_atomic(
                        self._config.ledger_path,
                        completed,
                        granted=self._config.granted,
                    )
                )
            return IterationPlan(
                should_run=False,
                next_step=None,
                breaker_status=status,
                policy_decisions=tuple(decisions),
                ledger=completed,
            )

        run_decision = evaluate(
            Action.RUN_LOCAL_TOOLING,
            self._config.granted,
            human_approved=False,
        )
        decisions.append(run_decision)
        return IterationPlan(
            should_run=run_decision.verdict is Verdict.ALLOW,
            next_step=next_step if run_decision.verdict is Verdict.ALLOW else None,
            breaker_status=status,
            policy_decisions=tuple(decisions),
            ledger=ledger,
        )

    def commit_attempt(
        self,
        expected_binding: PlanBinding,
        attempt: AttemptRecord,
        *,
        mark_step_status: StepStatus | None = None,
    ) -> LoopLedger:
        """Persist a completed iteration atomically after verifying plan binding and step state."""
        ledger = load_ledger(
            self._config.ledger_path,
            expected_binding=expected_binding,
            granted=self._config.granted,
        )
        updated = ledger.record_attempt(
            attempt,
            updated_at=self._now_iso(),
            mark_step_status=mark_step_status,
        )
        save_ledger_atomic(
            self._config.ledger_path,
            updated,
            granted=self._config.granted,
        )
        return updated

    def run_single_iteration(
        self,
        expected_binding: PlanBinding,
        executor: StepExecutor,
        *,
        git_completed_commits: Mapping[str, str] | None = None,
    ) -> IterationPlan:
        """Execute at most one fresh-context iteration under an exclusive session lock."""
        lock = SessionLock(
            self._config.lock_path,
            expected_binding.plan_id,
            now_iso=self._now_iso,
            granted=self._config.granted,
        )
        with lock:
            plan = self.prepare_next_iteration(
                expected_binding,
                git_completed_commits=git_completed_commits,
            )
            if not plan.should_run or plan.next_step is None:
                return plan
            next_iteration = plan.ledger.total_iterations + 1
            attempt = executor(plan.next_step, next_iteration, plan.policy_decisions)
            updated = self.commit_attempt(expected_binding, attempt)
            return IterationPlan(
                should_run=True,
                next_step=plan.next_step,
                breaker_status=plan.breaker_status,
                policy_decisions=plan.policy_decisions,
                ledger=updated,
            )
