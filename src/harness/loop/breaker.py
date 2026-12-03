"""Pure circuit breaker with an injected clock (P3-03, ADR 0004).

``check_circuit_breaker`` is a pure function: it performs no disk, process or network I/O and
reads time only through the injected ``Clock``. Whether the stop file exists is observed by
the controller and passed in as ``stop_file_present``. Trip conditions are evaluated in a
fixed, deterministic priority order and the first match wins:

1. ``stop_file``
2. ``max_iterations``
3. ``token_budget``
4. ``wall_time_budget``
5. ``stagnation``: the latest attempts on one step repeat the same ``state_fingerprint``
6. ``no_progress``: the latest non-passing attempts left ``head_sha`` unchanged
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Final, Protocol

from harness.loop.state import AttemptOutcome, LedgerCorruptionError, LoopLedger

__all__ = [
    "BREAKER_PRIORITY",
    "DEFAULT_MAX_ITERATIONS",
    "DEFAULT_MAX_NO_PROGRESS_ATTEMPTS",
    "DEFAULT_MAX_STAGNANT_ATTEMPTS",
    "DEFAULT_MAX_TOKENS",
    "BreakerConfig",
    "BreakerReason",
    "BreakerStatus",
    "Clock",
    "SystemClock",
    "check_circuit_breaker",
]

DEFAULT_MAX_ITERATIONS: Final[int] = 10
DEFAULT_MAX_TOKENS: Final[int] = 100_000
DEFAULT_MAX_STAGNANT_ATTEMPTS: Final[int] = 3
DEFAULT_MAX_NO_PROGRESS_ATTEMPTS: Final[int] = 3

_MIN_STAGNANT_ATTEMPTS: Final[int] = 2


class Clock(Protocol):
    """Injectable clock boundary so circuit-breaker evaluation stays pure and deterministic."""

    def now(self) -> datetime:
        """Return the current timezone-aware datetime."""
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


BREAKER_PRIORITY: Final[tuple[BreakerReason, ...]] = (
    BreakerReason.STOP_FILE,
    BreakerReason.MAX_ITERATIONS,
    BreakerReason.TOKEN_BUDGET,
    BreakerReason.WALL_TIME_BUDGET,
    BreakerReason.STAGNATION,
    BreakerReason.NO_PROGRESS,
)
"""ADR 0004 evaluation order; ``check_circuit_breaker`` reports the first condition met."""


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
    latest_sha = ledger.attempts[-1].head_sha
    streak = 0
    for attempt in reversed(ledger.attempts):
        if attempt.outcome is AttemptOutcome.PASSED or attempt.head_sha != latest_sha:
            break
        streak += 1
    return streak


def _clock_now(clock: Clock) -> datetime:
    now = clock.now()
    if type(now) is not datetime:
        raise TypeError("clock.now() must return a datetime")
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("clock.now() must return a timezone-aware datetime")
    return now


def _elapsed_seconds(ledger: LoopLedger, now: datetime) -> float:
    created = datetime.fromisoformat(ledger.created_at)
    if created.tzinfo is None:
        raise LedgerCorruptionError("ledger.created_at must include timezone information")
    return max(0.0, (now - created).total_seconds())


@dataclass(frozen=True, slots=True)
class _Measures:
    """Quantities derived from the ledger and clock that the trip table compares."""

    iterations: int
    tokens: int
    elapsed: float
    stagnant: int
    no_progress: int


def _trip(
    config: BreakerConfig, measures: _Measures, *, stop_file_present: bool
) -> tuple[BreakerReason, str] | None:
    """Return the first tripped condition in ``BREAKER_PRIORITY`` order, or ``None``."""
    m = measures
    limit = config.max_elapsed_seconds
    conditions: dict[BreakerReason, tuple[bool, str]] = {
        BreakerReason.STOP_FILE: (stop_file_present, "stop file detected; halting loop"),
        BreakerReason.MAX_ITERATIONS: (
            m.iterations >= config.max_iterations,
            f"reached iteration cap ({m.iterations}/{config.max_iterations})",
        ),
        BreakerReason.TOKEN_BUDGET: (
            m.tokens >= config.max_tokens,
            f"reached token budget ({m.tokens}/{config.max_tokens})",
        ),
        BreakerReason.WALL_TIME_BUDGET: (
            limit is not None and m.elapsed >= limit,
            f"reached wall-time budget ({m.elapsed:.1f}s/{limit or 0.0:.1f}s)",
        ),
        BreakerReason.STAGNATION: (
            m.stagnant >= config.max_stagnant_attempts,
            f"stagnation detected: {m.stagnant} identical consecutive fingerprints "
            f"(limit {config.max_stagnant_attempts})",
        ),
        BreakerReason.NO_PROGRESS: (
            m.no_progress >= config.max_no_progress_attempts,
            f"no progress detected: {m.no_progress} non-passing attempts at unchanged HEAD "
            f"(limit {config.max_no_progress_attempts})",
        ),
    }
    for reason in BREAKER_PRIORITY:
        tripped, detail = conditions[reason]
        if tripped:
            return reason, detail
    return None


def check_circuit_breaker(
    ledger: LoopLedger,
    config: BreakerConfig,
    *,
    stop_file_present: bool,
    clock: Clock,
) -> BreakerStatus:
    """Evaluate all stop conditions purely against ``ledger`` and ``clock``.

    Returns a ``BreakerStatus`` without mutating state or performing any I/O. Inputs of the
    wrong runtime type raise ``TypeError`` rather than being guessed at.
    """
    if type(ledger) is not LoopLedger:
        raise TypeError("ledger must be a LoopLedger")
    if type(config) is not BreakerConfig:
        raise TypeError("config must be a BreakerConfig")
    if type(stop_file_present) is not bool:
        raise TypeError("stop_file_present must be a bool")
    now = _clock_now(clock)
    measures = _Measures(
        iterations=ledger.total_iterations,
        tokens=ledger.total_tokens,
        elapsed=_elapsed_seconds(ledger, now),
        stagnant=_count_consecutive_stagnant(ledger),
        no_progress=_count_consecutive_no_progress(ledger),
    )
    tripped = _trip(config, measures, stop_file_present=stop_file_present)
    reason, detail = (
        tripped if tripped is not None else (None, "within all budgets and progress thresholds")
    )
    return BreakerStatus(
        tripped=reason is not None,
        reason=reason,
        detail=detail,
        checked_at=now.astimezone(UTC).isoformat(),
        iterations_used=measures.iterations,
        tokens_used=measures.tokens,
        consecutive_stagnant=measures.stagnant,
        consecutive_no_progress=measures.no_progress,
        elapsed_seconds=measures.elapsed,
    )
