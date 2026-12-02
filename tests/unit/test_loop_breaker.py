"""Pure-function tests with an injected clock for the P3-03 circuit breaker."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from harness.loop.breaker import (
    BreakerConfig,
    BreakerReason,
    check_circuit_breaker,
)
from harness.loop.state import (
    AttemptOutcome,
    AttemptRecord,
    LoopLedger,
    PlanBinding,
    StepRecord,
)

_BASE_TIME = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)


class _FakeClock:
    def __init__(self, current: datetime) -> None:
        self.current = current

    def advance(self, seconds: float) -> None:
        self.current = self.current + timedelta(seconds=seconds)

    def now(self) -> datetime:
        return self.current


def _binding() -> PlanBinding:
    return PlanBinding(plan_id="plan-p3-03", plan_hash="sha256:deadbeef")


def _make_ledger(attempts: tuple[AttemptRecord, ...] = ()) -> LoopLedger:
    step_attempts = len(attempts)
    return LoopLedger(
        binding=_binding(),
        steps=(
            StepRecord(step_id="s1", attempts=step_attempts),
            StepRecord(step_id="s2"),
        ),
        created_at=_BASE_TIME.isoformat(),
        updated_at=_BASE_TIME.isoformat(),
        attempts=attempts,
    )


def _attempt(
    iteration: int,
    *,
    outcome: AttemptOutcome = AttemptOutcome.FAILED,
    tokens: int = 100,
    head_sha: str = "sha-1",
    fingerprint: str = "fp-1",
) -> AttemptRecord:
    start = (_BASE_TIME + timedelta(seconds=iteration)).isoformat()
    end = (_BASE_TIME + timedelta(seconds=iteration + 1)).isoformat()
    return AttemptRecord(
        iteration=iteration,
        step_id="s1",
        started_at=start,
        finished_at=end,
        outcome=outcome,
        tokens_used=tokens,
        head_sha=head_sha,
        state_fingerprint=fingerprint,
    )


def test_breaker_allows_when_within_all_limits() -> None:
    clock = _FakeClock(_BASE_TIME + timedelta(seconds=30))
    ledger = _make_ledger((_attempt(1, tokens=200),))
    config = BreakerConfig(
        max_iterations=5,
        max_tokens=1_000,
        max_stagnant_attempts=3,
        max_no_progress_attempts=3,
        max_elapsed_seconds=120.0,
    )

    status = check_circuit_breaker(ledger, config, stop_file_present=False, clock=clock)

    assert not status.tripped
    assert status.reason is None
    expected_tokens = 200
    assert status.tokens_used == expected_tokens
    expected_elapsed = 30.0
    assert status.elapsed_seconds == expected_elapsed


def test_breaker_stop_file_has_highest_priority() -> None:
    clock = _FakeClock(_BASE_TIME + timedelta(seconds=500))
    ledger = _make_ledger((_attempt(1, tokens=9_999),))
    config = BreakerConfig(max_iterations=1, max_tokens=10, max_elapsed_seconds=1.0)

    status = check_circuit_breaker(ledger, config, stop_file_present=True, clock=clock)

    assert status.tripped
    assert status.reason is BreakerReason.STOP_FILE


def test_breaker_trips_on_max_iterations() -> None:
    clock = _FakeClock(_BASE_TIME)
    ledger = _make_ledger((_attempt(1), _attempt(2, head_sha="sha-2", fingerprint="fp-2")))
    config = BreakerConfig(max_iterations=2, max_tokens=10_000)

    status = check_circuit_breaker(ledger, config, stop_file_present=False, clock=clock)

    assert status.tripped
    assert status.reason is BreakerReason.MAX_ITERATIONS


def test_breaker_trips_on_token_budget() -> None:
    clock = _FakeClock(_BASE_TIME)
    ledger = _make_ledger((_attempt(1, tokens=600), _attempt(2, tokens=500, head_sha="sha-2")))
    config = BreakerConfig(max_iterations=10, max_tokens=1_000)

    status = check_circuit_breaker(ledger, config, stop_file_present=False, clock=clock)

    assert status.tripped
    assert status.reason is BreakerReason.TOKEN_BUDGET


def test_breaker_trips_on_wall_time_budget_using_injected_clock() -> None:
    clock = _FakeClock(_BASE_TIME)
    ledger = _make_ledger()
    config = BreakerConfig(max_elapsed_seconds=60.0)

    before = check_circuit_breaker(ledger, config, stop_file_present=False, clock=clock)
    assert not before.tripped

    clock.advance(60.0)
    after = check_circuit_breaker(ledger, config, stop_file_present=False, clock=clock)
    assert after.tripped
    assert after.reason is BreakerReason.WALL_TIME_BUDGET


def test_breaker_trips_on_stagnation_even_when_head_changes() -> None:
    clock = _FakeClock(_BASE_TIME)
    attempts = (
        _attempt(1, head_sha="sha-1", fingerprint="same-error"),
        _attempt(2, head_sha="sha-2", fingerprint="same-error"),
        _attempt(3, head_sha="sha-3", fingerprint="same-error"),
    )
    ledger = _make_ledger(attempts)
    config = BreakerConfig(max_iterations=10, max_stagnant_attempts=3, max_no_progress_attempts=5)

    status = check_circuit_breaker(ledger, config, stop_file_present=False, clock=clock)

    assert status.tripped
    assert status.reason is BreakerReason.STAGNATION
    expected_stagnant = 3
    assert status.consecutive_stagnant == expected_stagnant


def test_breaker_trips_on_no_progress_even_when_error_fingerprint_changes() -> None:
    clock = _FakeClock(_BASE_TIME)
    attempts = (
        _attempt(1, head_sha="same-sha", fingerprint="err-1"),
        _attempt(2, head_sha="same-sha", fingerprint="err-2"),
        _attempt(3, head_sha="same-sha", fingerprint="err-3"),
    )
    ledger = _make_ledger(attempts)
    config = BreakerConfig(max_iterations=10, max_stagnant_attempts=5, max_no_progress_attempts=3)

    status = check_circuit_breaker(ledger, config, stop_file_present=False, clock=clock)

    assert status.tripped
    assert status.reason is BreakerReason.NO_PROGRESS
    expected_no_progress = 3
    assert status.consecutive_no_progress == expected_no_progress


def test_breaker_config_rejects_invalid_thresholds() -> None:
    with pytest.raises(ValueError, match="max_iterations"):
        BreakerConfig(max_iterations=0)
    with pytest.raises(ValueError, match="max_stagnant_attempts"):
        BreakerConfig(max_stagnant_attempts=1)
    with pytest.raises(ValueError, match="max_elapsed_seconds"):
        BreakerConfig(max_elapsed_seconds=-5.0)
