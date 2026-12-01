"""Unit tests for persistent loop state, atomic writes, locks and resume rules (P3-03)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from harness.actions import Action
from harness.autonomy import AutonomyLevel
from harness.loop.state import (
    LEDGER_SCHEMA_VERSION,
    AttemptOutcome,
    AttemptRecord,
    LedgerCorruptionError,
    LoopLedger,
    LoopStatus,
    PlanBinding,
    PlanBindingError,
    PolicyDeniedError,
    SessionLock,
    SessionLockError,
    StepRecord,
    StepStateError,
    StepStatus,
    authorize_loop_action,
    load_ledger,
    save_ledger_atomic,
)
from harness.policy import Verdict

_T0 = "2026-12-01T10:00:00+00:00"
_T1 = "2026-12-01T10:01:00+00:00"
_T2 = "2026-12-01T10:02:00+00:00"


def _sample_binding() -> PlanBinding:
    return PlanBinding(plan_id="0003-p3-03-loop-controller", plan_hash="sha256:abc123")


def _sample_ledger() -> LoopLedger:
    return LoopLedger(
        binding=_sample_binding(),
        steps=(StepRecord(step_id="step-1"), StepRecord(step_id="step-2")),
        created_at=_T0,
        updated_at=_T0,
    )


def test_atomic_save_and_load_roundtrip(tmp_path: Path) -> None:
    ledger_path = tmp_path / "state" / "ledger.json"
    original = _sample_ledger()

    decision = save_ledger_atomic(ledger_path, original)
    loaded = load_ledger(ledger_path, expected_binding=original.binding)

    assert decision.verdict is Verdict.ALLOW
    assert loaded == original
    assert loaded.schema_version == LEDGER_SCHEMA_VERSION
    assert list(ledger_path.parent.glob("*.tmp")) == []


def test_load_ledger_fails_closed_on_corrupt_json(tmp_path: Path) -> None:
    ledger_path = tmp_path / "ledger.json"
    ledger_path.write_text("{not valid json", encoding="utf-8")

    with pytest.raises(LedgerCorruptionError, match="corrupt JSON ledger"):
        load_ledger(ledger_path)


def test_load_ledger_fails_closed_on_schema_mismatch(tmp_path: Path) -> None:
    ledger_path = tmp_path / "ledger.json"
    data = _sample_ledger().to_dict()
    data["schema_version"] = "999"
    ledger_path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(LedgerCorruptionError, match="unsupported ledger schema_version"):
        load_ledger(ledger_path)


def test_load_ledger_rejects_bool_as_int_and_naive_timestamps(tmp_path: Path) -> None:
    ledger_path = tmp_path / "ledger.json"
    data = _sample_ledger().to_dict()
    data["steps"][0]["attempts"] = True
    ledger_path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(LedgerCorruptionError, match=r"step\.attempts"):
        load_ledger(ledger_path)

    naive = _sample_ledger().to_dict()
    naive["created_at"] = "2026-12-01T10:00:00"
    ledger_path.write_text(json.dumps(naive), encoding="utf-8")

    with pytest.raises(LedgerCorruptionError, match="timezone"):
        load_ledger(ledger_path)


def test_load_ledger_enforces_plan_binding(tmp_path: Path) -> None:
    ledger_path = tmp_path / "ledger.json"
    save_ledger_atomic(ledger_path, _sample_ledger())
    other = PlanBinding(plan_id="0003-p3-03-loop-controller", plan_hash="sha256:different")

    with pytest.raises(PlanBindingError, match="ledger bound to"):
        load_ledger(ledger_path, expected_binding=other)


def test_completed_steps_are_never_redispatched() -> None:
    ledger = _sample_ledger()
    first = AttemptRecord(
        iteration=1,
        step_id="step-1",
        started_at=_T0,
        finished_at=_T1,
        outcome=AttemptOutcome.PASSED,
        tokens_used=500,
        head_sha="aaa1111",
        state_fingerprint="fp-pass-1",
    )
    after_first = ledger.record_attempt(first, updated_at=_T1)

    assert "step-1" in after_first.completed_step_ids
    next_step = after_first.next_dispatchable_step()
    assert next_step is not None
    assert next_step.step_id == "step-2"

    duplicate = AttemptRecord(
        iteration=2,
        step_id="step-1",
        started_at=_T1,
        finished_at=_T2,
        outcome=AttemptOutcome.PASSED,
        tokens_used=100,
        head_sha="bbb2222",
        state_fingerprint="fp-dup",
    )
    with pytest.raises(StepStateError, match="already completed"):
        after_first.record_attempt(duplicate, updated_at=_T2)


def test_reconcile_git_log_promotes_committed_steps_and_never_reverts() -> None:
    ledger = _sample_ledger()
    reconciled = ledger.reconcile_git_log(
        {"step-1": "commit111", "unrelated-step": "commit999"},
        updated_at=_T1,
    )

    assert reconciled.steps[0].status is StepStatus.COMPLETED
    assert reconciled.steps[0].completed_commit == "commit111"
    assert reconciled.steps[1].status is StepStatus.PENDING
    next_step = reconciled.next_dispatchable_step()
    assert next_step is not None
    assert next_step.step_id == "step-2"

    # Empty git log never un-completes a completed step in the ledger.
    still_completed = reconciled.reconcile_git_log({}, updated_at=_T2)
    assert still_completed is reconciled
    assert still_completed.steps[0].status is StepStatus.COMPLETED


def test_all_steps_completed_marks_ledger_completed() -> None:
    ledger = LoopLedger(
        binding=_sample_binding(),
        steps=(StepRecord(step_id="only-step"),),
        created_at=_T0,
        updated_at=_T0,
    )
    attempt = AttemptRecord(
        iteration=1,
        step_id="only-step",
        started_at=_T0,
        finished_at=_T1,
        outcome=AttemptOutcome.PASSED,
        tokens_used=250,
        head_sha="ccc3333",
        state_fingerprint="fp-done",
    )
    updated = ledger.record_attempt(attempt, updated_at=_T1)

    assert updated.status is LoopStatus.COMPLETED
    assert updated.next_dispatchable_step() is None
    expected_tokens = 250
    assert updated.total_tokens == expected_tokens


def test_session_lock_blocks_concurrent_acquisition_and_releases(tmp_path: Path) -> None:
    lock_path = tmp_path / "loop.lock"
    first = SessionLock(lock_path, "plan-1", now_iso=lambda: _T0)
    second = SessionLock(lock_path, "plan-1", now_iso=lambda: _T1)

    with first:
        assert lock_path.exists()
        with pytest.raises(SessionLockError, match="already held"):
            second.acquire()

    assert not lock_path.exists()
    with second:
        assert lock_path.exists()
    assert not lock_path.exists()


def test_authorize_loop_action_enforces_level_2_ceiling_and_policy(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Level 2 only"):
        authorize_loop_action(Action.EDIT_FILES, AutonomyLevel.EXTERNAL_SIDE_EFFECTS)

    with pytest.raises(PolicyDeniedError, match="policy denied"):
        authorize_loop_action(Action.USE_BYPASS_FLAGS, AutonomyLevel.EXECUTE_LOCAL)

    with pytest.raises(PolicyDeniedError, match="policy denied"):
        authorize_loop_action(Action.INVOKE_AGENT_CLI, AutonomyLevel.EXECUTE_LOCAL)

    with pytest.raises(PolicyDeniedError, match="policy denied"):
        save_ledger_atomic(
            tmp_path / "denied.json",
            _sample_ledger(),
            granted=AutonomyLevel.READ_ONLY,
        )
