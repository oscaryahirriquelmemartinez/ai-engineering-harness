"""Pure unit tests for the P3-03 loop controller, persistence, locking and P3-01 enforcement.

Every test uses ``tmp_path`` and an injected clock; nothing touches the network, the real
repository or a real ``git`` process.
"""

from __future__ import annotations

import builtins
import json
import os
import pathlib
import shutil
import subprocess
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, get_args

import pytest

import harness.loop.controller as controller_module
import harness.loop.state as state_module
from harness.actions import Action
from harness.autonomy import AutonomyLevel
from harness.loop import (
    BREAKER_PRIORITY,
    DEFAULT_STEP_ACTIONS,
    GIT_LOG_FORMAT,
    AttemptOutcome,
    AttemptRecord,
    BreakerConfig,
    BreakerReason,
    GitLogCommand,
    LedgerCorruptionError,
    LedgerError,
    LedgerNotFoundError,
    LoopConfig,
    LoopController,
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
    check_circuit_breaker,
    decision_from_dict,
    load_ledger,
    parse_git_log_trailers,
    save_ledger_atomic,
)
from harness.loop.state import POLICY_RULES
from harness.policy import Decision, PolicyRule, Verdict, evaluate

_BASE = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)
_SHA_S1 = "1" * 40
_SHA_S2 = "2" * 40
_TWO = 2
_THREE = 3
_TOKENS_PER_ATTEMPT = 100


class _Clock:
    def __init__(self, current: datetime) -> None:
        self.current = current

    def advance(self, seconds: float) -> None:
        self.current += timedelta(seconds=seconds)

    def now(self) -> datetime:
        return self.current


def _binding() -> PlanBinding:
    return PlanBinding(plan_id="plan-p3-03", plan_hash="sha256:feedface")


def _config(
    tmp_path: Path,
    *,
    breaker: BreakerConfig | None = None,
    granted: AutonomyLevel = AutonomyLevel.EXECUTE_LOCAL,
) -> LoopConfig:
    return LoopConfig(
        ledger_path=tmp_path / "state" / "ledger.json",
        stop_file_path=tmp_path / "stop.md",
        lock_path=tmp_path / "state" / "loop.lock",
        breaker=breaker if breaker is not None else BreakerConfig(),
        granted=granted,
    )


def _setup(
    tmp_path: Path,
    *,
    steps: Sequence[str] = ("s1", "s2"),
    breaker: BreakerConfig | None = None,
    git_log: Callable[[], dict[str, str]] | None = None,
) -> tuple[LoopController, LoopConfig, _Clock]:
    config = _config(tmp_path, breaker=breaker)
    clock = _Clock(_BASE)
    controller = LoopController(config, clock=clock, git_log=git_log)
    controller.initialize(_binding(), steps)
    return controller, config, clock


Script = Callable[[int], tuple[AttemptOutcome, str, str]]


def _always_pass(iteration: int) -> tuple[AttemptOutcome, str, str]:
    return AttemptOutcome.PASSED, f"{iteration:040x}", f"fp-{iteration}"


class _Executor:
    """Scripted step executor: ``script(iteration)`` gives (outcome, head_sha, fingerprint)."""

    def __init__(self, clock: _Clock, script: Script = _always_pass) -> None:
        self.clock = clock
        self.script = script
        self.calls: list[tuple[str, int, tuple[Decision, ...]]] = []
        self.hook: Callable[[], None] | None = None

    def __call__(
        self, step: StepRecord, iteration: int, decisions: tuple[Decision, ...]
    ) -> AttemptRecord:
        self.calls.append((step.step_id, iteration, decisions))
        if self.hook is not None:
            self.hook()
        outcome, head_sha, fingerprint = self.script(iteration)
        started = self.clock.now().isoformat()
        self.clock.advance(1.0)
        return AttemptRecord(
            iteration=iteration,
            step_id=step.step_id,
            started_at=started,
            finished_at=self.clock.now().isoformat(),
            outcome=outcome,
            tokens_used=_TOKENS_PER_ATTEMPT,
            head_sha=head_sha,
            state_fingerprint=fingerprint,
        )

    @property
    def dispatched(self) -> list[str]:
        return [step_id for step_id, _, _ in self.calls]


# --- Atomic persistence -----------------------------------------------------------------


def test_save_is_atomic_fsynced_and_leaves_no_temp_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, config, _ = _setup(tmp_path)
    synced: list[int] = []
    real_fsync = os.fsync

    def _spy_fsync(fd: int) -> None:
        synced.append(fd)
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", _spy_fsync)
    ledger = load_ledger(config.ledger_path, expected_binding=_binding())
    save_ledger_atomic(
        config.ledger_path, ledger.with_status(LoopStatus.HALTED, updated_at=_BASE.isoformat())
    )

    assert len(synced) >= _TWO  # the temporary file and its directory
    assert load_ledger(config.ledger_path).status is LoopStatus.HALTED
    assert list(config.ledger_path.parent.glob(".ledger.json.*.tmp")) == []


def test_failed_replace_keeps_previous_ledger_and_removes_temp_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, config, _ = _setup(tmp_path)
    before = config.ledger_path.read_bytes()

    def _boom(src: object, dst: object) -> None:
        raise OSError("simulated crash during replace")

    monkeypatch.setattr(os, "replace", _boom)
    ledger = load_ledger(config.ledger_path)
    with pytest.raises(OSError, match="simulated crash"):
        save_ledger_atomic(
            config.ledger_path, ledger.with_status(LoopStatus.HALTED, updated_at=_BASE.isoformat())
        )

    assert config.ledger_path.read_bytes() == before
    assert list(config.ledger_path.parent.glob(".ledger.json.*.tmp")) == []


def test_initialize_refuses_to_overwrite_an_existing_ledger(tmp_path: Path) -> None:
    controller, config, _ = _setup(tmp_path)
    before = config.ledger_path.read_bytes()

    with pytest.raises(LedgerError, match="already exists"):
        controller.initialize(_binding(), ("other",))

    assert config.ledger_path.read_bytes() == before
    assert not config.lock_path.exists()


# --- Corruption and schema handling -----------------------------------------------------


def _run_one_attempt(tmp_path: Path) -> LoopConfig:
    controller, config, clock = _setup(tmp_path)
    controller.run_single_iteration(_binding(), _Executor(clock))
    return config


def test_missing_ledger_is_reported_distinctly(tmp_path: Path) -> None:
    with pytest.raises(LedgerNotFoundError, match="no ledger"):
        load_ledger(tmp_path / "absent.json")


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (b"{not json", "corrupt JSON ledger"),
        (b"\xff\xfe\x00", "not UTF-8"),
        (b'{"a": NaN}', "non-finite"),
        (b'{"a": 1, "a": 2}', "duplicate JSON key"),
        (b"[]", "must be a JSON object"),
        (b"", "corrupt JSON ledger"),
    ],
)
def test_load_fails_closed_on_corrupt_file(tmp_path: Path, raw: bytes, message: str) -> None:
    path = tmp_path / "ledger.json"
    path.write_bytes(raw)

    with pytest.raises(LedgerCorruptionError, match=message):
        load_ledger(path)


def _set_unknown_key(data: dict[str, Any]) -> None:
    data["extra"] = 1


def _drop_updated_at(data: dict[str, Any]) -> None:
    del data["updated_at"]


def _completed_without_commit(data: dict[str, Any]) -> None:
    data["steps"][0]["completed_commit"] = None


def _status_completed_with_pending_steps(data: dict[str, Any]) -> None:
    data["status"] = "completed"


def _bool_iteration(data: dict[str, Any]) -> None:
    data["attempts"][0]["iteration"] = True


def _receipt_verdict_tampered(data: dict[str, Any]) -> None:
    data["attempts"][0]["policy_decisions"][0]["verdict"] = "deny"


def _receipt_level_as_bool(data: dict[str, Any]) -> None:
    data["attempts"][0]["policy_decisions"][0]["granted_level"] = True


def _receipt_level_inconsistent(data: dict[str, Any]) -> None:
    data["attempts"][0]["policy_decisions"][0]["granted_level"] = 3


def _receipt_approval_as_str(data: dict[str, Any]) -> None:
    data["attempts"][0]["policy_decisions"][0]["human_approved"] = "false"


def _receipt_extra_key(data: dict[str, Any]) -> None:
    data["attempts"][0]["policy_decisions"][0]["extra"] = "x"


def _receipt_unknown_action(data: dict[str, Any]) -> None:
    data["attempts"][0]["policy_decisions"][0]["action"] = "launch_rockets"


def _schema_bumped(data: dict[str, Any]) -> None:
    data["schema_version"] = "2"


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (_set_unknown_key, "keys mismatch"),
        (_drop_updated_at, "keys mismatch"),
        (_completed_without_commit, "completed_commit"),
        (_status_completed_with_pending_steps, "some steps are not"),
        (_bool_iteration, r"attempt\.iteration"),
        (_receipt_verdict_tampered, "invalid policy decision receipt"),
        (_receipt_level_as_bool, "granted_level"),
        (_receipt_level_inconsistent, "not canonical"),
        (_receipt_approval_as_str, "human_approved"),
        (_receipt_extra_key, "keys mismatch"),
        (_receipt_unknown_action, "unknown action"),
        (_schema_bumped, "unsupported ledger schema_version"),
    ],
)
def test_load_fails_closed_on_schema_violation(
    tmp_path: Path, mutate: Callable[[dict[str, Any]], None], message: str
) -> None:
    config = _run_one_attempt(tmp_path)
    data: dict[str, Any] = json.loads(config.ledger_path.read_text(encoding="utf-8"))
    mutate(data)
    config.ledger_path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(LedgerCorruptionError, match=message):
        load_ledger(config.ledger_path)


def test_controller_fails_closed_on_corrupt_ledger_and_releases_lock(tmp_path: Path) -> None:
    controller, config, clock = _setup(tmp_path)
    config.ledger_path.write_text("{truncated", encoding="utf-8")
    executor = _Executor(clock)

    with pytest.raises(LedgerCorruptionError, match="corrupt JSON ledger"):
        controller.run(_binding(), executor)

    assert executor.calls == []
    assert not config.lock_path.exists()


def test_policy_rules_mirror_policy_module() -> None:
    assert set(POLICY_RULES) == set(get_args(PolicyRule))


def test_decision_receipts_roundtrip_exactly() -> None:
    for action in Action:
        for level in AutonomyLevel:
            for approved in (False, True):
                decision = evaluate(action, level, human_approved=approved)
                assert decision_from_dict(decision.to_dict()) == decision


# --- PlanBinding ------------------------------------------------------------------------


def test_plan_binding_mismatch_fails_closed_without_writing(tmp_path: Path) -> None:
    controller, config, clock = _setup(tmp_path)
    before = config.ledger_path.read_bytes()
    executor = _Executor(clock)
    other = PlanBinding(plan_id="plan-p3-03", plan_hash="sha256:other")

    with pytest.raises(PlanBindingError, match="ledger bound to"):
        controller.run(other, executor)

    assert executor.calls == []
    assert config.ledger_path.read_bytes() == before
    assert not config.lock_path.exists()


# --- Session lock -----------------------------------------------------------------------


def test_lock_contention_blocks_a_second_run(tmp_path: Path) -> None:
    controller, config, clock = _setup(tmp_path)
    holder = SessionLock(config.lock_path, "other-process")
    executor = _Executor(clock)

    with holder, pytest.raises(SessionLockError, match="already held"):
        controller.run(_binding(), executor)

    assert executor.calls == []
    assert not config.lock_path.exists()


def test_lock_rejects_double_acquire_by_same_owner(tmp_path: Path) -> None:
    lock = SessionLock(tmp_path / "loop.lock", "plan")
    with lock, pytest.raises(SessionLockError, match="already acquired"):
        lock.acquire()
    assert lock.release() is False


def test_release_never_removes_a_lock_owned_by_another_process(tmp_path: Path) -> None:
    lock_path = tmp_path / "loop.lock"
    mine = SessionLock(lock_path, "plan")
    mine.acquire()
    foreign = json.dumps({"plan_id": "plan", "pid": 1, "acquired_at": "x", "token": "foreign"})
    lock_path.write_text(foreign, encoding="utf-8")

    with pytest.raises(SessionLockError, match="lost or not owned"):
        mine.verify_held()
    assert mine.release() is False
    assert lock_path.read_text(encoding="utf-8") == foreign


def test_release_removes_owned_lock(tmp_path: Path) -> None:
    lock = SessionLock(tmp_path / "loop.lock", "plan")
    lock.acquire()
    lock.verify_held()
    assert lock.release() is True
    assert not lock.path.exists()


def test_run_aborts_when_lock_is_stolen_mid_iteration(tmp_path: Path) -> None:
    controller, config, clock = _setup(tmp_path)
    executor = _Executor(clock)
    foreign = '{"token": "intruder"}'

    def _steal() -> None:
        config.lock_path.write_text(foreign, encoding="utf-8")

    executor.hook = _steal

    with pytest.raises(SessionLockError, match="lost or not owned"):
        controller.run(_binding(), executor)

    ledger = load_ledger(config.ledger_path)
    assert ledger.attempts == ()
    assert ledger.steps[0].status is StepStatus.IN_PROGRESS
    assert config.lock_path.read_text(encoding="utf-8") == foreign


def test_lock_is_held_for_the_whole_run(tmp_path: Path) -> None:
    controller, config, clock = _setup(tmp_path)
    executor = _Executor(clock)
    observed: list[bool] = []
    executor.hook = lambda: observed.append(config.lock_path.exists())

    controller.run(_binding(), executor)

    assert observed == [True, True]
    assert not config.lock_path.exists()


# --- Resume and reconciliation ----------------------------------------------------------


def test_run_completes_plan_and_persists_after_each_transition(tmp_path: Path) -> None:
    controller, config, clock = _setup(tmp_path)
    executor = _Executor(clock)
    statuses: list[list[str]] = []

    def _snapshot() -> None:
        on_disk = load_ledger(config.ledger_path)
        statuses.append([step.status.value for step in on_disk.steps])

    executor.hook = _snapshot
    result = controller.run(_binding(), executor)

    assert executor.dispatched == ["s1", "s2"]
    assert statuses == [["in_progress", "pending"], ["completed", "in_progress"]]
    assert result.iterations_run == _TWO
    assert result.ledger.status is LoopStatus.COMPLETED
    assert load_ledger(config.ledger_path) == result.ledger


def test_completed_steps_are_never_redispatched_on_resume(tmp_path: Path) -> None:
    controller, _, clock = _setup(tmp_path)
    first = _Executor(clock)
    controller.run_single_iteration(_binding(), first)
    second = _Executor(clock)

    result = controller.run(_binding(), second)

    assert first.dispatched == ["s1"]
    assert second.dispatched == ["s2"]
    assert result.ledger.status is LoopStatus.COMPLETED

    third = _Executor(clock)
    again = controller.run(_binding(), third)
    assert third.calls == []
    assert again.iterations_run == 0


def test_resume_after_crash_redispatches_only_the_unfinished_step(tmp_path: Path) -> None:
    controller, config, clock = _setup(tmp_path)
    controller.run_single_iteration(_binding(), _Executor(clock))
    crashing = _Executor(clock)

    def _crash() -> None:
        raise RuntimeError("agent crashed")

    crashing.hook = _crash
    with pytest.raises(RuntimeError, match="agent crashed"):
        controller.run(_binding(), crashing)

    crashed = load_ledger(config.ledger_path)
    assert crashed.steps[1].status is StepStatus.IN_PROGRESS
    assert not config.lock_path.exists()

    resumed = _Executor(clock)
    controller.run(_binding(), resumed)
    assert resumed.dispatched == ["s2"]


def test_git_log_reconciliation_wins_over_ledger_on_resume(tmp_path: Path) -> None:
    controller, config, clock = _setup(tmp_path, git_log=lambda: {"s1": _SHA_S1, "ghost": _SHA_S2})
    executor = _Executor(clock)

    result = controller.run(_binding(), executor)

    assert executor.dispatched == ["s2"]
    assert result.ledger.steps[0].completed_commit == _SHA_S1
    assert result.ledger.steps[0].attempts == 0
    assert load_ledger(config.ledger_path).steps[0].status is StepStatus.COMPLETED


def test_git_log_command_parses_trailers_through_injected_runner(tmp_path: Path) -> None:
    seen: list[Sequence[str]] = []

    def _runner(arguments: Sequence[str]) -> str:
        seen.append(arguments)
        return f"{_SHA_S2}\ts2\n{_SHA_S1}\ts1, s2\n{'3' * 40}\t\n"

    reader = GitLogCommand(repo_root=tmp_path, runner=_runner)
    assert reader() == {"s2": _SHA_S2, "s1": _SHA_S1}
    assert list(seen[0]) == [
        "-C",
        str(tmp_path),
        "log",
        "--no-color",
        f"--format={GIT_LOG_FORMAT}",
        "HEAD",
        "--",
    ]

    controller, _, clock = _setup(tmp_path / "run", git_log=reader)
    executor = _Executor(clock)
    result = controller.run(_binding(), executor)
    assert executor.calls == []
    assert result.ledger.status is LoopStatus.COMPLETED


@pytest.mark.parametrize("output", ["not-a-sha\ts1", f"{_SHA_S1} s1", "ABC\ts1"])
def test_parse_git_log_rejects_malformed_history(output: str) -> None:
    with pytest.raises(ValueError, match="malformed git log line"):
        parse_git_log_trailers(output)


def test_git_log_command_rejects_option_like_revision(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="must not start with"):
        GitLogCommand(repo_root=tmp_path, revision="--output=/tmp/x")


@pytest.mark.parametrize("revision", ["-", "-n1", "--all", "-HEAD"])
def test_git_log_command_rejects_revision_starting_with_dash(tmp_path: Path, revision: str) -> None:
    with pytest.raises(ValueError, match="must not start with '-'"):
        GitLogCommand(repo_root=tmp_path, revision=revision)


@pytest.mark.parametrize(
    "revision", ["HEAD main", "HEAD\t", "HEAD\n--all", "HEAD\x00", "HEAD\x1b[0m", "a\u2028b"]
)
def test_git_log_command_rejects_whitespace_or_control_characters(
    tmp_path: Path, revision: str
) -> None:
    with pytest.raises(ValueError, match="whitespace or control characters"):
        GitLogCommand(repo_root=tmp_path, revision=revision)


def test_git_log_command_accepts_plain_revisions(tmp_path: Path) -> None:
    for revision in ("HEAD", "main", "origin/main~3", _SHA_S1, "v1.0..HEAD"):
        assert GitLogCommand(repo_root=tmp_path, revision=revision).revision == revision


_LEAK_MARKER = "s3cr3t-value"
_SENSITIVE_URL = f"https://user:{_LEAK_MARKER}@example.invalid/repo.git"
_DEFAULT_GIT_TIMEOUT = 30.0
_CUSTOM_GIT_TIMEOUT = 2.5


def _fake_git(monkeypatch: pytest.MonkeyPatch, outcome: Callable[..., Any]) -> list[Any]:
    calls: list[Any] = []

    def _run(*args: Any, **kwargs: Any) -> Any:
        calls.append((args, kwargs))
        return outcome(*args, **kwargs)

    monkeypatch.setattr(shutil, "which", lambda _name: "/usr/bin/git")
    monkeypatch.setattr(subprocess, "run", _run)
    return calls


def test_run_git_is_non_interactive_and_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GIT_TERMINAL_PROMPT", "1")
    calls = _fake_git(
        monkeypatch,
        lambda *args, **_kw: subprocess.CompletedProcess(args[0], 0, stdout="out", stderr=""),
    )

    assert controller_module._run_git(("log",)) == "out"

    (args, kwargs) = calls[0]
    assert args[0] == ["/usr/bin/git", "log"]
    assert kwargs["timeout"] == controller_module.GIT_TIMEOUT_SECONDS == _DEFAULT_GIT_TIMEOUT
    assert kwargs["stdin"] is subprocess.DEVNULL
    assert kwargs["check"] is True
    assert kwargs["env"]["GIT_TERMINAL_PROMPT"] == "0"
    assert kwargs["env"]["PATH"] == os.environ["PATH"]
    assert os.environ["GIT_TERMINAL_PROMPT"] == "1"
    assert "shell" not in kwargs


def test_run_git_accepts_a_custom_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _fake_git(
        monkeypatch,
        lambda *args, **_kw: subprocess.CompletedProcess(args[0], 0, stdout="", stderr=""),
    )
    controller_module._run_git(("log",), timeout=_CUSTOM_GIT_TIMEOUT)
    assert calls[0][1]["timeout"] == _CUSTOM_GIT_TIMEOUT


@pytest.mark.parametrize("timeout", [0, -1.0, float("nan"), float("inf"), True, "30"])
def test_run_git_rejects_invalid_timeout(monkeypatch: pytest.MonkeyPatch, timeout: Any) -> None:
    calls = _fake_git(monkeypatch, lambda *_a, **_kw: pytest.fail("git must not run"))
    with pytest.raises(ValueError, match="timeout"):
        controller_module._run_git(("log",), timeout=timeout)
    assert calls == []


def _raise(exc: BaseException) -> Callable[..., Any]:
    def _boom(*_args: Any, **_kwargs: Any) -> Any:
        raise exc

    return _boom


@pytest.mark.parametrize(
    ("exc", "message"),
    [
        (
            subprocess.TimeoutExpired(
                ["git", "fetch", _SENSITIVE_URL], 30.0, output=_SENSITIVE_URL
            ),
            r"git timed out after 30s",
        ),
        (
            subprocess.CalledProcessError(
                128,
                ["git", "fetch", _SENSITIVE_URL],
                output=_SENSITIVE_URL,
                stderr=f"fatal: {_SENSITIVE_URL}",
            ),
            r"git exited with status 128",
        ),
        (PermissionError(13, "Permission denied", _SENSITIVE_URL), r"PermissionError, errno=13"),
    ],
)
def test_run_git_wraps_failures_in_ledger_error_without_leaking(
    monkeypatch: pytest.MonkeyPatch, exc: BaseException, message: str
) -> None:
    _fake_git(monkeypatch, _raise(exc))

    with pytest.raises(LedgerError, match=message) as excinfo:
        controller_module._run_git(("fetch", _SENSITIVE_URL))

    assert _LEAK_MARKER not in str(excinfo.value)
    assert excinfo.value.__cause__ is None
    assert excinfo.value.__suppress_context__ is True


def test_run_git_reports_missing_executable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    with pytest.raises(LedgerError, match="not found on PATH"):
        controller_module._run_git(("log",))


def test_external_ledger_edit_during_dispatch_fails_closed(tmp_path: Path) -> None:
    controller, config, clock = _setup(tmp_path)
    executor = _Executor(clock)

    def _tamper() -> None:
        ledger = load_ledger(config.ledger_path)
        save_ledger_atomic(
            config.ledger_path,
            ledger.with_status(LoopStatus.HALTED, updated_at=clock.now().isoformat()),
        )

    executor.hook = _tamper
    with pytest.raises(LedgerError, match="changed on disk"):
        controller.run(_binding(), executor)
    assert load_ledger(config.ledger_path).attempts == ()


def _forged_receipt(executor: _Executor) -> Callable[..., AttemptRecord]:
    def _run(step: StepRecord, iteration: int, decisions: tuple[Decision, ...]) -> AttemptRecord:
        attempt = executor(step, iteration, decisions)
        forged = (evaluate(Action.EDIT_FILES, AutonomyLevel.EXECUTE_LOCAL),)
        return AttemptRecord(**{**_fields(attempt), "policy_decisions": forged})

    return _run


def _wrong_step(executor: _Executor) -> Callable[..., AttemptRecord]:
    def _run(step: StepRecord, iteration: int, decisions: tuple[Decision, ...]) -> AttemptRecord:
        attempt = executor(step, iteration, decisions)
        return AttemptRecord(**{**_fields(attempt), "step_id": "s2"})

    return _run


def _not_a_record(executor: _Executor) -> Callable[..., object]:
    def _run(step: StepRecord, iteration: int, decisions: tuple[Decision, ...]) -> object:
        return executor(step, iteration, decisions).to_dict()

    return _run


def _fields(attempt: AttemptRecord) -> dict[str, Any]:
    return {name: getattr(attempt, name) for name in AttemptRecord.__dataclass_fields__}


@pytest.mark.parametrize(
    ("wrap", "message"),
    [
        (_forged_receipt, "must not supply its own policy decision receipts"),
        (_wrong_step, "executor returned attempt"),
        (_not_a_record, "must return an AttemptRecord"),
    ],
)
def test_executor_output_is_validated_before_recording(
    tmp_path: Path, wrap: Callable[[_Executor], Callable[..., object]], message: str
) -> None:
    controller, config, clock = _setup(tmp_path)
    # Deliberately untyped: the wrapped executors break the ``StepExecutor`` contract.
    run: Callable[..., object] = controller.run

    with pytest.raises(StepStateError, match=message):
        run(_binding(), wrap(_Executor(clock)))

    assert load_ledger(config.ledger_path).attempts == ()
    assert not config.lock_path.exists()


# --- Circuit breaker through the controller ---------------------------------------------


def _failing(*, same_sha: bool, same_fp: bool) -> Script:
    def _script(iteration: int) -> tuple[AttemptOutcome, str, str]:
        sha = _SHA_S1 if same_sha else f"{iteration:040x}"
        fingerprint = "same-error" if same_fp else f"err-{iteration}"
        return AttemptOutcome.FAILED, sha, fingerprint

    return _script


@pytest.mark.parametrize(
    ("breaker", "script", "reason", "dispatches"),
    [
        (
            BreakerConfig(max_iterations=2),
            _failing(same_sha=False, same_fp=False),
            BreakerReason.MAX_ITERATIONS,
            2,
        ),
        (
            BreakerConfig(max_tokens=250),
            _failing(same_sha=False, same_fp=False),
            BreakerReason.TOKEN_BUDGET,
            3,
        ),
        (
            BreakerConfig(max_elapsed_seconds=2.5),
            _failing(same_sha=False, same_fp=False),
            BreakerReason.WALL_TIME_BUDGET,
            3,
        ),
        (
            BreakerConfig(max_stagnant_attempts=3, max_no_progress_attempts=9),
            _failing(same_sha=False, same_fp=True),
            BreakerReason.STAGNATION,
            3,
        ),
        (
            BreakerConfig(max_no_progress_attempts=2),
            _failing(same_sha=True, same_fp=False),
            BreakerReason.NO_PROGRESS,
            2,
        ),
    ],
)
def test_controller_halts_on_each_breaker_condition(
    tmp_path: Path,
    breaker: BreakerConfig,
    script: Script,
    reason: BreakerReason,
    dispatches: int,
) -> None:
    controller, config, clock = _setup(tmp_path, breaker=breaker)
    executor = _Executor(clock, script)

    result = controller.run(_binding(), executor)

    assert result.breaker_status.reason is reason
    assert result.iterations_run == dispatches
    assert result.ledger.status is LoopStatus.HALTED
    assert load_ledger(config.ledger_path).status is LoopStatus.HALTED
    assert not config.lock_path.exists()


def test_stop_file_stops_before_dispatch_and_resume_clears_status(tmp_path: Path) -> None:
    controller, config, clock = _setup(tmp_path)
    config.stop_file_path.write_text("manual stop\n", encoding="utf-8")
    executor = _Executor(clock)

    stopped = controller.run(_binding(), executor)

    assert executor.calls == []
    assert stopped.breaker_status.reason is BreakerReason.STOP_FILE
    assert load_ledger(config.ledger_path).status is LoopStatus.STOPPED

    config.stop_file_path.unlink()
    resumed = controller.run(_binding(), executor)
    assert executor.dispatched == ["s1", "s2"]
    assert resumed.ledger.status is LoopStatus.COMPLETED


def test_prepare_next_iteration_reports_without_dispatching(tmp_path: Path) -> None:
    controller, config, _ = _setup(tmp_path)

    plan = controller.prepare_next_iteration(_binding())

    assert plan.should_run
    assert plan.next_step is not None
    assert plan.next_step.step_id == "s1"
    assert load_ledger(config.ledger_path).attempts == ()
    assert not config.lock_path.exists()


def _ledger_meeting_every_condition() -> LoopLedger:
    attempts = tuple(
        AttemptRecord(
            iteration=index,
            step_id="s1",
            started_at=_BASE.isoformat(),
            finished_at=_BASE.isoformat(),
            outcome=AttemptOutcome.FAILED,
            tokens_used=_TOKENS_PER_ATTEMPT,
            head_sha=_SHA_S1,
            state_fingerprint="same",
        )
        for index in range(1, 4)
    )
    return LoopLedger(
        binding=_binding(),
        steps=(StepRecord(step_id="s1", status=StepStatus.FAILED, attempts=3),),
        created_at=_BASE.isoformat(),
        updated_at=_BASE.isoformat(),
        attempts=attempts,
    )


def test_breaker_priority_order_matches_adr_0004() -> None:
    ledger = _ledger_meeting_every_condition()
    clock = _Clock(_BASE + timedelta(seconds=10))
    configs = [
        (True, BreakerConfig(max_iterations=3, max_tokens=300, max_elapsed_seconds=1.0)),
        (False, BreakerConfig(max_iterations=3, max_tokens=300, max_elapsed_seconds=1.0)),
        (False, BreakerConfig(max_iterations=99, max_tokens=300, max_elapsed_seconds=1.0)),
        (False, BreakerConfig(max_iterations=99, max_tokens=10**6, max_elapsed_seconds=1.0)),
        (False, BreakerConfig(max_iterations=99, max_tokens=10**6)),
        (False, BreakerConfig(max_iterations=99, max_tokens=10**6, max_stagnant_attempts=99)),
    ]
    reasons = [
        check_circuit_breaker(ledger, config, stop_file_present=stop, clock=clock).reason
        for stop, config in configs
    ]
    relaxed = BreakerConfig(
        max_iterations=99, max_tokens=10**6, max_stagnant_attempts=99, max_no_progress_attempts=99
    )

    assert tuple(reasons) == BREAKER_PRIORITY
    assert BREAKER_PRIORITY == (
        BreakerReason.STOP_FILE,
        BreakerReason.MAX_ITERATIONS,
        BreakerReason.TOKEN_BUDGET,
        BreakerReason.WALL_TIME_BUDGET,
        BreakerReason.STAGNATION,
        BreakerReason.NO_PROGRESS,
    )
    assert not check_circuit_breaker(ledger, relaxed, stop_file_present=False, clock=clock).tripped


def test_breaker_performs_no_io(monkeypatch: pytest.MonkeyPatch) -> None:
    ledger = _ledger_meeting_every_condition()

    def _no_io(*args: object, **kwargs: object) -> None:
        raise AssertionError("circuit breaker must not perform I/O")

    with monkeypatch.context() as patch:
        patch.setattr(builtins, "open", _no_io)
        patch.setattr(pathlib.Path, "exists", _no_io)
        patch.setattr(os.path, "exists", _no_io)
        patch.setattr(os.path, "lexists", _no_io)
        patch.setattr(os, "stat", _no_io)
        status = check_circuit_breaker(
            ledger, BreakerConfig(), stop_file_present=False, clock=_Clock(_BASE)
        )
    assert status.reason is BreakerReason.STAGNATION


def test_breaker_validates_its_inputs() -> None:
    ledger = _ledger_meeting_every_condition()
    naive = _Clock(_BASE.replace(tzinfo=None))
    # Deliberately untyped entry point: these calls feed values the signature forbids.
    untyped: Callable[..., object] = check_circuit_breaker
    with pytest.raises(TypeError, match="stop_file_present"):
        untyped(ledger, BreakerConfig(), stop_file_present=1, clock=_Clock(_BASE))
    with pytest.raises(ValueError, match="timezone-aware"):
        check_circuit_breaker(ledger, BreakerConfig(), stop_file_present=False, clock=naive)


# --- P3-01 Level 2 enforcement ----------------------------------------------------------


def test_loop_config_rejects_level_3_and_non_level_values(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="cannot exceed EXECUTE_LOCAL"):
        _config(tmp_path, granted=AutonomyLevel.EXTERNAL_SIDE_EFFECTS)
    # Deliberately untyped constructor: ``2`` and ``True`` are not ``AutonomyLevel`` members.
    untyped: Callable[..., object] = LoopConfig
    for bogus in (2, True):
        with pytest.raises(TypeError, match="must be an AutonomyLevel"):
            untyped(
                ledger_path=tmp_path / "l.json",
                stop_file_path=tmp_path / "stop.md",
                lock_path=tmp_path / "l.lock",
                granted=bogus,
            )


@pytest.mark.parametrize(
    "action",
    [Action.INVOKE_AGENT_CLI, Action.PUSH_WORK_BRANCH, Action.FORCE_PUSH, Action.SKIP_HOOKS],
)
def test_loop_config_rejects_step_actions_above_level_2(tmp_path: Path, action: Action) -> None:
    with pytest.raises(ValueError, match="is not allowed at EXECUTE_LOCAL"):
        LoopConfig(
            ledger_path=tmp_path / "l.json",
            stop_file_path=tmp_path / "stop.md",
            lock_path=tmp_path / "l.lock",
            step_actions=(Action.EDIT_FILES, action),
        )


def test_loop_config_rejects_aliased_paths(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="must be distinct"):
        LoopConfig(
            ledger_path=tmp_path / "state.json",
            stop_file_path=tmp_path / "stop.md",
            lock_path=tmp_path / "x" / ".." / "state.json",
        )


@pytest.mark.parametrize("granted", [AutonomyLevel.READ_ONLY, AutonomyLevel.SUGGEST])
def test_run_below_level_2_is_denied_before_any_write(
    tmp_path: Path, granted: AutonomyLevel
) -> None:
    _, config, clock = _setup(tmp_path)
    before = config.ledger_path.read_bytes()
    weak = LoopController(_config(tmp_path, granted=granted), clock=clock)
    executor = _Executor(clock)

    with pytest.raises(PolicyDeniedError, match="policy denied") as excinfo:
        weak.run(_binding(), executor)

    assert excinfo.value.decision.rule == "ceiling"
    assert executor.calls == []
    assert config.ledger_path.read_bytes() == before
    assert not config.lock_path.exists()


def test_policy_denial_of_execution_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    controller, config, clock = _setup(tmp_path)
    real = evaluate

    def _deny_tooling(
        action: Action, granted: AutonomyLevel, *, human_approved: bool = False
    ) -> Decision:
        if action is Action.RUN_LOCAL_TOOLING:
            return real(action, AutonomyLevel.READ_ONLY, human_approved=human_approved)
        return real(action, granted, human_approved=human_approved)

    monkeypatch.setattr(state_module, "evaluate", _deny_tooling)
    executor = _Executor(clock)

    with pytest.raises(PolicyDeniedError, match="run_local_tooling"):
        controller.run(_binding(), executor)

    ledger = load_ledger(config.ledger_path)
    assert executor.calls == []
    assert ledger.attempts == ()
    assert all(step.status is StepStatus.PENDING for step in ledger.steps)
    assert not config.lock_path.exists()


def test_every_operation_is_evaluated_at_level_2_without_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    controller, _, clock = _setup(tmp_path)
    real = evaluate
    events: list[str] = []
    calls: list[tuple[Action, AutonomyLevel, bool]] = []

    def _spy(action: Action, granted: AutonomyLevel, *, human_approved: bool = False) -> Decision:
        calls.append((action, granted, human_approved))
        events.append(action.value)
        return real(action, granted, human_approved=human_approved)

    monkeypatch.setattr(state_module, "evaluate", _spy)
    executor = _Executor(clock)
    executor.hook = lambda: events.append("EXECUTE")

    controller.run_single_iteration(_binding(), executor)

    assert calls
    assert all(granted is AutonomyLevel.EXECUTE_LOCAL for _, granted, _ in calls)
    assert all(approved is False for _, _, approved in calls)
    before_execute = events[: events.index("EXECUTE")]
    for action in DEFAULT_STEP_ACTIONS:
        assert action.value in before_execute
    assert before_execute[0] == Action.EDIT_FILES.value  # lock acquisition
    assert Action.READ_REPOSITORY.value in before_execute


def test_decision_receipts_are_sealed_into_attempts_for_p3_04(tmp_path: Path) -> None:
    controller, config, clock = _setup(tmp_path)
    executor = _Executor(clock)

    result = controller.run(_binding(), executor)
    exported = result.ledger.to_dict()

    for attempt, (_, _, granted_receipts) in zip(
        result.ledger.attempts, executor.calls, strict=True
    ):
        assert attempt.policy_decisions == granted_receipts
    for attempt_dict in exported["attempts"]:
        receipts = attempt_dict["policy_decisions"]
        actions = {receipt["action"] for receipt in receipts}
        assert {action.value for action in DEFAULT_STEP_ACTIONS} <= actions
        assert Action.READ_REPOSITORY.value in actions
        for receipt in receipts:
            assert receipt["verdict"] == Verdict.ALLOW.value
            assert receipt["granted"] == AutonomyLevel.EXECUTE_LOCAL.name
            assert receipt["human_approved"] is False
            assert decision_from_dict(receipt).to_dict() == receipt
    assert json.loads(json.dumps(exported)) == exported
    assert load_ledger(config.ledger_path).to_dict() == exported
    assert result.policy_decisions[0].action is Action.EDIT_FILES
