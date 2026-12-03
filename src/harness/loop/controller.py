"""Level 2 loop controller with persistent state, resume rules and P3-01 enforcement (P3-03).

The controller is the only part of ``harness.loop`` that orchestrates I/O. Every run holds an
exclusive ``SessionLock`` from the first ledger read until the last write, and each iteration
follows the same deterministic sequence (ADR 0004):

1. Load the ledger and fail closed on corruption or a ``PlanBinding`` mismatch.
2. Reconcile it with verified ``git log`` commits (if a ``GitLogReader`` is injected) and
   persist the reconciliation; completed steps are never reverted.
3. Observe the stop file and evaluate the pure ``check_circuit_breaker``.
4. Persist any status transition (``COMPLETED``, ``STOPPED``, ``HALTED`` or ``RUNNING``).
5. Authorize every configured step action, mark the step ``IN_PROGRESS`` and persist.
6. Dispatch the step to the ``StepExecutor``, verify the on-disk ledger is unchanged, then
   record the ``AttemptRecord`` and persist.

Before each read, write and execution the controller calls
``harness.policy.evaluate(action, granted, human_approved=False)`` and raises
``PolicyDeniedError`` unless the verdict is ``ALLOW``. Every receipt produced for an iteration
is sealed into that iteration's ``AttemptRecord.policy_decisions``, where P3-04 reads it via
``LoopLedger.to_dict()``. ``granted`` can never exceed ``AutonomyLevel.EXECUTE_LOCAL``.
"""

from __future__ import annotations

import dataclasses
import math
import os
import re
import shutil
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, Protocol

from harness.actions import Action
from harness.autonomy import AutonomyLevel
from harness.loop.breaker import (
    BreakerConfig,
    BreakerReason,
    BreakerStatus,
    Clock,
    SystemClock,
    check_circuit_breaker,
)
from harness.loop.state import (
    MAX_LOOP_AUTONOMY,
    AttemptRecord,
    LedgerError,
    LoopLedger,
    LoopStatus,
    PlanBinding,
    SessionLock,
    StepRecord,
    StepStateError,
    authorize_loop_action,
    load_ledger,
    save_ledger_atomic,
)
from harness.policy import Decision, Verdict, evaluate

__all__ = [
    "DEFAULT_STEP_ACTIONS",
    "GIT_LOG_FORMAT",
    "GIT_TIMEOUT_SECONDS",
    "LOOP_STEP_TRAILER",
    "GitLogCommand",
    "GitLogReader",
    "GitRunner",
    "IterationPlan",
    "LoopConfig",
    "LoopController",
    "LoopRunResult",
    "StepExecutor",
    "is_safe_revision",
    "parse_git_log_trailers",
    "run_git",
]

DEFAULT_STEP_ACTIONS: Final[tuple[Action, ...]] = (
    Action.RUN_LOCAL_TOOLING,
    Action.EDIT_FILES,
    Action.COMMIT_LOCAL,
)
"""Actions a Level 2 step may perform; each is evaluated before every dispatch."""
LOOP_STEP_TRAILER: Final[str] = "Loop-Step"
"""Commit trailer naming the plan step a verified commit completes."""
GIT_LOG_FORMAT: Final[str] = f"%H%x09%(trailers:key={LOOP_STEP_TRAILER},valueonly,separator=%x2C)"
"""``git log --format`` producing ``<sha>\\t<step>[,<step>...]`` per commit."""

GIT_TIMEOUT_SECONDS: Final[float] = 30.0
"""Default wall-clock limit, in seconds, for each ``git`` subprocess the controller runs."""

_COMMIT_SHA: Final[re.Pattern[str]] = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")


def parse_git_log_trailers(output: str) -> dict[str, str]:
    """Map step ids to the commit that carries their ``Loop-Step`` trailer.

    ``output`` is ``git log --format=GIT_LOG_FORMAT`` text, newest commit first; the newest
    commit wins for a step named more than once. A line without a tab or a full SHA-1/SHA-256
    object id raises ``ValueError``, so malformed history never marks a step completed.
    """
    if type(output) is not str:
        raise TypeError("git log output must be a str")
    commits: dict[str, str] = {}
    for line_no, line in enumerate(output.splitlines(), start=1):
        if not line.strip():
            continue
        sha, separator, trailers = line.partition("\t")
        if not separator or _COMMIT_SHA.fullmatch(sha) is None:
            raise ValueError(f"malformed git log line {line_no}: expected '<sha>\\t<steps>'")
        for raw_step in trailers.split(","):
            step_id = raw_step.strip()
            if step_id and step_id not in commits:
                commits[step_id] = sha
    return commits


class GitLogReader(Protocol):
    """Source of verified ``step_id -> commit`` pairs, read once per iteration."""

    def __call__(self) -> Mapping[str, str]:
        """Return the step ids that ``git log`` proves completed, with their commits."""
        ...


GitRunner = Callable[[Sequence[str]], str]
"""Runs ``git`` with the given arguments and returns its standard output."""


def _run_git(arguments: Sequence[str], *, timeout: float = GIT_TIMEOUT_SECONDS) -> str:
    """Run ``git`` non-interactively and return its standard output.

    The child gets no stdin, ``GIT_TERMINAL_PROMPT=0`` and a bounded ``timeout`` (seconds,
    must be > 0), so it can never block on a credential prompt. Failures are re-raised as
    ``LedgerError`` carrying only the failure kind, exit status or errno: argv, stdout and
    stderr are withheld and the original exception is not chained, so remote URLs or
    credentials in git's output cannot leak into messages or tracebacks.
    """
    if type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("git timeout must be a finite number of seconds > 0")
    git = shutil.which("git")
    if git is None:
        raise LedgerError("git executable not found on PATH")
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    try:
        # Fixed argv resolved through ``shutil.which``, no shell, read-only ``git log``.
        completed = subprocess.run(  # noqa: S603
            [git, *arguments],
            check=True,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            env=env,
            timeout=float(timeout),
        )
    except subprocess.TimeoutExpired:
        raise LedgerError(f"git timed out after {float(timeout):g}s") from None
    except subprocess.CalledProcessError as exc:
        raise LedgerError(f"git exited with status {exc.returncode}") from None
    except OSError as exc:
        raise LedgerError(
            f"git could not be executed ({type(exc).__name__}, errno={exc.errno})"
        ) from None
    return completed.stdout


def run_git(arguments: Sequence[str], *, timeout: float = GIT_TIMEOUT_SECONDS) -> str:
    """Public entry to the bounded, non-interactive, non-leaking ``git`` runner (P3-04)."""
    return _run_git(arguments, timeout=timeout)


def is_safe_revision(revision: str) -> bool:
    """Whether ``revision`` cannot be read as an option and holds no whitespace or controls."""
    return _is_safe_revision(revision)


def _is_safe_revision(revision: str) -> bool:
    return not revision.startswith("-") and all(
        char.isprintable() and not char.isspace() for char in revision
    )


@dataclass(frozen=True, slots=True)
class GitLogCommand:
    """``GitLogReader`` that parses ``Loop-Step`` trailers from ``git log <revision>``."""

    repo_root: Path
    revision: str = "HEAD"
    runner: GitRunner = _run_git

    def __post_init__(self) -> None:
        if not isinstance(self.repo_root, Path):
            raise TypeError("GitLogCommand.repo_root must be a pathlib.Path")
        if type(self.revision) is not str or not self.revision.strip():
            raise ValueError("GitLogCommand.revision must be a non-empty str")
        if self.revision.startswith("-"):
            raise ValueError("GitLogCommand.revision must not start with '-'")
        if not _is_safe_revision(self.revision):
            raise ValueError(
                "GitLogCommand.revision must not contain whitespace or control characters"
            )
        if not callable(self.runner):
            raise TypeError("GitLogCommand.runner must be callable")

    def __call__(self) -> dict[str, str]:
        """Run ``git log`` and return verified ``step_id -> commit`` pairs."""
        output = self.runner(
            (
                "-C",
                str(self.repo_root),
                "log",
                "--no-color",
                f"--format={GIT_LOG_FORMAT}",
                self.revision,
                "--",
            )
        )
        return parse_git_log_trailers(output)


def _absolute(path: Path) -> str:
    return os.path.normpath(os.path.abspath(path))


@dataclass(frozen=True, slots=True)
class LoopConfig:
    """Configuration for ``LoopController``; strictly capped at Level 2 autonomy.

    Construction rejects any ``granted`` above ``AutonomyLevel.EXECUTE_LOCAL`` and any step
    action that ``harness.policy.evaluate`` would not allow at that ceiling.
    """

    ledger_path: Path
    stop_file_path: Path
    lock_path: Path
    breaker: BreakerConfig = field(default_factory=BreakerConfig)
    granted: AutonomyLevel = MAX_LOOP_AUTONOMY
    step_actions: tuple[Action, ...] = DEFAULT_STEP_ACTIONS

    def __post_init__(self) -> None:
        self._check_paths()
        if type(self.breaker) is not BreakerConfig:
            raise TypeError("LoopConfig.breaker must be a BreakerConfig")
        if type(self.granted) is not AutonomyLevel:
            raise TypeError("LoopConfig.granted must be an AutonomyLevel")
        if self.granted > MAX_LOOP_AUTONOMY:
            raise ValueError(
                f"LoopConfig.granted cannot exceed {MAX_LOOP_AUTONOMY.name}; "
                f"got {self.granted.name}"
            )
        self._check_step_actions()

    def _check_paths(self) -> None:
        paths = (self.ledger_path, self.stop_file_path, self.lock_path)
        if not all(isinstance(path, Path) for path in paths):
            raise TypeError("LoopConfig paths must be pathlib.Path instances")
        if len({_absolute(path) for path in paths}) != len(paths):
            raise ValueError("LoopConfig ledger, stop file and lock paths must be distinct")

    def _check_step_actions(self) -> None:
        if type(self.step_actions) is not tuple or not self.step_actions:
            raise TypeError("LoopConfig.step_actions must be a non-empty tuple of Action")
        for action in self.step_actions:
            if type(action) is not Action:
                raise TypeError("LoopConfig.step_actions must contain Action members")
            decision = evaluate(action, MAX_LOOP_AUTONOMY, human_approved=False)
            if decision.verdict is not Verdict.ALLOW:
                raise ValueError(
                    f"LoopConfig.step_actions: {action} is not allowed at "
                    f"{MAX_LOOP_AUTONOMY.name}: {decision.reason}"
                )


@dataclass(frozen=True, slots=True)
class IterationPlan:
    """Decision snapshot produced before dispatching a fresh-context iteration."""

    should_run: bool
    next_step: StepRecord | None
    breaker_status: BreakerStatus
    policy_decisions: tuple[Decision, ...]
    ledger: LoopLedger


@dataclass(frozen=True, slots=True)
class LoopRunResult:
    """Outcome of ``LoopController.run``: the persisted ledger and the evidence behind it."""

    ledger: LoopLedger
    iterations_run: int
    breaker_status: BreakerStatus
    policy_decisions: tuple[Decision, ...]


class StepExecutor(Protocol):
    """Fresh-context callback executing exactly one step and returning an ``AttemptRecord``.

    ``decisions`` are the P3-01 receipts already granted for this iteration. The executor
    must return an attempt for exactly ``step`` and ``iteration``; its ``policy_decisions``
    must be empty or equal to ``decisions``, because the controller seals the receipts itself.
    """

    def __call__(
        self,
        step: StepRecord,
        iteration: int,
        decisions: tuple[Decision, ...],
    ) -> AttemptRecord:
        """Run ``step`` for ``iteration`` with no hidden in-memory carryover."""
        ...


def _find_step(ledger: LoopLedger, step_id: str) -> StepRecord:
    for step in ledger.steps:
        if step.step_id == step_id:
            return step
    raise StepStateError(f"unknown step_id {step_id!r}")


class LoopController:
    """Level 2 persistent-state loop controller enforcing P3-01, atomic state and resumption."""

    def __init__(
        self,
        config: LoopConfig,
        *,
        clock: Clock | None = None,
        git_log: GitLogReader | None = None,
    ) -> None:
        if type(config) is not LoopConfig:
            raise TypeError("config must be a LoopConfig")
        if git_log is not None and not callable(git_log):
            raise TypeError("git_log must be a GitLogReader or None")
        self._config = config
        self._clock: Clock = clock if clock is not None else SystemClock()
        self._git_log = git_log

    @property
    def config(self) -> LoopConfig:
        """The validated, immutable controller configuration."""
        return self._config

    def _now_iso(self) -> str:
        now = self._clock.now()
        if type(now) is not datetime or now.utcoffset() is None:
            raise ValueError("clock.now() must return a timezone-aware datetime")
        return now.astimezone(UTC).isoformat()

    def _authorize(self, action: Action, receipts: list[Decision]) -> Decision:
        decision = authorize_loop_action(action, self._config.granted)
        receipts.append(decision)
        return decision

    def _new_lock(self, binding: PlanBinding) -> SessionLock:
        if type(binding) is not PlanBinding:
            raise TypeError("binding must be a PlanBinding")
        return SessionLock(
            self._config.lock_path,
            binding.plan_id,
            now_iso=self._now_iso,
            granted=self._config.granted,
        )

    def _load(self, binding: PlanBinding, receipts: list[Decision]) -> LoopLedger:
        self._authorize(Action.READ_REPOSITORY, receipts)
        return load_ledger(
            self._config.ledger_path,
            expected_binding=binding,
            granted=self._config.granted,
        )

    def _persist(
        self, lock: SessionLock, ledger: LoopLedger, receipts: list[Decision]
    ) -> LoopLedger:
        lock.verify_held()
        receipts.append(
            save_ledger_atomic(self._config.ledger_path, ledger, granted=self._config.granted)
        )
        return ledger

    def _transition(
        self,
        lock: SessionLock,
        ledger: LoopLedger,
        status: LoopStatus,
        receipts: list[Decision],
    ) -> LoopLedger:
        if ledger.status is status:
            return ledger
        return self._persist(lock, ledger.with_status(status, updated_at=self._now_iso()), receipts)

    def _reconcile(
        self, lock: SessionLock, ledger: LoopLedger, receipts: list[Decision]
    ) -> LoopLedger:
        if self._git_log is None:
            return ledger
        self._authorize(Action.READ_REPOSITORY, receipts)
        verified = self._git_log()
        reconciled = ledger.reconcile_git_log(verified, updated_at=self._now_iso())
        if reconciled is ledger:
            return ledger
        return self._persist(lock, reconciled, receipts)

    def _stop_file_present(self, receipts: list[Decision]) -> bool:
        self._authorize(Action.READ_REPOSITORY, receipts)
        # ``lexists``: any entry at the path, even a dangling symlink, stops the loop.
        return os.path.lexists(self._config.stop_file_path)

    def _prepare(
        self, binding: PlanBinding, lock: SessionLock, receipts: list[Decision]
    ) -> IterationPlan:
        ledger = self._load(binding, receipts)
        ledger = self._reconcile(lock, ledger, receipts)
        status = check_circuit_breaker(
            ledger,
            self._config.breaker,
            stop_file_present=self._stop_file_present(receipts),
            clock=self._clock,
        )
        next_step = ledger.next_dispatchable_step()
        if next_step is None:
            ledger = self._transition(lock, ledger, LoopStatus.COMPLETED, receipts)
        elif status.tripped:
            target = (
                LoopStatus.STOPPED
                if status.reason is BreakerReason.STOP_FILE
                else LoopStatus.HALTED
            )
            ledger = self._transition(lock, ledger, target, receipts)
        else:
            ledger = self._transition(lock, ledger, LoopStatus.RUNNING, receipts)
            for action in self._config.step_actions:
                self._authorize(action, receipts)
        should_run = next_step is not None and not status.tripped
        return IterationPlan(
            should_run=should_run,
            next_step=next_step if should_run else None,
            breaker_status=status,
            policy_decisions=tuple(receipts),
            ledger=ledger,
        )

    @staticmethod
    def _seal_attempt(
        attempt: object,
        step: StepRecord,
        iteration: int,
        receipts: tuple[Decision, ...],
    ) -> AttemptRecord:
        if type(attempt) is not AttemptRecord:
            raise StepStateError("executor must return an AttemptRecord")
        if attempt.step_id != step.step_id or attempt.iteration != iteration:
            raise StepStateError(
                f"executor returned attempt for {attempt.step_id!r}#{attempt.iteration}, "
                f"expected {step.step_id!r}#{iteration}"
            )
        if attempt.policy_decisions not in ((), receipts):
            raise StepStateError("executor must not supply its own policy decision receipts")
        return dataclasses.replace(attempt, policy_decisions=receipts)

    def _dispatch(
        self,
        binding: PlanBinding,
        plan: IterationPlan,
        executor: StepExecutor,
        lock: SessionLock,
        receipts: list[Decision],
    ) -> LoopLedger:
        if plan.next_step is None:
            raise StepStateError("no dispatchable step in plan")
        step_id = plan.next_step.step_id
        ledger = self._persist(
            lock,
            plan.ledger.mark_step_in_progress(step_id, updated_at=self._now_iso()),
            receipts,
        )
        # The post-execution read-back and attempt write are authorized up front so that
        # their receipts are sealed into the attempt they produce.
        self._authorize(Action.READ_REPOSITORY, receipts)
        self._authorize(Action.EDIT_FILES, receipts)
        sealed = tuple(receipts)
        iteration = ledger.total_iterations + 1
        attempt = self._seal_attempt(
            executor(_find_step(ledger, step_id), iteration, sealed),
            plan.next_step,
            iteration,
            sealed,
        )
        lock.verify_held()
        on_disk = load_ledger(
            self._config.ledger_path,
            expected_binding=binding,
            granted=self._config.granted,
        )
        if on_disk != ledger:
            raise LedgerError("ledger changed on disk while the session lock was held")
        updated = ledger.record_attempt(attempt, updated_at=self._now_iso())
        return self._persist(lock, updated, receipts)

    def initialize(self, binding: PlanBinding, step_ids: Sequence[str]) -> LoopLedger:
        """Create a fresh ledger for ``binding``; refuses to overwrite an existing one."""
        if isinstance(step_ids, str) or not isinstance(step_ids, Sequence):
            raise TypeError("step_ids must be a sequence of step id strings")
        lock = self._new_lock(binding)
        with lock:
            ledger = LoopLedger.new(binding, step_ids, created_at=self._now_iso())
            lock.verify_held()
            save_ledger_atomic(
                self._config.ledger_path,
                ledger,
                granted=self._config.granted,
                exclusive=True,
            )
        return ledger

    def prepare_next_iteration(self, binding: PlanBinding) -> IterationPlan:
        """Load, reconcile and evaluate the breaker under the session lock, without dispatching."""
        lock = self._new_lock(binding)
        receipts = [lock.acquire()]
        try:
            return self._prepare(binding, lock, receipts)
        finally:
            lock.release()

    def run(
        self,
        binding: PlanBinding,
        executor: StepExecutor,
        *,
        max_dispatches: int | None = None,
    ) -> LoopRunResult:
        """Dispatch iterations until the plan completes, the breaker trips or the cap is hit.

        The session lock is held for the whole run and released even when a step, the policy
        or the ledger raises. ``max_dispatches`` bounds this call only; the persistent
        iteration budget is ``BreakerConfig.max_iterations``.
        """
        if not callable(executor):
            raise TypeError("executor must be a StepExecutor")
        if max_dispatches is not None and (type(max_dispatches) is not int or max_dispatches < 1):
            raise ValueError("max_dispatches must be an int >= 1 or None")
        lock = self._new_lock(binding)
        receipts: list[Decision] = [lock.acquire()]
        evidence: list[Decision] = []
        dispatched = 0
        try:
            while True:
                plan = self._prepare(binding, lock, receipts)
                ledger = plan.ledger
                if plan.should_run:
                    ledger = self._dispatch(binding, plan, executor, lock, receipts)
                    dispatched += 1
                evidence.extend(receipts)
                receipts = []
                capped = max_dispatches is not None and dispatched >= max_dispatches
                if not plan.should_run or capped:
                    return LoopRunResult(
                        ledger=ledger,
                        iterations_run=dispatched,
                        breaker_status=plan.breaker_status,
                        policy_decisions=tuple(evidence),
                    )
        finally:
            lock.release()

    def run_single_iteration(self, binding: PlanBinding, executor: StepExecutor) -> LoopRunResult:
        """Dispatch at most one iteration under the session lock."""
        return self.run(binding, executor, max_dispatches=1)
