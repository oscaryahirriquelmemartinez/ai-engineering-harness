"""The P3-05 agent CLI runner (ADR 0006 part 2): the only path from an argv to a process.

``AgentRunner.run`` accepts nothing but a sealed ``AgentInvocation`` and, in this order:

1. re-evaluates its argv with a fresh lease clock reading and requires the same ALLOW
   receipt (``AgentInvocation.revalidate``), and checks the plan binding of the lease;
2. limits v1 to agent CLIs whose only derived action is ``invoke_agent_cli``;
3. asks ``harness.policy.evaluate`` for the run root deletion it will need
   (``destructive_local_operation`` under the same lease) before creating anything;
4. resolves the executable and ``git`` to absolute paths on the configured search path;
5. preflights repository git config and tracked agent config files;
6. reserves the worst case on the lease (invocations, tokens, wall time);
7. creates the sandbox (confined home, temp dir, detached worktree) and runs the process
   with the allowlisted environment, its own process group and the hard timeout;
8. in ``finally``: removes the sandbox and prunes the worktree entry, then settles the
   lease with the measured tokens and time;
9. builds a redacted ``AgentRunRecord``, writes it to ``evidence/agent-runs/`` under the
   records root (``RunnerConfig.records_root``, or the repository root when it is ``None``)
   and logs a one-line JSON summary that holds no argv value and no output.

``AgentStepExecutor`` adapts it to the P3-03 ``StepExecutor`` protocol and clamps each run's
token limit to what the loop's ``BreakerConfig`` budget still allows.
"""

import json
import logging
import os
import shutil
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC
from pathlib import Path
from typing import Final

from harness.actions import Action
from harness.agents import CliBinary
from harness.agents.invocation import AgentInvocation
from harness.autonomy import AutonomyLevel
from harness.evidence.package import FileChange, is_commit_sha
from harness.loop.breaker import BreakerConfig, Clock, SystemClock
from harness.loop.controller import is_safe_revision
from harness.loop.state import (
    AttemptOutcome,
    AttemptRecord,
    PlanBinding,
    StepRecord,
    load_ledger,
)
from harness.policy import Decision, LeaseContext, Verdict, evaluate
from harness.runner.capture import (
    check_records_root,
    count_tokens,
    redact_output,
    write_run_record,
)
from harness.runner.env import EnvPolicy, RunPaths, build_env, secret_values
from harness.runner.git import ConfinedGit
from harness.runner.gitconfig import preflight_repository
from harness.runner.lease import LeaseTracker, PlanLease
from harness.runner.model import (
    AgentRunRecord,
    CleanupReport,
    ProcessOutcome,
    RunLimits,
    RunnerError,
    RunStatus,
)
from harness.runner.process import run_confined
from harness.runner.sandbox import Sandbox

__all__ = [
    "LOGGER_NAME",
    "RUNNER_ACTIONS",
    "AgentRunner",
    "AgentStepExecutor",
    "RunnerConfig",
]

LOGGER_NAME: Final[str] = "harness.runner"
RUNNER_ACTIONS: Final[frozenset[Action]] = frozenset({Action.INVOKE_AGENT_CLI})
"""Actions an invocation may derive for the v1 runner; anything else is refused."""
_NO_HOME: Final[Path] = Path("/nonexistent/harness-runner-home")


@dataclass(frozen=True, slots=True, kw_only=True)
class RunnerConfig:
    """Where and for which plan the runner works, and what it may take from the host.

    ``records_root`` is where run records are written (``<records_root>/evidence/...``);
    ``None`` keeps the repository root. A separate root lets a caller keep audit records out
    of the audited worktree; it must be absolute, existing, symlink-free and outside
    ``run_root_parent``.
    """

    repo_root: Path
    run_root_parent: Path
    lease_dir: Path
    plan: PlanBinding
    env_policy: EnvPolicy
    base_revision: str = "HEAD"
    write_records: bool = True
    records_root: Path | None = None

    def __post_init__(self) -> None:
        """Require absolute, existing, separate directories and a safe base revision."""
        for name in ("repo_root", "run_root_parent", "lease_dir"):
            value = getattr(self, name)
            if not isinstance(value, Path) or not value.is_absolute():
                raise ValueError(f"RunnerConfig.{name} must be an absolute pathlib.Path")
        if not self.repo_root.is_dir() or not self.run_root_parent.is_dir():
            raise ValueError("RunnerConfig.repo_root and run_root_parent must exist")
        repo, parent = self.repo_root.resolve(), self.run_root_parent.resolve()
        if parent == repo or repo in parent.parents or parent in repo.parents:
            raise ValueError("RunnerConfig.run_root_parent must not overlap the repository")
        if type(self.plan) is not PlanBinding or type(self.env_policy) is not EnvPolicy:
            raise TypeError("RunnerConfig.plan/env_policy have the wrong type")
        if type(self.base_revision) is not str or not is_safe_revision(self.base_revision):
            raise ValueError("RunnerConfig.base_revision is not a safe revision")
        if type(self.write_records) is not bool:
            raise TypeError("RunnerConfig.write_records must be bool")
        records = check_records_root(self.records_root, "RunnerConfig")
        if records is not None and (records == parent or parent in records.parents):
            raise ValueError("RunnerConfig.records_root must not be inside run_root_parent")

    @property
    def records_base(self) -> Path:
        """Where records are written: ``records_root``, or ``repo_root`` when it is ``None``."""
        return self.repo_root if self.records_root is None else self.records_root


def _resolve_executable(name: str, config: RunnerConfig) -> Path:
    found = shutil.which(name, path=os.pathsep.join(map(str, config.env_policy.search_path)))
    if found is None:
        raise RunnerError(f"executable {name} not found on the configured search path")
    resolved = Path(found).resolve()
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise RunnerError(f"executable {name} is not a regular executable file")
    for root in (config.repo_root.resolve(), config.run_root_parent.resolve()):
        if root in resolved.parents:
            raise RunnerError(f"executable {name} lives inside the repository or run area")
    return resolved


def _parse_numstat(output: str) -> tuple[FileChange, ...]:
    changes: list[FileChange] = []
    for line in output.splitlines():
        added, _, rest = line.partition("\t")
        deleted, _, path = rest.partition("\t")
        if not path:
            continue
        if added == "-" and deleted == "-":
            changes.append(FileChange(path, None, None))
        elif added.isdigit() and deleted.isdigit():
            changes.append(FileChange(path, int(added), int(deleted)))
    return tuple(changes)


@dataclass(frozen=True, slots=True, kw_only=True)
class _Observed:
    """What one sandboxed run produced, before redaction; never logged or persisted."""

    run_id: str
    run_root: Path
    outcome: ProcessOutcome
    env: Mapping[str, str] = field(repr=False)
    head_after: str | None
    diff: tuple[FileChange, ...]

    def __post_init__(self) -> None:
        """Reject mistyped observations."""
        if type(self.outcome) is not ProcessOutcome:
            raise TypeError("_Observed.outcome must be a ProcessOutcome")
        if type(self.run_id) is not str or not isinstance(self.run_root, Path):
            raise TypeError("_Observed.run_id/run_root have the wrong type")
        if type(self.diff) is not tuple or any(type(c) is not FileChange for c in self.diff):
            raise TypeError("_Observed.diff must be a tuple of FileChange")


class AgentRunner:
    """Runs sealed ``AgentInvocation`` values inside a per-run sandbox (see module doc)."""

    def __init__(
        self,
        config: RunnerConfig,
        *,
        host_env: Mapping[str, str] | None = None,
        clock: Clock | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        if type(config) is not RunnerConfig:
            raise TypeError("AgentRunner needs a RunnerConfig")
        self._config = config
        self._host_env: Mapping[str, str] = os.environ if host_env is None else host_env
        self._clock: Clock = clock if clock is not None else SystemClock()
        self._logger = logger if logger is not None else logging.getLogger(LOGGER_NAME)
        self._tracker = LeaseTracker(config.lease_dir)

    @property
    def config(self) -> RunnerConfig:
        """The runner configuration."""
        return self._config

    @property
    def clock(self) -> Clock:
        """The injected clock used for lease checks and attempt timestamps."""
        return self._clock

    @property
    def tracker(self) -> LeaseTracker:
        """The persisted lease consumption."""
        return self._tracker

    def _lease_context(self, lease: PlanLease) -> LeaseContext:
        now = self._clock.now()
        if now.tzinfo is None:
            raise RunnerError("runner clock must be timezone-aware")
        return LeaseContext(lease=lease.approval, now=now.astimezone(UTC))

    def _authorize(
        self, invocation: AgentInvocation, lease: PlanLease
    ) -> tuple[CliBinary, tuple[Decision, ...], Decision]:
        lease.assert_plan(self._config.plan)
        if invocation.lease is not None and invocation.lease != lease.approval:
            raise RunnerError("invocation was issued under a different lease")
        context = self._lease_context(lease)
        evaluation = invocation.revalidate(context if invocation.lease is not None else None)
        binary = invocation.binary
        if binary is CliBinary.GIT or not set(evaluation.actions) <= RUNNER_ACTIONS:
            raise RunnerError("runner v1 only runs agent CLIs that derive invoke_agent_cli")
        cleanup = evaluate(
            Action.DESTRUCTIVE_LOCAL_OPERATION,
            AutonomyLevel.EXTERNAL_SIDE_EFFECTS,
            lease=context,
        )
        if cleanup.verdict is not Verdict.ALLOW:
            raise RunnerError("plan lease does not authorize removing the run sandbox")
        return binary, evaluation.decisions, cleanup

    def run(
        self,
        invocation: AgentInvocation,
        *,
        limits: RunLimits,
        lease: PlanLease,
        cancel: threading.Event | None = None,
    ) -> AgentRunRecord:
        """Run ``invocation`` once and return its redacted record (see module docstring)."""
        if type(invocation) is not AgentInvocation:
            raise TypeError(
                f"AgentRunner.run accepts only AgentInvocation, got {type(invocation).__name__}"
            )
        if type(limits) is not RunLimits or type(lease) is not PlanLease:
            raise TypeError("AgentRunner.run needs RunLimits and a PlanLease")
        if cancel is not None and not isinstance(cancel, threading.Event):
            raise TypeError("cancel must be a threading.Event")
        config = self._config
        binary, _, cleanup_decision = self._authorize(invocation, lease)
        executable = _resolve_executable(binary.value, config)
        git_env = build_env(
            binary=None,
            paths=RunPaths(run_root=_NO_HOME),
            policy=config.env_policy,
            host_env={},
        )
        git = ConfinedGit(git_path=_resolve_executable("git", config), env=git_env)
        repo = config.repo_root
        base_sha = git(repo, ["rev-parse", "--verify", f"{config.base_revision}^{{commit}}"])
        base_sha = base_sha.strip()
        if not is_commit_sha(base_sha):
            raise RunnerError("base revision did not resolve to a commit")
        preflight_repository(repo, base_sha, git)
        self._tracker.reserve(lease, binary, limits)
        observed: _Observed | None = None
        report = CleanupReport(run_root_removed=True, worktree_pruned=True)
        sandbox: Sandbox | None = None
        try:
            sandbox = Sandbox.create(
                parent=config.run_root_parent, repo_root=repo, base_sha=base_sha, git=git
            )
            env = build_env(
                binary=binary,
                paths=sandbox.paths,
                policy=config.env_policy,
                host_env=self._host_env,
            )
            argv = (str(executable), *invocation.evaluation.argv_for_execution()[1:])
            outcome = run_confined(
                argv, cwd=sandbox.worktree, env=env, limits=limits, cancel=cancel
            )
            head_after, diff = self._observe_worktree(sandbox, git)
            observed = _Observed(
                run_id=sandbox.run_id,
                run_root=sandbox.paths.run_root,
                outcome=outcome,
                env=env,
                head_after=head_after,
                diff=diff,
            )
        finally:
            if sandbox is not None:
                report = sandbox.cleanup(git)
        if observed is None:
            raise RunnerError("agent run did not produce an outcome")
        return self._finish(
            invocation=invocation,
            lease=lease,
            limits=limits,
            cleanup_decision=cleanup_decision,
            observed=observed,
            report=report,
            base_sha=base_sha,
        )

    def _observe_worktree(
        self, sandbox: Sandbox, git: ConfinedGit
    ) -> tuple[str | None, tuple[FileChange, ...]]:
        try:
            head = git(sandbox.worktree, ["rev-parse", "HEAD"]).strip()
            numstat = git(sandbox.worktree, ["diff", "--numstat", "--no-renames", sandbox.base_sha])
        except RunnerError:
            return None, ()
        return (head if is_commit_sha(head) else None), _parse_numstat(numstat)

    def _finish(  # noqa: PLR0913
        self,
        *,
        invocation: AgentInvocation,
        lease: PlanLease,
        limits: RunLimits,
        cleanup_decision: Decision,
        observed: _Observed,
        report: CleanupReport,
        base_sha: str,
    ) -> AgentRunRecord:
        outcome = observed.outcome
        measured = count_tokens(outcome.stdout)
        tokens = limits.max_tokens if measured is None else measured
        self._tracker.settle(lease, limits, tokens=tokens, seconds=outcome.duration_seconds)
        status = outcome.status
        if status in (RunStatus.COMPLETED, RunStatus.NONZERO_EXIT) and tokens > limits.max_tokens:
            status = RunStatus.BUDGET_EXCEEDED
        policy = self._config.env_policy
        secrets = secret_values(observed.env, policy.credentials | policy.passthrough)
        repo, run_root = self._config.repo_root, observed.run_root
        stdout, out_cut, out_counts = redact_output(
            outcome.stdout, secrets=secrets, repo_root=repo, run_root=run_root
        )
        stderr, err_cut, err_counts = redact_output(
            outcome.stderr, secrets=secrets, repo_root=repo, run_root=run_root
        )
        record = AgentRunRecord(
            run_id=observed.run_id,
            status=status,
            exit_code=outcome.exit_code,
            signal=outcome.signal,
            duration_seconds=outcome.duration_seconds,
            limits=limits,
            evaluation=invocation.evaluation,
            decisions=(cleanup_decision,),
            stdout=stdout,
            stderr=stderr,
            stdout_truncated=outcome.stdout_truncated or out_cut,
            stderr_truncated=outcome.stderr_truncated or err_cut,
            redactions=out_counts + err_counts,
            tokens_used=tokens,
            tokens_measured=measured is not None,
            base_sha=base_sha,
            head_after=observed.head_after,
            diff=observed.diff,
            cleanup=report,
        )
        if self._config.write_records:
            write_run_record(record, self._config.records_base)
        self._log(record)
        return record

    def _log(self, record: AgentRunRecord) -> None:
        summary = {
            "event": "agent_run",
            "run_id": record.run_id,
            "binary": record.evaluation.binary.value if record.evaluation.binary else None,
            "status": record.status.value,
            "exit_code": record.exit_code,
            "signal": record.signal,
            "timed_out": record.timed_out,
            "approval_source": record.approval_source,
            "lease_id": record.lease_id,
            "tokens_used": record.tokens_used,
            "cleanup_clean": record.cleanup.clean,
        }
        line = json.dumps(summary, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
        clean = record.status is RunStatus.COMPLETED and record.cleanup.clean
        self._logger.log(logging.INFO if clean else logging.WARNING, "%s", line)


StepPlanner = Callable[[StepRecord, int], tuple[AgentInvocation, RunLimits]]
"""Maps a loop step and iteration to the invocation and limits that implement it."""


@dataclass(frozen=True, slots=True, kw_only=True)
class AgentStepExecutor:
    """P3-03 ``StepExecutor`` that runs one agent invocation per loop iteration.

    Before each run it loads the loop ledger and clamps ``RunLimits.max_tokens`` to the
    budget ``BreakerConfig.max_tokens`` still allows; with nothing left the step is
    ``BLOCKED`` without starting a process. The attempt records the tokens used, so the
    loop's circuit breaker sees them on the next iteration.
    """

    runner: AgentRunner
    lease: PlanLease
    planner: StepPlanner
    ledger_path: Path
    breaker: BreakerConfig

    def __call__(
        self, step: StepRecord, iteration: int, decisions: tuple[Decision, ...]
    ) -> AttemptRecord:
        """Run the planned invocation for ``step`` and return its attempt."""
        started = self.runner.clock.now().astimezone(UTC).isoformat()
        ledger = load_ledger(self.ledger_path, expected_binding=self.runner.config.plan)
        remaining = self.breaker.max_tokens - ledger.total_tokens
        invocation, limits = self.planner(step, iteration)
        if remaining <= 0:
            return self._attempt(
                step=step,
                iteration=iteration,
                started=started,
                outcome=AttemptOutcome.BLOCKED,
                tokens=0,
                record=None,
            )
        if limits.max_tokens > remaining:
            limits = RunLimits(
                timeout_seconds=limits.timeout_seconds,
                max_tokens=remaining,
                grace_seconds=limits.grace_seconds,
                max_output_bytes=limits.max_output_bytes,
            )
        record = self.runner.run(invocation, limits=limits, lease=self.lease)
        outcome = (
            AttemptOutcome.PASSED
            if record.status is RunStatus.COMPLETED and record.cleanup.clean
            else AttemptOutcome.FAILED
        )
        return self._attempt(
            step=step,
            iteration=iteration,
            started=started,
            outcome=outcome,
            tokens=record.tokens_used,
            record=record,
        )

    def _attempt(  # noqa: PLR0913
        self,
        *,
        step: StepRecord,
        iteration: int,
        started: str,
        outcome: AttemptOutcome,
        tokens: int,
        record: AgentRunRecord | None,
    ) -> AttemptRecord:
        finished = self.runner.clock.now().astimezone(UTC).isoformat()
        head = record.head_after if record is not None and record.head_after else "unknown"
        summary = (
            f"agent run {record.run_id}: {record.status.value}"
            if record is not None
            else "agent token budget exhausted"
        )
        return AttemptRecord(
            iteration=iteration,
            step_id=step.step_id,
            started_at=started,
            finished_at=finished,
            outcome=outcome,
            tokens_used=tokens,
            head_sha=head,
            state_fingerprint=record.run_id if record is not None else "no-run",
            summary=summary,
        )
