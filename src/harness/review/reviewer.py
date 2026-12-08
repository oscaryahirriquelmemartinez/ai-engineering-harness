"""The independent reviewer over the P3-05 runner (P3-06, ADR 0007).

``IndependentReviewer.review(request, implementer)`` runs one review and always returns a
``ReviewOutcome`` with an explicit ``RejectionReason`` when no verdict is accepted:

1. independence of the reviewer profile from the implementer (``independence_violation``);
2. the repository must be clean (``git status --porcelain`` empty) and at the package HEAD
   (``worktree_not_ready``), before anything else happens;
3. the prompt is rendered with a fresh nonce (``prompt_too_large``);
4. the read-only argv is built from a fixed template and issued with
   ``AgentInvocation.issue`` at Level 3 under the plan lease (``invocation_denied``);
5. ``AgentRunner.run`` runs it with the configured, mandatory ``RunLimits`` (explicit
   timeout) in a fresh sandbox whose detached worktree is the package HEAD
   (``runner_error`` if the runner refuses or fails); the runner itself writes nothing;
6. the repository HEAD and status must be identical after the run, and the sandbox worktree
   must hold no tracked, untracked or ignored change (``worktree_modified``); only after
   that measurement is the ``AgentRunRecord`` written (when ``runner_config.write_records``),
   so the harness's own record can never look like a reviewer modification;
7. ``parse_review_output`` accepts or rejects the output; an accepted verdict fills the
   review slots of a new package (``apply_verdict``), a rejected one leaves them pending;
8. the ``ReviewRecord`` is written atomically and one JSON line without agent text is logged.

Records go under ``evidence/`` of the records root: ``ReviewerConfig.records_root``, else
``RunnerConfig.records_root``, else the repository root. A root outside the repository keeps
a multi-round review from dirtying the worktree it audits (``worktree_not_ready``).
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import logging
import os
import secrets
import shutil
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC
from pathlib import Path
from typing import Final

from harness.agents import CliBinary
from harness.agents.invocation import AgentInvocation, InvocationDeniedError
from harness.autonomy import AutonomyLevel
from harness.evidence.package import EvidencePackage, FileChange
from harness.loop.breaker import Clock, SystemClock
from harness.policy import LeaseContext
from harness.review.apply import apply_verdict, reviewer_label
from harness.review.model import (
    ImplementerProfile,
    IndependenceError,
    IndependencePolicy,
    RejectionReason,
    ReviewContractError,
    ReviewerProfile,
    ReviewRejection,
    ReviewRequest,
    ReviewRequestError,
    ReviewStatus,
    ReviewVerdict,
    check_independence,
)
from harness.review.parse import ReviewerObservation, parse_review_output
from harness.review.prompt import render_review_prompt
from harness.review.record import ReviewRecord, write_review_record
from harness.runner.capture import check_records_root, write_run_record
from harness.runner.env import RunPaths, build_env
from harness.runner.git import ConfinedGit
from harness.runner.lease import PlanLease
from harness.runner.model import AgentRunRecord, RunLimits, RunnerError
from harness.runner.runner import AgentRunner, RunnerConfig
from harness.runner.sandbox import Sandbox

__all__ = [
    "CLAUDE_CONFINEMENT_FLAGS",
    "LOGGER_NAME",
    "IndependentReviewer",
    "ReviewOutcome",
    "ReviewerConfig",
    "build_reviewer_argv",
]

LOGGER_NAME: Final[str] = "harness.review"
CLAUDE_CONFINEMENT_FLAGS: Final[tuple[str, ...]] = (
    "--restricted",
    "--strict-mcp-config",
    "--setting-sources",
    "user",
    "--disable-slash-commands",
)
"""Least-privilege flags every ``claude`` review passes (verified against ``claude --help``)."""
_NO_HOME: Final[Path] = Path("/nonexistent/harness-review-home")
_STATUS_ARGS: Final[tuple[str, ...]] = ("status", "--porcelain=v1", "-z", "--untracked-files=all")


def build_reviewer_argv(profile: ReviewerProfile, prompt: str) -> tuple[str, ...]:
    """Return the fixed read-only argv of ``profile`` for ``prompt``.

    ``claude`` runs in ``--permission-mode plan`` with the confinement flags of
    ``CLAUDE_CONFINEMENT_FLAGS`` and ``--output-format json`` (its result envelope reports
    token ``usage``; ``parse_review_output`` unwraps it fail-closed); ``codex exec`` runs with
    ``--sandbox read-only``. No other flag can be added by a caller.

    CLI contract (P3-06):

    - ``claude`` confinement, each flag confirmed in ``claude --help`` (2.1.337):
      ``--restricted`` (no command-running tools, user/project/local settings files ignored,
      file tools confined to the working directories), ``--strict-mcp-config`` (with no
      ``--mcp-config``, no MCP server loads, so a repository ``.mcp.json`` is inert),
      ``--setting-sources user`` (project and local settings, and so project hooks, are not
      read; the user source is the empty sandbox home) and ``--disable-slash-commands``
      (no skills or commands).
    - The ``codex`` argv (``--sandbox read-only --ask-for-approval untrusted``) matches the
      P3-05 catalog but has not been live-verified against an installed ``codex`` binary, and
      no confinement flag is claimed for it; it stays fail-closed through the catalog.
    - ``profile.max_turns`` is passed to ``claude`` (``--max-turns``) only; it is a no-op
      for ``codex``.
    - ``PYTHONDONTWRITEBYTECODE=1`` is injected by ``harness.runner.env.build_env``.
    """
    if type(profile) is not ReviewerProfile or type(prompt) is not str:
        raise TypeError("build_reviewer_argv needs a ReviewerProfile and a str prompt")
    if profile.binary is CliBinary.CLAUDE:
        argv = ["claude", "-p", "--permission-mode", "plan", "--output-format", "json"]
        argv += CLAUDE_CONFINEMENT_FLAGS
        argv += ["--max-turns", str(profile.max_turns)]
        argv += ["--model", profile.model] if profile.model else []
    else:
        argv = ["codex", "exec", "--sandbox", "read-only", "--ask-for-approval", "untrusted"]
        argv += ["--model", profile.model] if profile.model else []
    return (*argv, prompt)


@dataclass(frozen=True, slots=True, kw_only=True)
class ReviewerConfig:
    """Everything one reviewer needs; ``limits`` (with its explicit timeout) is mandatory.

    ``records_root`` (optional, absolute, existing, symlink-free) overrides where the run
    and review records are written; ``None`` falls back to ``runner_config.records_root`` and
    then to the repository root.
    """

    runner_config: RunnerConfig
    lease: PlanLease
    profile: ReviewerProfile
    limits: RunLimits
    independence: IndependencePolicy = dataclasses.field(default_factory=IndependencePolicy)
    write_records: bool = True
    records_root: Path | None = None

    def __post_init__(self) -> None:
        """Reject mistyped configuration."""
        checks: tuple[tuple[object, type[object]], ...] = (
            (self.runner_config, RunnerConfig),
            (self.lease, PlanLease),
            (self.profile, ReviewerProfile),
            (self.limits, RunLimits),
            (self.independence, IndependencePolicy),
            (self.write_records, bool),
        )
        for value, expected in checks:
            if type(value) is not expected:
                raise ReviewContractError(f"ReviewerConfig needs a {expected.__name__}")
        try:
            check_records_root(self.records_root, "ReviewerConfig")
        except ValueError as exc:
            raise ReviewContractError(str(exc)) from None

    @property
    def records_base(self) -> Path:
        """Where records are written (see the class docstring)."""
        if self.records_root is not None:
            return self.records_root
        return self.runner_config.records_base


@dataclass(frozen=True, slots=True, kw_only=True)
class ReviewOutcome:
    """The result of one review; ``reviewed_package`` exists only for an accepted verdict."""

    status: ReviewStatus
    verdict: ReviewVerdict | None
    rejection: ReviewRejection | None
    run: AgentRunRecord | None
    record: ReviewRecord
    reviewed_package: EvidencePackage | None
    record_path: Path | None

    @property
    def tokens_used(self) -> int:
        """Tokens the reviewer run consumed (0 if no process started)."""
        return self.run.tokens_used if self.run is not None else 0

    @property
    def record_id(self) -> str:
        """The record id (the reviewer run id when a process ran)."""
        return self.record.record_id


def _parse_status(output: str) -> tuple[str, ...]:
    """Paths named by ``git status --porcelain=v1 -z`` output (renames name both)."""
    paths: list[str] = []
    entries = output.split("\x00")
    index = 0
    while index < len(entries):
        entry = entries[index]
        index += 1
        if len(entry) < 4:  # noqa: PLR2004 - "XY " prefix plus at least one path character
            continue
        paths.append(entry[3:])
        # ``-z`` renames/copies are ``XY to\0from\0``; the original path has no prefix.
        if (entry[0] in "RC" or entry[1] in "RC") and index < len(entries):
            original = entries[index]
            index += 1
            if original:
                paths.append(original)
    return tuple(paths)


class _ReviewRunner(AgentRunner):
    """``AgentRunner`` that also reports untracked and ignored files of the sandbox worktree.

    ``git diff --numstat`` sees only tracked changes; a created file would otherwise go
    unnoticed. Every path ``git status --ignored`` names is added to the diff, so a reviewer
    that creates, modifies or deletes anything is rejected as ``worktree_modified``.
    """

    def _observe_worktree(
        self, sandbox: Sandbox, git: ConfinedGit
    ) -> tuple[str | None, tuple[FileChange, ...]]:
        head, diff = super()._observe_worktree(sandbox, git)
        try:
            status = git(sandbox.worktree, [*_STATUS_ARGS, "--ignored=matching"])
        except RunnerError:
            return None, diff
        known = {change.path for change in diff}
        extra = tuple(
            FileChange(path, None, None) for path in _parse_status(status) if path not in known
        )
        return head, (*diff, *extra)


class IndependentReviewer:
    """Runs reviews through the P3-05 runner (see the module docstring)."""

    def __init__(  # noqa: PLR0913
        self,
        config: ReviewerConfig,
        *,
        host_env: Mapping[str, str] | None = None,
        clock: Clock | None = None,
        logger: logging.Logger | None = None,
        nonce_source: Callable[[], str] | None = None,
        record_id_source: Callable[[], str] | None = None,
    ) -> None:
        if type(config) is not ReviewerConfig:
            raise TypeError("IndependentReviewer needs a ReviewerConfig")
        self._config = config
        self._host_env: Mapping[str, str] = os.environ if host_env is None else host_env
        self._clock: Clock = clock if clock is not None else SystemClock()
        self._logger = logger if logger is not None else logging.getLogger(LOGGER_NAME)
        self._nonce_source = nonce_source or (lambda: secrets.token_hex(16))
        self._record_id_source = record_id_source or (lambda: secrets.token_hex(16))

    @property
    def config(self) -> ReviewerConfig:
        """The reviewer configuration."""
        return self._config

    def _git(self) -> ConfinedGit:
        policy = self._config.runner_config.env_policy
        found = shutil.which("git", path=os.pathsep.join(map(str, policy.search_path)))
        if found is None:
            raise RunnerError("git not found on the configured search path")
        env = build_env(binary=None, paths=RunPaths(run_root=_NO_HOME), policy=policy, host_env={})
        return ConfinedGit(git_path=Path(found).resolve(), env=env)

    def _repo_state(self) -> tuple[str, str] | None:
        repo = self._config.runner_config.repo_root
        try:
            git = self._git()
            return git(repo, ["rev-parse", "HEAD"]).strip(), git(repo, list(_STATUS_ARGS))
        except RunnerError:
            return None

    def review(self, request: ReviewRequest, implementer: ImplementerProfile) -> ReviewOutcome:
        """Run one review of ``request`` and return its outcome (never a silent pass)."""
        if type(request) is not ReviewRequest or type(implementer) is not ImplementerProfile:
            raise TypeError("review needs a ReviewRequest and an ImplementerProfile")
        config = self._config
        head = request.package.head_sha
        try:
            check_independence(config.profile, implementer, config.independence)
        except IndependenceError:
            return self._refuse(
                request,
                RejectionReason.INDEPENDENCE_VIOLATION,
                "reviewer profile is not independent of the implementer",
            )
        before = self._repo_state()
        if before is None or before != (head, ""):
            return self._refuse(
                request,
                RejectionReason.WORKTREE_NOT_READY,
                "repository must be clean and at the package HEAD before the review",
            )
        nonce = self._nonce_source()
        try:
            prompt = render_review_prompt(request, nonce)
        except ReviewRequestError:
            return self._refuse(
                request, RejectionReason.PROMPT_TOO_LARGE, "review prompt cannot fit the budget"
            )
        argv = build_reviewer_argv(config.profile, prompt)
        now = self._clock.now().astimezone(UTC)
        try:
            invocation = AgentInvocation.issue(
                argv,
                AutonomyLevel.EXTERNAL_SIDE_EFFECTS,
                lease=LeaseContext(lease=config.lease.approval, now=now),
            )
            if invocation.evaluation.argv != argv or invocation.binary is not config.profile.binary:
                raise InvocationDeniedError(invocation.evaluation)
        except InvocationDeniedError:
            return self._refuse(
                request, RejectionReason.INVOCATION_DENIED, "reviewer argv was not allowed"
            )
        runner = _ReviewRunner(
            dataclasses.replace(config.runner_config, base_revision=head, write_records=False),
            host_env=self._host_env,
            clock=self._clock,
        )
        try:
            record = runner.run(invocation, limits=config.limits, lease=config.lease)
            # Measure first: the harness's own run record must never count as a modification.
            repo_unchanged = self._repo_state() == before
            if config.runner_config.write_records:
                write_run_record(record, config.records_base)
        except (RunnerError, PermissionError, ValueError):
            return self._refuse(
                request, RejectionReason.RUNNER_ERROR, "the runner refused or failed the review"
            )
        observation = ReviewerObservation.from_record(record, repo_unchanged=repo_unchanged)
        result = parse_review_output(
            observation, request, nonce, prior_sessions=implementer.run_ids
        )
        return self._finish(request, record, nonce, prompt, result)

    def _finish(
        self,
        request: ReviewRequest,
        run: AgentRunRecord,
        nonce: str,
        prompt: str,
        result: ReviewVerdict | ReviewRejection,
    ) -> ReviewOutcome:
        verdict = result if isinstance(result, ReviewVerdict) else None
        rejection = result if isinstance(result, ReviewRejection) else None
        reviewed = None
        if verdict is not None:
            label = reviewer_label(self._config.profile, run.run_id)
            reviewed = apply_verdict(request.package, verdict, label=label)
        record = ReviewRecord(
            record_id=run.run_id,
            run_id=run.run_id,
            status=ReviewStatus.ACCEPTED if verdict else ReviewStatus.REJECTED_OUTPUT,
            rejection=rejection,
            package_digest=request.package.package_digest,
            request_digest=request.request_digest,
            reviewed_package_digest=reviewed.package_digest if reviewed else None,
            nonce=nonce,
            prompt_sha256=hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
            reviewer=self._config.profile,
            verdict=verdict,
            tokens_used=run.tokens_used,
            run_status=run.status.value,
        )
        return self._emit(record, run=run, reviewed=reviewed)

    def _refuse(
        self, request: ReviewRequest, reason: RejectionReason, detail: str
    ) -> ReviewOutcome:
        record = ReviewRecord(
            record_id=self._record_id_source(),
            run_id=None,
            status=ReviewStatus.REJECTED_OUTPUT,
            rejection=ReviewRejection(reason=reason, detail=detail),
            package_digest=request.package.package_digest,
            request_digest=request.request_digest,
            reviewed_package_digest=None,
            nonce=None,
            prompt_sha256=None,
            reviewer=self._config.profile,
            verdict=None,
            tokens_used=0,
            run_status=None,
        )
        return self._emit(record, run=None, reviewed=None)

    def _emit(
        self, record: ReviewRecord, *, run: AgentRunRecord | None, reviewed: EvidencePackage | None
    ) -> ReviewOutcome:
        path = None
        if self._config.write_records:
            path = write_review_record(record, self._config.records_base)
        summary = {
            "event": "review",
            "record_id": record.record_id,
            "run_id": record.run_id,
            "binary": record.reviewer.binary.value,
            "status": record.status.value,
            "reason": record.rejection.reason.value if record.rejection else None,
            "decision": record.verdict.decision.value if record.verdict else None,
            "tokens_used": record.tokens_used,
        }
        line = json.dumps(summary, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
        accepted = record.status is ReviewStatus.ACCEPTED
        self._logger.log(logging.INFO if accepted else logging.WARNING, "%s", line)
        return ReviewOutcome(
            status=record.status,
            verdict=record.verdict,
            rejection=record.rejection,
            run=run,
            record=record,
            reviewed_package=reviewed,
            record_path=path,
        )
