"""Review-gated loop steps and the capped fix loop (P3-06, ADR 0007 point 6).

``ReviewGatedStepExecutor`` implements the P3-03 ``StepExecutor`` protocol. It wraps the
implementer and makes the independent reviewer the only path to a ``PASSED`` attempt, which
is what marks a loop step ``COMPLETED``. It keeps no state in memory: each call reads the
ledger and, for a fix round, the previous review record from disk.

State fingerprints (``AttemptRecord.state_fingerprint``) carry the review state:

- ``review:approve:<record_id>``: the step is done (``PASSED``);
- ``review:edit:<record_id>``: a fix round is due (``FAILED``, so the step is re-dispatched);
- ``review:escalated:<cause>``: a human is needed (``BLOCKED``). The next call returns the
  same ``BLOCKED`` fingerprint without starting any process, so the loop's ``stagnation``
  breaker halts the loop after at most ``max_stagnant_attempts - 1`` empty iterations.

The coordinator is neutral: a fix round receives every finding and every ``cannot_verify``
item of the previous review, unfiltered, in order, with the reviewer's severities. Escalation
causes are fixed: ``fix_cap`` (``max_fix_rounds`` edit rounds used), ``reject``, ``respond``,
``invalid:<rejection reason>`` (including ``invalid:timed_out``), ``head_mismatch``,
``request_invalid`` and ``record_unavailable``.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC
from pathlib import Path
from typing import Any, Final, Protocol

from harness.evidence.package import EvidencePackage
from harness.loop.breaker import Clock
from harness.loop.state import (
    AttemptOutcome,
    AttemptRecord,
    PlanBinding,
    StepRecord,
    StepStateError,
    load_ledger,
)
from harness.policy import Decision
from harness.review.model import (
    BindingConstraint,
    CannotVerifyItem,
    ImplementerProfile,
    ReviewDecision,
    ReviewError,
    ReviewFinding,
    ReviewRequest,
    ReviewRequestError,
    ReviewStatus,
)
from harness.review.prompt import data_block
from harness.review.record import load_review_record
from harness.review.reviewer import ReviewOutcome

__all__ = [
    "APPROVE_PREFIX",
    "EDIT_PREFIX",
    "ESCALATED_PREFIX",
    "MAX_FIX_ROUNDS",
    "FixAwareExecutor",
    "FixBrief",
    "ReviewGatedStepExecutor",
    "Reviewer",
    "render_fix_brief",
]

APPROVE_PREFIX: Final[str] = "review:approve:"
EDIT_PREFIX: Final[str] = "review:edit:"
ESCALATED_PREFIX: Final[str] = "review:escalated:"
_REVIEW_PREFIX: Final[str] = "review:"
MAX_FIX_ROUNDS: Final[int] = 5
DEFAULT_FIX_ROUNDS: Final[int] = 3


@dataclass(frozen=True, slots=True, kw_only=True)
class FixBrief:
    """Everything the previous review reported, unfiltered, for the next fix round."""

    record_id: str
    decision: ReviewDecision
    findings: tuple[ReviewFinding, ...]
    cannot_verify: tuple[CannotVerifyItem, ...]

    def to_dict(self) -> dict[str, Any]:
        """JSON form, in the reviewer's order."""
        return {
            "record_id": self.record_id,
            "decision": self.decision.value,
            "findings": [finding.to_dict() for finding in self.findings],
            "cannot_verify": [item.to_dict() for item in self.cannot_verify],
        }


def render_fix_brief(brief: FixBrief, nonce: str) -> str:
    """Render ``brief`` as one fenced, passive data block for the implementer's prompt."""
    if type(brief) is not FixBrief:
        raise TypeError("render_fix_brief needs a FixBrief")
    return data_block(nonce, "review_findings", brief.to_dict())


class Reviewer(Protocol):
    """What the gate needs from ``IndependentReviewer``."""

    def review(self, request: ReviewRequest, implementer: ImplementerProfile) -> ReviewOutcome:
        """Review ``request``; never raise for a bad reviewer output."""
        ...


class FixAwareExecutor(Protocol):
    """The implementer step: like ``StepExecutor``, plus the previous review's brief."""

    def __call__(
        self,
        step: StepRecord,
        iteration: int,
        decisions: tuple[Decision, ...],
        brief: FixBrief | None,
    ) -> AttemptRecord:
        """Implement (or fix) ``step`` for ``iteration``."""
        ...


@dataclass(frozen=True, slots=True, kw_only=True)
class ReviewGatedStepExecutor:
    """P3-03 ``StepExecutor``: implement, collect evidence, review, map the decision."""

    implementer: FixAwareExecutor
    reviewer: Reviewer
    implementer_profile: ImplementerProfile
    evidence_source: Callable[[], EvidencePackage]
    constraints_for: Callable[[StepRecord], tuple[BindingConstraint, ...]]
    ledger_path: Path
    binding: PlanBinding
    repo_root: Path
    clock: Clock
    max_fix_rounds: int = DEFAULT_FIX_ROUNDS

    def __post_init__(self) -> None:
        """Bound the fix loop and type the inputs."""
        if type(self.max_fix_rounds) is not int or not 1 <= self.max_fix_rounds <= MAX_FIX_ROUNDS:
            raise ValueError(f"max_fix_rounds must be an int in 1..{MAX_FIX_ROUNDS}")
        if type(self.implementer_profile) is not ImplementerProfile:
            raise TypeError("implementer_profile must be an ImplementerProfile")
        if type(self.binding) is not PlanBinding:
            raise TypeError("binding must be a PlanBinding")
        for name in ("ledger_path", "repo_root"):
            if not isinstance(getattr(self, name), Path):
                raise TypeError(f"{name} must be a pathlib.Path")

    def _now(self) -> str:
        return self.clock.now().astimezone(UTC).isoformat()

    def __call__(
        self, step: StepRecord, iteration: int, decisions: tuple[Decision, ...]
    ) -> AttemptRecord:
        """Run one gated iteration for ``step`` (see the module docstring)."""
        started = self._now()
        ledger = load_ledger(self.ledger_path, expected_binding=self.binding)
        prior = [a for a in ledger.attempts if a.step_id == step.step_id]
        last = prior[-1] if prior else None
        if last is not None and last.state_fingerprint.startswith(ESCALATED_PREFIX):
            return self._attempt(
                step,
                iteration,
                started,
                outcome=AttemptOutcome.BLOCKED,
                head=last.head_sha,
                tokens=0,
                fingerprint=last.state_fingerprint,
                summary="review escalated: waiting for a human",
            )
        head = last.head_sha if last is not None else "unknown"
        rounds = sum(a.state_fingerprint.startswith(EDIT_PREFIX) for a in prior)
        if rounds >= self.max_fix_rounds:
            return self._escalate(step, iteration, started, head=head, tokens=0, cause="fix_cap")
        brief: FixBrief | None = None
        if last is not None and last.state_fingerprint.startswith(EDIT_PREFIX):
            try:
                brief = self._brief(last.state_fingerprint.removeprefix(EDIT_PREFIX))
            except ReviewError:
                return self._escalate(
                    step, iteration, started, head=head, tokens=0, cause="record_unavailable"
                )
        implemented = self.implementer(step, iteration, decisions, brief)
        if type(implemented) is not AttemptRecord:
            raise StepStateError("implementer must return an AttemptRecord")
        if implemented.state_fingerprint.startswith(_REVIEW_PREFIX):
            raise StepStateError("implementer fingerprints must not use the review: prefix")
        if implemented.outcome is not AttemptOutcome.PASSED:
            return implemented
        return self._review(step, iteration, started, implemented, rounds)

    def _brief(self, record_id: str) -> FixBrief:
        record = load_review_record(self.repo_root, record_id)
        verdict = record.verdict
        if verdict is None:
            raise ReviewError("review record has no verdict")
        return FixBrief(
            record_id=record.record_id,
            decision=verdict.decision,
            findings=verdict.findings,
            cannot_verify=verdict.cannot_verify,
        )

    def _review(
        self,
        step: StepRecord,
        iteration: int,
        started: str,
        implemented: AttemptRecord,
        rounds: int,
    ) -> AttemptRecord:
        tokens = implemented.tokens_used
        package = self.evidence_source()
        head = package.head_sha
        if head != implemented.head_sha:
            return self._escalate(
                step, iteration, started, head=head, tokens=tokens, cause="head_mismatch"
            )
        try:
            request = ReviewRequest(package=package, constraints=self.constraints_for(step))
        except ReviewRequestError:
            return self._escalate(
                step, iteration, started, head=head, tokens=tokens, cause="request_invalid"
            )
        outcome = self.reviewer.review(request, self.implementer_profile)
        tokens += outcome.tokens_used
        verdict = outcome.verdict
        if outcome.status is not ReviewStatus.ACCEPTED or verdict is None:
            reason = outcome.rejection.reason.value if outcome.rejection else "unknown"
            return self._escalate(
                step, iteration, started, head=head, tokens=tokens, cause=f"invalid:{reason}"
            )
        record_id = outcome.record_id
        decision = verdict.decision
        summary = (
            f"review {decision.value}: {len(verdict.findings)} finding(s), "
            f"{len(verdict.cannot_verify)} cannot_verify item(s); record {record_id}"
        )
        if decision is ReviewDecision.APPROVE:
            return self._attempt(
                step,
                iteration,
                started,
                outcome=AttemptOutcome.PASSED,
                head=head,
                tokens=tokens,
                fingerprint=APPROVE_PREFIX + record_id,
                summary=summary,
            )
        if decision is ReviewDecision.EDIT and rounds + 1 < self.max_fix_rounds:
            return self._attempt(
                step,
                iteration,
                started,
                outcome=AttemptOutcome.FAILED,
                head=head,
                tokens=tokens,
                fingerprint=EDIT_PREFIX + record_id,
                summary=summary,
            )
        cause = "fix_cap" if decision is ReviewDecision.EDIT else decision.value
        return self._escalate(step, iteration, started, head=head, tokens=tokens, cause=cause)

    def _escalate(  # noqa: PLR0913
        self,
        step: StepRecord,
        iteration: int,
        started: str,
        *,
        head: str,
        tokens: int,
        cause: str,
    ) -> AttemptRecord:
        return self._attempt(
            step,
            iteration,
            started,
            outcome=AttemptOutcome.BLOCKED,
            head=head,
            tokens=tokens,
            fingerprint=ESCALATED_PREFIX + cause,
            summary=f"review escalated: {cause}",
        )

    def _attempt(  # noqa: PLR0913
        self,
        step: StepRecord,
        iteration: int,
        started: str,
        *,
        outcome: AttemptOutcome,
        head: str,
        tokens: int,
        fingerprint: str,
        summary: str,
    ) -> AttemptRecord:
        return AttemptRecord(
            iteration=iteration,
            step_id=step.step_id,
            started_at=started,
            finished_at=self._now(),
            outcome=outcome,
            tokens_used=tokens,
            head_sha=head or "unknown",
            state_fingerprint=fingerprint,
            summary=summary,
        )
