"""Deterministic tests of the review-gated loop step and the capped fix loop (P3-06).

The implementer and the reviewer are in-process fakes; the P3-03 ``LoopController``, its
ledger, lock and circuit breaker are real and live in ``tmp_path``. Review records are real
files under ``<tmp>/evidence/reviews``, because each fix round reads the previous one.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from harness.actions import Action
from harness.agents import CliBinary
from harness.autonomy import AutonomyLevel
from harness.evidence.package import (
    CommitEntry,
    EvidenceInputs,
    EvidencePackage,
    FileChange,
    VerifyRun,
    assemble_evidence_package,
)
from harness.loop.breaker import BreakerConfig, BreakerReason
from harness.loop.controller import LoopConfig, LoopController
from harness.loop.state import (
    AttemptOutcome,
    AttemptRecord,
    LoopLedger,
    LoopStatus,
    PlanBinding,
    StepRecord,
    StepStateError,
)
from harness.policy import Decision, evaluate
from harness.review import (
    APPROVE_PREFIX,
    EDIT_PREFIX,
    ESCALATED_PREFIX,
    BindingConstraint,
    FixBrief,
    ImplementerProfile,
    RejectionReason,
    ReviewDecision,
    ReviewerProfile,
    ReviewGatedStepExecutor,
    ReviewOutcome,
    ReviewRecord,
    ReviewRejection,
    ReviewRequest,
    ReviewStatus,
    ReviewVerdict,
    apply_verdict,
    check_verdict_against_request,
    write_review_record,
)

BASE = "1" * 40
HEAD = "b" * 40
PLAN = PlanBinding("plan-gate", "sha256:gate")
NOW = datetime(2026, 12, 5, 12, tzinfo=UTC)
STEP = "impl"
CONSTRAINTS = (BindingConstraint(id="C1", text="Do the thing."),)
IMPLEMENTER = ImplementerProfile(binary=CliBinary.CODEX)
REVIEWER = ReviewerProfile(binary=CliBinary.CLAUDE)
IMPL_TOKENS = 10
FIX_CAP = 2
ITERATION_CAP = 3


class FixedClock:
    def now(self) -> datetime:
        return NOW


def make_package(head: str = HEAD) -> EvidencePackage:
    inputs = EvidenceInputs(
        base_sha=BASE,
        head_sha=head,
        commits=(CommitEntry(head, "feat: change"),),
        files=(FileChange("src/x.py", 1, 0),),
        verify=VerifyRun.from_output(
            exit_code=0,
            output="Interpreter: Python 3.12.16\nok\n",
            head_sha=head,
            worktree_clean=True,
        ),
        policy_decisions=(evaluate(Action.READ_REPOSITORY, AutonomyLevel.EXECUTE_LOCAL),),
        ledger=LoopLedger.new(PLAN, (STEP,), created_at="2026-12-05T10:00:00+00:00"),
    )
    return assemble_evidence_package(inputs)


def finding(slot: str, fid: str, severity: str = "important") -> dict[str, Any]:
    return {
        "id": fid,
        "slot": slot,
        "severity": severity,
        "category": "defect",
        "constraint_id": "C1" if slot == "spec_compliance" else None,
        "path": "src/x.py",
        "line": 1,
        "evidence_ref": "worktree",
        "message": f"problem {fid}",
    }


def verdict_for(package: EvidencePackage, decision: str) -> dict[str, Any]:
    data: dict[str, Any] = {
        "schema_version": "1",
        "package_digest": package.package_digest,
        "justification": "reasoned first",
        "spec_compliance": {"rationale": "r", "verdict": "pass"},
        "quality": {"rationale": "r", "verdict": "pass"},
        "findings": [],
        "cannot_verify": [],
        "decision": decision,
    }
    if decision in ("edit", "reject"):
        data["quality"]["verdict"] = "fail"
        data["findings"] = [finding("quality", "F1"), finding("quality", "F2", "minor")]
    if decision == "respond":
        data["spec_compliance"]["verdict"] = "not_evaluable"
        data["cannot_verify"] = [{"slot": "spec_compliance", "item": "C1", "reason": "no test"}]
    return data


@dataclass
class FakeReviewer:
    repo: Path
    script: list[str | RejectionReason]
    calls: list[ReviewRequest] = field(default_factory=list)

    def review(self, request: ReviewRequest, implementer: ImplementerProfile) -> ReviewOutcome:
        assert implementer == IMPLEMENTER
        self.calls.append(request)
        step = self.script.pop(0)
        record_id = f"{len(self.calls):032x}"
        if isinstance(step, RejectionReason):
            rejection = ReviewRejection(reason=step, detail="scripted rejection")
            record = ReviewRecord(
                record_id=record_id,
                run_id=record_id,
                status=ReviewStatus.REJECTED_OUTPUT,
                rejection=rejection,
                package_digest=request.package.package_digest,
                request_digest=request.request_digest,
                reviewed_package_digest=None,
                nonce=None,
                prompt_sha256=None,
                reviewer=REVIEWER,
                verdict=None,
                tokens_used=0,
                run_status="timed_out",
            )
            write_review_record(record, self.repo)
            return ReviewOutcome(
                status=record.status,
                verdict=None,
                rejection=rejection,
                run=None,
                record=record,
                reviewed_package=None,
                record_path=None,
            )
        verdict = ReviewVerdict.from_dict(verdict_for(request.package, step))
        check_verdict_against_request(verdict, request)
        reviewed = apply_verdict(request.package, verdict, label="claude:default:run-x")
        record = ReviewRecord(
            record_id=record_id,
            run_id=record_id,
            status=ReviewStatus.ACCEPTED,
            rejection=None,
            package_digest=request.package.package_digest,
            request_digest=request.request_digest,
            reviewed_package_digest=reviewed.package_digest,
            nonce=None,
            prompt_sha256=None,
            reviewer=REVIEWER,
            verdict=verdict,
            tokens_used=0,
            run_status="completed",
        )
        write_review_record(record, self.repo)
        return ReviewOutcome(
            status=record.status,
            verdict=verdict,
            rejection=None,
            run=None,
            record=record,
            reviewed_package=reviewed,
            record_path=None,
        )


@dataclass
class FakeImplementer:
    outcome: AttemptOutcome = AttemptOutcome.PASSED
    fingerprint: str = "impl-run"
    briefs: list[FixBrief | None] = field(default_factory=list)

    def __call__(
        self,
        step: StepRecord,
        iteration: int,
        decisions: tuple[Decision, ...],
        brief: FixBrief | None,
    ) -> AttemptRecord:
        self.briefs.append(brief)
        return AttemptRecord(
            iteration=iteration,
            step_id=step.step_id,
            started_at=NOW.isoformat(),
            finished_at=NOW.isoformat(),
            outcome=self.outcome,
            tokens_used=IMPL_TOKENS,
            head_sha=HEAD,
            state_fingerprint=f"{self.fingerprint}-{iteration}",
        )


@dataclass
class Rig:
    tmp: Path
    controller: LoopController
    implementer: FakeImplementer
    reviewer: FakeReviewer
    executor: ReviewGatedStepExecutor

    def run(self) -> Any:
        return self.controller.run(PLAN, self.executor)


def build_rig(  # noqa: PLR0913
    tmp_path: Path,
    script: list[str | RejectionReason],
    *,
    max_fix_rounds: int = 3,
    max_iterations: int = 20,
    implementer: FakeImplementer | None = None,
    package: EvidencePackage | None = None,
    constraints: tuple[BindingConstraint, ...] = CONSTRAINTS,
) -> Rig:
    config = LoopConfig(
        ledger_path=tmp_path / "ledger.json",
        stop_file_path=tmp_path / "STOP",
        lock_path=tmp_path / "ledger.lock",
        breaker=BreakerConfig(
            max_iterations=max_iterations,
            max_stagnant_attempts=2,
            max_no_progress_attempts=max_iterations,
        ),
    )
    controller = LoopController(config, clock=FixedClock())
    controller.initialize(PLAN, (STEP,))
    impl = implementer or FakeImplementer()
    reviewer = FakeReviewer(tmp_path, list(script))
    chosen = package or make_package()
    executor = ReviewGatedStepExecutor(
        implementer=impl,
        reviewer=reviewer,
        implementer_profile=IMPLEMENTER,
        evidence_source=lambda: chosen,
        constraints_for=lambda step: constraints,
        ledger_path=config.ledger_path,
        binding=PLAN,
        repo_root=tmp_path,
        clock=FixedClock(),
        max_fix_rounds=max_fix_rounds,
    )
    return Rig(tmp_path, controller, impl, reviewer, executor)


def fingerprints(ledger: LoopLedger) -> list[str]:
    return [attempt.state_fingerprint for attempt in ledger.attempts]


def test_approve_is_the_only_path_to_completed(tmp_path: Path) -> None:
    rig = build_rig(tmp_path, ["approve"])
    result = rig.run()
    assert result.ledger.status is LoopStatus.COMPLETED
    assert fingerprints(result.ledger) == [APPROVE_PREFIX + f"{1:032x}"]
    attempt = result.ledger.attempts[0]
    assert attempt.outcome is AttemptOutcome.PASSED
    assert attempt.head_sha == HEAD
    assert attempt.tokens_used == IMPL_TOKENS
    assert rig.implementer.briefs == [None]


def test_edit_rounds_forward_every_finding_unfiltered(tmp_path: Path) -> None:
    rig = build_rig(tmp_path, ["edit", "edit", "approve"])
    result = rig.run()
    assert result.ledger.status is LoopStatus.COMPLETED
    assert fingerprints(result.ledger) == [
        EDIT_PREFIX + f"{1:032x}",
        EDIT_PREFIX + f"{2:032x}",
        APPROVE_PREFIX + f"{3:032x}",
    ]
    assert [a.outcome for a in result.ledger.attempts] == [
        AttemptOutcome.FAILED,
        AttemptOutcome.FAILED,
        AttemptOutcome.PASSED,
    ]
    first, second, third = rig.implementer.briefs
    assert first is None
    for brief, record_id in ((second, f"{1:032x}"), (third, f"{2:032x}")):
        assert brief is not None
        assert brief.record_id == record_id
        assert brief.decision is ReviewDecision.EDIT
        expected = verdict_for(make_package(), "edit")
        assert [f.to_dict() for f in brief.findings] == expected["findings"]
        assert [f.severity.value for f in brief.findings] == ["important", "minor"]


def test_fix_cap_escalates_and_the_breaker_halts(tmp_path: Path) -> None:
    rig = build_rig(tmp_path, ["edit", "edit", "edit"], max_fix_rounds=FIX_CAP)
    result = rig.run()
    assert result.ledger.status is LoopStatus.HALTED
    assert result.breaker_status.reason is BreakerReason.STAGNATION
    assert fingerprints(result.ledger) == [
        EDIT_PREFIX + f"{1:032x}",
        ESCALATED_PREFIX + "fix_cap",
        ESCALATED_PREFIX + "fix_cap",
    ]
    assert len(rig.reviewer.calls) == len(rig.implementer.briefs) == FIX_CAP
    assert result.ledger.attempts[-1].tokens_used == 0


@pytest.mark.parametrize(
    ("script", "cause"),
    [
        (["reject"], "reject"),
        (["respond"], "respond"),
        ([RejectionReason.TIMED_OUT], "invalid:timed_out"),
        ([RejectionReason.MALFORMED_JSON], "invalid:malformed_json"),
        ([RejectionReason.WORKTREE_MODIFIED], "invalid:worktree_modified"),
        ([RejectionReason.SECRET_IN_OUTPUT], "invalid:secret_in_output"),
    ],
)
def test_escalations_block_with_a_fixed_fingerprint(
    tmp_path: Path, script: list[str | RejectionReason], cause: str
) -> None:
    rig = build_rig(tmp_path, script)
    result = rig.run()
    assert result.ledger.status is LoopStatus.HALTED
    assert fingerprints(result.ledger) == [ESCALATED_PREFIX + cause] * 2
    assert {a.outcome for a in result.ledger.attempts} == {AttemptOutcome.BLOCKED}
    assert len(rig.reviewer.calls) == 1
    assert len(rig.implementer.briefs) == 1
    assert result.ledger.steps[0].status.value != "completed"


def test_failed_implementer_is_not_reviewed(tmp_path: Path) -> None:
    impl = FakeImplementer(outcome=AttemptOutcome.FAILED)
    rig = build_rig(tmp_path, [], implementer=impl, max_iterations=3)
    result = rig.run()
    assert result.breaker_status.reason is BreakerReason.MAX_ITERATIONS
    assert rig.reviewer.calls == []
    assert fingerprints(result.ledger) == ["impl-run-1", "impl-run-2", "impl-run-3"]


def test_head_mismatch_escalates(tmp_path: Path) -> None:
    rig = build_rig(tmp_path, ["approve"], package=make_package(head="e" * 40))
    result = rig.run()
    assert fingerprints(result.ledger)[0] == ESCALATED_PREFIX + "head_mismatch"
    assert rig.reviewer.calls == []


def test_invalid_request_escalates(tmp_path: Path) -> None:
    rig = build_rig(tmp_path, ["approve"], constraints=())
    result = rig.run()
    assert fingerprints(result.ledger)[0] == ESCALATED_PREFIX + "request_invalid"
    assert rig.reviewer.calls == []


def test_missing_previous_record_escalates(tmp_path: Path) -> None:
    rig = build_rig(tmp_path, ["edit", "approve"])
    rig.controller.run(PLAN, rig.executor, max_dispatches=1)
    (tmp_path / "evidence" / "reviews" / f"{1:032x}.json").unlink()
    result = rig.run()
    assert fingerprints(result.ledger)[1] == ESCALATED_PREFIX + "record_unavailable"
    assert len(rig.reviewer.calls) == 1


def test_iterations_never_exceed_the_breaker(tmp_path: Path) -> None:
    rig = build_rig(tmp_path, ["edit"] * 10, max_fix_rounds=5, max_iterations=ITERATION_CAP)
    result = rig.run()
    assert result.breaker_status.reason is BreakerReason.MAX_ITERATIONS
    assert result.ledger.total_iterations == len(rig.reviewer.calls) == ITERATION_CAP


def test_implementer_cannot_forge_review_fingerprints(tmp_path: Path) -> None:
    impl = FakeImplementer(fingerprint="review:approve:x")
    rig = build_rig(tmp_path, ["approve"], implementer=impl)
    with pytest.raises(StepStateError, match="review: prefix"):
        rig.run()


@pytest.mark.parametrize("rounds", [0, 6, True])
def test_fix_rounds_are_bounded(tmp_path: Path, rounds: Any) -> None:
    with pytest.raises(ValueError, match="max_fix_rounds"):
        build_rig(tmp_path, [], max_fix_rounds=rounds)


def test_gate_types_are_checked(tmp_path: Path) -> None:
    rig = build_rig(tmp_path, [])
    with pytest.raises(TypeError):
        ReviewGatedStepExecutor(
            implementer=rig.implementer,
            reviewer=rig.reviewer,
            implementer_profile="codex",  # type: ignore[arg-type]
            evidence_source=make_package,
            constraints_for=lambda step: CONSTRAINTS,
            ledger_path=tmp_path / "ledger.json",
            binding=PLAN,
            repo_root=tmp_path,
            clock=FixedClock(),
        )
