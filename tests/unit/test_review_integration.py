"""Deterministic integration tests of the independent reviewer with stub agent CLIs (P3-06).

Every test builds a real git repository and stub ``claude``/``codex`` executables in
``tmp_path`` and runs them through the real P3-05 ``AgentRunner``. No real agent CLI ever
runs. The confined environment carries nothing of the test's own, so the stub reads its
scenario from a state directory whose absolute path is written into it at creation time.
"""

from __future__ import annotations

import dataclasses
import json
import os
import shutil
import stat
import subprocess
import sys
import textwrap
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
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
from harness.evidence.redaction import find_unredacted
from harness.loop.breaker import BreakerConfig
from harness.loop.controller import LoopConfig, LoopController
from harness.loop.state import AttemptOutcome, AttemptRecord, LoopLedger, LoopStatus, PlanBinding
from harness.policy import ApprovalLease, Decision, evaluate
from harness.review import (
    APPROVE_PREFIX,
    BindingConstraint,
    FixBrief,
    ImplementerProfile,
    IndependentReviewer,
    RejectionReason,
    ReviewContractError,
    ReviewDecision,
    ReviewerConfig,
    ReviewerProfile,
    ReviewGatedStepExecutor,
    ReviewOutcome,
    ReviewRequest,
    ReviewStatus,
    load_review_record,
    render_review_prompt,
)
from harness.review.reviewer import _parse_status
from harness.runner import EnvPolicy, LeaseLimits, PlanLease, RunLimits, RunnerConfig

GIT = shutil.which("git") or "/usr/bin/git"
NOW = datetime(2026, 12, 5, 12, tzinfo=UTC)
PLAN = PlanBinding(plan_id="plan-review", plan_hash="sha256:review")
NONCE = "a1" * 16
GITHUB_TOKEN = "ghp_" + "G" * 36
LIMITS = RunLimits(timeout_seconds=20.0, max_tokens=500, grace_seconds=1.0)
SHORT_LIMITS = RunLimits(timeout_seconds=2.0, max_tokens=500, grace_seconds=1.0)
PRIVATE_MODE = 0o600
IMPLEMENTER = ImplementerProfile(binary=CliBinary.CODEX, model="impl-model")
CONSTRAINTS = (BindingConstraint(id="C1", text="README says hello world."),)
IMPL_TOKENS = 7
STUB_TOKENS = 11 + 23 + 37 + 29
"""What the stub's ``claude`` JSON envelope reports: input, both cache counts and output."""
GITIGNORE = "/evidence/\n*.log\n"

STUB = textwrap.dedent(
    """\
    #!{python}
    import json, os, re, subprocess, sys, time
    STATE = {state!r}
    REPO = {repo!r}
    prompt = sys.argv[-1]
    flags = sys.argv[1:-1]
    JSON_OUT = "--output-format" in flags and flags[flags.index("--output-format") + 1] == "json"
    CHUNKS = []
    ENVELOPE = {{
        "type": "result", "subtype": "success", "is_error": False, "num_turns": 2,
        "session_id": "0b7c3a9e-5d1f-4c2a-9e8b-7f6d5c4b3a21", "total_cost_usd": 0.0123,
        "usage": {{"input_tokens": 11, "cache_creation_input_tokens": 23,
                   "cache_read_input_tokens": 37, "output_tokens": 29,
                   "service_tier": "standard"}},
    }}
    INDENT = [None]

    def out(text):
        CHUNKS.append(text)

    def finish(code=0):
        text = "\\n".join(CHUNKS)
        if JSON_OUT:
            ENVELOPE.setdefault("result", text)
            print(json.dumps(ENVELOPE, indent=INDENT[0]))
        elif CHUNKS:
            print(text)
        sys.exit(code)

    with open(os.path.join(STATE, "argv.json"), "w") as handle:
        json.dump(sys.argv[1:], handle)
    scenario = open(os.path.join(STATE, "scenario")).read().strip()
    nonce = re.search(r"exactly BEGIN-HARNESS-REVIEW-VERDICT-([0-9a-f]{{32}})", prompt).group(1)
    digest = re.search(r'"package_digest":"(sha256:[0-9a-f]{{64}})"', prompt).group(1)

    def verdict(decision):
        data = {{
            "schema_version": "1",
            "package_digest": digest,
            "justification": "I compared the change with C1 first.",
            "spec_compliance": {{"rationale": "C1 holds", "verdict": "pass"}},
            "quality": {{"rationale": "clean", "verdict": "pass"}},
            "findings": [],
            "cannot_verify": [],
            "decision": decision,
        }}
        if decision == "edit":
            data["quality"]["verdict"] = "fail"
            data["findings"] = [{{
                "id": "F1", "slot": "quality", "severity": "important",
                "category": "test_gap", "constraint_id": None, "path": "README.md",
                "line": 1, "evidence_ref": "worktree", "message": "no test covers it",
            }}]
        return json.dumps(data)

    def block(body):
        return ("Reasoning first.\\nBEGIN-HARNESS-REVIEW-VERDICT-" + nonce + "\\n" + body
                + "\\nEND-HARNESS-REVIEW-VERDICT-" + nonce)

    def git(*args):
        subprocess.run(["git", "-c", "user.name=r", "-c", "user.email=r@example.invalid",
                        *args], check=True, capture_output=True)

    if scenario == "sleep":
        time.sleep(600)
    elif scenario == "fail":
        finish(3)
    elif scenario == "echo":
        out(prompt)
        finish()
    elif scenario == "malformed":
        out(block("{{not json"))
        finish()
    elif scenario == "two":
        out(block(verdict("approve")))
        out(block(verdict("approve")))
        finish()
    elif scenario == "flood":
        out("x" * 150000)
    elif scenario == "secret":
        out("token {github}")
    elif scenario == "envelope_error":
        ENVELOPE.update(is_error=True, subtype="error_during_execution")
    elif scenario == "envelope_no_result":
        ENVELOPE["result"] = None
    elif scenario == "envelope_not_json":
        print(block(verdict("approve")))
        sys.exit(0)
    elif scenario == "pretty":
        INDENT[0] = 2
    elif scenario == "create_evidence":
        os.makedirs(os.path.join("evidence", "agent-runs"), exist_ok=True)
        open(os.path.join("evidence", "agent-runs", "planted.json"), "w").close()
    elif scenario == "edit_file":
        with open("README.md", "a") as handle:
            handle.write("tampered\\n")
    elif scenario == "create_file":
        open("new_file.txt", "w").close()
    elif scenario == "create_ignored":
        open("debug.log", "w").close()
    elif scenario == "delete_file":
        os.remove("README.md")
    elif scenario == "commit":
        with open("README.md", "a") as handle:
            handle.write("more\\n")
        git("commit", "-q", "-am", "reviewer commit")
    elif scenario == "touch_repo":
        open(os.path.join(REPO, "planted.txt"), "w").close()
    out(block(verdict("edit" if scenario == "edit" else "approve")))
    finish()
    """
)


def _git(cwd: Path, *args: str) -> str:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(cwd),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }
    return subprocess.run(
        [GIT, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args],
        cwd=cwd,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    ).stdout


class FixedClock:
    def __init__(self, now: datetime = NOW) -> None:
        self._now = now

    def now(self) -> datetime:
        return self._now


@dataclass
class World:
    tmp: Path
    repo: Path
    runs: Path
    state: Path
    bin: Path
    base: str
    head: str
    lease: PlanLease
    runner_config: RunnerConfig

    def package(self, *, subject: str = "docs: greet the world") -> EvidencePackage:
        inputs = EvidenceInputs(
            base_sha=self.base,
            head_sha=self.head,
            commits=(CommitEntry(self.head, subject),),
            files=(FileChange("README.md", 1, 1),),
            verify=VerifyRun.from_output(
                exit_code=0,
                output="Interpreter: Python 3.12.16\nAll checks passed!\n",
                head_sha=self.head,
                worktree_clean=True,
            ),
            policy_decisions=(evaluate(Action.READ_REPOSITORY, AutonomyLevel.EXECUTE_LOCAL),),
            ledger=LoopLedger.new(PLAN, ("impl",), created_at="2026-12-05T10:00:00+00:00"),
        )
        return assemble_evidence_package(inputs)

    def request(self, **kwargs: Any) -> ReviewRequest:
        return ReviewRequest(package=self.package(**kwargs), constraints=CONSTRAINTS)

    def reviewer(
        self,
        *,
        profile: ReviewerProfile | None = None,
        limits: RunLimits = LIMITS,
        clock: FixedClock | None = None,
        records_root: Path | None = None,
    ) -> IndependentReviewer:
        config = ReviewerConfig(
            runner_config=self.runner_config,
            lease=self.lease,
            profile=profile or ReviewerProfile(binary=CliBinary.CLAUDE, model="review-model"),
            limits=limits,
            records_root=records_root,
        )
        return IndependentReviewer(
            config,
            host_env={"HOME": str(self.tmp)},
            clock=clock or FixedClock(),
            nonce_source=lambda: NONCE,
        )

    def review(self, scenario: str, **kwargs: Any) -> ReviewOutcome:
        (self.state / "scenario").write_text(scenario)
        implementer = kwargs.pop("implementer", IMPLEMENTER)
        request = kwargs.pop("request", None) or self.request()
        return self.reviewer(**kwargs).review(request, implementer)

    def argv(self) -> list[str]:
        loaded: list[str] = json.loads((self.state / "argv.json").read_text())
        return loaded

    def assert_clean(self) -> None:
        assert _git(self.repo, "status", "--porcelain", "--untracked-files=all") == ""
        assert _git(self.repo, "rev-parse", "HEAD").strip() == self.head
        assert list(self.runs.iterdir()) == []
        assert _git(self.repo, "worktree", "list", "--porcelain").count("worktree ") == 1


def build_world(
    tmp_path: Path, *, gitignore: str = GITIGNORE, records_root: Path | None = None
) -> World:
    tmp = tmp_path.resolve()
    repo, runs, state, bindir = tmp / "repo", tmp / "runs", tmp / "state", tmp / "bin"
    for path in (repo, runs, state, bindir):
        path.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / ".gitignore").write_text(gitignore)
    (repo / "README.md").write_text("hello\n")
    _git(repo, "add", ".gitignore", "README.md")
    _git(repo, "commit", "-q", "-m", "init")
    base = _git(repo, "rev-parse", "HEAD").strip()
    (repo / "README.md").write_text("hello world\n")
    _git(repo, "commit", "-q", "-am", "docs: greet the world")
    head = _git(repo, "rev-parse", "HEAD").strip()
    for name in ("claude", "codex"):
        stub = bindir / name
        stub.write_text(
            STUB.format(
                python=sys.executable, state=str(state), repo=str(repo), github=GITHUB_TOKEN
            )
        )
        stub.chmod(0o755)
    lease = PlanLease(
        approval=ApprovalLease(
            lease_id="review-lease",
            plan_id=PLAN.plan_id,
            plan_digest=PLAN.plan_hash,
            actions=frozenset({Action.INVOKE_AGENT_CLI, Action.DESTRUCTIVE_LOCAL_OPERATION}),
            issued_at=NOW - timedelta(hours=1),
            expires_at=NOW + timedelta(hours=1),
        ),
        limits=LeaseLimits(
            binaries=frozenset({CliBinary.CLAUDE, CliBinary.CODEX}),
            max_invocations=20,
            max_tokens=100_000,
            max_wall_seconds=1_000.0,
        ),
    )
    git_dir = Path(GIT).resolve().parent
    runner_config = RunnerConfig(
        repo_root=repo,
        run_root_parent=runs,
        lease_dir=tmp / "leases",
        plan=PLAN,
        env_policy=EnvPolicy(search_path=(bindir, git_dir, Path("/usr/bin"), Path("/bin"))),
        records_root=records_root,
    )
    return World(tmp, repo, runs, state, bindir, base, head, lease, runner_config)


@pytest.fixture
def world(tmp_path: Path) -> World:
    return build_world(tmp_path)


def test_accepted_review_fills_slots_and_writes_a_private_record(world: World) -> None:
    request = world.request()
    outcome = world.review("approve", request=request)
    assert outcome.status is ReviewStatus.ACCEPTED
    assert outcome.rejection is None
    assert outcome.verdict is not None
    assert outcome.verdict.decision is ReviewDecision.APPROVE
    reviewed = outcome.reviewed_package
    assert reviewed is not None
    assert reviewed.schema_version == "2"
    assert [slot.reviewer for slot in reviewed.evidence.reviews] == [
        f"claude:review-model:run-{outcome.record_id[:12]}"
    ] * 2
    assert not [m for m in reviewed.missing_evidence if m.item.startswith("reviews")]
    assert outcome.run is not None
    assert outcome.record_id == outcome.run.run_id
    assert outcome.record_path is not None
    assert stat.S_IMODE(outcome.record_path.stat().st_mode) == PRIVATE_MODE
    assert load_review_record(world.repo, outcome.record_id) == outcome.record
    assert outcome.record.reviewed_package_digest == reviewed.package_digest
    assert outcome.tokens_used == STUB_TOKENS
    assert outcome.run.tokens_measured
    assert find_unredacted(outcome.record.to_dict()) == ()
    world.assert_clean()


def test_reviewer_receives_only_the_rendered_request_read_only(world: World) -> None:
    request = world.request()
    world.review("approve", request=request)
    argv = world.argv()
    assert argv[:-1] == [
        "-p",
        "--permission-mode",
        "plan",
        "--output-format",
        "json",
        "--restricted",
        "--strict-mcp-config",
        "--setting-sources",
        "user",
        "--disable-slash-commands",
        "--max-turns",
        "20",
        "--model",
        "review-model",
    ]
    assert argv[-1] == render_review_prompt(request, NONCE)


def test_codex_reviewer_runs_in_read_only_sandbox(world: World) -> None:
    profile = ReviewerProfile(binary=CliBinary.CODEX, model="review-model")
    implementer = ImplementerProfile(binary=CliBinary.CLAUDE)
    outcome = world.review("edit", profile=profile, implementer=implementer)
    assert outcome.status is ReviewStatus.ACCEPTED
    assert outcome.verdict is not None
    assert outcome.verdict.decision is ReviewDecision.EDIT
    assert world.argv()[:5] == ["exec", "--sandbox", "read-only", "--ask-for-approval", "untrusted"]
    assert outcome.tokens_used == LIMITS.max_tokens  # plain-text codex: charged in full


@pytest.mark.parametrize(
    ("scenario", "reason"),
    [
        ("fail", RejectionReason.RUN_FAILED),
        ("echo", RejectionReason.NO_VERDICT_BLOCK),
        ("malformed", RejectionReason.MALFORMED_JSON),
        ("two", RejectionReason.MULTIPLE_VERDICT_BLOCKS),
        ("flood", RejectionReason.OUTPUT_TRUNCATED),
        ("secret", RejectionReason.SECRET_IN_OUTPUT),
        ("edit_file", RejectionReason.WORKTREE_MODIFIED),
        ("create_file", RejectionReason.WORKTREE_MODIFIED),
        ("create_ignored", RejectionReason.WORKTREE_MODIFIED),
        ("delete_file", RejectionReason.WORKTREE_MODIFIED),
        ("commit", RejectionReason.WORKTREE_MODIFIED),
        ("create_evidence", RejectionReason.WORKTREE_MODIFIED),
        ("envelope_error", RejectionReason.RUN_FAILED),
        ("envelope_no_result", RejectionReason.MALFORMED_JSON),
        ("envelope_not_json", RejectionReason.MALFORMED_JSON),
    ],
)
def test_bad_runs_are_rejected_and_slots_stay_pending(
    world: World, scenario: str, reason: RejectionReason
) -> None:
    request = world.request()
    outcome = world.review(scenario, request=request)
    assert outcome.status is ReviewStatus.REJECTED_OUTPUT
    assert outcome.rejection is not None
    assert outcome.rejection.reason is reason
    assert outcome.verdict is None
    assert outcome.reviewed_package is None
    assert all(slot.verdict is None for slot in request.package.evidence.reviews)
    record = load_review_record(world.repo, outcome.record_id)
    assert record.rejection == outcome.rejection
    assert find_unredacted(record.to_dict()) == ()
    world.assert_clean()


def test_writing_into_the_repository_is_worktree_modified(world: World) -> None:
    outcome = world.review("touch_repo")
    assert outcome.rejection is not None
    assert outcome.rejection.reason is RejectionReason.WORKTREE_MODIFIED
    (world.repo / "planted.txt").unlink()
    world.assert_clean()


def test_timeout_is_rejected_deterministically(world: World) -> None:
    outcome = world.review("sleep", limits=SHORT_LIMITS)
    assert outcome.rejection is not None
    assert outcome.rejection.reason is RejectionReason.TIMED_OUT
    assert outcome.run is not None
    assert outcome.run.timed_out
    world.assert_clean()


def _refused(outcome: ReviewOutcome, reason: RejectionReason) -> None:
    assert outcome.status is ReviewStatus.REJECTED_OUTPUT
    assert outcome.rejection is not None
    assert outcome.rejection.reason is reason
    assert outcome.run is None
    assert outcome.record.run_id is None


def test_same_profile_is_an_independence_violation(world: World) -> None:
    implementer = ImplementerProfile(binary=CliBinary.CLAUDE, model="review-model")
    _refused(
        world.review("approve", implementer=implementer), RejectionReason.INDEPENDENCE_VIOLATION
    )
    assert not (world.state / "argv.json").exists()


def test_dirty_repository_is_not_ready(world: World) -> None:
    (world.repo / "stray.txt").write_text("x")
    _refused(world.review("approve"), RejectionReason.WORKTREE_NOT_READY)
    assert not (world.state / "argv.json").exists()


def test_repository_at_another_head_is_not_ready(world: World) -> None:
    _git(world.repo, "checkout", "-q", "--detach", world.base)
    _refused(world.review("approve"), RejectionReason.WORKTREE_NOT_READY)


def test_oversized_prompt_is_refused_before_running(world: World) -> None:
    request = world.request(subject="s" * 70_000)
    _refused(world.review("approve", request=request), RejectionReason.PROMPT_TOO_LARGE)
    assert not (world.state / "argv.json").exists()


def test_expired_lease_denies_the_invocation(world: World) -> None:
    late = FixedClock(NOW + timedelta(days=1))
    _refused(world.review("approve", clock=late), RejectionReason.INVOCATION_DENIED)
    assert not (world.state / "argv.json").exists()


def test_runner_failure_is_a_runner_error(world: World) -> None:
    (world.bin / "codex").unlink()
    profile = ReviewerProfile(binary=CliBinary.CODEX)
    implementer = ImplementerProfile(binary=CliBinary.CLAUDE)
    outcome = world.review("approve", profile=profile, implementer=implementer)
    _refused(outcome, RejectionReason.RUNNER_ERROR)


def test_reviewer_config_requires_explicit_limits(world: World) -> None:
    with pytest.raises(ValueError, match="ReviewerConfig"):
        ReviewerConfig(
            runner_config=world.runner_config,
            lease=world.lease,
            profile=ReviewerProfile(binary=CliBinary.CLAUDE),
            limits=None,  # type: ignore[arg-type]
        )
    with pytest.raises(TypeError):
        RunLimits(max_tokens=10)  # type: ignore[call-arg]


def test_gated_loop_completes_through_the_real_reviewer(world: World) -> None:
    (world.state / "scenario").write_text("approve")
    tmp = world.tmp
    config = LoopConfig(
        ledger_path=tmp / "ledger.json",
        stop_file_path=tmp / "STOP",
        lock_path=tmp / "ledger.lock",
        breaker=BreakerConfig(max_iterations=5, max_stagnant_attempts=2),
    )
    controller = LoopController(config, clock=FixedClock())
    controller.initialize(PLAN, ("impl",))

    def implement(
        step: Any, iteration: int, decisions: tuple[Decision, ...], brief: FixBrief | None
    ) -> AttemptRecord:
        return AttemptRecord(
            iteration=iteration,
            step_id=step.step_id,
            started_at=NOW.isoformat(),
            finished_at=NOW.isoformat(),
            outcome=AttemptOutcome.PASSED,
            tokens_used=IMPL_TOKENS,
            head_sha=world.head,
            state_fingerprint=f"impl-{iteration}",
        )

    package = world.package()
    executor = ReviewGatedStepExecutor(
        implementer=implement,
        reviewer=world.reviewer(),
        implementer_profile=IMPLEMENTER,
        evidence_source=lambda: package,
        constraints_for=lambda step: CONSTRAINTS,
        ledger_path=config.ledger_path,
        binding=PLAN,
        repo_root=world.repo,
        clock=FixedClock(),
    )
    result = controller.run(PLAN, executor)
    assert result.ledger.status is LoopStatus.COMPLETED
    attempt = result.ledger.attempts[0]
    assert attempt.state_fingerprint.startswith(APPROVE_PREFIX)
    assert attempt.tokens_used == IMPL_TOKENS + STUB_TOKENS
    world.assert_clean()


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ("R  new\x00old\x00", ("new", "old")),
        (" R new\x00old\x00", ("new", "old")),
        ("C  copy\x00orig\x00", ("copy", "orig")),
        (" C copy\x00orig\x00", ("copy", "orig")),
        ("RM new\x00old\x00?? extra\x00", ("new", "old", "extra")),
        ("R  new\x00old\x00 M after\x00", ("new", "old", "after")),
        ("?? a\x00!! b\x00", ("a", "b")),
    ],
)
def test_parse_status_names_both_paths_of_renames_and_copies(
    output: str, expected: tuple[str, ...]
) -> None:
    assert _parse_status(output) == expected


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ("R  new\x00", ("new",)),
        ("R  new", ("new",)),
        (" C copy\x00", ("copy",)),
        ("R  new\x00\x00", ("new",)),
        ("", ()),
    ],
)
def test_parse_status_tolerates_truncated_rename_entries(
    output: str, expected: tuple[str, ...]
) -> None:
    assert _parse_status(output) == expected


# --- records outside the audited worktree, JSON envelope (fix/review-live-contract) -------


def _record_paths(root: Path, outcome: ReviewOutcome) -> tuple[Path, Path]:
    name = f"{outcome.record_id}.json"
    return root / "evidence" / "agent-runs" / name, root / "evidence" / "reviews" / name


def test_pretty_printed_envelope_is_accepted_and_measured(world: World) -> None:
    outcome = world.review("pretty")
    assert outcome.status is ReviewStatus.ACCEPTED
    assert outcome.tokens_used == STUB_TOKENS
    world.assert_clean()


def test_own_run_record_does_not_count_as_a_modification(tmp_path: Path) -> None:
    world = build_world(tmp_path, gitignore="*.log\n")
    outcome = world.review("approve")
    assert outcome.status is ReviewStatus.ACCEPTED, outcome.rejection
    run_path, review_path = _record_paths(world.repo, outcome)
    assert stat.S_IMODE(run_path.stat().st_mode) == PRIVATE_MODE
    assert outcome.record_path == review_path
    # Without a separate records root the records now dirty the audited repository.
    second = world.review("approve")
    _refused(second, RejectionReason.WORKTREE_NOT_READY)


@pytest.mark.parametrize("owner", ["runner", "reviewer"])
def test_records_root_outside_the_repository_allows_consecutive_rounds(
    tmp_path: Path, owner: str
) -> None:
    records = tmp_path.resolve() / "records"
    records.mkdir()
    on_runner = records if owner == "runner" else None
    world = build_world(tmp_path, gitignore="*.log\n", records_root=on_runner)
    on_reviewer = records if owner == "reviewer" else None
    outcomes = [world.review("approve", records_root=on_reviewer) for _ in range(2)]
    assert [o.status for o in outcomes] == [ReviewStatus.ACCEPTED] * 2
    assert outcomes[0].record_id != outcomes[1].record_id
    for outcome in outcomes:
        assert outcome.tokens_used == STUB_TOKENS
        run_path, review_path = _record_paths(records, outcome)
        assert outcome.record_path == review_path
        for path in (run_path, review_path):
            assert stat.S_IMODE(path.stat().st_mode) == PRIVATE_MODE
        assert json.loads(run_path.read_text())["run_id"] == outcome.record_id
        assert load_review_record(records, outcome.record_id) == outcome.record
    assert not (world.repo / "evidence").exists()
    world.assert_clean()


def test_reviewer_writing_evidence_in_an_unignored_repo_is_still_modified(
    tmp_path: Path,
) -> None:
    records = tmp_path.resolve() / "records"
    records.mkdir()
    world = build_world(tmp_path, gitignore="*.log\n", records_root=records)
    outcome = world.review("create_evidence")
    assert outcome.rejection is not None
    assert outcome.rejection.reason is RejectionReason.WORKTREE_MODIFIED
    world.assert_clean()


def test_symlinked_records_root_is_refused(world: World) -> None:
    real = world.tmp / "real-records"
    real.mkdir()
    link = world.tmp / "records-link"
    link.symlink_to(real, target_is_directory=True)
    for bad in (link, link / "nested", Path("relative"), world.tmp / "missing", world.runs):
        with pytest.raises(ValueError, match="records_root"):
            dataclasses.replace(world.runner_config, records_root=bad)
    for bad in (link, Path("relative"), world.tmp / "missing"):
        with pytest.raises(ReviewContractError, match="records_root"):
            world.reviewer(records_root=bad)
    assert list(real.iterdir()) == []


def test_symlinked_agent_runs_dir_in_records_root_fails_closed(world: World) -> None:
    records, outside = world.tmp / "records", world.tmp / "outside"
    (records / "evidence").mkdir(parents=True)
    outside.mkdir()
    (records / "evidence" / "agent-runs").symlink_to(outside, target_is_directory=True)
    outcome = world.review("approve", records_root=records)
    _refused(outcome, RejectionReason.RUNNER_ERROR)
    assert list(outside.iterdir()) == []
