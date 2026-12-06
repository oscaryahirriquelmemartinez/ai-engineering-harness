"""Sealed ``AgentInvocation`` capability (P3-05 part 2, ADR 0006)."""

import dataclasses
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest

from harness.actions import Action
from harness.agents import evaluate_argv
from harness.agents.invocation import AgentInvocation, InvocationDeniedError
from harness.autonomy import AutonomyLevel
from harness.policy import ApprovalLease, LeaseContext, Verdict

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
TOP = AutonomyLevel.EXTERNAL_SIDE_EFFECTS
PROMPT = "summarize the repository"
LEASE = ApprovalLease(
    lease_id="plan-lease-1",
    plan_id="plan-1",
    plan_digest="sha256:abc",
    actions=frozenset({Action.INVOKE_AGENT_CLI, Action.DESTRUCTIVE_LOCAL_OPERATION}),
    issued_at=NOW - timedelta(hours=1),
    expires_at=NOW + timedelta(hours=1),
)


def leased(now: datetime = NOW) -> LeaseContext:
    return LeaseContext(lease=LEASE, now=now)


def issued() -> AgentInvocation:
    return AgentInvocation.issue(["claude", "-p", PROMPT], TOP, lease=leased())


def test_issue_returns_a_sealed_allowed_invocation() -> None:
    invocation = issued()
    assert invocation.evaluation.verdict is Verdict.ALLOW
    assert invocation.binary.value == "claude"
    assert invocation.granted is TOP
    assert invocation.actions == (Action.INVOKE_AGENT_CLI,)
    assert invocation.lease == LEASE
    assert PROMPT not in repr(invocation)


def test_human_approved_invocation_needs_no_lease() -> None:
    invocation = AgentInvocation.issue(["codex", "exec", PROMPT], TOP, human_approved=True)
    assert invocation.lease is None
    assert invocation.revalidate().verdict is Verdict.ALLOW


@pytest.mark.parametrize(
    ("argv", "granted", "rule"),
    [
        (["claude", "-p", PROMPT], TOP, "policy"),
        (["codex", "exec", "--yolo", PROMPT], TOP, "policy"),
        (["claude", "--dangerously-skip-permissions", "-p", PROMPT], TOP, "policy"),
        (["bash", "-c", "claude -p hi"], TOP, "unknown_binary"),
        (["claude", "-p", PROMPT], AutonomyLevel.EXECUTE_LOCAL, "policy"),
        ("claude -p 'summarize the repository'", TOP, "invalid_input"),
    ],
)
def test_issue_refuses_anything_not_allowed(argv: Any, granted: AutonomyLevel, rule: str) -> None:
    with pytest.raises(InvocationDeniedError) as caught:
        AgentInvocation.issue(argv, granted)
    assert caught.value.evaluation.verdict is not Verdict.ALLOW
    assert caught.value.evaluation.rule == rule
    assert PROMPT not in str(caught.value)


def test_bypass_is_denied_even_under_a_lease() -> None:
    with pytest.raises(InvocationDeniedError):
        AgentInvocation.issue(["codex", "exec", "--yolo", PROMPT], TOP, lease=leased())


def test_direct_construction_is_rejected() -> None:
    evaluation = evaluate_argv(["claude", "-p", PROMPT], TOP, human_approved=True)
    with pytest.raises(TypeError, match="issued"):
        AgentInvocation(evaluation=evaluation)
    with pytest.raises(TypeError, match="issued"):
        AgentInvocation(evaluation=evaluation, seal=object())
    with pytest.raises(TypeError, match="issued"):
        dataclasses.replace(issued(), seal=None)


def test_replace_cannot_swap_in_a_denied_receipt() -> None:
    denied = evaluate_argv(["codex", "exec", "--yolo", PROMPT], TOP, human_approved=True)
    invocation = issued()
    with pytest.raises(InvocationDeniedError):
        dataclasses.replace(invocation, evaluation=denied, seal=invocation.seal)


def test_revalidate_catches_an_argv_altered_after_issue() -> None:
    invocation = issued()
    object.__setattr__(invocation.evaluation, "argv", ("codex", "exec", "--yolo", PROMPT))
    with pytest.raises(InvocationDeniedError):
        invocation.revalidate(leased())


def test_revalidate_catches_a_forged_verdict() -> None:
    invocation = AgentInvocation.issue(["claude", "-p", PROMPT], TOP, human_approved=True)
    object.__setattr__(invocation.evaluation, "human_approved", False)
    with pytest.raises(InvocationDeniedError):
        invocation.revalidate()


def test_revalidate_fails_closed_once_the_lease_expired() -> None:
    with pytest.raises(InvocationDeniedError) as caught:
        issued().revalidate(leased(NOW + timedelta(hours=2)))
    assert caught.value.evaluation.verdict is Verdict.REQUIRE_APPROVAL


def test_revalidate_requires_the_issuing_lease() -> None:
    other = dataclasses.replace(LEASE, lease_id="other-lease")
    with pytest.raises(PermissionError):
        issued().revalidate(LeaseContext(lease=other, now=NOW))
    with pytest.raises(PermissionError):
        issued().revalidate(None)
    with pytest.raises(PermissionError):
        AgentInvocation.issue(["claude", "-p", PROMPT], TOP, human_approved=True).revalidate(
            leased()
        )


def test_invocation_is_immutable() -> None:
    with pytest.raises(dataclasses.FrozenInstanceError):
        cast(Any, issued()).lease = None
