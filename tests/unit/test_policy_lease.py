"""Plan-level approval lease in ``harness.policy.evaluate`` (P3-05, ADR 0002 point 6)."""

import dataclasses
from datetime import UTC, datetime, timedelta
from itertools import product
from typing import Any, cast

import pytest

from harness.actions import FORBIDDEN, REQUIRED_LEVEL, Action
from harness.autonomy import AutonomyLevel
from harness.loop.state import LedgerCorruptionError, decision_from_dict
from harness.policy import (
    HUMAN_APPROVAL,
    LEASE_ACTION_NOT_COVERED,
    LEASE_EXPIRED,
    LEASE_NOT_YET_VALID,
    POLICY_VERSION,
    SCHEMA_VERSION,
    VALID_LEASE,
    ApprovalLease,
    Decision,
    LeaseContext,
    Verdict,
    evaluate,
)

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
TOP = AutonomyLevel.EXTERNAL_SIDE_EFFECTS
LEVEL_3 = frozenset(action for action, level in REQUIRED_LEVEL.items() if level is TOP)


def make_lease(**overrides: Any) -> ApprovalLease:
    fields: dict[str, Any] = {
        "lease_id": "plan-lease-1",
        "plan_id": "plan-1",
        "plan_digest": "sha256:abc",
        "actions": LEVEL_3,
        "issued_at": NOW - timedelta(hours=1),
        "expires_at": NOW + timedelta(hours=1),
    }
    fields.update(overrides)
    return ApprovalLease(**fields)


def context(lease: ApprovalLease | None = None, now: datetime = NOW) -> LeaseContext:
    return LeaseContext(lease=lease or make_lease(), now=now)


def test_versions_were_bumped_for_the_lease() -> None:
    assert (POLICY_VERSION, SCHEMA_VERSION) == ("1.1.0", "2")


@pytest.mark.parametrize(("action", "granted"), list(product(list(Action), list(AutonomyLevel))))
def test_lease_only_ever_changes_rule_three(action: Action, granted: AutonomyLevel) -> None:
    without = evaluate(action, granted)
    with_lease = evaluate(action, granted, lease=context())
    if without.rule == "approval":
        assert with_lease.verdict is Verdict.ALLOW
        assert (with_lease.approval_source, with_lease.lease_id) == ("lease", "plan-lease-1")
    else:
        assert with_lease == without
    if action in FORBIDDEN:
        assert with_lease.verdict is Verdict.DENY
        assert with_lease.rule == "forbidden"


@pytest.mark.parametrize("action", sorted(FORBIDDEN, key=str))
def test_lease_never_unlocks_hard_denials(action: Action) -> None:
    decision = evaluate(action, TOP, human_approved=True, lease=context())
    assert (decision.verdict, decision.rule) == (Verdict.DENY, "forbidden")
    assert decision.approval_source == "none"
    assert decision.lease_id is None


def test_lease_never_raises_the_ceiling() -> None:
    decision = evaluate(Action.INVOKE_AGENT_CLI, AutonomyLevel.EXECUTE_LOCAL, lease=context())
    assert (decision.verdict, decision.rule) == (Verdict.DENY, "ceiling")


def test_human_approval_takes_precedence_and_is_recorded() -> None:
    decision = evaluate(Action.INVOKE_AGENT_CLI, TOP, human_approved=True, lease=context())
    assert (decision.approval_source, decision.lease_id) == ("human", None)


@pytest.mark.parametrize(
    ("now", "actions", "missing"),
    [
        (NOW + timedelta(hours=1), LEVEL_3, (LEASE_EXPIRED,)),
        (NOW + timedelta(hours=5), LEVEL_3, (LEASE_EXPIRED,)),
        (NOW - timedelta(hours=2), LEVEL_3, (LEASE_NOT_YET_VALID,)),
        (NOW, frozenset({Action.DEPLOY}), (LEASE_ACTION_NOT_COVERED,)),
        (
            NOW + timedelta(days=1),
            frozenset({Action.DEPLOY}),
            (LEASE_EXPIRED, LEASE_ACTION_NOT_COVERED),
        ),
    ],
)
def test_unmet_lease_holds_for_approval_and_explains_why(
    now: datetime, actions: frozenset[Action], missing: tuple[str, ...]
) -> None:
    lease = make_lease(actions=actions)
    decision = evaluate(Action.INVOKE_AGENT_CLI, TOP, lease=context(lease, now))
    assert decision.verdict is Verdict.REQUIRE_APPROVAL
    assert decision.missing_requirements == (HUMAN_APPROVAL, *missing)
    assert (decision.approval_source, decision.lease_id) == ("none", "plan-lease-1")


@pytest.mark.parametrize("bad", ["lease", 1, object(), make_lease()])
def test_mistyped_lease_is_invalid_input(bad: object) -> None:
    decision = evaluate(Action.INVOKE_AGENT_CLI, TOP, lease=cast(Any, bad))
    assert (decision.verdict, decision.rule) == (Verdict.DENY, "invalid_input")
    assert VALID_LEASE in decision.missing_requirements


@pytest.mark.parametrize(
    "overrides",
    [
        {"lease_id": "Bad Id"},
        {"lease_id": "x"},
        {"lease_id": "../escape"},
        {"plan_id": ""},
        {"plan_digest": " "},
        {"actions": frozenset()},
        {"actions": {Action.INVOKE_AGENT_CLI}},
        {"actions": frozenset({Action.PUSH_MAIN})},
        {"actions": frozenset({Action.USE_BYPASS_FLAGS})},
        {"actions": frozenset({Action.SKIP_HOOKS})},
        {"actions": frozenset({Action.FORCE_PUSH})},
        {"actions": frozenset({Action.EDIT_FILES})},
        {"actions": frozenset({"invoke_agent_cli"})},
        {"issued_at": datetime(2026, 12, 5, 11)},
        {"expires_at": NOW - timedelta(hours=2)},
        {"expires_at": NOW + timedelta(days=8)},
        {"issued_at": "2026-12-05T11:00:00+00:00"},
    ],
)
def test_lease_construction_rejects_unbounded_or_forbidden_scope(
    overrides: dict[str, Any],
) -> None:
    with pytest.raises((TypeError, ValueError)):
        make_lease(**overrides)


def test_lease_context_requires_an_aware_clock() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        LeaseContext(lease=make_lease(), now=datetime(2026, 12, 5, 12))
    with pytest.raises(TypeError):
        LeaseContext(lease=cast(Any, "lease"), now=NOW)


def test_lease_to_dict_is_json_safe() -> None:
    assert make_lease(actions=frozenset({Action.INVOKE_AGENT_CLI})).to_dict() == {
        "lease_id": "plan-lease-1",
        "plan_id": "plan-1",
        "plan_digest": "sha256:abc",
        "actions": ["invoke_agent_cli"],
        "issued_at": "2026-12-05T11:00:00+00:00",
        "expires_at": "2026-12-05T13:00:00+00:00",
    }


PUSH_TAG_ONLY = frozenset({Action.PUSH_TAG})
LEASED = evaluate(Action.INVOKE_AGENT_CLI, TOP, lease=context())


@pytest.mark.parametrize(
    "overrides",
    [
        {"lease_id": None},
        {"approval_source": "human"},
        {"approval_source": "none"},
        {"approval_source": "robot"},
        {"human_approved": True},
        {"lease_id": "Not Valid"},
    ],
)
def test_forged_lease_receipts_are_rejected(overrides: dict[str, Any]) -> None:
    with pytest.raises((TypeError, ValueError)):
        dataclasses.replace(LEASED, **overrides)


def test_lease_fields_are_rejected_on_other_rules() -> None:
    ceiling = evaluate(Action.DEPLOY, AutonomyLevel.READ_ONLY)
    with pytest.raises(ValueError, match="lease_id"):
        dataclasses.replace(ceiling, lease_id="plan-lease-1")
    with pytest.raises(ValueError, match="approval_source"):
        dataclasses.replace(ceiling, approval_source="lease")
    approval = evaluate(Action.DEPLOY, TOP)
    with pytest.raises(ValueError, match="contradicts"):
        dataclasses.replace(approval, lease_id="plan-lease-1")
    reordered = evaluate(
        Action.DEPLOY,
        TOP,
        lease=context(make_lease(actions=frozenset({Action.PUSH_TAG})), NOW + timedelta(days=1)),
    )
    with pytest.raises(ValueError, match="contradicts"):
        dataclasses.replace(
            reordered,
            missing_requirements=(HUMAN_APPROVAL, LEASE_ACTION_NOT_COVERED, LEASE_EXPIRED),
        )


def test_allowed_low_level_actions_never_carry_a_source() -> None:
    decision = evaluate(Action.EDIT_FILES, AutonomyLevel.EXECUTE_LOCAL, human_approved=True)
    assert (decision.approval_source, decision.lease_id) == ("none", None)


@pytest.mark.parametrize(
    "decision",
    [
        LEASED,
        evaluate(Action.DEPLOY, TOP, human_approved=True),
        evaluate(
            Action.DEPLOY, TOP, lease=context(make_lease(actions=frozenset({Action.PUSH_TAG})))
        ),
        evaluate(Action.PUSH_MAIN, TOP),
    ],
)
def test_schema_two_receipts_round_trip_through_the_ledger_parser(decision: Decision) -> None:
    assert decision_from_dict(decision.to_dict()) == decision


def test_schema_one_receipts_still_parse_with_a_derived_source() -> None:
    legacy = evaluate(Action.DEPLOY, TOP, human_approved=True).to_dict()
    del legacy["approval_source"], legacy["lease_id"]
    legacy.update(schema_version="1", policy_version="1.0.0")
    parsed = decision_from_dict(legacy)
    assert (parsed.approval_source, parsed.lease_id, parsed.schema_version) == ("human", None, "1")


def test_schema_one_receipts_cannot_smuggle_lease_fields() -> None:
    legacy = LEASED.to_dict()
    legacy.update(schema_version="1")
    with pytest.raises(LedgerCorruptionError):
        decision_from_dict(legacy)


def test_schema_two_receipts_need_the_lease_fields() -> None:
    current = LEASED.to_dict()
    del current["lease_id"]
    with pytest.raises(LedgerCorruptionError):
        decision_from_dict(current)
    tampered = {**LEASED.to_dict(), "approval_source": "human"}
    with pytest.raises(LedgerCorruptionError):
        decision_from_dict(tampered)
