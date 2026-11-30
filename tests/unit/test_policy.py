import dataclasses
from itertools import pairwise, product
from types import MappingProxyType

import pytest

from harness import (
    Action,
    AutonomyLevel,
    Decision,
    Verdict,
    evaluate,
    required_level,
    requires_human_approval,
)
from harness.actions import FORBIDDEN, REQUIRED_LEVEL
from harness.policy import HUMAN_APPROVAL, level_requirement

APPROVALS = (False, True)
LEVEL_3_ACTIONS = sorted(
    action for action, level in REQUIRED_LEVEL.items() if requires_human_approval(level)
)
BELOW_LEVEL_3_ACTIONS = sorted(set(Action) - set(LEVEL_3_ACTIONS))
CEILING_CASES = [
    (action, granted)
    for action, required in sorted(REQUIRED_LEVEL.items())
    for granted in AutonomyLevel
    if required > granted
]
VERDICT_RANK = {Verdict.DENY: 0, Verdict.REQUIRE_APPROVAL: 1, Verdict.ALLOW: 2}

MATRIX = [
    pytest.param(action, granted, approved, id=f"{action}-{granted.name}-approved={approved}")
    for action, granted, approved in product(Action, AutonomyLevel, APPROVALS)
]


def _expected(
    action: Action, granted: AutonomyLevel, *, approved: bool
) -> tuple[Verdict, tuple[str, ...]]:
    required = required_level(action)
    if required is None:
        return Verdict.DENY, ()
    if required > granted:
        return Verdict.DENY, (level_requirement(required),)
    if requires_human_approval(required) and not approved:
        return Verdict.REQUIRE_APPROVAL, (HUMAN_APPROVAL,)
    return Verdict.ALLOW, ()


def test_matrix_covers_every_combination() -> None:
    assert len(MATRIX) == len(Action) * len(AutonomyLevel) * len(APPROVALS)


@pytest.mark.parametrize(("action", "granted", "approved"), MATRIX)
def test_decision_table(action: Action, granted: AutonomyLevel, approved: bool) -> None:
    decision = evaluate(action, granted, human_approved=approved)
    assert (decision.action, decision.granted, decision.required) == (
        action,
        granted,
        required_level(action),
    )
    assert (decision.verdict, decision.missing_requirements) == _expected(
        action, granted, approved=approved
    )
    assert decision.reason.strip()


@pytest.mark.parametrize(("action", "granted"), list(product(LEVEL_3_ACTIONS, AutonomyLevel)))
def test_level_3_is_never_allowed_without_approval(action: Action, granted: AutonomyLevel) -> None:
    assert evaluate(action, granted).verdict is not Verdict.ALLOW


@pytest.mark.parametrize("action", sorted(FORBIDDEN))
def test_forbidden_is_denied_even_at_full_autonomy_with_approval(action: Action) -> None:
    decision = evaluate(action, AutonomyLevel.EXTERNAL_SIDE_EFFECTS, human_approved=True)
    assert (decision.verdict, decision.missing_requirements) == (Verdict.DENY, ())


@pytest.mark.parametrize(("action", "granted"), CEILING_CASES)
def test_approval_never_raises_the_ceiling(action: Action, granted: AutonomyLevel) -> None:
    assert evaluate(action, granted, human_approved=True).verdict is Verdict.DENY


@pytest.mark.parametrize(("action", "granted"), list(product(Action, AutonomyLevel)))
def test_approval_never_changes_a_denial(action: Action, granted: AutonomyLevel) -> None:
    denied_without = evaluate(action, granted).verdict is Verdict.DENY
    denied_with = evaluate(action, granted, human_approved=True).verdict is Verdict.DENY
    assert denied_without == denied_with


@pytest.mark.parametrize(("action", "granted"), list(product(BELOW_LEVEL_3_ACTIONS, AutonomyLevel)))
def test_approval_is_irrelevant_below_level_3(action: Action, granted: AutonomyLevel) -> None:
    assert evaluate(action, granted) == evaluate(action, granted, human_approved=True)


@pytest.mark.parametrize(("action", "approved"), list(product(Action, APPROVALS)))
def test_verdict_is_monotonic_in_granted_level(action: Action, approved: bool) -> None:
    ranks = [
        VERDICT_RANK[evaluate(action, level, human_approved=approved).verdict]
        for level in AutonomyLevel
    ]
    assert all(lower <= higher for lower, higher in pairwise(ranks))


@pytest.mark.parametrize("field", [field.name for field in dataclasses.fields(Decision)])
def test_decision_is_immutable(field: str) -> None:
    decision = evaluate(Action.READ_REPOSITORY, AutonomyLevel.READ_ONLY)
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(decision, field, None)


def test_decision_has_no_instance_dict() -> None:
    assert not hasattr(evaluate(Action.READ_REPOSITORY, AutonomyLevel.READ_ONLY), "__dict__")


def test_decision_rejects_empty_reason() -> None:
    with pytest.raises(ValueError, match="reason"):
        Decision(
            action=Action.READ_REPOSITORY,
            granted=AutonomyLevel.READ_ONLY,
            required=AutonomyLevel.READ_ONLY,
            verdict=Verdict.ALLOW,
            reason="  ",
        )


def test_requirement_names_are_stable() -> None:
    assert (HUMAN_APPROVAL, level_requirement(AutonomyLevel.EXTERNAL_SIDE_EFFECTS)) == (
        "human_approval",
        "autonomy_level:EXTERNAL_SIDE_EFFECTS",
    )


def test_unclassified_action_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("harness.actions.REQUIRED_LEVEL", MappingProxyType({}))
    with pytest.raises(KeyError):
        evaluate(Action.READ_REPOSITORY, AutonomyLevel.EXTERNAL_SIDE_EFFECTS)
