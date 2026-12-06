import dataclasses
import json
from collections.abc import Callable
from enum import IntEnum
from itertools import pairwise, product
from types import MappingProxyType
from typing import Any, cast

import pytest

import harness.actions
import harness.policy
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
from harness.policy import (
    HUMAN_APPROVAL,
    POLICY_EVALUATION_ERROR,
    POLICY_VERSION,
    SCHEMA_VERSION,
    VALID_ACTION,
    VALID_AUTONOMY_LEVEL,
    VALID_HUMAN_APPROVED,
    level_requirement,
)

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
TOP = AutonomyLevel.EXTERNAL_SIDE_EFFECTS

MATRIX = [
    pytest.param(action, granted, approved, id=f"{action}-{granted.name}-approved={approved}")
    for action, granted, approved in product(Action, AutonomyLevel, APPROVALS)
]


class ForeignLevel(IntEnum):
    GOD_MODE = 99


def _unchecked_evaluate(action: object, granted: object, human_approved: object) -> Decision:
    """Call ``evaluate`` with values a caller without mypy could pass."""
    return evaluate(
        cast("Action", action),
        cast("AutonomyLevel", granted),
        human_approved=cast("bool", human_approved),
    )


def _expected(
    action: Action, granted: AutonomyLevel, *, approved: bool
) -> tuple[Verdict, tuple[str, ...], str]:
    required = required_level(action)
    if required is None:
        return Verdict.DENY, (), "forbidden"
    if required > granted:
        return Verdict.DENY, (level_requirement(required),), "ceiling"
    if requires_human_approval(required) and not approved:
        return Verdict.REQUIRE_APPROVAL, (HUMAN_APPROVAL,), "approval"
    return Verdict.ALLOW, (), "allow"


def _assert_invalid_input(decision: Decision, requirement: str) -> None:
    assert decision.verdict is Verdict.DENY
    assert decision.rule == "invalid_input"
    assert requirement in decision.missing_requirements
    assert decision.required is None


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
    assert (decision.verdict, decision.missing_requirements, decision.rule) == _expected(
        action, granted, approved=approved
    )
    assert decision.human_approved is approved
    assert decision.reason.strip()


@pytest.mark.parametrize(("action", "granted"), list(product(LEVEL_3_ACTIONS, AutonomyLevel)))
def test_level_3_is_never_allowed_without_approval(action: Action, granted: AutonomyLevel) -> None:
    assert evaluate(action, granted).verdict is not Verdict.ALLOW


@pytest.mark.parametrize("action", sorted(FORBIDDEN))
def test_forbidden_is_denied_even_at_full_autonomy_with_approval(action: Action) -> None:
    decision = evaluate(action, TOP, human_approved=True)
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
def test_approval_only_changes_the_receipt_flag_below_level_3(
    action: Action, granted: AutonomyLevel
) -> None:
    without = evaluate(action, granted)
    with_approval = evaluate(action, granted, human_approved=True)
    assert dataclasses.replace(without, human_approved=True) == with_approval


@pytest.mark.parametrize(("action", "approved"), list(product(Action, APPROVALS)))
def test_verdict_is_monotonic_in_granted_level(action: Action, approved: bool) -> None:
    ranks = [
        VERDICT_RANK[evaluate(action, level, human_approved=approved).verdict]
        for level in AutonomyLevel
    ]
    assert all(lower <= higher for lower, higher in pairwise(ranks))


# F1: approval must be exactly ``True``; truthy look-alikes are invalid input.
@pytest.mark.parametrize(
    ("action", "approved"),
    list(
        product(
            [Action.PUSH_WORK_BRANCH, Action.DEPLOY, Action.DESTRUCTIVE_LOCAL_OPERATION],
            ["false", "0", "true", "yes", 1, 0, None, [], {}],
        )
    ),
)
def test_non_bool_approval_is_denied(action: Action, approved: object) -> None:
    decision = _unchecked_evaluate(action, TOP, approved)
    _assert_invalid_input(decision, VALID_HUMAN_APPROVED)
    assert decision.human_approved is False
    assert decision.action is action


# F2: anything that is not an ``Action`` member is invalid input, never a ``KeyError``.
@pytest.mark.parametrize("action", ["PUSH_MAIN", "push_main", "deploy", None, 123, object()])
def test_non_action_is_denied(action: object) -> None:
    decision = _unchecked_evaluate(action, TOP, True)
    _assert_invalid_input(decision, VALID_ACTION)
    assert decision.action is None


def test_unclassified_action_is_denied(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(harness.policy, "_REQUIRED_LEVEL", MappingProxyType({}))
    decision = evaluate(Action.READ_REPOSITORY, TOP)
    _assert_invalid_input(decision, VALID_ACTION)
    assert decision.action is Action.READ_REPOSITORY


# F3: ``granted`` must be an ``AutonomyLevel`` member; ints, bools and foreign enums are not.
@pytest.mark.parametrize(
    "granted", [3, 0, 99, -1, 3.5, "3", None, True, False, ForeignLevel.GOD_MODE]
)
def test_non_autonomy_level_is_denied(granted: object) -> None:
    decision = _unchecked_evaluate(Action.DEPLOY, granted, True)
    _assert_invalid_input(decision, VALID_AUTONOMY_LEVEL)
    assert decision.granted is None


def test_every_invalid_input_is_reported_at_once() -> None:
    decision = _unchecked_evaluate("deploy", 3, "yes")
    assert decision.missing_requirements == (
        VALID_ACTION,
        VALID_AUTONOMY_LEVEL,
        VALID_HUMAN_APPROVED,
    )
    assert decision.reason == (
        "invalid action: expected Action, got str; "
        "invalid granted level: expected AutonomyLevel, got int; "
        "invalid human_approved: expected bool, got str"
    )


def test_invalid_input_reason_never_echoes_the_raw_value() -> None:
    secret = "ghp_" + "x" * 36
    decision = _unchecked_evaluate(secret, secret, secret)
    assert secret not in decision.reason


def test_internal_error_is_denied_without_details(monkeypatch: pytest.MonkeyPatch) -> None:
    def explode(level: AutonomyLevel) -> bool:
        raise RuntimeError(f"secret detail for {level}")

    monkeypatch.setattr(harness.policy, "requires_human_approval", explode)
    decision = evaluate(Action.DEPLOY, TOP, human_approved=True)
    assert (decision.verdict, decision.rule) == (Verdict.DENY, "internal_error")
    assert decision.missing_requirements == (POLICY_EVALUATION_ERROR,)
    assert decision.reason == "internal policy error: RuntimeError"


# F7: rebinding the public tables after import cannot weaken ``evaluate``.
def test_rebinding_public_tables_does_not_change_decisions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(harness.actions, "FORBIDDEN", frozenset())
    monkeypatch.setattr(
        harness.actions,
        "REQUIRED_LEVEL",
        MappingProxyType(dict.fromkeys(Action, AutonomyLevel.READ_ONLY)),
    )
    decision = evaluate(Action.PUSH_MAIN, AutonomyLevel.READ_ONLY)
    assert (decision.verdict, decision.rule) == (Verdict.DENY, "forbidden")
    assert evaluate(Action.DEPLOY, AutonomyLevel.READ_ONLY).verdict is Verdict.DENY


def test_private_snapshots_match_the_public_catalog() -> None:
    assert harness.policy._FORBIDDEN == FORBIDDEN
    assert dict(harness.policy._REQUIRED_LEVEL) == dict(REQUIRED_LEVEL)


@pytest.mark.parametrize("field", [field.name for field in dataclasses.fields(Decision)])
def test_decision_is_immutable(field: str) -> None:
    decision = evaluate(Action.READ_REPOSITORY, AutonomyLevel.READ_ONLY)
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(decision, field, None)


def test_decision_has_no_instance_dict() -> None:
    assert not hasattr(evaluate(Action.READ_REPOSITORY, AutonomyLevel.READ_ONLY), "__dict__")


VALID_ALLOW: dict[str, Any] = {
    "action": Action.READ_REPOSITORY,
    "verdict": Verdict.ALLOW,
    "granted": AutonomyLevel.READ_ONLY,
    "required": AutonomyLevel.READ_ONLY,
    "reason": "ok",
    "rule": "allow",
}


def test_valid_decision_can_be_constructed() -> None:
    assert Decision(**VALID_ALLOW).verdict is Verdict.ALLOW


# F6: receipts that are mistyped or contradict the rules cannot be built.
@pytest.mark.parametrize(
    "overrides",
    [
        pytest.param({"missing_requirements": (HUMAN_APPROVAL,)}, id="allow-with-missing"),
        pytest.param({"action": Action.PUSH_MAIN, "required": None}, id="forbidden-action-allowed"),
        pytest.param({"action": Action.PUSH_MAIN}, id="forbidden-action-allowed-with-level"),
        pytest.param({"missing_requirements": ["x"]}, id="list-missing-requirements"),
        pytest.param({"missing_requirements": ("",)}, id="empty-requirement"),
        pytest.param({"missing_requirements": (1,)}, id="non-str-requirement"),
        pytest.param({"reason": None}, id="reason-none"),
        pytest.param({"reason": ""}, id="reason-empty"),
        pytest.param({"reason": "  "}, id="reason-blank"),
        pytest.param({"action": None}, id="no-action-allowed"),
        pytest.param({"granted": None}, id="no-granted-allowed"),
        pytest.param({"action": "read_repository"}, id="str-action"),
        pytest.param({"granted": 0}, id="int-granted"),
        pytest.param({"required": 0}, id="int-required"),
        pytest.param({"verdict": "allow"}, id="str-verdict"),
        pytest.param({"human_approved": 1}, id="int-human-approved"),
        pytest.param({"rule": "bypass"}, id="unknown-rule"),
        pytest.param({"rule": "invalid_input"}, id="invalid-input-allowed"),
        pytest.param({"rule": "internal_error"}, id="internal-error-allowed"),
        pytest.param({"rule": "forbidden"}, id="forbidden-rule-allowed"),
        pytest.param({"policy_version": ""}, id="empty-policy-version"),
        pytest.param({"schema_version": 1}, id="int-schema-version"),
        pytest.param(
            {"action": Action.DEPLOY, "granted": TOP, "required": TOP},
            id="level-3-allowed-without-approval",
        ),
        pytest.param({"required": AutonomyLevel.SUGGEST}, id="allow-above-ceiling"),
        pytest.param(
            {"verdict": Verdict.DENY, "rule": "forbidden", "required": None},
            id="forbidden-rule-on-permitted-action",
        ),
    ],
)
def test_incoherent_decision_is_rejected(overrides: dict[str, Any]) -> None:
    with pytest.raises((TypeError, ValueError)):
        Decision(**{**VALID_ALLOW, **overrides})


RO = AutonomyLevel.READ_ONLY


# Auditor vectors (1-5) and bypass vectors (6-10): full receipts that ``evaluate`` never emits.
@pytest.mark.parametrize(
    "kwargs",
    [
        pytest.param(
            {"action": Action.DEPLOY, "verdict": Verdict.ALLOW, "granted": RO, "required": RO},
            id="1-allow-with-forged-required",
        ),
        pytest.param(
            {
                "action": Action.EDIT_FILES,
                "verdict": Verdict.DENY,
                "granted": TOP,
                "required": RO,
                "rule": "ceiling",
            },
            id="2-ceiling-with-forged-required",
        ),
        pytest.param(
            {
                "action": Action.READ_REPOSITORY,
                "verdict": Verdict.REQUIRE_APPROVAL,
                "granted": RO,
                "required": RO,
                "rule": "approval",
                "human_approved": True,
            },
            id="3-approval-below-level-3",
        ),
        pytest.param(
            {
                "action": Action.PUSH_MAIN,
                "verdict": Verdict.DENY,
                "granted": RO,
                "required": TOP,
                "rule": "ceiling",
            },
            id="4-ceiling-on-forbidden-action",
        ),
        pytest.param(
            {
                "action": Action.READ_REPOSITORY,
                "verdict": Verdict.DENY,
                "granted": RO,
                "required": None,
                "rule": "invalid_input",
            },
            id="5-invalid-input-without-requirements",
        ),
        pytest.param(
            {
                "action": Action.DEPLOY,
                "verdict": Verdict.ALLOW,
                "granted": TOP,
                "required": TOP,
                "human_approved": False,
            },
            id="6-level-3-allowed-without-approval",
        ),
        pytest.param(
            {
                "action": Action.READ_REPOSITORY,
                "verdict": Verdict.DENY,
                "granted": RO,
                "required": None,
                "rule": "forbidden",
            },
            id="7-forbidden-on-permitted-action",
        ),
        pytest.param(
            {
                "action": Action.DEPLOY,
                "verdict": Verdict.REQUIRE_APPROVAL,
                "granted": RO,
                "required": TOP,
                "rule": "approval",
                "missing_requirements": (HUMAN_APPROVAL,),
            },
            id="8a-approval-above-ceiling",
        ),
        pytest.param(
            {
                "action": Action.DEPLOY,
                "verdict": Verdict.REQUIRE_APPROVAL,
                "granted": TOP,
                "required": TOP,
                "rule": "approval",
                "missing_requirements": (HUMAN_APPROVAL,),
                "human_approved": True,
            },
            id="8b-approval-already-approved",
        ),
        *[
            pytest.param(
                {
                    "action": None,
                    "verdict": Verdict.DENY,
                    "granted": None,
                    "required": None,
                    "rule": rule,
                    "missing_requirements": (blank,),
                },
                id=f"9-{rule}-blank-requirement-{len(blank)}",
            )
            for rule, blank in product(("invalid_input", "internal_error"), ("", "   "))
        ],
        pytest.param({**VALID_ALLOW, "human_approved": 1}, id="10a-int-human-approved"),
        pytest.param(
            {
                "action": Action.DEPLOY,
                "verdict": Verdict.DENY,
                "granted": RO,
                "required": TOP,
                "rule": "ceiling",
                "missing_requirements": ("fake_requirement",),
            },
            id="11-ceiling-with-fake-requirement",
        ),
        pytest.param(
            {
                "action": Action.DEPLOY,
                "verdict": Verdict.REQUIRE_APPROVAL,
                "granted": TOP,
                "required": TOP,
                "rule": "approval",
                "missing_requirements": (HUMAN_APPROVAL, "extra"),
            },
            id="12-approval-with-extra-requirement",
        ),
        pytest.param({**VALID_ALLOW, "reason": "   "}, id="10b-blank-reason"),
    ],
)
def test_forged_decision_is_rejected(kwargs: dict[str, Any]) -> None:
    with pytest.raises((TypeError, ValueError)):
        Decision(**{"reason": "r", "rule": "allow", **kwargs})


def test_requirement_names_are_stable() -> None:
    assert (HUMAN_APPROVAL, level_requirement(AutonomyLevel.EXTERNAL_SIDE_EFFECTS)) == (
        "human_approval",
        "autonomy_level:EXTERNAL_SIDE_EFFECTS",
    )


def _broken_policy_decision(monkeypatch: pytest.MonkeyPatch) -> Decision:
    def explode(level: AutonomyLevel) -> bool:
        raise RuntimeError(str(level))

    with monkeypatch.context() as patch:
        patch.setattr(harness.policy, "requires_human_approval", explode)
        return evaluate(Action.DEPLOY, TOP, human_approved=True)


RULE_CASES: dict[str, Callable[[pytest.MonkeyPatch], Decision]] = {
    "forbidden": lambda _: evaluate(Action.PUSH_MAIN, TOP, human_approved=True),
    "ceiling": lambda _: evaluate(Action.DEPLOY, AutonomyLevel.READ_ONLY),
    "approval": lambda _: evaluate(Action.DEPLOY, TOP),
    "allow": lambda _: evaluate(Action.DEPLOY, TOP, human_approved=True),
    "invalid_input": lambda _: _unchecked_evaluate(object(), 99, "yes"),
    "internal_error": _broken_policy_decision,
}


def test_rule_cases_cover_every_rule() -> None:
    assert set(RULE_CASES) == set(harness.policy._RULES)


# F9: every rule yields a receipt that serializes cleanly for tracing.
@pytest.mark.parametrize("rule", sorted(RULE_CASES))
def test_decision_serializes_to_json(rule: str, monkeypatch: pytest.MonkeyPatch) -> None:
    decision = RULE_CASES[rule](monkeypatch)
    assert decision.rule == rule
    assert (decision.policy_version, decision.schema_version) == (POLICY_VERSION, SCHEMA_VERSION)
    assert type(decision.human_approved) is bool
    json.dumps(dataclasses.asdict(decision))
    payload = decision.to_dict()
    assert json.loads(json.dumps(payload)) == payload
    assert set(payload) == {
        "action",
        "verdict",
        "granted",
        "granted_level",
        "required",
        "required_level",
        "human_approved",
        "rule",
        "reason",
        "missing_requirements",
        "approval_source",
        "lease_id",
        "policy_version",
        "schema_version",
    }


def test_to_dict_uses_names_and_levels() -> None:
    payload = evaluate(Action.DEPLOY, TOP, human_approved=True).to_dict()
    assert payload == {
        "action": "deploy",
        "verdict": "allow",
        "granted": "EXTERNAL_SIDE_EFFECTS",
        "granted_level": 3,
        "required": "EXTERNAL_SIDE_EFFECTS",
        "required_level": 3,
        "human_approved": True,
        "rule": "allow",
        "reason": "deploy is within granted level EXTERNAL_SIDE_EFFECTS with human approval",
        "missing_requirements": [],
        "approval_source": "human",
        "lease_id": None,
        "policy_version": POLICY_VERSION,
        "schema_version": SCHEMA_VERSION,
    }
