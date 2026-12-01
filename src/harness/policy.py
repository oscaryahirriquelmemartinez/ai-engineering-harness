"""Pure, deterministic, fail-closed evaluation of autonomy policy (ADR 0002).

``evaluate`` first validates its inputs at runtime, then applies four rules in a fixed order
and stops at the first match:

0. An input of the wrong runtime type, or an unclassified action, is denied
   (``rule="invalid_input"``).
1. A ``FORBIDDEN`` action is denied; human approval is ignored.
2. An action whose required level exceeds ``granted`` is denied; approval never raises the
   granted level (Decision 2).
3. A Level 3 action without human approval is held for approval.
4. Anything else is allowed.

Any unexpected exception is denied as well (``rule="internal_error"``), so ``evaluate``
never raises. Rule 3 is the only rule a future approval source, such as a bounded plan-level
lease from P3-05, may satisfy. Rules 0, 1 and 2 must stay independent of every approval
source.
"""

from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Final, Literal, get_args

from harness.actions import FORBIDDEN, REQUIRED_LEVEL, Action
from harness.autonomy import AutonomyLevel, requires_human_approval

__all__ = [
    "HUMAN_APPROVAL",
    "POLICY_EVALUATION_ERROR",
    "POLICY_VERSION",
    "SCHEMA_VERSION",
    "VALID_ACTION",
    "VALID_AUTONOMY_LEVEL",
    "VALID_HUMAN_APPROVED",
    "Decision",
    "PolicyRule",
    "Verdict",
    "evaluate",
    "level_requirement",
]

POLICY_VERSION: Final[str] = "1.0.0"
"""Version of the decision rules; bump it whenever a verdict for some input changes."""
SCHEMA_VERSION: Final[str] = "1"
"""Version of the ``Decision`` / ``Decision.to_dict()`` shape consumed by tracing."""

HUMAN_APPROVAL: Final = "human_approval"
"""Requirement reported when a Level 3 action inside the ceiling lacks human approval."""
VALID_ACTION: Final = "valid_action"
"""Requirement reported when ``action`` is not a classified ``Action``."""
VALID_AUTONOMY_LEVEL: Final = "valid_autonomy_level"
"""Requirement reported when ``granted`` is not an ``AutonomyLevel``."""
VALID_HUMAN_APPROVED: Final = "valid_human_approved"
"""Requirement reported when ``human_approved`` is not exactly a ``bool``."""
POLICY_EVALUATION_ERROR: Final = "policy_evaluation_error"
"""Requirement reported when evaluation failed internally."""

PolicyRule = Literal["forbidden", "ceiling", "approval", "allow", "invalid_input", "internal_error"]
"""Which rule produced a ``Decision``."""

_RULES: Final[frozenset[str]] = frozenset(get_args(PolicyRule))
_FAILURE_RULES: Final[frozenset[str]] = frozenset({"invalid_input", "internal_error"})

# Private snapshots taken at import: rebinding ``harness.actions.FORBIDDEN`` or
# ``harness.actions.REQUIRED_LEVEL`` later cannot change what ``evaluate`` decides (ADR 0002).
_FORBIDDEN: Final[frozenset[Action]] = frozenset(FORBIDDEN)
_REQUIRED_LEVEL: Final[MappingProxyType[Action, AutonomyLevel]] = MappingProxyType(
    dict(REQUIRED_LEVEL)
)


class Verdict(StrEnum):
    """Outcome of a policy evaluation."""

    ALLOW = "allow"
    """The action may run now."""
    REQUIRE_APPROVAL = "require_approval"
    """The action may run only after explicit human approval."""
    DENY = "deny"
    """The action may not run; approval cannot change this."""


_RULE_VERDICT: Final[MappingProxyType[str, Verdict]] = MappingProxyType(
    {
        "forbidden": Verdict.DENY,
        "ceiling": Verdict.DENY,
        "approval": Verdict.REQUIRE_APPROVAL,
        "allow": Verdict.ALLOW,
        "invalid_input": Verdict.DENY,
        "internal_error": Verdict.DENY,
    }
)


def _require_type(field: str, value: object, expected: type[object], *, optional: bool) -> None:
    """Raise ``TypeError`` unless ``value`` is exactly of type ``expected`` (or allowed None)."""
    if value is None and optional:
        return
    if type(value) is not expected:
        raise TypeError(
            f"Decision.{field} must be {expected.__name__}"
            f"{' or None' if optional else ''}, got {type(value).__name__}"
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class Decision:
    """Deterministic receipt explaining why ``action`` was allowed, held or denied.

    ``missing_requirements`` lists exactly what is absent: ``HUMAN_APPROVAL`` for
    ``REQUIRE_APPROVAL``, the required level for a ceiling ``DENY``, the invalid inputs for
    ``invalid_input``, and nothing for ``ALLOW`` or a ``FORBIDDEN`` denial, which no
    requirement can satisfy. ``__post_init__`` rejects receipts that are mistyped or
    internally inconsistent, so a ``Decision`` cannot claim an outcome the rules forbid.
    """

    action: Action | None
    verdict: Verdict
    granted: AutonomyLevel | None
    required: AutonomyLevel | None
    reason: str
    missing_requirements: tuple[str, ...] = ()
    human_approved: bool = False
    rule: PolicyRule = "invalid_input"
    policy_version: str = POLICY_VERSION
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        """Reject receipts that are mistyped, unexplained or contradict the rules."""
        self._check_types()
        self._check_invariants()

    def _check_types(self) -> None:
        _require_type("action", self.action, Action, optional=True)
        _require_type("verdict", self.verdict, Verdict, optional=False)
        _require_type("granted", self.granted, AutonomyLevel, optional=True)
        _require_type("required", self.required, AutonomyLevel, optional=True)
        _require_type("reason", self.reason, str, optional=False)
        _require_type("missing_requirements", self.missing_requirements, tuple, optional=False)
        _require_type("human_approved", self.human_approved, bool, optional=False)
        _require_type("policy_version", self.policy_version, str, optional=False)
        _require_type("schema_version", self.schema_version, str, optional=False)
        if self.rule not in _RULES:
            raise ValueError(f"Decision.rule must be one of {sorted(_RULES)}")
        items: tuple[object, ...] = self.missing_requirements
        for item in items:
            if type(item) is not str or not item.strip():
                raise TypeError("Decision.missing_requirements must hold non-empty str values")

    def _check_invariants(self) -> None:
        if not self.reason.strip():
            raise ValueError("Decision.reason must not be empty")
        if not self.policy_version.strip() or not self.schema_version.strip():
            raise ValueError("Decision.policy_version and schema_version must not be empty")
        if self.verdict is not _RULE_VERDICT[self.rule]:
            raise ValueError(f"Decision.rule {self.rule!r} cannot yield verdict {self.verdict}")
        if self.rule in _FAILURE_RULES:
            self._check_failure()
        else:
            self._check_evaluated()

    def _check_failure(self) -> None:
        if self.rule == "invalid_input" and self.required is not None:
            raise ValueError("Decision.rule 'invalid_input' must not carry a required level")
        if not self.missing_requirements:
            raise ValueError(f"Decision.rule {self.rule!r} must list missing_requirements")

    def _check_evaluated(self) -> None:
        action, granted = self.action, self.granted
        if action is None or granted is None:
            raise ValueError("Decision without action or granted must be invalid_input/error")
        if self.rule == "forbidden":
            if action not in _FORBIDDEN or self.required is not None:
                raise ValueError("Decision.rule 'forbidden' needs a forbidden action, no required")
            if self.missing_requirements:
                raise ValueError("Decision.rule 'forbidden' must not list missing_requirements")
            return
        if action in _FORBIDDEN:
            raise ValueError(f"Decision for forbidden {action} must use rule 'forbidden'")
        required = _REQUIRED_LEVEL.get(action)
        if required is None or self.required is not required:
            raise ValueError(f"Decision.required must be the canonical level of {action}")
        if not self._rule_holds(required, granted):
            raise ValueError(f"Decision.rule {self.rule!r} contradicts its levels or approval")

    def _rule_holds(self, required: AutonomyLevel, granted: AutonomyLevel) -> bool:
        missing = self.missing_requirements
        level_3 = required is AutonomyLevel.EXTERNAL_SIDE_EFFECTS
        if self.rule == "ceiling":
            return required > granted and missing == _CEILING_REQUIREMENTS[required]
        if self.rule == "approval":
            return (
                level_3
                and required <= granted
                and self.human_approved is False
                and missing == (HUMAN_APPROVAL,)
            )
        if self.rule == "allow":
            return (
                required <= granted
                and missing == ()
                and (not level_3 or self.human_approved is True)
            )
        raise ValueError(f"Decision.rule {self.rule!r} is unknown")

    def to_dict(self) -> dict[str, Any]:
        """Return a homogeneous, JSON-safe view for structured logs and traces."""
        return {
            "action": self.action.value if self.action is not None else None,
            "verdict": self.verdict.value,
            "granted": self.granted.name if self.granted is not None else None,
            "granted_level": int(self.granted) if self.granted is not None else None,
            "required": self.required.name if self.required is not None else None,
            "required_level": int(self.required) if self.required is not None else None,
            "human_approved": self.human_approved,
            "rule": self.rule,
            "reason": self.reason,
            "missing_requirements": list(self.missing_requirements),
            "policy_version": self.policy_version,
            "schema_version": self.schema_version,
        }


def level_requirement(level: AutonomyLevel) -> str:
    """Return the ``missing_requirements`` entry for a ceiling denial at ``level``."""
    return f"autonomy_level:{level.name}"


# Canonical ceiling requirements, precomputed so ``Decision`` never calls a rebindable helper.
_CEILING_REQUIREMENTS: Final[MappingProxyType[AutonomyLevel, tuple[str, ...]]] = MappingProxyType(
    {level: (level_requirement(level),) for level in AutonomyLevel}
)


def _safe_action(action: object) -> Action | None:
    return action if type(action) is Action else None


def _safe_granted(granted: object) -> AutonomyLevel | None:
    return granted if type(granted) is AutonomyLevel else None


def _safe_approved(human_approved: object) -> bool:
    return human_approved if type(human_approved) is bool else False


def _input_problems(
    action: object, granted: object, human_approved: object
) -> tuple[tuple[str, str], ...]:
    """Return ``(requirement, reason)`` for every input of the wrong runtime type."""
    problems: list[tuple[str, str]] = []
    if type(action) is not Action:
        problems.append(
            (VALID_ACTION, f"invalid action: expected Action, got {type(action).__name__}")
        )
    if type(granted) is not AutonomyLevel:
        problems.append(
            (
                VALID_AUTONOMY_LEVEL,
                f"invalid granted level: expected AutonomyLevel, got {type(granted).__name__}",
            )
        )
    if type(human_approved) is not bool:
        problems.append(
            (
                VALID_HUMAN_APPROVED,
                f"invalid human_approved: expected bool, got {type(human_approved).__name__}",
            )
        )
    return tuple(problems)


def _invalid_input(
    action: object,
    granted: object,
    human_approved: object,
    problems: tuple[tuple[str, str], ...],
) -> Decision:
    return Decision(
        action=_safe_action(action),
        verdict=Verdict.DENY,
        granted=_safe_granted(granted),
        required=None,
        reason="; ".join(reason for _, reason in problems),
        missing_requirements=tuple(requirement for requirement, _ in problems),
        human_approved=_safe_approved(human_approved),
        rule="invalid_input",
    )


def _evaluate(action: Action, granted: AutonomyLevel, human_approved: bool) -> Decision:
    problems = _input_problems(action, granted, human_approved)
    if not problems and action not in _FORBIDDEN and action not in _REQUIRED_LEVEL:
        problems = ((VALID_ACTION, f"invalid action: {action.value} is not classified"),)
    if problems:
        return _invalid_input(action, granted, human_approved, problems)
    if action in _FORBIDDEN:
        return Decision(
            action=action,
            verdict=Verdict.DENY,
            granted=granted,
            required=None,
            reason=f"{action} is forbidden at every autonomy level; approval cannot unlock it",
            human_approved=human_approved,
            rule="forbidden",
        )
    required = _REQUIRED_LEVEL[action]
    if required > granted:
        return Decision(
            action=action,
            verdict=Verdict.DENY,
            granted=granted,
            required=required,
            reason=(
                f"{action} requires {required.name} but granted is {granted.name}; "
                "approval never raises the granted level"
            ),
            missing_requirements=(level_requirement(required),),
            human_approved=human_approved,
            rule="ceiling",
        )
    needs_approval = requires_human_approval(required)
    if needs_approval and human_approved is not True:
        return Decision(
            action=action,
            verdict=Verdict.REQUIRE_APPROVAL,
            granted=granted,
            required=required,
            reason=f"{action} is a Level 3 action and needs explicit human approval",
            missing_requirements=(HUMAN_APPROVAL,),
            human_approved=human_approved,
            rule="approval",
        )
    return Decision(
        action=action,
        verdict=Verdict.ALLOW,
        granted=granted,
        required=required,
        reason=(
            f"{action} is within granted level {granted.name}"
            + (" with human approval" if needs_approval else "")
        ),
        human_approved=human_approved,
        rule="allow",
    )


def evaluate(action: Action, granted: AutonomyLevel, *, human_approved: bool = False) -> Decision:
    """Decide whether ``action`` may run at ``granted`` autonomy, failing closed.

    Never raises: inputs of the wrong runtime type yield ``rule="invalid_input"`` and any
    internal failure yields ``rule="internal_error"``, both with ``Verdict.DENY``.
    """
    try:
        return _evaluate(action, granted, human_approved)
    except Exception as exc:
        return Decision(
            action=_safe_action(action),
            verdict=Verdict.DENY,
            granted=_safe_granted(granted),
            required=None,
            reason=f"internal policy error: {type(exc).__name__}",
            missing_requirements=(POLICY_EVALUATION_ERROR,),
            human_approved=_safe_approved(human_approved),
            rule="internal_error",
        )
