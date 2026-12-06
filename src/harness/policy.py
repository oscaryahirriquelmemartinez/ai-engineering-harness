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
never raises. Rule 3 is the only rule an approval source may satisfy: explicit per-action
``human_approved=True``, or a bounded plan-level ``ApprovalLease`` (P3-05, ADR 0002 point 6,
ADR 0006 part 2) passed as a ``LeaseContext`` with an injected clock reading. Rules 0, 1 and
2 never consult either source, so a lease cannot unlock a forbidden action or raise the
granted level. Unmet lease conditions are reported in ``missing_requirements`` after
``HUMAN_APPROVAL``, and ``Decision.approval_source`` and ``Decision.lease_id`` record which
source satisfied rule 3.
"""

import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Final, Literal, get_args

from harness.actions import FORBIDDEN, REQUIRED_LEVEL, Action
from harness.autonomy import AutonomyLevel, requires_human_approval

__all__ = [
    "APPROVAL_SOURCES",
    "HUMAN_APPROVAL",
    "LEASE_ACTION_NOT_COVERED",
    "LEASE_EXPIRED",
    "LEASE_NOT_YET_VALID",
    "LEASE_REQUIREMENTS",
    "POLICY_EVALUATION_ERROR",
    "POLICY_VERSION",
    "SCHEMA_VERSION",
    "VALID_ACTION",
    "VALID_AUTONOMY_LEVEL",
    "VALID_HUMAN_APPROVED",
    "VALID_LEASE",
    "ApprovalLease",
    "ApprovalSource",
    "Decision",
    "LeaseContext",
    "PolicyRule",
    "Verdict",
    "evaluate",
    "level_requirement",
]

POLICY_VERSION: Final[str] = "1.1.0"
"""Version of the decision rules; bump it whenever a verdict for some input changes."""
SCHEMA_VERSION: Final[str] = "2"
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
VALID_LEASE: Final = "valid_lease"
"""Requirement reported when ``lease`` is neither ``None`` nor a ``LeaseContext``."""
LEASE_EXPIRED: Final = "lease:expired"
"""A lease was offered for rule 3 but its ``expires_at`` is not after ``now``."""
LEASE_NOT_YET_VALID: Final = "lease:not_yet_valid"
"""A lease was offered for rule 3 but ``now`` precedes its ``issued_at``."""
LEASE_ACTION_NOT_COVERED: Final = "lease:action_not_covered"
"""A lease was offered for rule 3 but does not list the action."""
LEASE_REQUIREMENTS: Final[tuple[str, ...]] = (
    LEASE_NOT_YET_VALID,
    LEASE_EXPIRED,
    LEASE_ACTION_NOT_COVERED,
)
"""Every unmet-lease requirement, in the order ``evaluate`` reports them."""

ApprovalSource = Literal["none", "human", "lease"]
"""What satisfied rule 3: nothing, per-action human approval, or a plan-level lease."""
APPROVAL_SOURCES: Final[tuple[str, ...]] = get_args(ApprovalSource)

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


_LEASE_ID: Final[re.Pattern[str]] = re.compile(r"[a-z0-9][a-z0-9._-]{2,63}")
MAX_LEASE_DURATION: Final[timedelta] = timedelta(days=7)
"""Longest validity window an ``ApprovalLease`` may declare."""


def _require_aware(owner: str, name: str, value: object) -> datetime:
    if type(value) is not datetime:
        raise TypeError(f"{owner}.{name} must be datetime, got {type(value).__name__}")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{owner}.{name} must be timezone-aware")
    return value


@dataclass(frozen=True, slots=True, kw_only=True)
class ApprovalLease:
    """A human approval scoped to one plan, a fixed set of Level 3 actions and a time window.

    A lease can only satisfy rule 3 of ``evaluate``. Construction rejects forbidden actions
    and actions below Level 3, so a lease can never name something rules 1 and 2 decide.
    Usage limits (invocations, tokens, wall time) are enforced by the P3-05 runner, which
    persists consumption; this receipt is the static scope.
    """

    lease_id: str
    plan_id: str
    plan_digest: str
    actions: frozenset[Action]
    issued_at: datetime
    expires_at: datetime

    def __post_init__(self) -> None:
        """Reject leases that are mistyped, unbounded or name a non-Level 3 action."""
        if type(self.lease_id) is not str or _LEASE_ID.fullmatch(self.lease_id) is None:
            raise ValueError("ApprovalLease.lease_id must match [a-z0-9][a-z0-9._-]{2,63}")
        for name in ("plan_id", "plan_digest"):
            value = getattr(self, name)
            if type(value) is not str or not value.strip() or not value.isprintable():
                raise ValueError(f"ApprovalLease.{name} must be non-empty printable text")
        if type(self.actions) is not frozenset or not self.actions:
            raise TypeError("ApprovalLease.actions must be a non-empty frozenset of Action")
        for action in self.actions:
            if type(action) is not Action:
                raise TypeError("ApprovalLease.actions must hold Action members")
            if action in _FORBIDDEN or not requires_human_approval(
                _REQUIRED_LEVEL.get(action, AutonomyLevel.READ_ONLY)
            ):
                raise ValueError(f"ApprovalLease cannot cover {action}: not a Level 3 action")
        issued = _require_aware("ApprovalLease", "issued_at", self.issued_at)
        expires = _require_aware("ApprovalLease", "expires_at", self.expires_at)
        if not issued < expires <= issued + MAX_LEASE_DURATION:
            raise ValueError("ApprovalLease window must be non-empty and at most 7 days")

    def unmet(self, action: Action, now: datetime) -> tuple[str, ...]:
        """Return the lease requirements ``action`` at ``now`` does not meet, in fixed order."""
        problems: list[str] = []
        if now < self.issued_at:
            problems.append(LEASE_NOT_YET_VALID)
        if now >= self.expires_at:
            problems.append(LEASE_EXPIRED)
        if action not in self.actions:
            problems.append(LEASE_ACTION_NOT_COVERED)
        return tuple(problems)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe view; a lease holds no secret."""
        return {
            "lease_id": self.lease_id,
            "plan_id": self.plan_id,
            "plan_digest": self.plan_digest,
            "actions": sorted(action.value for action in self.actions),
            "issued_at": self.issued_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
        }


@dataclass(frozen=True, slots=True, kw_only=True)
class LeaseContext:
    """A lease offered to ``evaluate`` together with the injected clock reading ``now``."""

    lease: ApprovalLease
    now: datetime

    def __post_init__(self) -> None:
        """Reject a mistyped lease or a naive clock reading."""
        if type(self.lease) is not ApprovalLease:
            raise TypeError("LeaseContext.lease must be an ApprovalLease")
        _require_aware("LeaseContext", "now", self.now)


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
    approval_source: ApprovalSource = "none"
    lease_id: str | None = None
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
        _require_type("lease_id", self.lease_id, str, optional=True)
        if self.rule not in _RULES:
            raise ValueError(f"Decision.rule must be one of {sorted(_RULES)}")
        if self.approval_source not in APPROVAL_SOURCES:
            raise ValueError(f"Decision.approval_source must be one of {list(APPROVAL_SOURCES)}")
        if self.lease_id is not None and _LEASE_ID.fullmatch(self.lease_id) is None:
            raise ValueError("Decision.lease_id must be a valid lease id")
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
        if self.rule != "allow" and self.approval_source != "none":
            raise ValueError("Decision.approval_source is only set on an allowed Level 3 action")
        if self.rule not in ("approval", "allow") and self.lease_id is not None:
            raise ValueError(f"Decision.rule {self.rule!r} cannot carry a lease_id")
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
            lease_problems = missing[1:]
            return (
                level_3
                and required <= granted
                and self.human_approved is False
                and missing[:1] == (HUMAN_APPROVAL,)
                and _canonical_lease_problems(lease_problems)
                and (self.lease_id is not None) == bool(lease_problems)
            )
        if self.rule == "allow":
            return required <= granted and missing == () and self._source_holds(level_3)
        raise ValueError(f"Decision.rule {self.rule!r} is unknown")

    def _source_holds(self, level_3: bool) -> bool:
        if not level_3:
            return self.approval_source == "none" and self.lease_id is None
        if self.human_approved:
            return self.approval_source == "human" and self.lease_id is None
        return self.approval_source == "lease" and self.lease_id is not None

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
            "approval_source": self.approval_source,
            "lease_id": self.lease_id,
            "policy_version": self.policy_version,
            "schema_version": self.schema_version,
        }


def level_requirement(level: AutonomyLevel) -> str:
    """Return the ``missing_requirements`` entry for a ceiling denial at ``level``."""
    return f"autonomy_level:{level.name}"


def _canonical_lease_problems(problems: tuple[str, ...]) -> bool:
    """Whether ``problems`` is an ordered, duplicate-free subsequence of LEASE_REQUIREMENTS."""
    positions = [LEASE_REQUIREMENTS.index(p) for p in problems if p in LEASE_REQUIREMENTS]
    return len(positions) == len(problems) and positions == sorted(set(positions))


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
    action: object, granted: object, human_approved: object, lease: object = None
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
    if lease is not None and type(lease) is not LeaseContext:
        problems.append(
            (VALID_LEASE, f"invalid lease: expected LeaseContext, got {type(lease).__name__}")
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


def _evaluate(
    action: Action, granted: AutonomyLevel, human_approved: bool, lease: LeaseContext | None
) -> Decision:
    problems = _input_problems(action, granted, human_approved, lease)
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
        return _rule_three(action, granted, required, lease)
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
        approval_source="human" if needs_approval else "none",
    )


def _rule_three(
    action: Action, granted: AutonomyLevel, required: AutonomyLevel, lease: LeaseContext | None
) -> Decision:
    """Rule 3 without per-action approval: a covering, unexpired lease may satisfy it."""
    if lease is not None:
        unmet = lease.lease.unmet(action, lease.now)
        lease_id = lease.lease.lease_id
        if not unmet:
            return Decision(
                action=action,
                verdict=Verdict.ALLOW,
                granted=granted,
                required=required,
                reason=f"{action} is within granted level {granted.name} under plan lease",
                rule="allow",
                approval_source="lease",
                lease_id=lease_id,
            )
        return Decision(
            action=action,
            verdict=Verdict.REQUIRE_APPROVAL,
            granted=granted,
            required=required,
            reason=f"{action} is a Level 3 action and the offered lease does not cover it",
            missing_requirements=(HUMAN_APPROVAL, *unmet),
            rule="approval",
            lease_id=lease_id,
        )
    return Decision(
        action=action,
        verdict=Verdict.REQUIRE_APPROVAL,
        granted=granted,
        required=required,
        reason=f"{action} is a Level 3 action and needs explicit human approval",
        missing_requirements=(HUMAN_APPROVAL,),
        rule="approval",
    )


def evaluate(
    action: Action,
    granted: AutonomyLevel,
    *,
    human_approved: bool = False,
    lease: LeaseContext | None = None,
) -> Decision:
    """Decide whether ``action`` may run at ``granted`` autonomy, failing closed.

    ``lease`` may only satisfy rule 3 (Level 3 within the ceiling, without per-action
    approval); it is never consulted by rules 0 to 2. Never raises: inputs of the wrong
    runtime type yield ``rule="invalid_input"`` and any internal failure yields
    ``rule="internal_error"``, both with ``Verdict.DENY``.
    """
    try:
        return _evaluate(action, granted, human_approved, lease)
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
