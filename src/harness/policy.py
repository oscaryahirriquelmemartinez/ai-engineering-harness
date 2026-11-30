"""Pure, deterministic, fail-closed evaluation of autonomy policy (ADR 0002).

``evaluate`` applies four rules in a fixed order and stops at the first match:

1. A ``FORBIDDEN`` action is denied; human approval is ignored.
2. An action whose required level exceeds ``granted`` is denied; approval never raises the
   granted level (Decision 2).
3. A Level 3 action without human approval is held for approval.
4. Anything else is allowed.

Rule 3 is the only rule a future approval source, such as a bounded plan-level lease from
P3-05, may satisfy. Rules 1 and 2 must stay independent of every approval source.
"""

from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from harness.actions import Action, required_level
from harness.autonomy import AutonomyLevel, requires_human_approval

__all__ = ["HUMAN_APPROVAL", "Decision", "Verdict", "evaluate", "level_requirement"]

HUMAN_APPROVAL: Final = "human_approval"
"""Requirement reported when a Level 3 action inside the ceiling lacks human approval."""


class Verdict(StrEnum):
    """Outcome of a policy evaluation."""

    ALLOW = "allow"
    """The action may run now."""
    REQUIRE_APPROVAL = "require_approval"
    """The action may run only after explicit human approval."""
    DENY = "deny"
    """The action may not run; approval cannot change this."""


@dataclass(frozen=True, slots=True)
class Decision:
    """Deterministic receipt explaining why ``action`` was allowed, held or denied.

    ``missing_requirements`` lists exactly what is absent: ``HUMAN_APPROVAL`` for
    ``REQUIRE_APPROVAL``, the required level for a ceiling ``DENY``, and nothing for
    ``ALLOW`` or a ``FORBIDDEN`` denial, which no requirement can satisfy.
    """

    action: Action
    granted: AutonomyLevel
    required: AutonomyLevel | None
    verdict: Verdict
    reason: str
    missing_requirements: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """Reject receipts that do not explain themselves."""
        if not self.reason.strip():
            raise ValueError("Decision.reason must not be empty")


def level_requirement(level: AutonomyLevel) -> str:
    """Return the ``missing_requirements`` entry for a ceiling denial at ``level``."""
    return f"autonomy_level:{level.name}"


def evaluate(action: Action, granted: AutonomyLevel, *, human_approved: bool = False) -> Decision:
    """Decide whether ``action`` may run at ``granted`` autonomy, failing closed."""
    required = required_level(action)
    if required is None:
        return Decision(
            action=action,
            granted=granted,
            required=None,
            verdict=Verdict.DENY,
            reason=f"{action} is forbidden at every autonomy level; approval cannot unlock it",
        )
    if required > granted:
        return Decision(
            action=action,
            granted=granted,
            required=required,
            verdict=Verdict.DENY,
            reason=(
                f"{action} requires {required.name} but granted is {granted.name}; "
                "approval never raises the granted level"
            ),
            missing_requirements=(level_requirement(required),),
        )
    needs_approval = requires_human_approval(required)
    if needs_approval and not human_approved:
        return Decision(
            action=action,
            granted=granted,
            required=required,
            verdict=Verdict.REQUIRE_APPROVAL,
            reason=f"{action} is a Level 3 action and needs explicit human approval",
            missing_requirements=(HUMAN_APPROVAL,),
        )
    return Decision(
        action=action,
        granted=granted,
        required=required,
        verdict=Verdict.ALLOW,
        reason=(
            f"{action} is within granted level {granted.name}"
            + (" with human approval" if needs_approval else "")
        ),
    )
