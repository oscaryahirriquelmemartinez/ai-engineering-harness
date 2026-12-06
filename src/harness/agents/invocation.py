"""Typed capability to run one allowed argv (P3-05 part 2, ADR 0006).

An ``AgentInvocation`` is the only input the P3-05 runner accepts. It can be issued only by
``AgentInvocation.issue``, which calls ``evaluate_argv`` and refuses anything but
``Verdict.ALLOW``; direct construction is rejected because the issuing seal is private to
this module. The runner never trusts the stored verdict either: ``revalidate`` evaluates the
same argv again (with a fresh lease clock reading) and requires an identical receipt, so a
receipt altered after issue, or a lease that expired since, fails closed.

This module is pure like the rest of ``harness.agents``: it never executes anything.
"""

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Final

from harness.actions import Action
from harness.agents.evaluate import evaluate_argv
from harness.agents.model import ArgvEvaluation, CliBinary
from harness.autonomy import AutonomyLevel
from harness.policy import ApprovalLease, LeaseContext, Verdict

__all__ = ["AgentInvocation", "InvocationDeniedError"]

_SEAL: Final[object] = object()


class InvocationDeniedError(PermissionError):
    """An argv was not allowed, or no longer is; ``evaluation`` explains why without values."""

    def __init__(self, evaluation: ArgvEvaluation) -> None:
        super().__init__(
            f"argv is not executable: verdict {evaluation.verdict.value}, rule {evaluation.rule}"
        )
        self.evaluation = evaluation


@dataclass(frozen=True, slots=True, kw_only=True)
class AgentInvocation:
    """An argv that ``evaluate_argv`` allowed, with the inputs needed to re-check it."""

    evaluation: ArgvEvaluation
    lease: ApprovalLease | None = None
    seal: object = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Reject anything not issued by ``AgentInvocation.issue`` with an ALLOW verdict."""
        if self.seal is not _SEAL:
            raise TypeError("AgentInvocation can only be issued by AgentInvocation.issue()")
        if type(self.evaluation) is not ArgvEvaluation:
            raise TypeError("AgentInvocation.evaluation must be an ArgvEvaluation")
        if self.lease is not None and type(self.lease) is not ApprovalLease:
            raise TypeError("AgentInvocation.lease must be an ApprovalLease or None")
        evaluation = self.evaluation
        if (
            evaluation.verdict is not Verdict.ALLOW
            or evaluation.binary is None
            or evaluation.granted is None
            or not evaluation.argv
        ):
            raise InvocationDeniedError(evaluation)

    @classmethod
    def issue(
        cls,
        argv: Sequence[str],
        granted: AutonomyLevel,
        *,
        human_approved: bool = False,
        lease: LeaseContext | None = None,
    ) -> "AgentInvocation":
        """Evaluate ``argv`` and return a sealed invocation, or raise ``InvocationDeniedError``."""
        evaluation = evaluate_argv(argv, granted, human_approved=human_approved, lease=lease)
        if evaluation.verdict is not Verdict.ALLOW:
            raise InvocationDeniedError(evaluation)
        return cls(
            evaluation=evaluation,
            lease=lease.lease if lease is not None else None,
            seal=_SEAL,
        )

    @property
    def binary(self) -> CliBinary:
        """The allowlisted binary ``argv[0]`` names."""
        binary = self.evaluation.binary
        if binary is None:
            raise InvocationDeniedError(self.evaluation)
        return binary

    @property
    def granted(self) -> AutonomyLevel:
        """The autonomy level the invocation was evaluated at."""
        granted = self.evaluation.granted
        if granted is None:
            raise InvocationDeniedError(self.evaluation)
        return granted

    @property
    def actions(self) -> tuple[Action, ...]:
        """Every action the argv derives, in catalog order."""
        return self.evaluation.actions

    def revalidate(self, lease: LeaseContext | None = None) -> ArgvEvaluation:
        """Evaluate the argv again and return the receipt, unless anything changed.

        ``lease`` must wrap exactly the lease the invocation was issued with (with a fresh
        clock reading), or be ``None`` when it was issued without one.
        """
        if (lease is None) != (self.lease is None) or (
            lease is not None and lease.lease != self.lease
        ):
            raise PermissionError("revalidate needs the exact lease the invocation was issued with")
        fresh = evaluate_argv(
            self.evaluation.argv,
            self.granted,
            human_approved=self.evaluation.human_approved,
            lease=lease,
        )
        if fresh.verdict is not Verdict.ALLOW or fresh.to_dict() != self.evaluation.to_dict():
            raise InvocationDeniedError(fresh)
        return fresh
