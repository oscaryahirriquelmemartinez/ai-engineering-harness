"""Fail-closed evaluation of a CLI argv against the allowlist and policy (P3-05, ADR 0006).

``evaluate_argv`` validates the argv, parses it against the catalog, derives every
``Action`` the command and its findings imply, and asks ``harness.policy.evaluate`` about
each one. A structural finding denies with ``rule="allowlist"``; otherwise the verdict is
the most restrictive policy decision. It never raises, never executes anything and never
turns a string into tokens: an argv must already be a list or tuple of strings.
"""

from collections.abc import Sequence
from typing import Final

from harness.actions import Action
from harness.agents.model import ArgvEvaluation, ArgvRule, action_order, most_restrictive
from harness.agents.parser import parse_argv
from harness.autonomy import AutonomyLevel
from harness.policy import LeaseContext, Verdict, evaluate

__all__ = ["MAX_ARGV_TOKENS", "MAX_TOKEN_CHARS", "evaluate_argv"]

MAX_ARGV_TOKENS: Final[int] = 256
"""Most tokens one argv may hold."""
MAX_TOKEN_CHARS: Final[int] = 65_536
"""Longest token, in characters, the classifier accepts."""

_POLICY_REASONS: Final[dict[Verdict, str]] = {
    Verdict.ALLOW: "every derived action is allowed by policy",
    Verdict.REQUIRE_APPROVAL: "a derived action needs explicit human approval",
    Verdict.DENY: "policy denies a derived action",
}


def _argv_problems(argv: object) -> tuple[str, ...]:
    """Return fixed descriptions of why ``argv`` is not a usable token list."""
    if type(argv) not in (list, tuple) or not isinstance(argv, list | tuple):
        return (f"argv must be a list or tuple of str, got {type(argv).__name__}",)
    tokens: Sequence[object] = argv
    if not tokens:
        return ("argv must not be empty",)
    if len(tokens) > MAX_ARGV_TOKENS:
        return (f"argv must hold at most {MAX_ARGV_TOKENS} tokens",)
    problems: list[str] = []
    for token in tokens:
        if type(token) is not str:
            problems.append(f"argv tokens must be str, got {type(token).__name__}")
        elif len(token) > MAX_TOKEN_CHARS:
            problems.append(f"argv tokens must hold at most {MAX_TOKEN_CHARS} characters")
        elif "\x00" in token:
            problems.append("argv tokens must not contain NUL")
        elif not token.isascii() and not _encodes(token):
            problems.append("argv tokens must be valid Unicode text")
    return tuple(dict.fromkeys(problems))


def _encodes(token: str) -> bool:
    try:
        token.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _input_problems(
    argv: object, granted: object, human_approved: object, lease: object
) -> tuple[str, ...]:
    problems = list(_argv_problems(argv))
    if type(granted) is not AutonomyLevel:
        problems.append(f"granted must be AutonomyLevel, got {type(granted).__name__}")
    if type(human_approved) is not bool:
        problems.append(f"human_approved must be bool, got {type(human_approved).__name__}")
    if lease is not None and type(lease) is not LeaseContext:
        problems.append(f"lease must be LeaseContext or None, got {type(lease).__name__}")
    return tuple(problems)


def _denied(
    rule: ArgvRule, reason: str, argv: object, granted: object, human_approved: object
) -> ArgvEvaluation:
    return ArgvEvaluation(
        binary=None,
        subcommand=None,
        verdict=Verdict.DENY,
        rule=rule,
        reason=reason,
        granted=granted if type(granted) is AutonomyLevel else None,
        human_approved=human_approved if type(human_approved) is bool else False,
        argv_length=len(argv) if isinstance(argv, list | tuple) else 0,
    )


def _evaluate(
    argv: tuple[str, ...],
    granted: AutonomyLevel,
    human_approved: bool,
    lease: LeaseContext | None,
) -> ArgvEvaluation:
    parsed = parse_argv(argv)
    derived = {*parsed.actions, *(f.action for f in parsed.findings if f.action is not None)}
    actions: tuple[Action, ...] = tuple(sorted(derived, key=action_order))
    decisions = tuple(
        evaluate(a, granted, human_approved=human_approved, lease=lease) for a in actions
    )
    categories = sorted({f.category.value for f in parsed.findings if f.structural})
    rule: ArgvRule
    if parsed.binary is None:
        rule = "unknown_binary"
        verdict, reason = Verdict.DENY, "binary is not on the allowlist"
    elif categories:
        rule = "allowlist"
        verdict, reason = Verdict.DENY, "argv is outside the allowlist: " + ", ".join(categories)
    else:
        rule = "policy"
        verdict = most_restrictive(tuple(decision.verdict for decision in decisions))
        reason = _POLICY_REASONS[verdict]
    return ArgvEvaluation(
        binary=parsed.binary,
        subcommand=parsed.subcommand,
        verdict=verdict,
        rule=rule,
        reason=reason,
        granted=granted,
        human_approved=human_approved,
        actions=actions,
        decisions=decisions,
        findings=parsed.findings,
        tokens=parsed.tokens,
        argv_length=len(argv),
        argv=argv,
    )


def evaluate_argv(
    argv: Sequence[str],
    granted: AutonomyLevel,
    *,
    human_approved: bool = False,
    lease: LeaseContext | None = None,
) -> ArgvEvaluation:
    """Classify ``argv`` and decide whether it may run at ``granted``, failing closed.

    ``argv`` must be a ``list`` or ``tuple`` of ``str``; a plain string is denied, never
    split. Human approval, or a covering plan-level ``lease``, can only satisfy a Level 3
    ``REQUIRE_APPROVAL``; neither ever unlocks a finding. Never raises: bad input yields
    ``rule="invalid_input"`` and any internal failure ``rule="internal_error"``, both
    ``Verdict.DENY``.
    """
    try:
        problems = _input_problems(argv, granted, human_approved, lease)
        if problems:
            return _denied("invalid_input", "; ".join(problems), argv, granted, human_approved)
        return _evaluate(tuple(argv), granted, human_approved, lease)
    except Exception as exc:
        reason = f"internal classifier error: {type(exc).__name__}"
        return _denied("internal_error", reason, argv, granted, human_approved)
