"""CLI argument allowlist and bypass-flag classifier (P3-05, ADR 0006).

``evaluate_argv(argv, granted, *, human_approved=False)`` is the only supported way to
decide whether an argv for ``claude``, ``codex``, ``gemini`` or ``git`` may run. It is
pure: it never executes, never reads files and never uses a shell. Execution, worktrees,
timeouts and budgets belong to the P3-05 runner, which must call it first and run only
``ArgvEvaluation.argv_for_execution()`` as an argument list.
"""

from harness.agents.audit_log import LOGGER_NAME, log_evaluation, render_evaluation
from harness.agents.catalog import CATALOG
from harness.agents.evaluate import MAX_ARGV_TOKENS, MAX_TOKEN_CHARS, evaluate_argv
from harness.agents.model import (
    CATALOG_VERSION,
    CATEGORY_ACTIONS,
    SCHEMA_VERSION,
    STRUCTURAL_CATEGORIES,
    ArgvEvaluation,
    ArgvRule,
    Arity,
    BypassSpec,
    CliBinary,
    CliSpec,
    Finding,
    FindingCategory,
    FlagSpec,
    OptionScope,
    ParsedCommand,
    ParsedToken,
    SubcommandSpec,
    TokenKind,
    ValuePolicy,
)
from harness.agents.parser import parse_argv

__all__ = [
    "CATALOG",
    "CATALOG_VERSION",
    "CATEGORY_ACTIONS",
    "LOGGER_NAME",
    "MAX_ARGV_TOKENS",
    "MAX_TOKEN_CHARS",
    "SCHEMA_VERSION",
    "STRUCTURAL_CATEGORIES",
    "ArgvEvaluation",
    "ArgvRule",
    "Arity",
    "BypassSpec",
    "CliBinary",
    "CliSpec",
    "Finding",
    "FindingCategory",
    "FlagSpec",
    "OptionScope",
    "ParsedCommand",
    "ParsedToken",
    "SubcommandSpec",
    "TokenKind",
    "ValuePolicy",
    "evaluate_argv",
    "log_evaluation",
    "parse_argv",
    "render_evaluation",
]
