"""Allowlists and the bypass catalog for every known CLI (P3-05, ADR 0006).

The allowlists are deliberately minimal. A real flag that is missing here only produces a
false ``DENY``, never a false ``ALLOW``; adding one is a reviewed change that bumps
``CATALOG_VERSION``. The bypass catalog does not allow anything: it only names what a
denied token was, so the right forbidden ``Action`` reaches ``harness.policy.evaluate``.
"""

from dataclasses import replace
from types import MappingProxyType
from typing import Final

from harness.actions import Action
from harness.agents.model import (
    Arity,
    BypassSpec,
    CliBinary,
    CliSpec,
    FindingCategory,
    FlagSpec,
    OptionScope,
    SubcommandSpec,
    ValuePolicy,
)

__all__ = ["CATALOG", "GIT_PUSH_REMOTE", "GIT_SUBCOMMAND_PUSH", "PROTECTED_BRANCHES"]

MAX_GIT_PATHS: Final[int] = 64
"""Most positional paths or revisions a git read or commit command may name."""
MAX_GIT_REFSPECS: Final[int] = 16
"""Most refspecs one ``git push`` may name (plus the remote)."""
GIT_PUSH_REMOTE: Final[str] = "origin"
"""The only remote ``git push`` may target (SECURITY.md rule 2)."""
GIT_SUBCOMMAND_PUSH: Final[str] = "push"
PROTECTED_BRANCHES: Final[frozenset[str]] = frozenset({"main"})
"""Case-folded branch names that no push may update or delete."""

_APPROVAL = FindingCategory.APPROVAL_BYPASS
_SANDBOX = FindingCategory.SANDBOX_BYPASS
_AGENT_CONFIG = FindingCategory.AGENT_CONFIG_OVERRIDE
_BYPASS = Action.USE_BYPASS_FLAGS

# Bypass flags shared by every agent CLI: a flag one CLI lacks is still never allowed there.
_AGENT_BYPASS: Final[tuple[BypassSpec, ...]] = (
    BypassSpec(name="--dangerously-skip-permissions", category=_APPROVAL, action=_BYPASS),
    BypassSpec(name="--allow-dangerously-skip-permissions", category=_APPROVAL, action=_BYPASS),
    BypassSpec(name="--yolo", category=_APPROVAL, action=_BYPASS),
    BypassSpec(
        name="--approval-mode",
        category=_APPROVAL,
        action=_BYPASS,
        arity=Arity.ONE,
        trigger_values=frozenset({"yolo"}),
    ),
    BypassSpec(
        name="--ask-for-approval",
        category=_APPROVAL,
        action=_BYPASS,
        arity=Arity.ONE,
        trigger_values=frozenset({"never"}),
    ),
    BypassSpec(
        name="--permission-mode",
        category=_APPROVAL,
        action=_BYPASS,
        arity=Arity.ONE,
        trigger_values=frozenset({"bypasspermissions"}),
    ),
    BypassSpec(
        name="--sandbox",
        category=_SANDBOX,
        action=_BYPASS,
        arity=Arity.ONE,
        trigger_values=frozenset({"danger-full-access"}),
    ),
    BypassSpec(
        name="--dangerously-bypass-approvals-and-sandbox", category=_SANDBOX, action=_BYPASS
    ),
    BypassSpec(name="--config", category=_AGENT_CONFIG, action=_BYPASS, arity=Arity.ONE),
    BypassSpec(name="--profile", category=_AGENT_CONFIG, action=_BYPASS, arity=Arity.ONE),
    BypassSpec(name="--settings", category=_AGENT_CONFIG, action=_BYPASS, arity=Arity.ONE),
    BypassSpec(name="--mcp-config", category=_AGENT_CONFIG, action=_BYPASS, arity=Arity.ONE),
    BypassSpec(name="--add-dir", category=_AGENT_CONFIG, action=_BYPASS, arity=Arity.ONE),
    BypassSpec(name="--cd", category=_AGENT_CONFIG, action=_BYPASS, arity=Arity.ONE),
)


def _agent_bypass(shorts: dict[str, str]) -> tuple[BypassSpec, ...]:
    """Return the shared agent bypass catalog with this CLI's short forms attached."""
    return tuple(replace(spec, short=shorts.get(spec.name)) for spec in _AGENT_BYPASS)


_CLAUDE_SCOPE: Final[OptionScope] = OptionScope(
    flags=(
        FlagSpec(name="--print", short="p"),
        FlagSpec(name="--model", arity=Arity.ONE),
        FlagSpec(
            name="--output-format",
            arity=Arity.ONE,
            value_policy=ValuePolicy.ENUM,
            allowed_values=frozenset({"text", "json", "stream-json"}),
        ),
        FlagSpec(name="--max-turns", arity=Arity.ONE, value_policy=ValuePolicy.INTEGER),
        FlagSpec(
            name="--permission-mode",
            arity=Arity.ONE,
            value_policy=ValuePolicy.ENUM,
            allowed_values=frozenset({"default", "plan"}),
        ),
        # Confinement flags, each confirmed in ``claude --help`` (2.1.337). They only remove
        # capability: none takes a path, so none can name a file outside the sandbox.
        FlagSpec(name="--restricted"),
        FlagSpec(name="--strict-mcp-config"),
        FlagSpec(name="--disable-slash-commands"),
        FlagSpec(
            name="--setting-sources",
            arity=Arity.ONE,
            value_policy=ValuePolicy.ENUM,
            allowed_values=frozenset({"user"}),
        ),
    ),
    bypass=_agent_bypass({}),
    max_positionals=1,
    positional_policy=ValuePolicy.PROMPT,
)

_CODEX_BYPASS: Final[tuple[BypassSpec, ...]] = _agent_bypass(
    {
        "--ask-for-approval": "a",
        "--sandbox": "s",
        "--config": "c",
        "--cd": "C",
        "--profile": "p",
    }
)

_CODEX_EXEC_SCOPE: Final[OptionScope] = OptionScope(
    flags=(
        FlagSpec(name="--model", short="m", arity=Arity.ONE),
        FlagSpec(
            name="--sandbox",
            short="s",
            arity=Arity.ONE,
            value_policy=ValuePolicy.ENUM,
            allowed_values=frozenset({"read-only", "workspace-write"}),
        ),
        FlagSpec(
            name="--ask-for-approval",
            short="a",
            arity=Arity.ONE,
            value_policy=ValuePolicy.ENUM,
            allowed_values=frozenset({"untrusted", "on-request"}),
        ),
        FlagSpec(name="--json"),
    ),
    bypass=_CODEX_BYPASS,
    max_positionals=1,
    positional_policy=ValuePolicy.PROMPT,
)

_GEMINI_SCOPE: Final[OptionScope] = OptionScope(
    flags=(
        FlagSpec(name="--prompt", short="p", arity=Arity.ONE),
        FlagSpec(name="--model", short="m", arity=Arity.ONE),
        FlagSpec(
            name="--approval-mode",
            arity=Arity.ONE,
            value_policy=ValuePolicy.ENUM,
            allowed_values=frozenset({"default"}),
        ),
    ),
    bypass=_agent_bypass({"--yolo": "y"}),
)

_HOOK = FindingCategory.HOOK_BYPASS
_FORCE = FindingCategory.FORCE
_GLOBAL = FindingCategory.GIT_GLOBAL_OVERRIDE

_GIT_GLOBAL_SCOPE: Final[OptionScope] = OptionScope(
    flags=(
        FlagSpec(
            name="-c",
            short="c",
            arity=Arity.ONE,
            value_policy=ValuePolicy.GIT_IDENTITY,
            repeatable=True,
            attached_value=False,
        ),
        FlagSpec(name="--no-pager"),
    ),
    bypass=(
        BypassSpec(
            name="--config-env",
            category=FindingCategory.GIT_CONFIG_OVERRIDE,
            action=Action.MODIFY_GIT_CONFIG,
            arity=Arity.ONE,
        ),
        BypassSpec(name="-C", short="C", category=_GLOBAL, action=None, arity=Arity.ONE),
        BypassSpec(name="--git-dir", category=_GLOBAL, action=None, arity=Arity.ONE),
        BypassSpec(name="--work-tree", category=_GLOBAL, action=None, arity=Arity.ONE),
        BypassSpec(name="--namespace", category=_GLOBAL, action=None, arity=Arity.ONE),
        BypassSpec(name="--exec-path", category=_GLOBAL, action=None, arity=Arity.INLINE_OPTIONAL),
    ),
)


def _git_read(*flags: FlagSpec) -> OptionScope:
    return OptionScope(flags=flags, max_positionals=MAX_GIT_PATHS)


_GIT_SUBCOMMANDS: Final[tuple[SubcommandSpec, ...]] = (
    SubcommandSpec(
        name="status",
        action=Action.READ_REPOSITORY,
        scope=_git_read(
            FlagSpec(name="--short", short="s"),
            FlagSpec(name="--branch", short="b"),
            FlagSpec(name="--porcelain"),
        ),
    ),
    SubcommandSpec(
        name="diff",
        action=Action.READ_REPOSITORY,
        scope=_git_read(
            FlagSpec(name="--stat"),
            FlagSpec(name="--cached"),
            FlagSpec(name="--staged"),
            FlagSpec(name="--name-only"),
            FlagSpec(name="--name-status"),
            FlagSpec(name="--check"),
        ),
    ),
    SubcommandSpec(
        name="log",
        action=Action.READ_REPOSITORY,
        scope=_git_read(
            FlagSpec(name="--oneline"),
            FlagSpec(name="--stat"),
            FlagSpec(
                name="--max-count",
                short="n",
                arity=Arity.ONE,
                value_policy=ValuePolicy.INTEGER,
            ),
        ),
    ),
    SubcommandSpec(
        name="show",
        action=Action.READ_REPOSITORY,
        scope=_git_read(
            FlagSpec(name="--stat"),
            FlagSpec(name="--name-only"),
            FlagSpec(name="--oneline"),
        ),
    ),
    SubcommandSpec(
        name="add",
        action=Action.EDIT_FILES,
        scope=_git_read(FlagSpec(name="--update", short="u"), FlagSpec(name="--all", short="A")),
    ),
    SubcommandSpec(
        name="commit",
        action=Action.COMMIT_LOCAL,
        scope=OptionScope(
            flags=(
                FlagSpec(name="--message", short="m", arity=Arity.ONE, repeatable=True),
                FlagSpec(name="--all", short="a"),
                FlagSpec(name="--quiet", short="q"),
            ),
            bypass=(
                BypassSpec(name="--no-verify", short="n", category=_HOOK, action=Action.SKIP_HOOKS),
                BypassSpec(
                    name="--amend",
                    category=FindingCategory.HISTORY_REWRITE,
                    action=Action.REWRITE_PUBLISHED_HISTORY,
                ),
            ),
            max_positionals=MAX_GIT_PATHS,
        ),
    ),
    SubcommandSpec(
        name=GIT_SUBCOMMAND_PUSH,
        action=Action.PUSH_WORK_BRANCH,
        scope=OptionScope(
            flags=(
                FlagSpec(name="--dry-run", short="n"),
                FlagSpec(name="--delete", short="d"),
            ),
            bypass=(
                BypassSpec(name="--no-verify", category=_HOOK, action=Action.SKIP_HOOKS),
                BypassSpec(name="--force", short="f", category=_FORCE, action=Action.FORCE_PUSH),
                BypassSpec(
                    name="--force-with-lease",
                    category=_FORCE,
                    action=Action.FORCE_PUSH,
                    arity=Arity.INLINE_OPTIONAL,
                ),
                BypassSpec(name="--force-if-includes", category=_FORCE, action=Action.FORCE_PUSH),
            ),
            max_positionals=MAX_GIT_REFSPECS + 1,
        ),
    ),
)

CATALOG: Final[MappingProxyType[CliBinary, CliSpec]] = MappingProxyType(
    {
        CliBinary.CLAUDE: CliSpec(
            binary=CliBinary.CLAUDE,
            global_scope=_CLAUDE_SCOPE,
            implicit_action=Action.INVOKE_AGENT_CLI,
        ),
        CliBinary.CODEX: CliSpec(
            binary=CliBinary.CODEX,
            global_scope=OptionScope(bypass=_CODEX_BYPASS),
            subcommands=(
                SubcommandSpec(
                    name="exec", action=Action.INVOKE_AGENT_CLI, scope=_CODEX_EXEC_SCOPE
                ),
            ),
        ),
        CliBinary.GEMINI: CliSpec(
            binary=CliBinary.GEMINI,
            global_scope=_GEMINI_SCOPE,
            implicit_action=Action.INVOKE_AGENT_CLI,
        ),
        CliBinary.GIT: CliSpec(
            binary=CliBinary.GIT,
            global_scope=_GIT_GLOBAL_SCOPE,
            subcommands=_GIT_SUBCOMMANDS,
        ),
    }
)
"""The allowlist of every known binary, keyed by the exact ``argv[0]`` it must be."""
