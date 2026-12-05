"""Data model of the CLI argument allowlist and bypass-flag classifier (P3-05, ADR 0006).

Every type is a frozen, slotted, keyword-only dataclass whose ``__post_init__`` rejects
mistyped or internally inconsistent values, so a receipt cannot claim an outcome the rules
forbid. Nothing here stores a raw argument value except ``ParsedCommand.argv`` and
``ArgvEvaluation.argv``, which are hidden from ``repr`` and never appear in ``to_dict``.
"""

from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Final, Literal, get_args

from harness.actions import Action
from harness.autonomy import AutonomyLevel
from harness.policy import Decision, Verdict

__all__ = [
    "CATALOG_VERSION",
    "CATEGORY_ACTIONS",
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
    "action_order",
    "most_restrictive",
]

CATALOG_VERSION: Final[str] = "1.0.0"
"""Version of the allowlists and bypass catalog; bump it whenever a verdict changes."""
SCHEMA_VERSION: Final[str] = "1"
"""Version of the ``ArgvEvaluation.to_dict()`` shape consumed by structured logs."""


class CliBinary(StrEnum):
    """A command line tool the classifier knows; any other ``argv[0]`` is denied."""

    CLAUDE = "claude"
    CODEX = "codex"
    GEMINI = "gemini"
    GIT = "git"


class TokenKind(StrEnum):
    """Role of one argv token after parsing."""

    ENV_ASSIGNMENT = "env_assignment"
    BINARY = "binary"
    SUBCOMMAND = "subcommand"
    LONG_FLAG = "long_flag"
    SHORT_FLAG = "short_flag"
    SHORT_CLUSTER = "short_cluster"
    FLAG_VALUE = "flag_value"
    SEPARATOR = "separator"
    POSITIONAL = "positional"
    MALFORMED = "malformed"


class Arity(StrEnum):
    """How many values a flag takes."""

    NONE = "none"
    """A switch: ``--json``. An inline ``=value`` is malformed."""
    ONE = "one"
    """Exactly one value, inline (``--model=x``, ``-mx``) or as the next token."""
    INLINE_OPTIONAL = "inline_optional"
    """An optional inline value only (``--force-with-lease[=ref]``); never the next token."""


class ValuePolicy(StrEnum):
    """What a flag value or positional argument must look like to be allowed."""

    ENUM = "enum"
    """One of ``FlagSpec.allowed_values``, compared exactly."""
    FREE_TEXT = "free_text"
    """Any non-empty text; it is never logged."""
    INTEGER = "integer"
    """A positive decimal integer of at most four digits."""
    PROMPT = "prompt"
    """Agent prompt text with at least two words, so it can never select a subcommand."""
    GIT_IDENTITY = "git_identity"
    """``user.name=<text>`` or ``user.email=<text>`` for ``git -c`` (SECURITY.md rule 6)."""


class FindingCategory(StrEnum):
    """Why a token keeps an argv from being allowed (the bypass taxonomy of ADR 0006)."""

    APPROVAL_BYPASS = "approval_bypass"
    SANDBOX_BYPASS = "sandbox_bypass"
    AGENT_CONFIG_OVERRIDE = "agent_config_override"
    HOOK_BYPASS = "hook_bypass"
    FORCE = "force"
    GIT_CONFIG_OVERRIDE = "git_config_override"
    HISTORY_REWRITE = "history_rewrite"
    PROTECTED_REF = "protected_ref"
    BYPASS_AFTER_SEPARATOR = "bypass_after_separator"
    GIT_GLOBAL_OVERRIDE = "git_global_override"
    ENV_OVERRIDE = "env_override"
    UNKNOWN_BINARY = "unknown_binary"
    UNKNOWN_SUBCOMMAND = "unknown_subcommand"
    UNKNOWN_FLAG = "unknown_flag"
    UNKNOWN_VALUE = "unknown_value"
    MALFORMED = "malformed"
    TOO_MANY_POSITIONALS = "too_many_positionals"
    DUPLICATE_FLAG = "duplicate_flag"
    REMOTE_NOT_ALLOWED = "remote_not_allowed"


_BYPASS_ACTIONS: Final[frozenset[Action]] = frozenset(
    {
        Action.USE_BYPASS_FLAGS,
        Action.SKIP_HOOKS,
        Action.FORCE_PUSH,
        Action.MODIFY_GIT_CONFIG,
        Action.REWRITE_PUBLISHED_HISTORY,
    }
)

CATEGORY_ACTIONS: Final[MappingProxyType[FindingCategory, frozenset[Action]]] = MappingProxyType(
    {
        FindingCategory.APPROVAL_BYPASS: frozenset({Action.USE_BYPASS_FLAGS}),
        FindingCategory.SANDBOX_BYPASS: frozenset({Action.USE_BYPASS_FLAGS}),
        FindingCategory.AGENT_CONFIG_OVERRIDE: frozenset({Action.USE_BYPASS_FLAGS}),
        FindingCategory.HOOK_BYPASS: frozenset({Action.SKIP_HOOKS}),
        FindingCategory.FORCE: frozenset({Action.FORCE_PUSH}),
        FindingCategory.GIT_CONFIG_OVERRIDE: frozenset({Action.MODIFY_GIT_CONFIG}),
        FindingCategory.HISTORY_REWRITE: frozenset({Action.REWRITE_PUBLISHED_HISTORY}),
        FindingCategory.PROTECTED_REF: frozenset({Action.PUSH_MAIN, Action.DELETE_MAIN}),
        FindingCategory.BYPASS_AFTER_SEPARATOR: _BYPASS_ACTIONS,
        FindingCategory.GIT_GLOBAL_OVERRIDE: frozenset(),
        FindingCategory.ENV_OVERRIDE: frozenset(),
        FindingCategory.UNKNOWN_BINARY: frozenset(),
        FindingCategory.UNKNOWN_SUBCOMMAND: frozenset(),
        FindingCategory.UNKNOWN_FLAG: frozenset(),
        FindingCategory.UNKNOWN_VALUE: frozenset(),
        FindingCategory.MALFORMED: frozenset(),
        FindingCategory.TOO_MANY_POSITIONALS: frozenset(),
        FindingCategory.DUPLICATE_FLAG: frozenset(),
        FindingCategory.REMOTE_NOT_ALLOWED: frozenset(),
    }
)
"""Actions a finding of each category may derive; empty means the finding is structural."""

STRUCTURAL_CATEGORIES: Final[frozenset[FindingCategory]] = frozenset(
    category for category, actions in CATEGORY_ACTIONS.items() if not actions
)
"""Categories that deny by the allowlist itself, without deriving a policy ``Action``."""

_ACTION_ORDER: Final[MappingProxyType[Action, int]] = MappingProxyType(
    {action: position for position, action in enumerate(Action)}
)
_VERDICT_SEVERITY: Final[MappingProxyType[Verdict, int]] = MappingProxyType(
    {Verdict.ALLOW: 0, Verdict.REQUIRE_APPROVAL: 1, Verdict.DENY: 2}
)

ArgvRule = Literal["invalid_input", "unknown_binary", "allowlist", "policy", "internal_error"]
"""Which stage produced an ``ArgvEvaluation``."""
_RULES: Final[frozenset[str]] = frozenset(get_args(ArgvRule))


def action_order(action: Action) -> int:
    """Return the catalog position of ``action``, the canonical sort key for actions."""
    return _ACTION_ORDER[action]


def most_restrictive(verdicts: tuple[Verdict, ...]) -> Verdict:
    """Return the most restrictive verdict (``DENY > REQUIRE_APPROVAL > ALLOW``); DENY if none."""
    if not verdicts:
        return Verdict.DENY
    return max(verdicts, key=_VERDICT_SEVERITY.__getitem__)


def _check_type(owner: str, name: str, value: object, expected: type[object]) -> None:
    if type(value) is not expected:
        raise TypeError(f"{owner}.{name} must be {expected.__name__}, got {type(value).__name__}")


def _check_optional(owner: str, name: str, value: object, expected: type[object]) -> None:
    if value is not None:
        _check_type(owner, name, value, expected)


def _check_items(owner: str, name: str, value: object, expected: type[object]) -> None:
    if type(value) is not tuple:
        raise TypeError(f"{owner}.{name} must be tuple, got {type(value).__name__}")
    for item in value:
        _check_type(owner, f"{name}[]", item, expected)


def _check_text(owner: str, name: str, value: object) -> None:
    if type(value) is not str:
        raise TypeError(f"{owner}.{name} must be str, got {type(value).__name__}")
    if not value.strip():
        raise ValueError(f"{owner}.{name} must not be empty")


@dataclass(frozen=True, slots=True, kw_only=True)
class FlagSpec:
    """An allowlisted flag. ``name`` is ``--long`` or, for a short-only flag, ``-x``."""

    name: str
    short: str | None = None
    arity: Arity = Arity.NONE
    value_policy: ValuePolicy = ValuePolicy.FREE_TEXT
    allowed_values: frozenset[str] = frozenset()
    repeatable: bool = False
    attached_value: bool = True

    def __post_init__(self) -> None:
        """Reject specs that the parser could not apply unambiguously."""
        _check_text("FlagSpec", "name", self.name)
        _check_optional("FlagSpec", "short", self.short, str)
        _check_type("FlagSpec", "arity", self.arity, Arity)
        _check_type("FlagSpec", "value_policy", self.value_policy, ValuePolicy)
        _check_type("FlagSpec", "allowed_values", self.allowed_values, frozenset)
        _check_type("FlagSpec", "repeatable", self.repeatable, bool)
        _check_type("FlagSpec", "attached_value", self.attached_value, bool)
        _check_names("FlagSpec", self.name, self.short)
        if (self.value_policy is ValuePolicy.ENUM) != bool(self.allowed_values):
            raise ValueError("FlagSpec.allowed_values must be set exactly for ENUM values")
        if self.arity is Arity.NONE and self.value_policy is not ValuePolicy.FREE_TEXT:
            raise ValueError("FlagSpec without a value must keep the default value_policy")


@dataclass(frozen=True, slots=True, kw_only=True)
class BypassSpec:
    """A cataloged bypass flag, denied either always or only for ``trigger_values``.

    ``trigger_values`` holds case-folded values; ``None`` means the flag itself is the
    bypass, whatever its value.
    """

    name: str
    category: FindingCategory
    action: Action | None
    short: str | None = None
    arity: Arity = Arity.NONE
    trigger_values: frozenset[str] | None = None

    def __post_init__(self) -> None:
        """Reject specs whose category, action or triggers are inconsistent."""
        _check_text("BypassSpec", "name", self.name)
        _check_type("BypassSpec", "category", self.category, FindingCategory)
        _check_optional("BypassSpec", "action", self.action, Action)
        _check_optional("BypassSpec", "short", self.short, str)
        _check_type("BypassSpec", "arity", self.arity, Arity)
        _check_optional("BypassSpec", "trigger_values", self.trigger_values, frozenset)
        _check_names("BypassSpec", self.name, self.short)
        _check_category_action("BypassSpec", self.category, self.action)
        if self.category is FindingCategory.BYPASS_AFTER_SEPARATOR:
            raise ValueError("BypassSpec.category cannot be bypass_after_separator")
        triggers = self.trigger_values
        if triggers is not None and (self.arity is not Arity.ONE or not triggers):
            raise ValueError("BypassSpec.trigger_values need a non-empty set and Arity.ONE")
        if triggers is not None and any(value != value.casefold() for value in triggers):
            raise ValueError("BypassSpec.trigger_values must be case-folded")


def _check_names(owner: str, name: str, short: str | None) -> None:
    if short is not None and (len(short) != 1 or not (short.isascii() and short.isalnum())):
        raise ValueError(f"{owner}.short must be one ASCII letter or digit")
    is_long = name.startswith("--") and len(name) > len("--")
    if not is_long and (short is None or name != f"-{short}"):
        raise ValueError(f"{owner}.name must be --long, or -x matching a short-only flag")


def _check_category_action(owner: str, category: FindingCategory, action: Action | None) -> None:
    allowed = CATEGORY_ACTIONS[category]
    if (action is None) != (not allowed) or (action is not None and action not in allowed):
        raise ValueError(f"{owner}: category {category} cannot derive action {action}")


@dataclass(frozen=True, slots=True, kw_only=True)
class OptionScope:
    """The flags, bypass flags and positionals accepted at one position of a command."""

    flags: tuple[FlagSpec, ...] = ()
    bypass: tuple[BypassSpec, ...] = ()
    max_positionals: int = 0
    positional_policy: ValuePolicy = ValuePolicy.FREE_TEXT

    def __post_init__(self) -> None:
        """Reject scopes with clashing names or arities."""
        _check_items("OptionScope", "flags", self.flags, FlagSpec)
        _check_items("OptionScope", "bypass", self.bypass, BypassSpec)
        _check_type("OptionScope", "max_positionals", self.max_positionals, int)
        _check_type("OptionScope", "positional_policy", self.positional_policy, ValuePolicy)
        if self.max_positionals < 0:
            raise ValueError("OptionScope.max_positionals must not be negative")
        for specs in (self.flags, self.bypass):
            names = [spec.name for spec in specs]
            shorts = [spec.short for spec in specs if spec.short is not None]
            if len(set(names)) != len(names) or len(set(shorts)) != len(shorts):
                raise ValueError("OptionScope names and shorts must be unique per table")
        for spec in self.bypass:
            allowed = self.flag(spec.name)
            if allowed is not None and (
                spec.trigger_values is None or allowed.arity is not spec.arity
            ):
                raise ValueError(f"OptionScope: {spec.name} is both allowed and always bypass")
            if allowed is not None and {v.casefold() for v in allowed.allowed_values} & (
                spec.trigger_values or frozenset()
            ):
                raise ValueError(f"OptionScope: {spec.name} allows a trigger value")

    def flag(self, name: str) -> FlagSpec | None:
        """Return the allowlisted flag spelled exactly ``name``."""
        return next((spec for spec in self.flags if spec.name == name), None)

    def flag_short(self, short: str) -> FlagSpec | None:
        """Return the allowlisted flag whose short form is exactly ``short``."""
        return next((spec for spec in self.flags if spec.short == short), None)

    def bypass_named(self, name: str) -> BypassSpec | None:
        """Return the bypass flag whose name equals ``name`` ignoring case."""
        folded = name.casefold()
        return next((spec for spec in self.bypass if spec.name.casefold() == folded), None)

    def bypass_short(self, short: str) -> BypassSpec | None:
        """Return the bypass flag whose short form is exactly ``short``."""
        return next((spec for spec in self.bypass if spec.short == short), None)


@dataclass(frozen=True, slots=True, kw_only=True)
class SubcommandSpec:
    """An allowlisted subcommand, the ``Action`` it derives and its option scope."""

    name: str
    action: Action
    scope: OptionScope

    def __post_init__(self) -> None:
        """Reject mistyped subcommand specs."""
        _check_text("SubcommandSpec", "name", self.name)
        _check_type("SubcommandSpec", "action", self.action, Action)
        _check_type("SubcommandSpec", "scope", self.scope, OptionScope)


@dataclass(frozen=True, slots=True, kw_only=True)
class CliSpec:
    """The allowlist of one binary: either subcommands, or an implicit command."""

    binary: CliBinary
    global_scope: OptionScope
    subcommands: tuple[SubcommandSpec, ...] = ()
    implicit_action: Action | None = None

    def __post_init__(self) -> None:
        """Require exactly one of ``subcommands`` and ``implicit_action``."""
        _check_type("CliSpec", "binary", self.binary, CliBinary)
        _check_type("CliSpec", "global_scope", self.global_scope, OptionScope)
        _check_items("CliSpec", "subcommands", self.subcommands, SubcommandSpec)
        _check_optional("CliSpec", "implicit_action", self.implicit_action, Action)
        if bool(self.subcommands) == (self.implicit_action is not None):
            raise ValueError("CliSpec needs subcommands or an implicit_action, not both")
        if self.subcommands and self.global_scope.max_positionals:
            raise ValueError("CliSpec with subcommands cannot take global positionals")
        names = [sub.name for sub in self.subcommands]
        if len(set(names)) != len(names):
            raise ValueError("CliSpec subcommand names must be unique")

    def subcommand(self, name: str) -> SubcommandSpec | None:
        """Return the allowlisted subcommand spelled exactly ``name``."""
        return next((sub for sub in self.subcommands if sub.name == name), None)


@dataclass(frozen=True, slots=True, kw_only=True)
class ParsedToken:
    """One argv token: its index, role and the catalog names of the flags it carries."""

    index: int
    kind: TokenKind
    flags: tuple[str, ...] = ()
    has_inline_value: bool = False

    def __post_init__(self) -> None:
        """Reject mistyped tokens."""
        _check_type("ParsedToken", "index", self.index, int)
        _check_type("ParsedToken", "kind", self.kind, TokenKind)
        _check_items("ParsedToken", "flags", self.flags, str)
        _check_type("ParsedToken", "has_inline_value", self.has_inline_value, bool)
        if self.index < 0:
            raise ValueError("ParsedToken.index must not be negative")

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe view; it never contains an argument value."""
        return {
            "index": self.index,
            "kind": self.kind.value,
            "flags": list(self.flags),
            "has_inline_value": self.has_inline_value,
        }


@dataclass(frozen=True, slots=True, kw_only=True)
class Finding:
    """A reason an argv is not allowed. ``reason`` is fixed text; it never quotes argv."""

    index: int
    category: FindingCategory
    action: Action | None
    reason: str
    flag: str | None = None

    def __post_init__(self) -> None:
        """Reject findings whose category and action disagree."""
        _check_type("Finding", "index", self.index, int)
        _check_type("Finding", "category", self.category, FindingCategory)
        _check_optional("Finding", "action", self.action, Action)
        _check_text("Finding", "reason", self.reason)
        _check_optional("Finding", "flag", self.flag, str)
        if self.index < 0:
            raise ValueError("Finding.index must not be negative")
        _check_category_action("Finding", self.category, self.action)

    @property
    def structural(self) -> bool:
        """Whether the allowlist itself denies, without a policy ``Action``."""
        return self.category in STRUCTURAL_CATEGORIES

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe view; ``flag`` is always a catalog name, never argv text."""
        return {
            "index": self.index,
            "category": self.category.value,
            "action": self.action.value if self.action is not None else None,
            "flag": self.flag,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True, kw_only=True)
class ParsedCommand:
    """Parser output: tokens, findings and the actions the command itself derives."""

    binary: CliBinary | None
    subcommand: str | None
    tokens: tuple[ParsedToken, ...]
    findings: tuple[Finding, ...]
    actions: tuple[Action, ...]
    argv: tuple[str, ...] = field(repr=False)

    def __post_init__(self) -> None:
        """Reject mistyped parser output."""
        _check_optional("ParsedCommand", "binary", self.binary, CliBinary)
        _check_optional("ParsedCommand", "subcommand", self.subcommand, str)
        _check_items("ParsedCommand", "tokens", self.tokens, ParsedToken)
        _check_items("ParsedCommand", "findings", self.findings, Finding)
        _check_items("ParsedCommand", "actions", self.actions, Action)
        _check_items("ParsedCommand", "argv", self.argv, str)
        if self.binary is None and (self.subcommand is not None or self.actions):
            raise ValueError("ParsedCommand without a binary cannot derive anything")


@dataclass(frozen=True, slots=True, kw_only=True)
class ArgvEvaluation:
    """Deterministic receipt for one argv: its verdict, derived actions and findings.

    ``decisions[i]`` is ``harness.policy.evaluate(actions[i], granted, ...)``. Any finding
    means ``DENY``; a structural finding means ``rule="allowlist"``. With ``rule="policy"``
    the verdict is the most restrictive of ``decisions``. ``argv`` is kept only for
    ``argv_for_execution`` and never appears in ``repr`` or ``to_dict``.
    """

    binary: CliBinary | None
    subcommand: str | None
    verdict: Verdict
    rule: ArgvRule
    reason: str
    granted: AutonomyLevel | None
    human_approved: bool
    actions: tuple[Action, ...] = ()
    decisions: tuple[Decision, ...] = ()
    findings: tuple[Finding, ...] = ()
    tokens: tuple[ParsedToken, ...] = ()
    argv_length: int = 0
    argv: tuple[str, ...] = field(default=(), repr=False)
    catalog_version: str = CATALOG_VERSION
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        """Reject receipts that are mistyped or contradict the classification rules."""
        self._check_types()
        self._check_decisions()
        self._check_rule()

    def _check_types(self) -> None:
        owner = "ArgvEvaluation"
        _check_optional(owner, "binary", self.binary, CliBinary)
        _check_optional(owner, "subcommand", self.subcommand, str)
        _check_type(owner, "verdict", self.verdict, Verdict)
        _check_text(owner, "reason", self.reason)
        _check_optional(owner, "granted", self.granted, AutonomyLevel)
        _check_type(owner, "human_approved", self.human_approved, bool)
        _check_items(owner, "actions", self.actions, Action)
        _check_items(owner, "decisions", self.decisions, Decision)
        _check_items(owner, "findings", self.findings, Finding)
        _check_items(owner, "tokens", self.tokens, ParsedToken)
        _check_type(owner, "argv_length", self.argv_length, int)
        _check_items(owner, "argv", self.argv, str)
        _check_text(owner, "catalog_version", self.catalog_version)
        _check_text(owner, "schema_version", self.schema_version)
        if self.rule not in _RULES:
            raise ValueError(f"ArgvEvaluation.rule must be one of {sorted(_RULES)}")
        if self.argv_length < 0 or (self.argv and len(self.argv) != self.argv_length):
            raise ValueError("ArgvEvaluation.argv_length must match argv")

    def _check_decisions(self) -> None:
        ordered = tuple(sorted(set(self.actions), key=action_order))
        if ordered != self.actions:
            raise ValueError("ArgvEvaluation.actions must be unique and in catalog order")
        if len(self.decisions) != len(self.actions):
            raise ValueError("ArgvEvaluation needs exactly one decision per action")
        for action, decision in zip(self.actions, self.decisions, strict=True):
            if (
                decision.action is not action
                or decision.granted is not self.granted
                or decision.human_approved is not self.human_approved
            ):
                raise ValueError("ArgvEvaluation.decisions must match actions and inputs")
        for finding in self.findings:
            if finding.action is not None and finding.action not in self.actions:
                raise ValueError("ArgvEvaluation.actions must include every finding action")

    def _check_rule(self) -> None:
        structural = any(finding.structural for finding in self.findings)
        if self.rule != "policy":
            if self.verdict is not Verdict.DENY:
                raise ValueError(f"ArgvEvaluation.rule {self.rule!r} must deny")
            if self.rule == "allowlist" and (self.binary is None or not structural):
                raise ValueError("ArgvEvaluation.rule 'allowlist' needs a structural finding")
            if self.rule == "unknown_binary" and (
                self.binary is not None
                or FindingCategory.UNKNOWN_BINARY not in {f.category for f in self.findings}
            ):
                raise ValueError("ArgvEvaluation.rule 'unknown_binary' needs that finding")
            return
        if self.binary is None or structural or not self.decisions:
            raise ValueError("ArgvEvaluation.rule 'policy' needs decisions and no structure")
        expected = most_restrictive(tuple(decision.verdict for decision in self.decisions))
        if self.verdict is not expected:
            raise ValueError("ArgvEvaluation.verdict must be the most restrictive decision")
        if self.findings and self.verdict is not Verdict.DENY:
            raise ValueError("ArgvEvaluation with findings must deny")

    def argv_for_execution(self) -> tuple[str, ...]:
        """Return the argv list to execute without a shell; raise unless it was allowed."""
        if self.verdict is not Verdict.ALLOW or not self.argv:
            raise PermissionError(f"argv is not executable: verdict {self.verdict.value}")
        return self.argv

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe view for structured logs; it never contains argv values."""
        return {
            "schema_version": self.schema_version,
            "catalog_version": self.catalog_version,
            "binary": self.binary.value if self.binary is not None else None,
            "subcommand": self.subcommand,
            "verdict": self.verdict.value,
            "rule": self.rule,
            "reason": self.reason,
            "granted": self.granted.name if self.granted is not None else None,
            "human_approved": self.human_approved,
            "actions": [action.value for action in self.actions],
            "decisions": [decision.to_dict() for decision in self.decisions],
            "findings": [finding.to_dict() for finding in self.findings],
            "tokens": [token.to_dict() for token in self.tokens],
            "argv_length": self.argv_length,
        }
