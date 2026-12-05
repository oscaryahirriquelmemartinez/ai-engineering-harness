"""Deterministic, allowlist-driven argv parser (P3-05, ADR 0006).

``parse_argv`` turns an already validated argv tuple into a ``ParsedCommand``. It never
raises on hostile input, never splits strings and never consults a shell: an argv is a
tuple of tokens and stays one. Every token is resolved against the ``OptionScope`` of the
exact position it sits in, so ``git commit -n`` (skip hooks) and ``git push -n`` (dry run)
are told apart. Anything the catalog does not declare is a structural finding; anything the
bypass catalog names becomes a finding that carries its forbidden ``Action``. The parser
scans the whole argv even after a finding, so every problem is reported, in index order.
"""

import re
from typing import Final

from harness.actions import Action
from harness.agents.catalog import (
    CATALOG,
    GIT_PUSH_REMOTE,
    GIT_SUBCOMMAND_PUSH,
    PROTECTED_BRANCHES,
)
from harness.agents.model import (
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
    TokenKind,
    ValuePolicy,
    action_order,
)

__all__ = ["parse_argv"]

_LONG: Final[re.Pattern[str]] = re.compile(r"(--[A-Za-z0-9][A-Za-z0-9-]*)(?:=(.*))?", re.DOTALL)
_ENV_ASSIGNMENT: Final[re.Pattern[str]] = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=.*", re.DOTALL)
_INTEGER: Final[re.Pattern[str]] = re.compile(r"[1-9][0-9]{0,3}")
_BRANCH: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]*")
_SEPARATOR: Final[str] = "--"
_DASHES: Final[frozenset[str]] = frozenset(
    map(chr, (0x2010, 0x2011, 0x2012, 0x2013, 0x2014, 0x2015, 0x2212, 0xFE58, 0xFE63, 0xFF0D))
)
"""Unicode dashes that look like ``-``; a token starting with one is never an operand."""
_DASH_FOLD: Final[dict[int, str]] = str.maketrans(dict.fromkeys(_DASHES, "-"))
_GIT_IDENTITY_KEYS: Final[frozenset[str]] = frozenset({"user.name", "user.email"})
_GIT_HOOKS_KEY: Final[str] = "core.hookspath"
_MIN_PREFIX: Final[int] = 4
"""Shortest ``--xy`` an unknown flag needs before it is matched as a bypass abbreviation."""
_DWIM_PREFIXES: Final[frozenset[str]] = frozenset({"heads", "tags", "remotes", "refs"})
_HEADS: Final[str] = "refs/heads/"
_TAGS: Final[str] = "refs/tags/"
_REASONS: Final[dict[FindingCategory, str]] = {
    FindingCategory.APPROVAL_BYPASS: "flag bypasses human approval",
    FindingCategory.SANDBOX_BYPASS: "flag disables the sandbox",
    FindingCategory.AGENT_CONFIG_OVERRIDE: "flag overrides agent configuration or workspace",
    FindingCategory.HOOK_BYPASS: "flag skips git hooks",
    FindingCategory.FORCE: "push overwrites remote history",
    FindingCategory.GIT_CONFIG_OVERRIDE: "argument overrides git configuration",
    FindingCategory.HISTORY_REWRITE: "argument rewrites commits that may be published",
    FindingCategory.PROTECTED_REF: "push updates or deletes a protected branch",
    FindingCategory.BYPASS_AFTER_SEPARATOR: "bypass flag spelled as an operand after --",
    FindingCategory.GIT_GLOBAL_OVERRIDE: "option redirects git to another repository",
    FindingCategory.ENV_OVERRIDE: "environment assignment before the binary",
    FindingCategory.UNKNOWN_BINARY: "binary is not on the allowlist",
    FindingCategory.UNKNOWN_SUBCOMMAND: "subcommand is missing or not on the allowlist",
    FindingCategory.UNKNOWN_FLAG: "flag is not on the allowlist",
    FindingCategory.UNKNOWN_VALUE: "value is not on the allowlist",
    FindingCategory.MALFORMED: "token is malformed or ambiguous",
    FindingCategory.TOO_MANY_POSITIONALS: "more operands than the command allows",
    FindingCategory.DUPLICATE_FLAG: "flag repeated where only one value is allowed",
    FindingCategory.REMOTE_NOT_ALLOWED: "push must target the origin remote explicitly",
}
_CATEGORY_ORDER: Final[dict[FindingCategory, int]] = {
    category: position for position, category in enumerate(FindingCategory)
}


def _starts_like_option(token: str) -> bool:
    return token.startswith("-") or token[:1] in _DASHES


class _Parser:
    """Single-use parser state for one argv."""

    def __init__(self, argv: tuple[str, ...]) -> None:
        self.argv = argv
        self.tokens: list[ParsedToken] = []
        self.findings: list[Finding] = []
        self.actions: list[Action] = []
        self.seen: dict[str, int] = {}
        self.positionals: list[int] = []
        self.flags_used: set[str] = set()

    # ---------------------------------------------------------------- bookkeeping

    def find(
        self,
        index: int,
        category: FindingCategory,
        *,
        action: Action | None = None,
        flag: str | None = None,
    ) -> None:
        self.findings.append(
            Finding(
                index=index,
                category=category,
                action=action,
                reason=_REASONS[category],
                flag=flag,
            )
        )

    def bypass(self, index: int, spec: BypassSpec) -> None:
        self.find(index, spec.category, action=spec.action, flag=spec.name)

    def token(self, index: int, kind: TokenKind, *flags: str, inline: bool = False) -> None:
        self.tokens.append(
            ParsedToken(index=index, kind=kind, flags=flags, has_inline_value=inline)
        )

    # ---------------------------------------------------------------- entry point

    def parse(self) -> ParsedCommand:
        index = 0
        while index < len(self.argv) and _ENV_ASSIGNMENT.fullmatch(self.argv[index]):
            self.token(index, TokenKind.ENV_ASSIGNMENT)
            self.find(index, FindingCategory.ENV_OVERRIDE)
            index += 1
        spec = CATALOG.get(CliBinary(self.argv[index])) if self._is_binary(index) else None
        if spec is None:
            self.find(min(index, len(self.argv) - 1), FindingCategory.UNKNOWN_BINARY)
            return self._result(None, None)
        self.token(index, TokenKind.BINARY)
        subcommand = self._parse_command(spec, index)
        if spec.binary is CliBinary.GIT and subcommand == GIT_SUBCOMMAND_PUSH:
            self._check_push()
        return self._result(spec.binary, subcommand)

    def _is_binary(self, index: int) -> bool:
        return index < len(self.argv) and self.argv[index] in {b.value for b in CliBinary}

    def _parse_command(self, spec: CliSpec, binary_index: int) -> str | None:
        if spec.implicit_action is not None:
            self.actions.append(spec.implicit_action)
            self._scan(spec.global_scope, binary_index + 1, stop_at_operand=False)
            return None
        index = self._scan(spec.global_scope, binary_index + 1, stop_at_operand=True)
        name = self.argv[index] if index < len(self.argv) else None
        sub = spec.subcommand(name) if name is not None else None
        if sub is None:
            self.find(min(index, len(self.argv) - 1), FindingCategory.UNKNOWN_SUBCOMMAND)
            fallback = OptionScope(
                bypass=tuple(b for s in spec.subcommands for b in s.scope.bypass if not b.short),
                max_positionals=len(self.argv),
            )
            if name is not None and name != _SEPARATOR:
                self.token(index, TokenKind.SUBCOMMAND)
                index += 1
            self._scan(fallback, index, stop_at_operand=False)
            return None
        self.token(index, TokenKind.SUBCOMMAND)
        self.actions.append(sub.action)
        self._scan(sub.scope, index + 1, stop_at_operand=False)
        return sub.name

    def _result(self, binary: CliBinary | None, subcommand: str | None) -> ParsedCommand:
        findings = sorted(
            dict.fromkeys(self.findings),
            key=lambda f: (f.index, _CATEGORY_ORDER[f.category], f.flag or ""),
        )
        return ParsedCommand(
            binary=binary,
            subcommand=subcommand,
            tokens=tuple(sorted(self.tokens, key=lambda token: token.index)),
            findings=tuple(findings),
            actions=tuple(sorted(set(self.actions), key=action_order)),
            argv=self.argv,
        )

    # ---------------------------------------------------------------- scope scanning

    def _scan(self, scope: OptionScope, index: int, *, stop_at_operand: bool) -> int:
        """Parse tokens from ``index`` in ``scope``; return where an operand stopped it."""
        self.seen = {}
        self.positionals = []
        after_separator = False
        while index < len(self.argv):
            arg = self.argv[index]
            if after_separator:
                self._positional(scope, index, after_separator=True)
                index += 1
            elif arg == _SEPARATOR:
                if stop_at_operand:
                    return index
                self.token(index, TokenKind.SEPARATOR)
                after_separator = True
                index += 1
            elif arg.startswith("--"):
                index = self._long(scope, index)
            elif arg.startswith("-") and len(arg) > 1:
                index = self._short(scope, index)
            elif arg == "-" or arg[:1] in _DASHES:
                self.token(index, TokenKind.MALFORMED)
                self.find(index, FindingCategory.MALFORMED)
                index += 1
            elif stop_at_operand:
                return index
            else:
                self._positional(scope, index, after_separator=False)
                index += 1
        return index

    def _long(self, scope: OptionScope, index: int) -> int:
        match = _LONG.fullmatch(self.argv[index])
        if match is None:
            self.token(index, TokenKind.MALFORMED)
            self.find(index, FindingCategory.MALFORMED)
            return index + 1
        name, inline = match.group(1), match.group(2)
        allowed, bypass = scope.flag(name), scope.bypass_named(name)
        known = allowed or bypass
        if known is None:
            self.token(index, TokenKind.LONG_FLAG, inline=inline is not None)
            self.find(index, FindingCategory.UNKNOWN_FLAG)
            self._abbreviation(scope, index, name)
            return index + 1
        self.token(index, TokenKind.LONG_FLAG, known.name, inline=inline is not None)
        value, next_index = self._value(index, known.arity, inline, known.name)
        self._classify(index, allowed, bypass, value)
        return next_index

    def _short(self, scope: OptionScope, index: int) -> int:
        """Parse ``-x`` or a cluster ``-abc``; a value flag takes the rest or the next token."""
        body = self.argv[index][1:]
        names: list[str] = []
        next_index, inline = index + 1, False
        for position, char in enumerate(body):
            if not (char.isascii() and char.isalnum()):
                self.find(index, FindingCategory.MALFORMED)
                break
            allowed, bypass = scope.flag_short(char), scope.bypass_short(char)
            known = allowed or bypass
            if known is None:
                self.find(index, FindingCategory.UNKNOWN_FLAG)
                break
            names.append(known.name)
            if known.arity is not Arity.ONE:
                self._classify(index, allowed, bypass, None)
                continue
            rest = body[position + 1 :]
            attached = allowed.attached_value if allowed is not None else True
            if rest and (rest.startswith("=") or not attached):
                self.find(index, FindingCategory.MALFORMED, flag=known.name)
            inline = bool(rest)
            attached_value = rest.removeprefix("=") if rest else None
            value, next_index = self._value(index, Arity.ONE, attached_value, known.name)
            self._classify(index, allowed, bypass, value)
            break
        kind = TokenKind.SHORT_FLAG if len(names) <= 1 else TokenKind.SHORT_CLUSTER
        self.token(index, kind, *names, inline=inline)
        return next_index

    def _value(
        self, index: int, arity: Arity, inline: str | None, name: str
    ) -> tuple[str | None, int]:
        """Return the flag value and the next index; malformed spellings are findings."""
        if arity is Arity.NONE:
            if inline is not None:
                self.find(index, FindingCategory.MALFORMED, flag=name)
            return None, index + 1
        if inline is not None:
            if not inline:
                self.find(index, FindingCategory.MALFORMED, flag=name)
            return inline, index + 1
        if arity is Arity.INLINE_OPTIONAL:
            return None, index + 1
        following = index + 1
        if following >= len(self.argv) or _starts_like_option(self.argv[following]):
            self.find(index, FindingCategory.MALFORMED, flag=name)
            return None, following
        self.token(following, TokenKind.FLAG_VALUE)
        return self.argv[following], following + 1

    def _abbreviation(self, scope: OptionScope, index: int, name: str) -> None:
        """Name the bypass flag an unknown ``--prefix`` abbreviates (git accepts those)."""
        if len(name) < _MIN_PREFIX:
            return
        folded = name.casefold()
        matches = sorted(
            (spec for spec in scope.bypass if spec.trigger_values is None),
            key=lambda spec: spec.name,
        )
        for spec in matches:
            if spec.name.startswith("--") and spec.name.casefold().startswith(folded):
                self.bypass(index, spec)
                return

    # ---------------------------------------------------------------- classification

    def _classify(
        self,
        index: int,
        allowed: FlagSpec | None,
        bypass: BypassSpec | None,
        value: str | None,
    ) -> None:
        if bypass is not None and bypass.trigger_values is None:
            self.bypass(index, bypass)
            return
        triggered = (
            bypass is not None
            and bypass.trigger_values is not None
            and value is not None
            and value.casefold() in bypass.trigger_values
        )
        if bypass is not None and triggered:
            self.bypass(index, bypass)
            return
        if allowed is None:
            self.find(index, FindingCategory.UNKNOWN_FLAG, flag=bypass.name if bypass else None)
            return
        self.flags_used.add(allowed.name)
        self.seen[allowed.name] = self.seen.get(allowed.name, 0) + 1
        if self.seen[allowed.name] > 1 and not allowed.repeatable:
            self.find(index, FindingCategory.DUPLICATE_FLAG, flag=allowed.name)
        if allowed.arity is Arity.NONE or value is None:
            return
        self._check_value(index, allowed, value)

    def _check_value(self, index: int, spec: FlagSpec, value: str) -> None:
        policy = spec.value_policy
        if policy is ValuePolicy.GIT_IDENTITY:
            self._git_config(index, spec, value)
            return
        if policy is ValuePolicy.ENUM:
            valid = value in spec.allowed_values
        else:
            valid = _valid_text(policy, value)
        if not valid:
            self.find(index, FindingCategory.UNKNOWN_VALUE, flag=spec.name)

    def _git_config(self, index: int, spec: FlagSpec, value: str) -> None:
        """Allow only commit identity; any other ``-c`` changes git configuration."""
        key, has_value, setting = value.partition("=")
        if key.isascii() and key.lower() in _GIT_IDENTITY_KEYS and has_value and setting.strip():
            return
        if key.casefold() == _GIT_HOOKS_KEY:
            self.find(index, FindingCategory.HOOK_BYPASS, action=Action.SKIP_HOOKS, flag=spec.name)
        self.find(
            index,
            FindingCategory.GIT_CONFIG_OVERRIDE,
            action=Action.MODIFY_GIT_CONFIG,
            flag=spec.name,
        )

    def _positional(self, scope: OptionScope, index: int, *, after_separator: bool) -> None:
        token = self.argv[index]
        self.token(index, TokenKind.POSITIONAL)
        self.positionals.append(index)
        if len(self.positionals) > scope.max_positionals:
            self.find(index, FindingCategory.TOO_MANY_POSITIONALS)
        if after_separator:
            self._bypass_operand(scope, index, token)
        if not _valid_text(scope.positional_policy, token):
            self.find(index, FindingCategory.UNKNOWN_VALUE)

    def _bypass_operand(self, scope: OptionScope, index: int, token: str) -> None:
        """Deny an operand after ``--`` that spells a bypass flag (defense in depth)."""
        spelled = token.translate(_DASH_FOLD).partition("=")[0]
        folded = {spelled.casefold()}
        if token[:1] in _DASHES:
            folded.add(f"-{spelled}".casefold())
        for spec in scope.bypass:
            long_match = spec.name.startswith("--") and spec.name.casefold() in folded
            short_match = spec.short is not None and spelled == f"-{spec.short}"
            if spec.action is not None and (long_match or short_match):
                self.find(
                    index,
                    FindingCategory.BYPASS_AFTER_SEPARATOR,
                    action=spec.action,
                    flag=spec.name,
                )
                return

    # ---------------------------------------------------------------- git push targets

    def _check_push(self) -> None:
        """Require ``origin`` and explicit branch refspecs; derive the action of each."""
        operands = self.positionals
        if not operands or self.argv[operands[0]] != GIT_PUSH_REMOTE:
            where = operands[0] if operands else len(self.argv) - 1
            self.find(where, FindingCategory.REMOTE_NOT_ALLOWED)
            return
        if len(operands) == 1:
            self.find(operands[0], FindingCategory.UNKNOWN_VALUE)
            return
        deleting = "--delete" in self.flags_used
        for index in operands[1:]:
            self._refspec(index, self.argv[index], deleting=deleting)

    def _refspec(self, index: int, refspec: str, *, deleting: bool) -> None:
        force = refspec.startswith("+")
        body = refspec.removeprefix("+")
        if force:
            self.find(index, FindingCategory.FORCE, action=Action.FORCE_PUSH)
        if deleting and (force or ":" in body):
            self.find(index, FindingCategory.MALFORMED)
            return
        source, has_colon, target = body.partition(":")
        if deleting:
            source, target = "", body
        elif not has_colon:
            target = source
        if source and not _valid_ref(source, allow_head=True):
            self.find(index, FindingCategory.UNKNOWN_VALUE)
            return
        self._push_target(index, target, deleting=not source)

    def _push_target(self, index: int, target: str, *, deleting: bool) -> None:
        if target.startswith(_TAGS) and _valid_ref(target.removeprefix(_TAGS), allow_head=False):
            self.actions.append(Action.PUSH_TAG)
            return
        branch = target.removeprefix(_HEADS)
        folded = branch.casefold()
        if folded in PROTECTED_BRANCHES or folded.removeprefix("heads/") in PROTECTED_BRANCHES:
            action = Action.DELETE_MAIN if deleting else Action.PUSH_MAIN
            self.find(index, FindingCategory.PROTECTED_REF, action=action)
            return
        if folded.split("/", 1)[0] in _DWIM_PREFIXES or not _valid_ref(branch, allow_head=False):
            self.find(index, FindingCategory.UNKNOWN_VALUE)
            return
        self.actions.append(
            Action.DELETE_REMOTE_WORK_BRANCH if deleting else Action.PUSH_WORK_BRANCH
        )


def _valid_text(policy: ValuePolicy, value: str) -> bool:
    if policy is ValuePolicy.INTEGER:
        return _INTEGER.fullmatch(value) is not None
    if policy is ValuePolicy.PROMPT:
        return len(value.split()) > 1
    return bool(value.strip())


def _valid_ref(name: str, *, allow_head: bool) -> bool:
    """Accept a plain branch name, or ``HEAD`` as a source; reject everything git DWIMs."""
    if allow_head and name == "HEAD":
        return True
    return (
        _BRANCH.fullmatch(name) is not None
        and name.casefold() != "head"
        and ".." not in name
        and "//" not in name
        and not name.endswith(("/", ".", ".lock"))
    )


def parse_argv(argv: tuple[str, ...]) -> ParsedCommand:
    """Parse a validated, non-empty argv tuple against the catalog (see module docs)."""
    return _Parser(argv).parse()
