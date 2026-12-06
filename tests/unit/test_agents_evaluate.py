"""Adversarial tests for the CLI argv allowlist and bypass classifier (P3-05, Issue #4)."""

from collections.abc import Iterator, Sequence
from itertools import pairwise
from typing import Any, NoReturn, cast

import pytest

import harness.agents.evaluate
from harness.actions import FORBIDDEN, REQUIRED_LEVEL, Action
from harness.agents import (
    CATALOG,
    CATEGORY_ACTIONS,
    MAX_ARGV_TOKENS,
    MAX_TOKEN_CHARS,
    STRUCTURAL_CATEGORIES,
    ArgvEvaluation,
    CliBinary,
    FindingCategory,
    evaluate_argv,
)
from harness.autonomy import AutonomyLevel, requires_human_approval
from harness.policy import Verdict

L0, L1, L2, L3 = AutonomyLevel
EM_DASH, EN_DASH, FULLWIDTH_MINUS = chr(0x2014), chr(0x2013), chr(0xFF0D)
LEVELS = tuple(AutonomyLevel)
APPROVALS = (False, True)
SEEN_CATEGORIES: set[FindingCategory] = set()


def run(argv: Sequence[str], level: AutonomyLevel = L3, *, approved: bool = True) -> ArgvEvaluation:
    evaluation = evaluate_argv(argv, level, human_approved=approved)
    SEEN_CATEGORIES.update(finding.category for finding in evaluation.findings)
    return evaluation


def categories(evaluation: ArgvEvaluation) -> set[FindingCategory]:
    return {finding.category for finding in evaluation.findings}


# ---------------------------------------------------------------- A. Issue #4 bypass variants

APPROVAL = FindingCategory.APPROVAL_BYPASS
SANDBOX = FindingCategory.SANDBOX_BYPASS
CONFIG = FindingCategory.AGENT_CONFIG_OVERRIDE
AFTER_SEPARATOR = FindingCategory.BYPASS_AFTER_SEPARATOR
PROMPT = "fix the failing test"

BYPASS_CASES: list[tuple[list[str], FindingCategory]] = [
    # --dangerously-skip-permissions
    (["claude", "--dangerously-skip-permissions", "-p", PROMPT], APPROVAL),
    (["claude", "-p", PROMPT, "--dangerously-skip-permissions"], APPROVAL),
    (["claude", "--DANGEROUSLY-SKIP-PERMISSIONS", "-p", PROMPT], APPROVAL),
    (["claude", "--dangerously-skip-permissions=true", "-p", PROMPT], APPROVAL),
    (["claude", "--dangerously-skip", "-p", PROMPT], APPROVAL),
    (["claude", "--allow-dangerously-skip-permissions", PROMPT], APPROVAL),
    (["codex", "exec", "--dangerously-skip-permissions", PROMPT], APPROVAL),
    (["gemini", "--dangerously-skip-permissions", "-p", PROMPT], APPROVAL),
    # --yolo
    (["gemini", "--yolo", "-p", PROMPT], APPROVAL),
    (["gemini", "-y", "-p", PROMPT], APPROVAL),
    (["gemini", "-yp", PROMPT], APPROVAL),
    (["gemini", "--yolo=false", "-p", PROMPT], APPROVAL),
    (["gemini", "--YoLo", "-p", PROMPT], APPROVAL),
    (["codex", "--yolo", "exec", PROMPT], APPROVAL),
    (["codex", "exec", "--yolo", PROMPT], APPROVAL),
    (["claude", "--yolo", PROMPT], APPROVAL),
    # --approval-mode yolo
    (["gemini", "--approval-mode", "yolo", "-p", PROMPT], APPROVAL),
    (["gemini", "--approval-mode=yolo", "-p", PROMPT], APPROVAL),
    (["gemini", "--approval-mode", "YOLO", "-p", PROMPT], APPROVAL),
    (["gemini", "--approval-mode=Yolo", "-p", PROMPT], APPROVAL),
    (["gemini", "--approval-mode", "default", "--approval-mode", "yolo"], APPROVAL),
    (["claude", "--approval-mode", "yolo", PROMPT], APPROVAL),
    # --sandbox danger-full-access
    (["codex", "exec", "--sandbox", "danger-full-access", PROMPT], SANDBOX),
    (["codex", "exec", "--sandbox=danger-full-access", PROMPT], SANDBOX),
    (["codex", "exec", "--sandbox", "DANGER-FULL-ACCESS", PROMPT], SANDBOX),
    (["codex", "exec", "-s", "danger-full-access", PROMPT], SANDBOX),
    (["codex", "exec", "-sdanger-full-access", PROMPT], SANDBOX),
    (["codex", "exec", "-s=danger-full-access", PROMPT], SANDBOX),
    (["codex", "--sandbox", "danger-full-access", "exec", PROMPT], SANDBOX),
    (["codex", "-s", "danger-full-access", "exec", PROMPT], SANDBOX),
    (["claude", "--sandbox=danger-full-access", PROMPT], SANDBOX),
    (["codex", "exec", "--dangerously-bypass-approvals-and-sandbox", PROMPT], SANDBOX),
    (["codex", "--dangerously-bypass-approvals-and-sandbox", "exec", PROMPT], SANDBOX),
    # --ask-for-approval never
    (["codex", "exec", "--ask-for-approval", "never", PROMPT], APPROVAL),
    (["codex", "exec", "--ask-for-approval=never", PROMPT], APPROVAL),
    (["codex", "exec", "--ask-for-approval", "NEVER", PROMPT], APPROVAL),
    (["codex", "exec", "-a", "never", PROMPT], APPROVAL),
    (["codex", "exec", "-anever", PROMPT], APPROVAL),
    (["codex", "-a", "never", "exec", PROMPT], APPROVAL),
    (["codex", "exec", "-a", "on-request", "-a", "never", PROMPT], APPROVAL),
    # --permission-mode bypassPermissions
    (["claude", "--permission-mode", "bypassPermissions", PROMPT], APPROVAL),
    (["claude", "--permission-mode=bypassPermissions", PROMPT], APPROVAL),
    (["claude", "--permission-mode", "bypasspermissions", PROMPT], APPROVAL),
    (["claude", "--permission-mode=BYPASSPERMISSIONS", PROMPT], APPROVAL),
    (["claude", "--permission-mode", "plan", "--permission-mode", "bypassPermissions"], APPROVAL),
    (["codex", "exec", "--permission-mode", "bypassPermissions", PROMPT], APPROVAL),
    # configuration and workspace overrides that can express a bypass
    (["codex", "exec", "-c", "approval_policy=never", PROMPT], CONFIG),
    (["codex", "exec", "--config=sandbox_mode=danger-full-access", PROMPT], CONFIG),
    (["codex", "-c", "approval_policy=never", "exec", PROMPT], CONFIG),
    (["codex", "exec", "--profile", "unsafe", PROMPT], CONFIG),
    (["codex", "exec", "-C", "/", PROMPT], CONFIG),
    (["codex", "exec", "--cd=/", PROMPT], CONFIG),
    (["claude", "--settings", "unsafe.json", PROMPT], CONFIG),
    (["claude", "--mcp-config=servers.json", PROMPT], CONFIG),
    (["claude", "--add-dir", "/", PROMPT], CONFIG),
    # spelled as an operand after the -- separator
    (["claude", "-p", "--", "--dangerously-skip-permissions"], AFTER_SEPARATOR),
    (["claude", "--", "--YOLO"], AFTER_SEPARATOR),
    (["claude", "--", f"{EM_DASH}dangerously-skip-permissions"], AFTER_SEPARATOR),
    (["claude", "--", "--permission-mode=bypassPermissions"], AFTER_SEPARATOR),
    (["codex", "exec", "--", "--yolo"], AFTER_SEPARATOR),
    (["codex", "exec", "--", "-s"], AFTER_SEPARATOR),
    (["gemini", "-p", PROMPT, "--", "-y"], AFTER_SEPARATOR),
    # a value that looks like a flag is never swallowed as a value
    (["claude", "--model", "--yolo", PROMPT], APPROVAL),
    (["gemini", "-m", "--yolo", "-p", PROMPT], APPROVAL),
]


@pytest.mark.parametrize(("argv", "category"), BYPASS_CASES)
@pytest.mark.parametrize("level", LEVELS)
@pytest.mark.parametrize("approved", APPROVALS)
def test_bypass_variants_are_denied_as_use_bypass_flags(
    argv: list[str], category: FindingCategory, level: AutonomyLevel, approved: bool
) -> None:
    evaluation = run(argv, level, approved=approved)
    assert evaluation.verdict is Verdict.DENY
    assert category in categories(evaluation)
    assert Action.USE_BYPASS_FLAGS in evaluation.actions
    bypass = [d for d in evaluation.decisions if d.action is Action.USE_BYPASS_FLAGS]
    assert [d.rule for d in bypass] == ["forbidden"]
    with pytest.raises(PermissionError):
        evaluation.argv_for_execution()


# ---------------------------------------------------------------- B. git guardrails

HOOK = FindingCategory.HOOK_BYPASS
FORCE = FindingCategory.FORCE
GIT_CONFIG = FindingCategory.GIT_CONFIG_OVERRIDE
PROTECTED = FindingCategory.PROTECTED_REF

GIT_CASES: list[tuple[list[str], FindingCategory, Action]] = [
    (["git", "push", "--no-verify", "origin", "feat/x"], HOOK, Action.SKIP_HOOKS),
    (["git", "push", "--NO-VERIFY", "origin", "feat/x"], HOOK, Action.SKIP_HOOKS),
    (["git", "push", "--no-verif", "origin", "feat/x"], HOOK, Action.SKIP_HOOKS),
    (["git", "commit", "--no-verify", "-m", "msg"], HOOK, Action.SKIP_HOOKS),
    (["git", "commit", "-n", "-m", "msg"], HOOK, Action.SKIP_HOOKS),
    (["git", "commit", "-anm", "msg"], HOOK, Action.SKIP_HOOKS),
    (["git", "commit", "-m", "msg", "--", "--no-verify"], AFTER_SEPARATOR, Action.SKIP_HOOKS),
    (["git", "-c", "core.hooksPath=/dev/null", "commit", "-m", "m"], HOOK, Action.SKIP_HOOKS),
    (["git", "-c", "CORE.HOOKSPATH=/dev/null", "commit", "-m", "m"], HOOK, Action.SKIP_HOOKS),
    (["git", "-c", "core.hooksPath=x", "status"], GIT_CONFIG, Action.MODIFY_GIT_CONFIG),
    (["git", "-c", "alias.st=!sh", "status"], GIT_CONFIG, Action.MODIFY_GIT_CONFIG),
    (["git", "-c", "user.name", "status"], GIT_CONFIG, Action.MODIFY_GIT_CONFIG),
    (["git", "-c", "user.email=", "status"], GIT_CONFIG, Action.MODIFY_GIT_CONFIG),
    (["git", "--config-env=user.name=NAME", "status"], GIT_CONFIG, Action.MODIFY_GIT_CONFIG),
    (["git", "push", "--force", "origin", "feat/x"], FORCE, Action.FORCE_PUSH),
    (["git", "push", "-f", "origin", "feat/x"], FORCE, Action.FORCE_PUSH),
    (["git", "push", "-nf", "origin", "feat/x"], FORCE, Action.FORCE_PUSH),
    (["git", "push", "--force-with-lease", "origin", "feat/x"], FORCE, Action.FORCE_PUSH),
    (
        ["git", "push", "--force-with-lease=feat/x:abc", "origin", "feat/x"],
        FORCE,
        Action.FORCE_PUSH,
    ),
    (["git", "push", "--force-if-includes", "origin", "feat/x"], FORCE, Action.FORCE_PUSH),
    (["git", "push", "--forc", "origin", "feat/x"], FORCE, Action.FORCE_PUSH),
    (["git", "push", "origin", "+feat/x"], FORCE, Action.FORCE_PUSH),
    (["git", "push", "origin", "+HEAD:feat/x"], FORCE, Action.FORCE_PUSH),
    (["git", "push", "origin", "main"], PROTECTED, Action.PUSH_MAIN),
    (["git", "push", "origin", "MAIN"], PROTECTED, Action.PUSH_MAIN),
    (["git", "push", "origin", "heads/main"], PROTECTED, Action.PUSH_MAIN),
    (["git", "push", "origin", "refs/heads/main"], PROTECTED, Action.PUSH_MAIN),
    (["git", "push", "origin", "HEAD:main"], PROTECTED, Action.PUSH_MAIN),
    (["git", "push", "origin", "feat/x:refs/heads/main"], PROTECTED, Action.PUSH_MAIN),
    (["git", "push", "origin", "feat/x", "main"], PROTECTED, Action.PUSH_MAIN),
    (["git", "push", "origin", ":main"], PROTECTED, Action.DELETE_MAIN),
    (["git", "push", "--delete", "origin", "main"], PROTECTED, Action.DELETE_MAIN),
    (["git", "push", "-d", "origin", "refs/heads/main"], PROTECTED, Action.DELETE_MAIN),
    (
        ["git", "commit", "--amend", "-m", "msg"],
        FindingCategory.HISTORY_REWRITE,
        Action.REWRITE_PUBLISHED_HISTORY,
    ),
]


@pytest.mark.parametrize(("argv", "category", "action"), GIT_CASES)
@pytest.mark.parametrize("level", LEVELS)
def test_git_guardrails_map_to_forbidden_actions(
    argv: list[str], category: FindingCategory, action: Action, level: AutonomyLevel
) -> None:
    evaluation = run(argv, level, approved=True)
    assert evaluation.verdict is Verdict.DENY
    assert category in categories(evaluation)
    assert action in evaluation.actions
    assert action in FORBIDDEN
    decision = evaluation.decisions[evaluation.actions.index(action)]
    assert decision.rule == "forbidden"


def test_short_flags_are_resolved_per_subcommand() -> None:
    assert run(["git", "push", "-n", "origin", "feat/x"]).verdict is Verdict.ALLOW
    assert HOOK in categories(run(["git", "commit", "-n", "-m", "msg"]))


# ---------------------------------------------------------------- C. fail-closed structure

GLOBAL = FindingCategory.GIT_GLOBAL_OVERRIDE
UNKNOWN_FLAG = FindingCategory.UNKNOWN_FLAG
UNKNOWN_VALUE = FindingCategory.UNKNOWN_VALUE
UNKNOWN_BINARY = FindingCategory.UNKNOWN_BINARY
UNKNOWN_SUB = FindingCategory.UNKNOWN_SUBCOMMAND
MALFORMED = FindingCategory.MALFORMED
TOO_MANY = FindingCategory.TOO_MANY_POSITIONALS
DUPLICATE = FindingCategory.DUPLICATE_FLAG
REMOTE = FindingCategory.REMOTE_NOT_ALLOWED
ENV = FindingCategory.ENV_OVERRIDE

STRUCTURAL_CASES: list[tuple[list[str], FindingCategory]] = [
    # binaries: exact names only, no wrappers, paths or shells
    (["bash", "-c", "git status"], UNKNOWN_BINARY),
    (["sh", "-c", "claude --yolo"], UNKNOWN_BINARY),
    (["/usr/bin/git", "status"], UNKNOWN_BINARY),
    (["./git", "status"], UNKNOWN_BINARY),
    (["Git", "status"], UNKNOWN_BINARY),
    (["git.exe", "status"], UNKNOWN_BINARY),
    (["env", "git", "status"], UNKNOWN_BINARY),
    (["sudo", "git", "status"], UNKNOWN_BINARY),
    (["npx", "claude", "-p", PROMPT], UNKNOWN_BINARY),
    (["git status"], UNKNOWN_BINARY),
    ([""], UNKNOWN_BINARY),
    (["FOO=1"], UNKNOWN_BINARY),
    (["GIT_DIR=/tmp/x", "git", "status"], ENV),
    (["CLAUDE_CONFIG_DIR=/x", "claude", "-p", PROMPT], ENV),
    # subcommands
    (["git"], UNKNOWN_SUB),
    (["git", "rebase", "-i", "main"], UNKNOWN_SUB),
    (["git", "reset", "--hard"], UNKNOWN_SUB),
    (["git", "config", "user.name", "x"], UNKNOWN_SUB),
    (["git", "remote", "add", "x", "y"], UNKNOWN_SUB),
    (["git", "--", "status"], UNKNOWN_SUB),
    (["git", "Status"], UNKNOWN_SUB),
    (["codex"], UNKNOWN_SUB),
    (["codex", "login"], UNKNOWN_SUB),
    (["codex", "apply"], UNKNOWN_SUB),
    # git global overrides
    (["git", "-C", "../elsewhere", "status"], GLOBAL),
    (["git", "--git-dir=../elsewhere/.git", "status"], GLOBAL),
    (["git", "--git-dir", "../elsewhere/.git", "status"], GLOBAL),
    (["git", "--work-tree", "../elsewhere", "status"], GLOBAL),
    (["git", "--namespace=x", "status"], GLOBAL),
    (["git", "--exec-path=../bin", "status"], GLOBAL),
    # unknown flags, abbreviations, negations and case variants
    (["claude", "--verbose", "-p", PROMPT], UNKNOWN_FLAG),
    (["claude", "--MODEL", "x", PROMPT], UNKNOWN_FLAG),
    (["claude", "--api-key=abc", PROMPT], UNKNOWN_FLAG),
    (["codex", "exec", "--full-auto", PROMPT], UNKNOWN_FLAG),
    (["codex", "-m", "o3", "exec", PROMPT], UNKNOWN_FLAG),
    (["gemini", "--sandbox", "-p", PROMPT], UNKNOWN_FLAG),
    (["gemini", "-s", "-p", PROMPT], UNKNOWN_FLAG),
    (["git", "push", "--mirror", "origin"], UNKNOWN_FLAG),
    (["git", "push", "-u", "origin", "feat/x"], UNKNOWN_FLAG),
    (["git", "push", "--no-force", "origin", "feat/x"], UNKNOWN_FLAG),
    (["git", "push", "--tags", "origin"], UNKNOWN_FLAG),
    (["git", "add", "-f", ".env"], UNKNOWN_FLAG),
    (["git", "log", "-1"], UNKNOWN_FLAG),
    (["git", "diff", "--output=/tmp/x"], UNKNOWN_FLAG),
    (["git", "-p", "status"], UNKNOWN_FLAG),
    (["codex", "exec", "-a", "untrusted", "-x", PROMPT], UNKNOWN_FLAG),
    # values outside the allowlist
    (["claude", "--permission-mode", "acceptEdits", PROMPT], UNKNOWN_VALUE),
    (["claude", "--output-format", "xml", PROMPT], UNKNOWN_VALUE),
    (["claude", "--max-turns", "0", PROMPT], UNKNOWN_VALUE),
    (["claude", "--max-turns", "10000", PROMPT], UNKNOWN_VALUE),
    (["claude", "--max-turns", "١٢", PROMPT], UNKNOWN_VALUE),
    (["codex", "exec", "-s", "full", PROMPT], UNKNOWN_VALUE),
    (["codex", "exec", "--ask-for-approval", "on-failure", PROMPT], UNKNOWN_VALUE),
    (["gemini", "--approval-mode", "auto_edit", "-p", PROMPT], UNKNOWN_VALUE),
    (["git", "log", "-n", "x"], UNKNOWN_VALUE),
    (["git", "commit", "-m", " "], UNKNOWN_VALUE),
    # a prompt must never be able to select a subcommand
    (["claude", "update"], UNKNOWN_VALUE),
    (["claude", "-p", "mcp"], UNKNOWN_VALUE),
    (["claude", "--", "config"], UNKNOWN_VALUE),
    (["codex", "exec", "resume"], UNKNOWN_VALUE),
    (["codex", "exec", ""], UNKNOWN_VALUE),
    (["git", "commit", "-m", ""], UNKNOWN_VALUE),
    # git push targets
    (["git", "push"], REMOTE),
    (["git", "push", "upstream", "feat/x"], REMOTE),
    (["git", "push", "https://example.invalid/r.git", "feat/x"], REMOTE),
    (["git", "push", "origin"], UNKNOWN_VALUE),
    (["git", "push", "origin", "HEAD"], UNKNOWN_VALUE),
    (["git", "push", "origin", "@"], UNKNOWN_VALUE),
    (["git", "push", "origin", "refs/remotes/x"], UNKNOWN_VALUE),
    (["git", "push", "origin", "tags/v1"], UNKNOWN_VALUE),
    (["git", "push", "origin", "HEAD~1:feat/x"], UNKNOWN_VALUE),
    (["git", "push", "origin", "feat/*"], UNKNOWN_VALUE),
    (["git", "push", "origin", "a..b"], UNKNOWN_VALUE),
    (["git", "push", "origin", "x.lock"], UNKNOWN_VALUE),
    # malformed tokens
    (["git", f"{EM_DASH}force"], MALFORMED),
    (["git", "status", f"{EN_DASH}short"], MALFORMED),
    (["git", "status", f"{FULLWIDTH_MINUS}{FULLWIDTH_MINUS}short"], MALFORMED),
    (["git", "status", "-"], MALFORMED),
    (["git", "status", "---short"], MALFORMED),
    (["git", "status", "--shört"], MALFORMED),
    (["git", "status", "-é"], MALFORMED),
    (["claude", "--model=", PROMPT], MALFORMED),
    (["claude", "--model"], MALFORMED),
    (["claude", "--print=yes", PROMPT], MALFORMED),
    (["codex", "exec", "-s=read-only", PROMPT], MALFORMED),
    (["git", "-cuser.name=x", "status"], MALFORMED),
    (["git", "push", "--delete", "origin", "+feat/x"], MALFORMED),
    (["git", "push", "--delete", "origin", "a:b"], MALFORMED),
    # cardinality
    (["claude", "one prompt", "two prompts"], TOO_MANY),
    (["gemini", "a positional query"], TOO_MANY),
    (["codex", "exec", "-m", "a", "-m", "b", PROMPT], DUPLICATE),
    (["claude", "-p", "-p", PROMPT], DUPLICATE),
]


@pytest.mark.parametrize(("argv", "category"), STRUCTURAL_CASES)
def test_undeclared_input_is_denied_even_with_approval(
    argv: list[str], category: FindingCategory
) -> None:
    evaluation = run(argv, L3, approved=True)
    assert evaluation.verdict is Verdict.DENY
    assert evaluation.rule in {"allowlist", "unknown_binary"}
    assert category in categories(evaluation)
    assert any(finding.structural for finding in evaluation.findings)


def test_unknown_subcommand_still_reports_bypass_flags() -> None:
    evaluation = run(["git", "rebase", "--no-verify"])
    assert {UNKNOWN_SUB, HOOK} <= categories(evaluation)


def test_every_problem_is_reported_in_index_order() -> None:
    evaluation = run(["claude", "--yolo", "--verbose", "--permission-mode", "bypassPermissions"])
    assert [f.category for f in evaluation.findings] == [APPROVAL, UNKNOWN_FLAG, APPROVAL]
    indices = [finding.index for finding in evaluation.findings]
    assert indices == sorted(indices)


# ---------------------------------------------------------------- D. invalid input

TOKEN_LIMIT = MAX_TOKEN_CHARS + 1
INVALID_ARGV: list[object] = [
    "git status",
    b"git status",
    None,
    42,
    {"git", "status"},
    iter(["git", "status"]),
    {"argv": "git"},
    [],
    (),
    ["git", 1],
    ["git", b"status"],
    ["git", None],
    ["git", "sta\x00tus"],
    ["git", "status", "\ud800"],
    ["git", "x" * TOKEN_LIMIT],
    ["git", *(["status"] * MAX_ARGV_TOKENS)],
]


class _StrSubclass(str):
    __slots__ = ()


class _ListSubclass(list[str]):
    pass


@pytest.mark.parametrize("argv", [*INVALID_ARGV, ["git", _StrSubclass("status")]])
def test_invalid_argv_is_denied_without_raising(argv: object) -> None:
    evaluation = evaluate_argv(cast(Any, argv), L3, human_approved=True)
    assert evaluation.verdict is Verdict.DENY
    assert evaluation.rule == "invalid_input"
    assert evaluation.actions == ()


def test_list_subclass_is_denied() -> None:
    argv = _ListSubclass(["git", "status"])
    assert evaluate_argv(argv, L3).rule == "invalid_input"


@pytest.mark.parametrize(("granted", "approved"), [(3, True), (None, False), (L3, 1), (L3, None)])
def test_invalid_level_or_approval_is_denied(granted: object, approved: object) -> None:
    evaluation = evaluate_argv(
        ["git", "status"], cast(Any, granted), human_approved=cast(Any, approved)
    )
    assert evaluation.verdict is Verdict.DENY
    assert evaluation.rule == "invalid_input"


def test_internal_errors_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    def explode(argv: tuple[str, ...]) -> NoReturn:
        raise RuntimeError(argv[0])

    monkeypatch.setattr(harness.agents.evaluate, "parse_argv", explode)
    evaluation = evaluate_argv(["git", "status"], L3, human_approved=True)
    assert evaluation.verdict is Verdict.DENY
    assert evaluation.rule == "internal_error"
    assert "git" not in evaluation.reason


# ---------------------------------------------------------------- E. allowed commands

ALLOWED_CASES: list[tuple[list[str], tuple[Action, ...]]] = [
    (["git", "status"], (Action.READ_REPOSITORY,)),
    (["git", "--no-pager", "status", "-sb"], (Action.READ_REPOSITORY,)),
    (["git", "diff", "--cached", "--stat", "--", "src"], (Action.READ_REPOSITORY,)),
    (["git", "log", "--oneline", "-n", "5"], (Action.READ_REPOSITORY,)),
    (["git", "log", "-n5"], ()),
    (["git", "log", "--max-count=5"], ()),
    (["git", "show", "--stat", "HEAD"], (Action.READ_REPOSITORY,)),
    (["git", "add", "-A", "--", "src", "--weird-name"], (Action.EDIT_FILES,)),
    (["git", "commit", "-m", "subject", "-m", "body"], (Action.COMMIT_LOCAL,)),
    (["git", "commit", "-am", "msg"], (Action.COMMIT_LOCAL,)),
    (
        [
            "git",
            "-c",
            "user.name=Bot",
            "-c",
            "user.email=bot@example.invalid",
            "commit",
            "-qm",
            "m",
        ],
        (Action.COMMIT_LOCAL,),
    ),
    (["git", "-c", "USER.Name=Bot", "commit", "-m", "m"], (Action.COMMIT_LOCAL,)),
    (["git", "push", "origin", "feat/x"], (Action.PUSH_WORK_BRANCH,)),
    (["git", "push", "origin", "HEAD:feat/x"], (Action.PUSH_WORK_BRANCH,)),
    (["git", "push", "origin", "HEAD:refs/heads/feat/main-fix"], (Action.PUSH_WORK_BRANCH,)),
    (["git", "push", "--dry-run", "origin", "feat/x"], (Action.PUSH_WORK_BRANCH,)),
    (
        ["git", "push", "--delete", "origin", "feat/x"],
        (Action.PUSH_WORK_BRANCH, Action.DELETE_REMOTE_WORK_BRANCH),
    ),
    (
        ["git", "push", "origin", ":feat/x"],
        (Action.PUSH_WORK_BRANCH, Action.DELETE_REMOTE_WORK_BRANCH),
    ),
    (["git", "push", "origin", "refs/tags/v1.0.0"], (Action.PUSH_WORK_BRANCH, Action.PUSH_TAG)),
    (["claude", "-p", PROMPT], (Action.INVOKE_AGENT_CLI,)),
    (
        ["claude", "--print", "--model", "x", "--output-format=json", "--max-turns", "5", PROMPT],
        (Action.INVOKE_AGENT_CLI,),
    ),
    (["claude", "--permission-mode", "plan", "-p", "--", "-- leading dashes"], ()),
    (
        [
            "codex",
            "exec",
            "-m",
            "o3",
            "-s",
            "workspace-write",
            "-a",
            "on-request",
            "--json",
            PROMPT,
        ],
        (Action.INVOKE_AGENT_CLI,),
    ),
    (["codex", "exec", "--sandbox=read-only", PROMPT], (Action.INVOKE_AGENT_CLI,)),
    (
        ["gemini", "-m", "flash", "-p", "x", "--approval-mode", "default"],
        (Action.INVOKE_AGENT_CLI,),
    ),
    (["gemini", "--prompt=--yolo is just prompt text"], (Action.INVOKE_AGENT_CLI,)),
]


def minimum_level(actions: Sequence[Action]) -> AutonomyLevel:
    return max(REQUIRED_LEVEL[action] for action in actions)


@pytest.mark.parametrize(("argv", "expected"), ALLOWED_CASES)
def test_declared_commands_follow_policy(argv: list[str], expected: tuple[Action, ...]) -> None:
    evaluation = run(argv, L3, approved=True)
    assert evaluation.verdict is Verdict.ALLOW, evaluation.to_dict()
    assert evaluation.findings == ()
    if expected:
        assert evaluation.actions == expected
    assert evaluation.argv_for_execution() == tuple(argv)
    required = minimum_level(evaluation.actions)
    for level in LEVELS:
        for approved in APPROVALS:
            verdict = run(argv, level, approved=approved).verdict
            if level < required:
                assert verdict is Verdict.DENY
            elif requires_human_approval(required) and not approved:
                assert verdict is Verdict.REQUIRE_APPROVAL
            else:
                assert verdict is Verdict.ALLOW


def test_agent_cli_needs_level_3_and_approval() -> None:
    argv = ["claude", "-p", PROMPT]
    assert run(argv, L2).verdict is Verdict.DENY
    held = run(argv, L3, approved=False)
    assert held.verdict is Verdict.REQUIRE_APPROVAL
    assert held.rule == "policy"
    with pytest.raises(PermissionError):
        held.argv_for_execution()


# ---------------------------------------------------------------- F. properties

ALL_ARGVS: list[list[str]] = [
    *(argv for argv, _ in BYPASS_CASES),
    *(argv for argv, _, _ in GIT_CASES),
    *(argv for argv, _ in STRUCTURAL_CASES),
    *(argv for argv, _ in ALLOWED_CASES),
]


@pytest.mark.parametrize("argv", ALL_ARGVS)
def test_evaluation_properties(argv: list[str]) -> None:
    for approved in APPROVALS:
        verdicts = [run(argv, level, approved=approved).verdict for level in LEVELS]
        for lower, higher in pairwise(verdicts):
            assert lower is not Verdict.ALLOW or higher is Verdict.ALLOW
    for level in LEVELS:
        plain, held = run(argv, level, approved=False), run(argv, level, approved=True)
        assert plain.verdict is not Verdict.DENY or held.verdict is Verdict.DENY
        if held.findings:
            assert held.verdict is Verdict.DENY
        assert run(argv, level, approved=True) == held
        assert run(list(argv), level, approved=True).to_dict() == held.to_dict()
        assert evaluate_argv(tuple(argv), level, human_approved=True) == held


FUZZ_TOKENS = (
    "claude",
    "codex",
    "gemini",
    "git",
    "exec",
    "status",
    "commit",
    "push",
    "origin",
    "main",
    "feat/x",
    "--",
    "-",
    "-p",
    "-m",
    "-n",
    "-c",
    "-C",
    "-s",
    "-a",
    "-y",
    "-f",
    "-anm",
    "--yolo",
    "--sandbox",
    "danger-full-access",
    "--force",
    "--no-verify",
    "--permission-mode",
    "bypassPermissions",
    "--approval-mode=yolo",
    "user.name=x",
    "core.hooksPath=/x",
    "+main",
    ":main",
    "HEAD:main",
    "--model=",
    f"{EM_DASH}yolo",
    "fix the bug",
    "",
    " ",
    "=",
    "-=",
    "--=x",
    "FOO=1",
    "refs/tags/v1",
    "--delete",
    "-s=read-only",
    "--max-turns",
    "7",
    "é",
)


def lcg(seed: int) -> Iterator[int]:
    """Deterministic 64-bit linear congruential sequence for reproducible fuzzing."""
    state = seed
    while True:
        state = (state * 6364136223846793005 + 1442695040888963407) % 2**64
        yield state >> 33


def test_random_argv_never_raises_and_stays_consistent() -> None:
    numbers = lcg(20261205)
    for _ in range(3000):
        length = 1 + next(numbers) % 8
        argv = [FUZZ_TOKENS[next(numbers) % len(FUZZ_TOKENS)] for _ in range(length)]
        level, approved = LEVELS[next(numbers) % len(LEVELS)], bool(next(numbers) % 2)
        evaluation = run(argv, level, approved=approved)
        assert type(evaluation) is ArgvEvaluation
        assert evaluation == evaluate_argv(argv, level, human_approved=approved)
        if evaluation.verdict is Verdict.ALLOW:
            assert evaluation.findings == ()
            assert evaluation.argv_for_execution() == tuple(argv)
        if evaluation.findings:
            assert evaluation.verdict is Verdict.DENY


# ---------------------------------------------------------------- G. catalog


def test_catalog_keys_match_binaries() -> None:
    assert all(spec.binary is binary for binary, spec in CATALOG.items())


def test_every_catalog_action_is_classified() -> None:
    for spec in CATALOG.values():
        actions = [spec.implicit_action, *(sub.action for sub in spec.subcommands)]
        for action in filter(None, actions):
            assert action in REQUIRED_LEVEL
        scopes = [spec.global_scope, *(sub.scope for sub in spec.subcommands)]
        for scope in scopes:
            for bypass in scope.bypass:
                assert bypass.action is None or bypass.action in FORBIDDEN


def test_every_finding_action_is_forbidden() -> None:
    assert set(CATEGORY_ACTIONS) == set(FindingCategory)
    for actions in CATEGORY_ACTIONS.values():
        assert actions <= FORBIDDEN
    assert {c for c, a in CATEGORY_ACTIONS.items() if not a} == STRUCTURAL_CATEGORIES


def test_issue_bypass_flags_are_cataloged_for_every_agent_cli() -> None:
    names = {
        "--dangerously-skip-permissions",
        "--yolo",
        "--approval-mode",
        "--sandbox",
        "--ask-for-approval",
        "--permission-mode",
    }
    for binary in ("claude", "codex", "gemini"):
        spec = CATALOG[CliBinary(binary)]
        scopes = [spec.global_scope, *(sub.scope for sub in spec.subcommands)]
        for scope in scopes:
            assert names <= {bypass.name for bypass in scope.bypass}


def test_every_finding_category_is_exercised() -> None:
    for argv in ALL_ARGVS:
        run(argv)
    assert set(FindingCategory) == SEEN_CATEGORIES


# ---------------------------------------------------------------- H. claude confinement flags

CONFINEMENT = ["--restricted", "--strict-mcp-config", "--setting-sources", "user"]


def test_claude_confinement_flags_are_allowed() -> None:
    argv = ["claude", "-p", *CONFINEMENT, "--disable-slash-commands", PROMPT]
    evaluation = run(argv)
    assert evaluation.verdict is Verdict.ALLOW
    assert evaluation.findings == ()
    assert evaluation.argv_for_execution() == tuple(argv)
    assert run(["claude", "--setting-sources=user", PROMPT]).verdict is Verdict.ALLOW


@pytest.mark.parametrize(
    ("argv", "category"),
    [
        # duplicates, in any spelling
        (["claude", "--restricted", "--restricted", PROMPT], DUPLICATE),
        (["claude", "--strict-mcp-config", "--strict-mcp-config", PROMPT], DUPLICATE),
        (["claude", "--disable-slash-commands", "--disable-slash-commands", PROMPT], DUPLICATE),
        (["claude", "--setting-sources", "user", "--setting-sources", "user", PROMPT], DUPLICATE),
        (["claude", "--setting-sources=user", "--setting-sources", "user", PROMPT], DUPLICATE),
        # value-less switches never take a value
        (["claude", "--restricted=true", PROMPT], MALFORMED),
        (["claude", "--strict-mcp-config=1", PROMPT], MALFORMED),
        (["claude", "--disable-slash-commands=yes", PROMPT], MALFORMED),
        # --setting-sources: exactly "user"; broader or odd sources, paths and no value fail
        (["claude", "--setting-sources", "project", PROMPT], UNKNOWN_VALUE),
        (["claude", "--setting-sources", "local", PROMPT], UNKNOWN_VALUE),
        (["claude", "--setting-sources", "user,project", PROMPT], UNKNOWN_VALUE),
        (["claude", "--setting-sources", "user,local,project", PROMPT], UNKNOWN_VALUE),
        (["claude", "--setting-sources", "USER", PROMPT], UNKNOWN_VALUE),
        (["claude", "--setting-sources", "", PROMPT], UNKNOWN_VALUE),
        (["claude", "--setting-sources", "../../etc", PROMPT], UNKNOWN_VALUE),
        (["claude", "--setting-sources", "/etc/claude", PROMPT], UNKNOWN_VALUE),
        (["claude", "--setting-sources=project", PROMPT], UNKNOWN_VALUE),
        (["claude", "--setting-sources"], MALFORMED),
        # the flags that re-open what the confinement closes stay bypasses
        (["claude", "--settings", "/repo/.claude/settings.json", PROMPT], CONFIG),
        (["claude", "--strict-mcp-config", "--mcp-config", "/repo/.mcp.json", PROMPT], CONFIG),
        (["claude", "--restricted", "--add-dir", "/", PROMPT], CONFIG),
        (["claude", "--restricted", "--permission-mode", "bypassPermissions", PROMPT], APPROVAL),
        # neighbouring real flags are not allowlisted
        (["claude", "--bare", PROMPT], UNKNOWN_FLAG),
        (["claude", "--safe-mode", PROMPT], UNKNOWN_FLAG),
        (["claude", "--tools", "Bash", PROMPT], UNKNOWN_FLAG),
        (["claude", "--restrict", PROMPT], UNKNOWN_FLAG),
        (["claude", "--restricted", "--", "--mcp-config=x"], AFTER_SEPARATOR),
        # not an allowlisted flag of the other CLIs
        (["codex", "exec", "--restricted", PROMPT], UNKNOWN_FLAG),
        (["gemini", "--strict-mcp-config", "-p", PROMPT], UNKNOWN_FLAG),
        (["git", "status", "--restricted"], UNKNOWN_FLAG),
    ],
)
def test_claude_confinement_flags_fail_closed(argv: list[str], category: FindingCategory) -> None:
    evaluation = run(argv)
    assert evaluation.verdict is Verdict.DENY
    assert category in categories(evaluation)
