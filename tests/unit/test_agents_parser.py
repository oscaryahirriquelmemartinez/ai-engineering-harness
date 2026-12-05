"""Parser tokens, model invariants, purity and documentation parity (P3-05, ADR 0006)."""

import ast
import dataclasses
import sys
from pathlib import Path
from typing import Any, cast

import pytest

from harness.actions import Action
from harness.agents import (
    CATALOG,
    CATALOG_VERSION,
    ArgvEvaluation,
    Arity,
    BypassSpec,
    CliBinary,
    CliSpec,
    Finding,
    FindingCategory,
    FlagSpec,
    OptionScope,
    ParsedToken,
    SubcommandSpec,
    TokenKind,
    ValuePolicy,
    evaluate_argv,
    parse_argv,
)
from harness.autonomy import AutonomyLevel
from harness.policy import Verdict, evaluate

REPO_ROOT = Path(__file__).resolve().parents[2]
PACKAGE_DIR = REPO_ROOT / "src" / "harness" / "agents"
ADR_PATH = REPO_ROOT / "docs" / "architecture" / "ADR" / "0006-agent-cli-argv-allowlist.md"
L3 = AutonomyLevel.EXTERNAL_SIDE_EFFECTS


def kinds(argv: list[str]) -> list[tuple[int, TokenKind, tuple[str, ...], bool]]:
    parsed = parse_argv(tuple(argv))
    return [(t.index, t.kind, t.flags, t.has_inline_value) for t in parsed.tokens]


# ---------------------------------------------------------------- A. tokens


def test_long_flag_forms_are_normalized() -> None:
    spaced = kinds(["claude", "--model", "m", "fix the build"])
    inline = kinds(["claude", "--model=m", "fix the build"])
    assert spaced == [
        (0, TokenKind.BINARY, (), False),
        (1, TokenKind.LONG_FLAG, ("--model",), False),
        (2, TokenKind.FLAG_VALUE, (), False),
        (3, TokenKind.POSITIONAL, (), False),
    ]
    assert inline == [
        (0, TokenKind.BINARY, (), False),
        (1, TokenKind.LONG_FLAG, ("--model",), True),
        (2, TokenKind.POSITIONAL, (), False),
    ]


def test_short_clusters_expand_to_catalog_names() -> None:
    assert kinds(["git", "commit", "-am", "msg"]) == [
        (0, TokenKind.BINARY, (), False),
        (1, TokenKind.SUBCOMMAND, (), False),
        (2, TokenKind.SHORT_CLUSTER, ("--all", "--message"), False),
        (3, TokenKind.FLAG_VALUE, (), False),
    ]
    assert kinds(["git", "log", "-n5"])[2] == (2, TokenKind.SHORT_FLAG, ("--max-count",), True)


def test_separator_turns_everything_after_it_into_operands() -> None:
    assert kinds(["git", "add", "--", "-A", "--all"])[2:] == [
        (2, TokenKind.SEPARATOR, (), False),
        (3, TokenKind.POSITIONAL, (), False),
        (4, TokenKind.POSITIONAL, (), False),
    ]


def test_env_assignments_and_global_options_are_typed() -> None:
    parsed = parse_argv(("A=1", "git", "--no-pager", "status"))
    assert [t.kind for t in parsed.tokens] == [
        TokenKind.ENV_ASSIGNMENT,
        TokenKind.BINARY,
        TokenKind.LONG_FLAG,
        TokenKind.SUBCOMMAND,
    ]
    assert parsed.binary is CliBinary.GIT
    assert parsed.subcommand == "status"


def test_unknown_binary_derives_nothing() -> None:
    parsed = parse_argv(("bash", "-c", "git push --force"))
    assert parsed.binary is None
    assert parsed.actions == ()
    assert [f.category for f in parsed.findings] == [FindingCategory.UNKNOWN_BINARY]


def test_findings_are_unique_and_ordered() -> None:
    parsed = parse_argv(("codex", "exec", "-s=", "fix the build"))
    keys = [(f.index, f.category, f.flag) for f in parsed.findings]
    assert len(keys) == len(set(keys))
    assert keys == sorted(keys, key=lambda key: (key[0], list(FindingCategory).index(key[1])))


# ---------------------------------------------------------------- B. model invariants


def test_finding_category_must_match_action() -> None:
    Finding(index=0, category=FindingCategory.FORCE, action=Action.FORCE_PUSH, reason="r")
    with pytest.raises(ValueError, match="cannot derive"):
        Finding(index=0, category=FindingCategory.FORCE, action=None, reason="r")
    with pytest.raises(ValueError, match="cannot derive"):
        Finding(index=0, category=FindingCategory.MALFORMED, action=Action.FORCE_PUSH, reason="r")
    with pytest.raises(ValueError, match="cannot derive"):
        Finding(index=0, category=FindingCategory.FORCE, action=Action.SKIP_HOOKS, reason="r")
    with pytest.raises(ValueError, match="empty"):
        Finding(index=0, category=FindingCategory.MALFORMED, action=None, reason=" ")
    with pytest.raises(ValueError, match="negative"):
        Finding(index=-1, category=FindingCategory.MALFORMED, action=None, reason="r")
    with pytest.raises(TypeError):
        Finding(index=True, category=FindingCategory.MALFORMED, action=None, reason="r")


def test_flag_spec_invariants() -> None:
    with pytest.raises(ValueError, match="ENUM"):
        FlagSpec(name="--x", arity=Arity.ONE, value_policy=ValuePolicy.ENUM)
    with pytest.raises(ValueError, match="ENUM"):
        FlagSpec(name="--x", arity=Arity.ONE, allowed_values=frozenset({"a"}))
    with pytest.raises(ValueError, match="without a value"):
        FlagSpec(name="--x", value_policy=ValuePolicy.INTEGER)
    with pytest.raises(ValueError, match="--long"):
        FlagSpec(name="x")
    with pytest.raises(ValueError, match="--long"):
        FlagSpec(name="-x", short="y")
    with pytest.raises(ValueError, match="ASCII"):
        FlagSpec(name="--x", short="ab")
    with pytest.raises(TypeError):
        FlagSpec(name="--x", repeatable=cast(Any, 1))


def test_bypass_spec_invariants() -> None:
    category, action = FindingCategory.APPROVAL_BYPASS, Action.USE_BYPASS_FLAGS
    with pytest.raises(ValueError, match="case-folded"):
        BypassSpec(
            name="--x",
            category=category,
            action=action,
            arity=Arity.ONE,
            trigger_values=frozenset({"Never"}),
        )
    with pytest.raises(ValueError, match=r"Arity\.ONE"):
        BypassSpec(name="--x", category=category, action=action, trigger_values=frozenset({"n"}))
    with pytest.raises(ValueError, match="cannot derive"):
        BypassSpec(name="--x", category=category, action=Action.FORCE_PUSH)
    with pytest.raises(ValueError, match="bypass_after_separator"):
        BypassSpec(name="--x", category=FindingCategory.BYPASS_AFTER_SEPARATOR, action=action)


def test_scope_and_cli_invariants() -> None:
    bypass = BypassSpec(
        name="--mode", category=FindingCategory.APPROVAL_BYPASS, action=Action.USE_BYPASS_FLAGS
    )
    with pytest.raises(ValueError, match="always bypass"):
        OptionScope(flags=(FlagSpec(name="--mode"),), bypass=(bypass,))
    with pytest.raises(ValueError, match="unique"):
        OptionScope(flags=(FlagSpec(name="--a", short="a"), FlagSpec(name="--b", short="a")))
    trigger = dataclasses.replace(bypass, arity=Arity.ONE, trigger_values=frozenset({"x"}))
    allowed = FlagSpec(
        name="--mode",
        arity=Arity.ONE,
        value_policy=ValuePolicy.ENUM,
        allowed_values=frozenset({"X"}),
    )
    with pytest.raises(ValueError, match="trigger value"):
        OptionScope(flags=(allowed,), bypass=(trigger,))
    with pytest.raises(ValueError, match="negative"):
        OptionScope(max_positionals=-1)
    scope = OptionScope()
    sub = SubcommandSpec(name="s", action=Action.READ_REPOSITORY, scope=scope)
    with pytest.raises(ValueError, match="not both"):
        CliSpec(binary=CliBinary.GIT, global_scope=scope)
    with pytest.raises(ValueError, match="not both"):
        CliSpec(
            binary=CliBinary.GIT,
            global_scope=scope,
            subcommands=(sub,),
            implicit_action=Action.READ_REPOSITORY,
        )
    with pytest.raises(ValueError, match="unique"):
        CliSpec(binary=CliBinary.GIT, global_scope=scope, subcommands=(sub, sub))
    with pytest.raises(ValueError, match="positionals"):
        CliSpec(
            binary=CliBinary.GIT, global_scope=OptionScope(max_positionals=1), subcommands=(sub,)
        )


def test_token_invariants() -> None:
    with pytest.raises(ValueError, match="negative"):
        ParsedToken(index=-1, kind=TokenKind.BINARY)
    with pytest.raises(TypeError):
        ParsedToken(index=0, kind=TokenKind.BINARY, flags=cast(Any, ["--x"]))


def allowed_git_status() -> ArgvEvaluation:
    return evaluate_argv(["git", "status"], L3)


def test_evaluation_rejects_inconsistent_receipts() -> None:
    good = allowed_git_status()
    malformed = Finding(index=1, category=FindingCategory.MALFORMED, action=None, reason="r")
    forced = Finding(index=1, category=FindingCategory.FORCE, action=Action.FORCE_PUSH, reason="r")
    bad_changes: list[tuple[dict[str, Any], str]] = [
        ({"verdict": Verdict.DENY}, "most restrictive"),
        ({"rule": "allowlist"}, "must deny"),
        ({"rule": "unknown_binary", "verdict": Verdict.DENY}, "unknown_binary"),
        ({"rule": "allowlist", "verdict": Verdict.DENY}, "structural"),
        ({"rule": "bogus"}, "rule must be"),
        ({"findings": (malformed,)}, "no structure"),
        ({"findings": (forced,)}, "every finding action"),
        ({"actions": ()}, "one decision per action"),
        ({"actions": (Action.COMMIT_LOCAL,)}, "match actions"),
        ({"decisions": (), "actions": ()}, "needs decisions"),
        ({"human_approved": True}, "match actions"),
        ({"granted": AutonomyLevel.READ_ONLY}, "match actions"),
        ({"argv_length": 3}, "argv_length"),
        ({"reason": ""}, "empty"),
        ({"binary": None}, "needs decisions"),
    ]
    for changes, message in bad_changes:
        with pytest.raises((ValueError, TypeError), match=message):
            dataclasses.replace(good, **changes)


def test_evaluation_actions_must_be_sorted_and_unique() -> None:
    good = allowed_git_status()
    decision = evaluate(Action.READ_REPOSITORY, L3)
    with pytest.raises(ValueError, match="catalog order"):
        dataclasses.replace(
            good,
            actions=(Action.READ_REPOSITORY, Action.READ_REPOSITORY),
            decisions=(decision, decision),
        )


def test_argv_is_hidden_and_only_released_when_allowed() -> None:
    good = allowed_git_status()
    assert good.argv_for_execution() == ("git", "status")
    assert "argv=" not in repr(good)
    assert "argv" not in good.to_dict()
    denied = dataclasses.replace(
        evaluate_argv(["git", "status", "--bogus"], L3), argv=("git", "status", "--bogus")
    )
    with pytest.raises(PermissionError):
        denied.argv_for_execution()


def test_evaluations_are_immutable() -> None:
    good = allowed_git_status()
    with pytest.raises(dataclasses.FrozenInstanceError):
        cast(Any, good).verdict = Verdict.DENY


def test_catalog_is_read_only() -> None:
    with pytest.raises(TypeError):
        cast(Any, CATALOG)[CliBinary.GIT] = None


# ---------------------------------------------------------------- C. purity and documentation

PURE_ALLOWED_IMPORTS = frozenset(
    {
        "collections.abc",
        "dataclasses",
        "enum",
        "json",
        "logging",
        "re",
        "types",
        "typing",
        "harness.actions",
        "harness.autonomy",
        "harness.policy",
    }
)


def imported_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            modules.add(node.module)
    return modules


def package_files() -> list[Path]:
    return sorted(PACKAGE_DIR.glob("*.py"))


def test_package_imports_no_process_file_or_network_module() -> None:
    for path in package_files():
        for module in imported_modules(path):
            allowed = module in PURE_ALLOWED_IMPORTS or module.startswith("harness.agents")
            assert allowed, f"{path.name} imports {module}"
            assert module.split(".")[0] in sys.stdlib_module_names or module.startswith("harness")


def test_package_never_runs_code_or_opens_files() -> None:
    builtins = {"open", "eval", "exec", "compile", "__import__"}
    process = {"system", "popen", "Popen", "run", "call", "check_call", "check_output", "execv"}
    for path in package_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Name):
                assert func.id not in builtins, f"{path.name} calls {func.id}"
            if isinstance(func, ast.Attribute):
                assert func.attr not in process, f"{path.name} calls {func.attr}"
            assert all(keyword.arg != "shell" for keyword in node.keywords), path.name


def test_package_and_tests_carry_no_suppressions_or_markers() -> None:
    forbidden = ("# " + "noqa", "# type" + ": ignore", "TO" + "DO", "FIX" + "ME", "X" + "XX")
    tests = sorted(Path(__file__).parent.glob("test_agents_*.py"))
    for path in [*package_files(), *tests]:
        text = path.read_text(encoding="utf-8")
        assert [marker for marker in forbidden if marker in text] == [], path.name


def test_adr_documents_every_category_binary_and_version() -> None:
    text = ADR_PATH.read_text(encoding="utf-8")
    missing = [c.value for c in FindingCategory if f"`{c.value}`" not in text]
    assert missing == []
    assert all(f"`{binary.value}`" in text for binary in CliBinary)
    assert f"`CATALOG_VERSION` {CATALOG_VERSION}" in text


def test_adr_lists_every_cataloged_bypass_flag() -> None:
    text = ADR_PATH.read_text(encoding="utf-8")
    names = {
        bypass.name
        for spec in CATALOG.values()
        for scope in (spec.global_scope, *(sub.scope for sub in spec.subcommands))
        for bypass in scope.bypass
    }
    assert sorted(name for name in names if f"`{name}" not in text) == []
