import unicodedata
from itertools import product
from pathlib import Path

import pytest

import harness
from harness import Action, AutonomyLevel, Verdict, evaluate
from harness.path_gate import (
    PROTECTED_DIRS,
    PROTECTED_FILES,
    classify_path_edit,
    evaluate_path_edit,
    is_protected_path,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
SECURITY_TEXT = " ".join(
    (REPO_ROOT / "docs" / "engineering" / "SECURITY.md").read_text(encoding="utf-8").split()
)
PROTECTED_SPELLINGS = (
    "scripts/verify.sh",
    "scripts/install-hooks.sh",
    "src/harness/verifier_guard.py",
    "src/harness/path_gate.py",
    "tests/TEST_FLOOR",
    ".githooks/",
    ".github/workflows/",
)
"""How ``SECURITY.md`` rule 8 spells each protected path (directories end with ``/``)."""

EVASIONS = (
    "SCRIPTS/VERIFY.SH",
    "Scripts/Verify.sh",
    "./scripts/verify.sh",
    "scripts//verify.sh",
    "scripts/./verify.sh",
    "docs/../scripts/verify.sh",
    "scripts/verify.sh/",
    "tests/test_floor",
    "TESTS/TEST_FLOOR",
    ".GitHooks/pre-push",
    ".githooks/brand-new-hook",
    ".GITHUB/workflows/ci.yml",
    ".github/Workflows/new.yml",
    "src/Harness/Verifier_Guard.py",
    unicodedata.normalize("NFD", "src/harness/path_gate.py"),
    "scripts",
    "src/harness",
    ".github",
    ".",
)
INVALID_PATHS: tuple[object, ...] = (
    None,
    True,
    False,
    0,
    1,
    1.0,
    b"README.md",
    Path("README.md"),
    ["README.md"],
    "",
    "/etc/passwd",
    "../outside",
    "a/../../outside",
    "docs\\README.md",
    "README.md\x00",
)
ORDINARY_PATHS = (
    "README.md",
    "docs/engineering/QUALITY_GATES.md",
    "src/harness/policy.py",
    "src/harness/actions.py",
    "tests/unit/test_policy.py",
    "scripts/new_tool.sh",
    ".github/pull_request_template.md",
    "pyproject.toml",
)
APPROVALS = (False, True)


class StrSubclass(str):
    __slots__ = ()


def test_public_api_is_exported() -> None:
    assert harness.evaluate_path_edit is evaluate_path_edit
    assert harness.is_protected_path is is_protected_path
    assert {"evaluate_path_edit", "is_protected_path"} <= set(harness.__all__)


@pytest.mark.parametrize("spelling", PROTECTED_SPELLINGS)
def test_security_md_rule_8_lists_every_protected_path(spelling: str) -> None:
    assert f"`{spelling}`" in SECURITY_TEXT


def test_protected_sets_match_security_md() -> None:
    files = {s for s in PROTECTED_SPELLINGS if not s.endswith("/")}
    dirs = {s.rstrip("/") for s in PROTECTED_SPELLINGS if s.endswith("/")}
    assert {path.casefold() for path in files} == PROTECTED_FILES
    assert {path.casefold() for path in dirs} == PROTECTED_DIRS


@pytest.mark.parametrize(
    ("path", "granted", "human_approved"),
    list(product((*PROTECTED_SPELLINGS, *EVASIONS), AutonomyLevel, APPROVALS)),
)
def test_protected_paths_are_denied_at_every_level_even_with_approval(
    path: str, granted: AutonomyLevel, human_approved: bool
) -> None:
    decision = evaluate_path_edit(path, granted, human_approved=human_approved)
    assert decision.verdict is Verdict.DENY
    assert decision.rule == "forbidden"
    assert decision.action is Action.TAMPER_WITH_VERIFICATION_GATES


@pytest.mark.parametrize("path", [*INVALID_PATHS, StrSubclass("README.md")])
def test_invalid_paths_fail_closed(path: object) -> None:
    assert classify_path_edit(path) is Action.TAMPER_WITH_VERIFICATION_GATES
    decision = evaluate_path_edit(path, AutonomyLevel.EXTERNAL_SIDE_EFFECTS, human_approved=True)
    assert decision.verdict is Verdict.DENY


@pytest.mark.parametrize(
    ("path", "granted", "human_approved"),
    list(product(ORDINARY_PATHS, AutonomyLevel, APPROVALS)),
)
def test_ordinary_paths_follow_edit_files_policy(
    path: str, granted: AutonomyLevel, human_approved: bool
) -> None:
    assert classify_path_edit(path) is Action.EDIT_FILES
    decision = evaluate_path_edit(path, granted, human_approved=human_approved)
    expected = evaluate(Action.EDIT_FILES, granted, human_approved=human_approved)
    assert decision == expected


@pytest.mark.parametrize(
    ("granted", "human_approved"),
    [
        (True, False),
        (3, True),
        (AutonomyLevel.EXTERNAL_SIDE_EFFECTS, 1),
        (AutonomyLevel.EXTERNAL_SIDE_EFFECTS, "yes"),
        (None, True),
    ],
)
def test_bool_as_int_and_int_as_bool_are_denied(granted: object, human_approved: object) -> None:
    decision = evaluate_path_edit(
        "README.md",
        granted,  # type: ignore[arg-type]
        human_approved=human_approved,  # type: ignore[arg-type]
    )
    assert decision.verdict is Verdict.DENY
    assert decision.rule == "invalid_input"


def test_classify_never_raises_on_hostile_objects() -> None:
    class Hostile:
        def __eq__(self, other: object) -> bool:
            raise RuntimeError("boom")

        __hash__ = None  # type: ignore[assignment]

    assert classify_path_edit(Hostile()) is Action.TAMPER_WITH_VERIFICATION_GATES
