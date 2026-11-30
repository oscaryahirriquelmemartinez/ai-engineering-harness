import re
from pathlib import Path
from typing import cast

import pytest

from harness import Action, AutonomyLevel, required_level, requires_human_approval
from harness.actions import FORBIDDEN, REQUIRED_LEVEL

REPO_ROOT = Path(__file__).resolve().parents[2]
SECURITY_TEXT = " ".join(
    (REPO_ROOT / "docs" / "engineering" / "SECURITY.md").read_text(encoding="utf-8").split()
)
SNAKE_CASE = re.compile(r"^[a-z][a-z0-9_]*$")

EXPECTED_REQUIRED_LEVEL: dict[Action, AutonomyLevel] = {
    Action.READ_REPOSITORY: AutonomyLevel.READ_ONLY,
    Action.PROPOSE_CHANGE: AutonomyLevel.SUGGEST,
    Action.EDIT_FILES: AutonomyLevel.EXECUTE_LOCAL,
    Action.RUN_LOCAL_TOOLING: AutonomyLevel.EXECUTE_LOCAL,
    Action.COMMIT_LOCAL: AutonomyLevel.EXECUTE_LOCAL,
    Action.PUSH_WORK_BRANCH: AutonomyLevel.EXTERNAL_SIDE_EFFECTS,
    Action.DELETE_REMOTE_WORK_BRANCH: AutonomyLevel.EXTERNAL_SIDE_EFFECTS,
    Action.PUSH_TAG: AutonomyLevel.EXTERNAL_SIDE_EFFECTS,
    Action.OPEN_PULL_REQUEST: AutonomyLevel.EXTERNAL_SIDE_EFFECTS,
    Action.MERGE_PULL_REQUEST: AutonomyLevel.EXTERNAL_SIDE_EFFECTS,
    Action.PUBLISH_PACKAGE: AutonomyLevel.EXTERNAL_SIDE_EFFECTS,
    Action.CREATE_RELEASE: AutonomyLevel.EXTERNAL_SIDE_EFFECTS,
    Action.DEPLOY: AutonomyLevel.EXTERNAL_SIDE_EFFECTS,
    Action.CALL_EXTERNAL_API: AutonomyLevel.EXTERNAL_SIDE_EFFECTS,
    Action.INVOKE_AGENT_CLI: AutonomyLevel.EXTERNAL_SIDE_EFFECTS,
    Action.DESTRUCTIVE_LOCAL_OPERATION: AutonomyLevel.EXTERNAL_SIDE_EFFECTS,
}
"""Independent golden copy of ``REQUIRED_LEVEL``; a reclassification must edit both."""

EXPECTED_FORBIDDEN: frozenset[Action] = frozenset(
    {
        Action.PUSH_MAIN,
        Action.DELETE_MAIN,
        Action.FORCE_PUSH,
        Action.SKIP_HOOKS,
        Action.REWRITE_PUBLISHED_HISTORY,
        Action.MODIFY_GIT_CONFIG,
        Action.MODIFY_GIT_REMOTES,
        Action.USE_BYPASS_FLAGS,
        Action.TAMPER_WITH_VERIFICATION_GATES,
        Action.COMMIT_SECRETS,
    }
)
"""Independent golden copy of ``FORBIDDEN``."""

LEVEL_3_EVIDENCE: dict[Action, str] = {
    Action.PUSH_WORK_BRANCH: "`git push` to any remote",
    Action.DELETE_REMOTE_WORK_BRANCH: "deleting remote branches",
    Action.PUSH_TAG: "remote branches and tags",
    Action.OPEN_PULL_REQUEST: "Opening pull requests",
    Action.MERGE_PULL_REQUEST: "Merging pull requests",
    Action.PUBLISH_PACKAGE: "Publishing packages",
    Action.CREATE_RELEASE: "creating releases",
    Action.DEPLOY: "deploying",
    Action.CALL_EXTERNAL_API: "Calling external APIs with real-world side effects",
    Action.INVOKE_AGENT_CLI: "Invoking an external agent CLI",
    Action.DESTRUCTIVE_LOCAL_OPERATION: "Destructive local operations",
}
"""Phrase in SECURITY.md that places each Level 3 action in the Level 3 list."""

FORBIDDEN_EVIDENCE: dict[Action, str] = {
    Action.PUSH_MAIN: "Never push to or delete `main`",
    Action.DELETE_MAIN: "Never push to or delete `main`",
    Action.FORCE_PUSH: "`--force-with-lease`",
    Action.SKIP_HOOKS: "`--no-verify`",
    Action.REWRITE_PUBLISHED_HISTORY: "Never rewrite published history",
    Action.MODIFY_GIT_CONFIG: "Agents never modify `git config`",
    Action.MODIFY_GIT_REMOTES: "agents never add or change remotes",
    Action.USE_BYPASS_FLAGS: "`--dangerously-bypass-approvals-and-sandbox`",
    Action.TAMPER_WITH_VERIFICATION_GATES: "Never edit the verification gates",
    Action.COMMIT_SECRETS: "Never commit secrets",
}
"""Phrase in SECURITY.md that states each absolute prohibition."""


def test_required_level_equals_golden_table() -> None:
    assert dict(REQUIRED_LEVEL) == EXPECTED_REQUIRED_LEVEL


def test_forbidden_equals_golden_set() -> None:
    assert FORBIDDEN == EXPECTED_FORBIDDEN


def test_partition_is_exhaustive() -> None:
    assert set(REQUIRED_LEVEL) | FORBIDDEN == set(Action)


def test_partition_is_disjoint() -> None:
    assert set(REQUIRED_LEVEL).isdisjoint(FORBIDDEN)


@pytest.mark.parametrize("action", list(Action))
def test_required_level_is_none_only_for_forbidden(action: Action) -> None:
    assert (required_level(action) is None) == (action in FORBIDDEN)


@pytest.mark.parametrize("action", sorted(REQUIRED_LEVEL))
def test_required_level_matches_table(action: Action) -> None:
    assert required_level(action) is REQUIRED_LEVEL[action]


@pytest.mark.parametrize("action", list(Action))
def test_action_value_is_snake_case_name(action: Action) -> None:
    assert SNAKE_CASE.match(action.value)
    assert action.value == action.name.lower()


def test_required_level_table_is_read_only() -> None:
    writable_view = cast("dict[Action, AutonomyLevel]", REQUIRED_LEVEL)
    with pytest.raises(TypeError):
        writable_view[Action.DEPLOY] = AutonomyLevel.READ_ONLY


def test_forbidden_set_is_immutable() -> None:
    assert isinstance(FORBIDDEN, frozenset)


def test_agent_cli_invocation_is_level_3() -> None:
    assert REQUIRED_LEVEL[Action.INVOKE_AGENT_CLI] is AutonomyLevel.EXTERNAL_SIDE_EFFECTS


def test_bypass_flags_and_gate_tampering_are_forbidden() -> None:
    assert {Action.USE_BYPASS_FLAGS, Action.TAMPER_WITH_VERIFICATION_GATES} <= FORBIDDEN


def test_level_3_evidence_covers_exactly_the_level_3_actions() -> None:
    level_3 = {action for action, level in REQUIRED_LEVEL.items() if requires_human_approval(level)}
    assert set(LEVEL_3_EVIDENCE) == level_3


@pytest.mark.parametrize(("action", "phrase"), sorted(LEVEL_3_EVIDENCE.items()))
def test_level_3_action_is_documented_in_security_policy(action: Action, phrase: str) -> None:
    assert phrase in SECURITY_TEXT, f"{action}: SECURITY.md lacks {phrase!r}"


def test_forbidden_evidence_covers_exactly_the_forbidden_actions() -> None:
    assert set(FORBIDDEN_EVIDENCE) == FORBIDDEN


@pytest.mark.parametrize(("action", "phrase"), sorted(FORBIDDEN_EVIDENCE.items()))
def test_forbidden_action_is_documented_in_security_policy(action: Action, phrase: str) -> None:
    assert phrase in SECURITY_TEXT, f"{action}: SECURITY.md lacks {phrase!r}"
