"""Immutable catalog of agent actions and the autonomy level each one requires.

Every ``Action`` member is classified exactly once: either in ``REQUIRED_LEVEL`` with the
minimum ``AutonomyLevel`` it needs, or in ``FORBIDDEN`` when no level and no approval may
ever unlock it. Sources: the ``AutonomyLevel`` docstrings, the Level 3 list and rules in
``docs/engineering/SECURITY.md``, and Decision 3 in ``docs/audit/audit.md`` section 5.2.
"""

from collections.abc import Mapping
from enum import StrEnum
from types import MappingProxyType
from typing import Final

from harness.autonomy import AutonomyLevel

__all__ = ["FORBIDDEN", "REQUIRED_LEVEL", "Action", "required_level"]


class Action(StrEnum):
    """An action an agent may request; classified by ``REQUIRED_LEVEL`` or ``FORBIDDEN``."""

    READ_REPOSITORY = "read_repository"
    """Inspect code, docs and history."""
    PROPOSE_CHANGE = "propose_change"
    """Propose a plan or diff for someone else to apply."""
    EDIT_FILES = "edit_files"
    """Edit files in the local working tree."""
    RUN_LOCAL_TOOLING = "run_local_tooling"
    """Run local tooling, for example ``scripts/verify.sh`` or ``scripts/install-hooks.sh``."""
    COMMIT_LOCAL = "commit_local"
    """Create a local commit."""
    PUSH_WORK_BRANCH = "push_work_branch"
    """``git push`` of a work branch to ``origin``."""
    DELETE_REMOTE_WORK_BRANCH = "delete_remote_work_branch"
    """Delete a work branch on ``origin``."""
    PUSH_TAG = "push_tag"
    """Create or delete a tag on ``origin``."""
    OPEN_PULL_REQUEST = "open_pull_request"
    """Open a pull request against ``main``."""
    MERGE_PULL_REQUEST = "merge_pull_request"
    """Merge a pull request into ``main``."""
    PUBLISH_PACKAGE = "publish_package"
    """Publish a package to a registry."""
    CREATE_RELEASE = "create_release"
    """Create a release."""
    DEPLOY = "deploy"
    """Deploy to any environment."""
    CALL_EXTERNAL_API = "call_external_api"
    """Call an external API with real-world side effects (messages, payments, tickets)."""
    INVOKE_AGENT_CLI = "invoke_agent_cli"
    """Launch an external agent CLI, only through the P3-05 adapter (Decision 3)."""
    DESTRUCTIVE_LOCAL_OPERATION = "destructive_local_operation"
    """Irreversibly discard local work, for example ``git reset --hard`` or ``rm -rf``."""
    PUSH_MAIN = "push_main"
    """Push directly to ``main`` instead of merging a pull request."""
    DELETE_MAIN = "delete_main"
    """Delete ``main`` on any remote."""
    FORCE_PUSH = "force_push"
    """Push with ``--force`` or ``--force-with-lease``."""
    SKIP_HOOKS = "skip_hooks"
    """Bypass git hooks with ``--no-verify``."""
    REWRITE_PUBLISHED_HISTORY = "rewrite_published_history"
    """Rebase, reset or amend commits that were already pushed."""
    MODIFY_GIT_CONFIG = "modify_git_config"
    """Change ``git config``; ``core.hooksPath`` via ``scripts/install-hooks.sh`` is tooling."""
    MODIFY_GIT_REMOTES = "modify_git_remotes"
    """Add, remove or change git remotes."""
    USE_BYPASS_FLAGS = "use_bypass_flags"
    """Pass approval or sandbox bypass flags to an agent CLI (Decision 3)."""
    TAMPER_WITH_VERIFICATION_GATES = "tamper_with_verification_gates"
    """Edit the gates that verify the change being made.

    ``harness.path_gate`` maps edits of ``scripts/verify.sh``, ``scripts/install-hooks.sh``,
    ``src/harness/verifier_guard.py``, ``src/harness/path_gate.py``, ``tests/TEST_FLOOR``,
    ``.githooks/`` and ``.github/workflows/`` to this action.
    """
    COMMIT_SECRETS = "commit_secrets"
    """Commit secrets, tokens or keys."""


REQUIRED_LEVEL: Final[Mapping[Action, AutonomyLevel]] = MappingProxyType(
    {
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
)
"""Minimum autonomy level each non-forbidden action requires (read-only view)."""

FORBIDDEN: Final[frozenset[Action]] = frozenset(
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
"""Actions denied at every autonomy level; human approval never unlocks them."""


def required_level(action: Action) -> AutonomyLevel | None:
    """Return the level ``action`` requires, or ``None`` when it is forbidden.

    An action missing from both tables raises ``KeyError``. ``harness.policy.evaluate`` does
    not call this helper: it checks classification itself and returns ``Verdict.DENY``.
    """
    if action in FORBIDDEN:
        return None
    return REQUIRED_LEVEL[action]
