import os
import shutil
import subprocess
from pathlib import Path

import pytest

from harness import Action, AutonomyLevel, Verdict, evaluate

REPO_ROOT = Path(__file__).resolve().parents[2]
PRE_PUSH = REPO_ROOT / ".githooks" / "pre-push"
ZERO_SHA = "0" * 40
BLOCKED_EXIT_CODE = 1


def _isolated_git_env() -> dict[str, str]:
    return {
        **{key: value for key, value in os.environ.items() if not key.startswith("GIT_")},
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }


def _git(repo: Path, *args: str) -> str:
    git = shutil.which("git")
    assert git is not None, "git must be installed to test hooks"
    result = subprocess.run(
        [
            git,
            "-C",
            str(repo),
            "-c",
            "user.name=Hook Test",
            "-c",
            "user.email=hook@test.invalid",
            *args,
        ],
        check=True,
        capture_output=True,
        text=True,
        env=_isolated_git_env(),
    )
    return result.stdout.strip()


def _run_pre_push(repo: Path, stdin: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(PRE_PUSH), "origin", "https://example.invalid/repo.git"],
        cwd=repo,
        input=stdin,
        capture_output=True,
        text=True,
        check=False,
        env=_isolated_git_env(),
    )


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    _git(tmp_path, "init", "--quiet", "--initial-branch=work")
    _git(tmp_path, "commit", "--quiet", "--allow-empty", "--message=first")
    _git(tmp_path, "commit", "--quiet", "--allow-empty", "--message=second")
    return tmp_path


def test_pre_push_is_executable() -> None:
    assert os.access(PRE_PUSH, os.X_OK)


@pytest.mark.parametrize(
    "stdin_template",
    [
        pytest.param("refs/heads/main {head} refs/heads/main {zero}\n", id="push-main"),
        pytest.param("refs/heads/work {head} refs/heads/main {head}\n", id="push-branch-to-main"),
        pytest.param("(delete) {zero} refs/heads/main {head}\n", id="delete-main"),
        pytest.param(
            "refs/heads/work {head} refs/heads/work {zero}\n"
            "refs/heads/work {head} refs/heads/main {head}\n",
            id="main-among-several-refs",
        ),
    ],
)
def test_pre_push_blocks_main(repo: Path, stdin_template: str) -> None:
    head = _git(repo, "rev-parse", "HEAD")
    result = _run_pre_push(repo, stdin_template.format(head=head, zero=ZERO_SHA))
    assert result.returncode == BLOCKED_EXIT_CODE
    assert "BLOCKED push or deletion of refs/heads/main" in result.stderr


def test_pre_push_blocks_ref_that_is_not_head(repo: Path) -> None:
    previous = _git(repo, "rev-parse", "HEAD~1")
    result = _run_pre_push(repo, f"refs/heads/old {previous} refs/heads/old {ZERO_SHA}\n")
    assert result.returncode == BLOCKED_EXIT_CODE
    assert "is not HEAD" in result.stderr


def test_pre_push_blocks_dirty_working_tree(repo: Path) -> None:
    head = _git(repo, "rev-parse", "HEAD")
    (repo / "uncommitted.txt").write_text("pending change\n")
    result = _run_pre_push(repo, f"refs/heads/work {head} refs/heads/work {ZERO_SHA}\n")
    assert result.returncode == BLOCKED_EXIT_CODE
    assert "working tree is not clean" in result.stderr


def test_pre_push_allows_deleting_work_branch_without_verify(repo: Path) -> None:
    head = _git(repo, "rev-parse", "HEAD")
    result = _run_pre_push(repo, f"(delete) {ZERO_SHA} refs/heads/old {head}\n")
    assert result.returncode == 0
    assert "verify.sh" not in result.stderr


HOOK_POLICY_COEXISTENCE: list[tuple[str, str, Action, int, Verdict]] = [
    (
        "push-main",
        "refs/heads/main {head} refs/heads/main {zero}\n",
        Action.PUSH_MAIN,
        BLOCKED_EXIT_CODE,
        Verdict.DENY,
    ),
    (
        "push-branch-to-main",
        "refs/heads/work {head} refs/heads/main {head}\n",
        Action.PUSH_MAIN,
        BLOCKED_EXIT_CODE,
        Verdict.DENY,
    ),
    (
        "delete-main",
        "(delete) {zero} refs/heads/main {head}\n",
        Action.DELETE_MAIN,
        BLOCKED_EXIT_CODE,
        Verdict.DENY,
    ),
    (
        "delete-work-branch",
        "(delete) {zero} refs/heads/old {head}\n",
        Action.DELETE_REMOTE_WORK_BRANCH,
        0,
        Verdict.ALLOW,
    ),
]
"""Shared ``stdin -> Action`` table: each hook input and the catalog action it represents.

The Bash hook and ``evaluate()`` are independent implementations (ADR 0002); this table is
the single place that states which action each pushed ref update is, so the two cannot
drift on these scenarios. The hook cannot see approval, so ``evaluate()`` is asked at full
autonomy with approval: the most permissive input the policy accepts.
"""


@pytest.mark.parametrize(
    ("stdin_template", "action", "hook_exit", "verdict"),
    [pytest.param(*row[1:], id=row[0]) for row in HOOK_POLICY_COEXISTENCE],
)
def test_hook_and_policy_coexist_on_shared_scenarios(
    repo: Path, stdin_template: str, action: Action, hook_exit: int, verdict: Verdict
) -> None:
    head = _git(repo, "rev-parse", "HEAD")
    hook = _run_pre_push(repo, stdin_template.format(head=head, zero=ZERO_SHA))
    decision = evaluate(action, AutonomyLevel.EXTERNAL_SIDE_EFFECTS, human_approved=True)
    assert (hook.returncode, decision.verdict) == (hook_exit, verdict)


def test_isolated_git_env_strips_ambient_git_vars(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GIT_DIR", "/nonexistent/git-dir")
    monkeypatch.setenv("GIT_WORK_TREE", "/nonexistent/work-tree")
    env = _isolated_git_env()
    assert "GIT_DIR" not in env
    assert "GIT_WORK_TREE" not in env
    assert env["GIT_CONFIG_GLOBAL"] == os.devnull
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"


def test_pre_push_from_worktree_strips_git_local_env_vars(tmp_path: Path) -> None:
    """A real git push from a linked worktree must not leak GIT_DIR into verify.sh."""
    git = shutil.which("git")
    assert git is not None, "git must be installed to test hooks"

    remote = tmp_path / "remote.git"
    remote.mkdir()
    _git(remote, "init", "--quiet", "--bare")

    main_repo = tmp_path / "main-repo"
    main_repo.mkdir()
    _git(main_repo, "init", "--quiet", "--initial-branch=main")
    _git(main_repo, "commit", "--quiet", "--allow-empty", "--message=init")
    _git(main_repo, "remote", "add", "origin", str(remote))
    _git(main_repo, "push", "--quiet", "-u", "origin", "main")
    _git(main_repo, "config", "core.hooksPath", str(PRE_PUSH.parent))

    worktree = tmp_path / "worktree"
    _git(main_repo, "worktree", "add", "--quiet", "-b", "work", str(worktree))

    verify_stub = worktree / "scripts" / "verify.sh"
    verify_stub.parent.mkdir(parents=True)
    verify_stub.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        ': > "$DUMP_FILE"\n'
        "for var in GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR GIT_PREFIX; do\n"
        '  if [[ -n "${!var+set}" ]]; then\n'
        '    echo "$var=${!var}" >> "$DUMP_FILE"\n'
        "  fi\n"
        "done\n"
        'git init --quiet --bare "$SCRATCH_DIR"\n',
        encoding="utf-8",
    )
    verify_stub.chmod(0o755)
    _git(worktree, "add", "scripts/verify.sh")
    _git(worktree, "commit", "--quiet", "--message=add stub verify")

    env_dump = tmp_path / "leaked_vars.txt"
    scratch = tmp_path / "scratch"
    push = subprocess.run(
        [git, "-C", str(worktree), "push", "origin", "work"],
        capture_output=True,
        text=True,
        check=False,
        env={
            **_isolated_git_env(),
            "DUMP_FILE": str(env_dump),
            "SCRATCH_DIR": str(scratch),
        },
    )

    assert push.returncode == 0, push.stderr
    assert "pre-push: running ./scripts/verify.sh on" in push.stderr
    assert env_dump.read_text(encoding="utf-8") == ""
    assert _git(main_repo, "config", "--bool", "core.bare") == "false"
    assert _git(main_repo, "branch", "--show-current") == "main"
    assert _git(scratch, "config", "--bool", "core.bare") == "true"
