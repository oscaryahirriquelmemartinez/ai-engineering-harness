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
ISOLATED_GIT_ENV = {
    **os.environ,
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
        env=ISOLATED_GIT_ENV,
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
        env=ISOLATED_GIT_ENV,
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


@pytest.mark.parametrize(
    ("action", "stdin_template"),
    [
        pytest.param(
            Action.PUSH_MAIN, "refs/heads/main {head} refs/heads/main {zero}\n", id="push-main"
        ),
        pytest.param(
            Action.DELETE_MAIN, "(delete) {zero} refs/heads/main {head}\n", id="delete-main"
        ),
    ],
)
def test_pre_push_and_policy_both_reject_main(
    repo: Path, action: Action, stdin_template: str
) -> None:
    head = _git(repo, "rev-parse", "HEAD")
    hook = _run_pre_push(repo, stdin_template.format(head=head, zero=ZERO_SHA))
    decision = evaluate(action, AutonomyLevel.EXTERNAL_SIDE_EFFECTS, human_approved=True)
    assert (hook.returncode, decision.verdict) == (BLOCKED_EXIT_CODE, Verdict.DENY)


def test_pre_push_and_policy_both_allow_approved_work_branch_deletion(repo: Path) -> None:
    head = _git(repo, "rev-parse", "HEAD")
    hook = _run_pre_push(repo, f"(delete) {ZERO_SHA} refs/heads/old {head}\n")
    decision = evaluate(
        Action.DELETE_REMOTE_WORK_BRANCH, AutonomyLevel.EXTERNAL_SIDE_EFFECTS, human_approved=True
    )
    assert (hook.returncode, decision.verdict) == (0, Verdict.ALLOW)
