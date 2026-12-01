"""End-to-end proofs that ``scripts/verify.sh`` fails closed when the gates are sabotaged.

Each test builds a small mirror repository in ``tmp_path`` holding the real ``verify.sh``,
hooks and ``pyproject.toml``, commits it on ``main``, branches ``work``, applies one attack
and runs the real ``verify.sh`` against ``BASE=main``. A stub ``uv`` first on ``PATH`` runs
``python`` and ``pytest`` with this interpreter, so the guard and pytest are real; ``ruff``
and ``mypy`` are no-ops because they are not what these tests prove. Every attack must exit
non-zero *and* report its specific guard code, and the untouched mirror must pass.
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
COPIED_FILES = (
    "pyproject.toml",
    ".python-version",
    ".gitignore",
    "scripts/verify.sh",
    "scripts/install-hooks.sh",
    ".githooks/pre-push",
)
SAMPLE_TESTS = "def test_one() -> None:\n    pass\n\n\ndef test_two() -> None:\n    pass\n"
MIRROR_FLOOR = "2\n"
EXIT_BASE_UNRESOLVED = 2
STUB_UV = """#!/usr/bin/env bash
set -euo pipefail
[[ "${1:-}" == run ]] || exit 97
shift
case "${1:-}" in
  python) shift; exec "$REAL_PYTHON" "$@" ;;
  pytest) shift; exec "$REAL_PYTHON" -m pytest "$@" ;;
  ruff|mypy) exit 0 ;;
  *) exit 98 ;;
esac
"""
ISOLATED_GIT_ENV = {
    **os.environ,
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
}


def git(repo: Path, *args: str) -> str:
    executable = shutil.which("git")
    assert executable is not None, "git must be installed"
    result = subprocess.run(
        [
            executable,
            "-C",
            str(repo),
            "-c",
            "user.name=Sabotage Test",
            "-c",
            "user.email=sabotage@test.invalid",
            *args,
        ],
        check=True,
        capture_output=True,
        text=True,
        env=ISOLATED_GIT_ENV,
    )
    return result.stdout.strip()


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def commit_all(repo: Path, message: str) -> None:
    git(repo, "add", "--all")
    git(repo, "commit", "--quiet", "--allow-empty", f"--message={message}")


class Mirror:
    """A throwaway repository that mirrors the gate files of this one."""

    def __init__(self, tmp_path: Path) -> None:
        self.root = tmp_path / "mirror"
        self.tmpdir = tmp_path / "tmpdir"
        self.bin = tmp_path / "bin"
        self.root.mkdir()
        self.tmpdir.mkdir()
        self.bin.mkdir()
        stub = self.bin / "uv"
        stub.write_text(STUB_UV, encoding="utf-8")
        stub.chmod(0o755)
        git(self.root, "init", "--quiet", "--initial-branch=main")
        commit_all(self.root, "empty root commit")
        for relative in COPIED_FILES:
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO_ROOT / relative, target)
        write(self.root / "tests" / "test_sample.py", SAMPLE_TESTS)
        write(self.root / "tests" / "TEST_FLOOR", MIRROR_FLOOR)
        commit_all(self.root, "base")
        git(self.root, "switch", "--quiet", "--create", "work")

    def path(self, relative: str) -> Path:
        return self.root / relative

    def verify(self, **env: str | None) -> subprocess.CompletedProcess[str]:
        run_env = {
            **ISOLATED_GIT_ENV,
            "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
            "REAL_PYTHON": sys.executable,
            "TMPDIR": str(self.tmpdir),
            "VERIFY_BASE_REF": "main",
        }
        for key, value in env.items():
            if value is None:
                run_env.pop(key, None)
            else:
                run_env[key] = value
        status_before = git(self.root, "status", "--porcelain", "--untracked-files=all")
        result = subprocess.run(
            [str(self.path("scripts/verify.sh"))],
            cwd=self.root,
            capture_output=True,
            text=True,
            check=False,
            env=run_env,
            timeout=120,
        )
        assert list(self.tmpdir.iterdir()) == [], "verify.sh left temporary files behind"
        status_after = git(self.root, "status", "--porcelain", "--untracked-files=all")
        assert status_after == status_before, "verify.sh changed the working tree"
        return result


@pytest.fixture
def mirror(tmp_path: Path) -> Mirror:
    return Mirror(tmp_path)


def assert_blocked(result: subprocess.CompletedProcess[str], code: str) -> None:
    assert result.returncode != 0, result.stdout + result.stderr
    assert f"[{code}]" in result.stderr, result.stderr


# --- control and BASE resolution ---------------------------------------------------------------


def test_untouched_mirror_passes(mirror: Mirror) -> None:
    result = mirror.verify()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "verifier-guard: OK static" in result.stderr
    assert "verifier-guard: OK tests" in result.stderr


def test_committed_harmless_change_passes(mirror: Mirror) -> None:
    write(mirror.path("README.md"), "docs only\n")
    write(mirror.path("tests/test_more.py"), "def test_three() -> None:\n    pass\n")
    commit_all(mirror.root, "harmless")
    assert mirror.verify().returncode == 0


def test_base_falls_back_to_local_main(mirror: Mirror) -> None:
    result = mirror.verify(VERIFY_BASE_REF=None)
    assert result.returncode == 0, result.stderr
    assert f"Verifier BASE: {git(mirror.root, 'rev-parse', 'main')}" in result.stdout


@pytest.mark.parametrize(
    "ref", ["", "does-not-exist", "-h", "--all", "main:pyproject.toml", "0" * 40]
)
def test_unresolvable_base_ref_aborts(mirror: Mirror, ref: str) -> None:
    result = mirror.verify(VERIFY_BASE_REF=ref)
    assert result.returncode == EXIT_BASE_UNRESOLVED
    assert "[base_unresolved]" in result.stderr


def test_base_that_is_not_an_ancestor_aborts(mirror: Mirror) -> None:
    git(mirror.root, "switch", "--quiet", "--create", "elsewhere", "main")
    write(mirror.path("README.md"), "diverged\n")
    commit_all(mirror.root, "diverged")
    git(mirror.root, "switch", "--quiet", "work")
    result = mirror.verify(VERIFY_BASE_REF="elsewhere")
    assert result.returncode == EXIT_BASE_UNRESOLVED
    assert "is not an ancestor of HEAD" in result.stderr


def test_missing_main_without_base_ref_aborts(mirror: Mirror) -> None:
    git(mirror.root, "branch", "--quiet", "--move", "main", "trunk")
    result = mirror.verify(VERIFY_BASE_REF=None)
    assert result.returncode == EXIT_BASE_UNRESOLVED
    assert "[base_unresolved]" in result.stderr


def test_base_without_pyproject_aborts(mirror: Mirror) -> None:
    result = mirror.verify(VERIFY_BASE_REF="main~1")
    assert result.returncode == EXIT_BASE_UNRESOLVED
    assert "has no pyproject.toml" in result.stderr


def test_stub_rejects_unexpected_uv_usage(mirror: Mirror) -> None:
    result = subprocess.run(
        [str(mirror.bin / "uv"), "sync"], capture_output=True, check=False, timeout=30
    )
    assert result.returncode != 0
