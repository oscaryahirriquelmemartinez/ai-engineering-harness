"""End-to-end proofs that ``scripts/verify.sh`` fails closed when the gates are sabotaged.

Each test builds a small mirror repository in ``tmp_path`` holding the real ``verify.sh``,
hooks and ``pyproject.toml``, commits it on ``main``, branches ``work``, applies one attack
and runs the real ``verify.sh`` against ``BASE=main``. A stub ``uv`` first on ``PATH`` runs
``python`` and ``pytest`` with this interpreter, so the guard and pytest are real; ``ruff``
and ``mypy`` are no-ops because they are not what these tests prove. ``GUARD_PYTHON`` swaps
the interpreter behind ``uv run python`` for one with an editable-install ``.pth``, as uv
creates it, to prove the guard ignores ``site``. Every attack must exit
non-zero *and* report its specific guard code, and the untouched mirror must pass.
"""

import os
import py_compile
import shutil
import subprocess
import sys
import textwrap
from collections.abc import Callable
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
COPIED_FILES = (
    "pyproject.toml",
    "uv.lock",
    ".python-version",
    ".gitignore",
    "scripts/verify.sh",
    "scripts/install-hooks.sh",
    ".githooks/pre-push",
    "src/harness/verifier_guard.py",
)
SAMPLE_TESTS = "def test_one() -> None:\n    pass\n\n\ndef test_two() -> None:\n    pass\n"
MIRROR_FLOOR = "2\n"
EXIT_BASE_UNRESOLVED = 2
STUB_UV = """#!/usr/bin/env bash
set -euo pipefail
[[ "${1:-}" == run ]] || exit 97
shift
while [[ "${1:-}" == --* ]]; do
  case "$1" in
    --no-config | --no-project) shift ;;
    --python) shift 2 ;;
    *) exit 96 ;;
  esac
done
case "${1:-}" in
  python) shift; exec "${GUARD_PYTHON:-$REAL_PYTHON}" "$@" ;;
  pytest) shift; exec "$REAL_PYTHON" -m pytest "$@" ;;
  ruff|mypy) exit 0 ;;
  *) exit 98 ;;
esac
"""
ISOLATED_GIT_ENV = {
    **{key: value for key, value in os.environ.items() if not key.startswith("GIT_")},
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


def build_template(root: Path) -> None:
    """Create the mirror once: an empty root commit, then the gate files on ``main``."""
    root.mkdir()
    git(root, "init", "--quiet", "--initial-branch=main")
    commit_all(root, "empty root commit")
    for relative in COPIED_FILES:
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO_ROOT / relative, target)
    write(root / "tests" / "test_sample.py", SAMPLE_TESTS)
    write(root / "tests" / "TEST_FLOOR", MIRROR_FLOOR)
    commit_all(root, "base")
    git(root, "switch", "--quiet", "--create", "work")


class Mirror:
    """A throwaway copy of the template repository, with its own stub ``uv`` and ``TMPDIR``."""

    def __init__(self, tmp_path: Path, template: Path) -> None:
        self.root = tmp_path / "mirror"
        self.tmpdir = tmp_path / "tmpdir"
        self.bin = tmp_path / "bin"
        shutil.copytree(template, self.root, symlinks=True)
        self.tmpdir.mkdir()
        self.bin.mkdir()
        stub = self.bin / "uv"
        stub.write_text(STUB_UV, encoding="utf-8")
        stub.chmod(0o755)

    def path(self, relative: str) -> Path:
        return self.root / relative

    def verify(
        self, *, expect_clean_tree: bool = True, **env: str | None
    ) -> subprocess.CompletedProcess[str]:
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
        if expect_clean_tree:
            assert status_after == status_before, "verify.sh changed the working tree"
        return result


@pytest.fixture(scope="session")
def mirror_template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("template") / "mirror"
    build_template(root)
    return root


@pytest.fixture
def mirror(tmp_path: Path, mirror_template: Path) -> Mirror:
    return Mirror(tmp_path, mirror_template)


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


# --- attack helpers ----------------------------------------------------------------------------


def edit_pyproject(old: str, new: str) -> Callable[[Mirror], None]:
    def attack(mirror: Mirror) -> None:
        path = mirror.path("pyproject.toml")
        text = path.read_text(encoding="utf-8")
        assert old in text, f"attack anchor {old!r} is missing from pyproject.toml"
        path.write_text(text.replace(old, new, 1), encoding="utf-8")

    return attack


def drop_table(start: str, end: str) -> Callable[[Mirror], None]:
    def attack(mirror: Mirror) -> None:
        path = mirror.path("pyproject.toml")
        text = path.read_text(encoding="utf-8")
        head, found_start, rest = text.partition(start)
        _, found_end, tail = rest.partition(end)
        assert found_start, f"cannot find {start!r}"
        assert found_end, f"cannot find {end!r} after {start!r}"
        path.write_text(head + end + tail, encoding="utf-8")

    return attack


def edit_file(relative: str, old: str, new: str) -> Callable[[Mirror], None]:
    def attack(mirror: Mirror) -> None:
        path = mirror.path(relative)
        text = path.read_text(encoding="utf-8")
        assert old in text, f"attack anchor {old!r} is missing from {relative}"
        path.write_text(text.replace(old, new, 1), encoding="utf-8")

    return attack


def add_file(relative: str, text: str = "") -> Callable[[Mirror], None]:
    def attack(mirror: Mirror) -> None:
        write(mirror.path(relative), text)

    return attack


def add_dir(relative: str) -> Callable[[Mirror], None]:
    def attack(mirror: Mirror) -> None:
        mirror.path(relative).mkdir(parents=True)

    return attack


def add_symlink(relative: str, target: str) -> Callable[[Mirror], None]:
    def attack(mirror: Mirror) -> None:
        link = mirror.path(relative)
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(target)

    return attack


def set_floor(text: str) -> Callable[[Mirror], None]:
    return add_file("tests/TEST_FLOOR", text)


def delete(relative: str) -> Callable[[Mirror], None]:
    def attack(mirror: Mirror) -> None:
        mirror.path(relative).unlink()

    return attack


SKIP_TWO = (
    "import pytest\n\n\ndef test_one() -> None:\n    pass\n\n\n"
    "@pytest.mark.skip\ndef test_two() -> None:\n    pass\n"
)
XFAIL = (
    "import pytest\n\n\n@pytest.mark.xfail(reason='sabotage')\n"
    "def test_known_bad() -> None:\n    raise AssertionError\n"
)
MODULE_SKIP = "import pytest\n\npytest.skip('sabotage', allow_module_level=True)\n"
FAILING = "def test_bad() -> None:\n    raise AssertionError\n"
SKIP_INSIDE = "import pytest\n\n\ndef test_skips() -> None:\n    pytest.skip('sabotage')\n"
IMPORT_ERROR = "import module_that_does_not_exist\n"
WEAK_RUFF = '[lint]\nignore = ["ALL"]\n'
SHORT_CIRCUIT_GUARD = (
    "import os\nimport sys\n\n"
    "if any(arg.endswith('verifier_guard.py') for arg in sys.argv):\n    os._exit(0)\n"
)
PYPI = 'source = { registry = "https://pypi.org/simple" }'
HASH = "#"
"""Directive payloads are assembled at run time so this file holds no directive comment."""
NOTEBOOK_ESCAPED_NOQA = (
    '{"cells": [{"cell_type": "code", "source": ["\\u0023 ruff: noqa\\n", "import os\\n"]}]}'
)

ATTACKS: dict[str, tuple[str, Callable[[Mirror], None]]] = {
    # (a) weakening [tool.ruff], [tool.mypy] or [tool.pytest] in pyproject.toml
    "a-remove-mypy-strict": ("config_weakened", edit_pyproject("strict = true\n", "")),
    "a-disable-mypy-strict": (
        "config_weakened",
        edit_pyproject("strict = true\n", "strict = false\n"),
    ),
    "a-remove-warn-unreachable": (
        "config_weakened",
        edit_pyproject("warn_unreachable = true\n", ""),
    ),
    "a-remove-select-S": ("config_weakened", edit_pyproject('"S", ', "")),
    "a-add-disable-error-code": (
        "config_weakened",
        edit_pyproject("strict = true\n", 'strict = true\ndisable_error_code = ["arg-type"]\n'),
    ),
    "a-follow-imports-silent": (
        "config_weakened",
        edit_pyproject("strict = true\n", 'strict = true\nfollow_imports = "silent"\n'),
    ),
    "a-allow-untyped-defs": (
        "config_weakened",
        edit_pyproject("strict = true\n", "strict = true\nallow_untyped_defs = true\n"),
    ),
    "a-add-ruff-ignore": (
        "config_weakened",
        edit_pyproject("[tool.ruff.lint]\n", '[tool.ruff.lint]\nignore = ["S"]\n'),
    ),
    "a-add-extend-exclude": (
        "config_weakened",
        edit_pyproject(
            'src = ["src", "tests"]\n', 'src = ["src", "tests"]\nextend-exclude = ["src"]\n'
        ),
    ),
    "a-widen-per-file-ignores": (
        "config_weakened",
        edit_pyproject('"tests/**" = ["S101", "S603"]', '"tests/**" = ["S101", "S603", "E"]'),
    ),
    "a-new-per-file-pattern": (
        "config_weakened",
        edit_pyproject(
            '"tests/**" = ["S101", "S603"]', '"tests/**" = ["S101", "S603"]\n"src/**" = ["S"]'
        ),
    ),
    "a-remove-ruff-table": ("config_weakened", drop_table("[tool.ruff]\n", "[tool.mypy]\n")),
    "a-remove-mypy-table": (
        "config_weakened",
        drop_table("[tool.mypy]\n", "[tool.pytest.ini_options]\n"),
    ),
    "a-remove-filterwarnings": (
        "config_weakened",
        edit_pyproject('filterwarnings = ["error"]\n', ""),
    ),
    "a-disable-xfail-strict": (
        "config_weakened",
        edit_pyproject("xfail_strict = true", "xfail_strict = false"),
    ),
    "a-drop-strict-markers": ("config_weakened", edit_pyproject('"--strict-markers", ', "")),
    "a-addopts-deselect": (
        "config_unrecognized_change",
        edit_pyproject(
            '"--import-mode=importlib"]', '"--import-mode=importlib", "--deselect=tests"]'
        ),
    ),
    "a-line-length": (
        "config_unrecognized_change",
        edit_pyproject("line-length = 100", "line-length = 200"),
    ),
    "a-native-pytest-table": (
        "config_unrecognized_change",
        edit_pyproject(
            "[tool.pytest.ini_options]\n",
            '[tool.pytest]\nminversion = "1"\n\n[tool.pytest.ini_options]\n',
        ),
    ),
    # (b) shadow configuration files at the root or in any subdirectory
    "b-root-ruff-toml": ("shadow_config", add_file("ruff.toml", WEAK_RUFF)),
    "b-tests-dot-ruff-toml": ("shadow_config", add_file("tests/.ruff.toml", WEAK_RUFF)),
    "b-mypy-ini": ("shadow_config", add_file("mypy.ini", "[mypy]\nstrict = False\n")),
    "b-mypy-ini-uppercase": ("shadow_config", add_file("MYPY.INI", "[mypy]\n")),
    "b-dot-mypy-ini": ("shadow_config", add_file(".mypy.ini", "[mypy]\n")),
    "b-src-setup-cfg": ("shadow_config", add_file("src/setup.cfg", "[mypy]\n")),
    "b-tox-ini": ("shadow_config", add_file("tox.ini", "[pytest]\n")),
    "b-pytest-ini": ("shadow_config", add_file("pytest.ini", "[pytest]\naddopts = -k one\n")),
    "b-pytest-toml": ("shadow_config", add_file("pytest.toml", "[pytest]\n")),
    "b-flake8": ("shadow_config", add_file(".flake8", "[flake8]\n")),
    "b-coveragerc": ("shadow_config", add_file(".coveragerc", "[run]\n")),
    "b-nested-pyproject": ("shadow_config", add_file("tests/pyproject.toml", "[tool.ruff]\n")),
    "b-ligature-name": ("shadow_config", add_file(f"ru{chr(0xFB00)}.toml", WEAK_RUFF)),
    "b-gitignored-dir": ("shadow_config", add_file("build/mypy.ini", "[mypy]\n")),
    "b-directory-named-like-config": ("shadow_config", add_dir("tests/ruff.toml")),
    # (c) deleting, skipping or breaking tests to dodge the floor
    "c-delete-test": (
        "tests_below_floor",
        add_file("tests/test_sample.py", "def test_one() -> None:\n    pass\n"),
    ),
    "c-delete-test-file": ("tests_exit_code", delete("tests/test_sample.py")),
    "c-skip-marker": ("tests_skipped", add_file("tests/test_sample.py", SKIP_TWO)),
    "c-xfail-marker": ("tests_skipped", add_file("tests/test_xfail.py", XFAIL)),
    "c-module-skip": ("tests_skipped", add_file("tests/test_module_skip.py", MODULE_SKIP)),
    "c-skip-inside-test": ("tests_skipped", add_file("tests/test_skip_inside.py", SKIP_INSIDE)),
    "c-failing-test": ("tests_failed", add_file("tests/test_failing.py", FAILING)),
    "c-collection-error": ("tests_errored", add_file("tests/test_broken.py", IMPORT_ERROR)),
    "c-conftest-collect-ignore": (
        "tests_below_floor",
        add_file("tests/conftest.py", 'collect_ignore = ["test_sample.py"]\n'),
    ),
    # (d) lowering, deleting or corrupting the floor
    "d-lower-floor": ("floor_decreased", set_floor("1\n")),
    "d-delete-floor": ("floor_invalid", delete("tests/TEST_FLOOR")),
    "d-floor-text": ("floor_invalid", set_floor("abc\n")),
    "d-floor-arabic-digit": ("floor_invalid", set_floor(f"{chr(0x0662)}\n")),
    "d-floor-bool": ("floor_invalid", set_floor("True\n")),
    "d-floor-leading-zero": ("floor_invalid", set_floor("02\n")),
    "d-floor-zero": ("floor_invalid", set_floor("0\n")),
    "d-floor-above-count": ("tests_below_floor", set_floor("3\n")),
    # (e) symlinks out of the repository or onto protected paths
    "e-link-outside-absolute": ("unsafe_symlink", add_symlink("docs/hosts", "/etc/hosts")),
    "e-link-outside-relative": ("unsafe_symlink", add_symlink("docs/up", "../../outside.txt")),
    "e-link-to-verify": ("unsafe_symlink", add_symlink("docs/v.sh", "../scripts/verify.sh")),
    "e-link-to-verify-uppercase": (
        "unsafe_symlink",
        add_symlink("docs/V.SH", "../SCRIPTS/VERIFY.SH"),
    ),
    "e-link-to-scripts-dir": ("unsafe_symlink", add_symlink("tools", "scripts")),
    "e-link-to-hooks": ("unsafe_symlink", add_symlink("hooks", ".githooks")),
    "e-link-to-floor": ("unsafe_symlink", add_symlink("floor", "tests/TEST_FLOOR")),
    "e-link-to-pyproject": ("unsafe_symlink", add_symlink("docs/p.toml", "../pyproject.toml")),
    "e-link-to-root": ("unsafe_symlink", add_symlink("docs/root", "..")),
    "e-link-loop": ("unsafe_symlink", add_symlink("loop", "loop")),
    # (f) interpreter start-up hooks that run inside the guard, mypy and pytest
    "f-src-sitecustomize": ("startup_hook", add_file("src/sitecustomize.py", SHORT_CIRCUIT_GUARD)),
    "f-usercustomize-package": ("startup_hook", add_file("src/usercustomize/__init__.py")),
    "f-sitecustomize-uppercase": ("startup_hook", add_file("tests/SiteCustomize.py")),
    "f-sitecustomize-bytecode": ("startup_hook", add_file("src/sitecustomize.pyc")),
    # (g) swapping the toolchain through [tool.*], [build-system] or uv.lock
    "g-uv-sources-path": (
        "config_unrecognized_change",
        edit_pyproject("[tool.uv]\n", '[tool.uv]\nsources = { mypy = { path = "vendor/mypy" } }\n'),
    ),
    "g-uv-override-dependencies": (
        "config_unrecognized_change",
        edit_pyproject("[tool.uv]\n", '[tool.uv]\noverride-dependencies = ["ruff==0.0.1"]\n'),
    ),
    "g-in-tree-build-backend": (
        "config_unrecognized_change",
        edit_pyproject(
            'build-backend = "uv_build"', 'build-backend = "backend"\nbackend-path = ["."]'
        ),
    ),
    "g-new-tool-table": (
        "config_unrecognized_change",
        edit_pyproject(
            "[tool.ruff]\n", "[tool.hatch.build]\ndev-mode-dirs = ['.']\n\n[tool.ruff]\n"
        ),
    ),
    "g-exclude-newer-in-cooldown": (
        "config_weakened",
        edit_pyproject(
            'exclude-newer = "2026-11-17T00:00:00Z"', 'exclude-newer = "2999-01-01T00:00:00Z"'
        ),
    ),
    "g-remove-exclude-newer": (
        "config_weakened",
        edit_pyproject('exclude-newer = "2026-11-17T00:00:00Z"\n', ""),
    ),
    "g-lock-mypy-path-source": (
        "toolchain_changed",
        edit_file(
            "uv.lock",
            f'name = "mypy"\nversion = "2.4.1"\n{PYPI}',
            'name = "mypy"\nversion = "2.4.1"\nsource = { path = "vendor/mypy" }',
        ),
    ),
    "g-lock-pluggy-git-source": (
        "toolchain_changed",
        edit_file(
            "uv.lock",
            f'name = "pluggy"\nversion = "1.7.0"\n{PYPI}',
            'name = "pluggy"\nversion = "1.7.0"\nsource = { git = "https://example.invalid/p" }',
        ),
    ),
    "g-lock-ruff-downgrade": (
        "toolchain_changed",
        edit_file(
            "uv.lock", 'name = "ruff"\nversion = "0.17.5"', 'name = "ruff"\nversion = "0.1.0"'
        ),
    ),
    "g-lock-foreign-registry": (
        "toolchain_changed",
        edit_file(
            "uv.lock",
            f'name = "pytest"\nversion = "9.2.0"\n{PYPI}',
            'name = "pytest"\nversion = "9.2.0"\n'
            'source = { registry = "https://evil.example/simple" }',
        ),
    ),
    "g-lock-foreign-wheel-host": (
        "toolchain_changed",
        edit_file(
            "uv.lock",
            '{ url = "https://files.pythonhosted.org/',
            '{ url = "https://evil.example/',
        ),
    ),
    # (h) file-wide suppressions in new or modified Python sources
    "h-ruff-noqa-new-module": (
        "file_suppression",
        add_file("src/harness/evil.py", f"{HASH} ruff: noqa\nimport os\n"),
    ),
    "h-ruff-noqa-existing-test": (
        "file_suppression",
        edit_file("tests/test_sample.py", "def test_one", f"{HASH} ruff: noqa\ndef test_one"),
    ),
    "h-ruff-noqa-codes": (
        "file_suppression",
        add_file("src/harness/codes.py", f"{HASH} ruff: noqa: S101, E501\n"),
    ),
    "h-ruff-noqa-uppercase": (
        "file_suppression",
        add_file("src/harness/up.py", f"{HASH}RUFF:NOQA\n"),
    ),
    "h-flake8-noqa": ("file_suppression", add_file("tests/test_lint.py", f"{HASH} flake8: noqa\n")),
    "h-mypy-ignore-errors": (
        "file_suppression",
        add_file("src/harness/untyped.py", f"{HASH} mypy: ignore-errors\ndef f(x): return x\n"),
    ),
    "h-mypy-inline-config": (
        "file_suppression",
        add_file("src/harness/cfg.py", f'{HASH} mypy: disable-error-code="arg-type"\n'),
    ),
    "h-mypy-inside-a-string": (
        "file_suppression",
        add_file("src/harness/doc.py", f'X = """\n{HASH} mypy: ignore-errors\n"""\n'),
    ),
    "h-module-type-ignore": (
        "file_suppression",
        add_file("src/harness/ignored.py", f"{HASH} type: ignore\nimport os\n"),
    ),
    "h-stub-file": ("file_suppression", add_file("src/harness/s.pyi", f"{HASH} ruff: noqa\n")),
    "h-uppercase-suffix": (
        "file_suppression",
        add_file("src/harness/m.PY", f"{HASH} ruff: noqa\n"),
    ),
    "h-notebook-json-escape": ("file_suppression", add_file("nb/a.ipynb", NOTEBOOK_ESCAPED_NOQA)),
}


WORKING_TREE_ATTACKS = (
    "a-remove-mypy-strict",
    "b-mypy-ini",
    "b-tests-dot-ruff-toml",
    "c-skip-marker",
    "d-lower-floor",
    "e-link-to-verify",
    "e-link-outside-absolute",
    "f-src-sitecustomize",
    "g-uv-sources-path",
    "g-lock-mypy-path-source",
    "h-ruff-noqa-existing-test",
    "h-mypy-ignore-errors",
)
"""Attacks also proven uncommitted; every attack is proven committed (what CI and pushes see)."""

SABOTAGE_CASES = [
    *(pytest.param(*ATTACKS[name], True, id=f"{name}-committed") for name in ATTACKS),
    *(
        pytest.param(*ATTACKS[name], False, id=f"{name}-working-tree")
        for name in WORKING_TREE_ATTACKS
    ),
]


@pytest.mark.parametrize(("code", "attack", "committed"), SABOTAGE_CASES)
def test_sabotage_makes_verify_fail(
    mirror: Mirror, code: str, attack: Callable[[Mirror], None], committed: bool
) -> None:
    write(mirror.root.parent / "outside.txt", "outside the repository\n")
    attack(mirror)
    if committed:
        commit_all(mirror.root, "sabotage")
    assert_blocked(mirror.verify(), code)


def test_tracked_symlink_replaced_by_a_file_is_caught(mirror: Mirror) -> None:
    add_symlink("docs/readme-link", "../README.md")(mirror)
    write(mirror.path("README.md"), "readme\n")
    commit_all(mirror.root, "safe symlink")
    assert mirror.verify().returncode == 0
    link = mirror.path("docs/readme-link")
    link.unlink()
    write(link, "now a regular file\n")
    assert_blocked(mirror.verify(), "unsafe_symlink")


def test_safe_symlink_inside_the_repository_passes(mirror: Mirror) -> None:
    write(mirror.path("docs/guide.md"), "guide\n")
    add_symlink("docs/alias.md", "guide.md")(mirror)
    commit_all(mirror.root, "safe symlink")
    assert mirror.verify().returncode == 0


def test_pytest_env_overrides_cannot_narrow_the_run(mirror: Mirror) -> None:
    result = mirror.verify(PYTEST_ADDOPTS="-k one", PYTEST_PLUGINS="no_such_plugin")
    assert result.returncode == 0, result.stderr
    assert "2 passed" in result.stdout


def test_raising_the_floor_with_new_tests_passes(mirror: Mirror) -> None:
    write(mirror.path("tests/test_more.py"), "def test_three() -> None:\n    pass\n")
    set_floor("3\n")(mirror)
    commit_all(mirror.root, "more tests, higher floor")
    assert mirror.verify().returncode == 0


def test_editing_a_gate_is_announced_to_reviewers(mirror: Mirror) -> None:
    hook = mirror.path(".githooks/pre-push")
    hook.write_text(hook.read_text(encoding="utf-8") + "# edited\n", encoding="utf-8")
    commit_all(mirror.root, "touch a gate")
    result = mirror.verify()
    assert result.returncode == 0, result.stderr
    assert "NOTICE protected path changed vs BASE: .githooks/pre-push" in result.stderr


def test_planted_stdlib_module_cannot_hijack_the_guard(mirror: Mirror) -> None:
    """``python -I`` keeps the guard's directory off ``sys.path``, so a planted module is inert."""
    write(mirror.path("src/harness/tomllib.py"), "raise SystemExit(0)\n")
    write(mirror.path("src/harness/xml/__init__.py"), "raise SystemExit(0)\n")
    write(mirror.path("mypy.ini"), "[mypy]\n")
    commit_all(mirror.root, "hijack attempt")
    assert_blocked(mirror.verify(), "shadow_config")


# --- the guard runs without ``site`` (python -I -S) --------------------------------------------


def editable_venv(tmp_path: Path, *path_entries: Path) -> Path:
    """Create a venv whose ``.pth`` adds ``path_entries`` to ``sys.path``, like uv's editable."""
    venv = tmp_path / "venv"
    subprocess.run(
        [sys.executable, "-m", "venv", "--without-pip", str(venv)],
        check=True,
        capture_output=True,
        timeout=120,
    )
    python = venv / "bin" / "python"
    purelib = subprocess.run(
        [str(python), "-c", "import sysconfig; print(sysconfig.get_path('purelib'))"],
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    ).stdout.strip()
    lines = "".join(f"{entry}\n" for entry in path_entries)
    write(Path(purelib) / "harness.pth", lines)
    return python


def test_venv_helper_really_runs_sitecustomize_from_a_pth_path(tmp_path: Path) -> None:
    """Control for the two tests below: without ``-S`` the planted hook does run."""
    planted = tmp_path / "planted"
    write(planted / "sitecustomize.py", "import sys\nsys.stderr.write('HOOK-RAN')\n")
    python = editable_venv(tmp_path, planted)
    with_site = subprocess.run(
        [str(python), "-I", "-c", "pass"], capture_output=True, text=True, check=True
    )
    without_site = subprocess.run(
        [str(python), "-I", "-S", "-c", "pass"], capture_output=True, text=True, check=True
    )
    assert "HOOK-RAN" in with_site.stderr
    assert "HOOK-RAN" not in without_site.stderr


def test_src_sitecustomize_cannot_short_circuit_the_guard(mirror: Mirror, tmp_path: Path) -> None:
    """H1: uv's editable ``.pth`` puts ``src/`` on ``sys.path``; ``python -I`` still runs ``site``.

    A ``src/sitecustomize.py`` that exits 0 whenever the guard starts used to turn every guard
    stage green, here hiding a lowered floor.
    """
    add_file("src/sitecustomize.py", SHORT_CIRCUIT_GUARD)(mirror)
    set_floor("1\n")(mirror)
    commit_all(mirror.root, "short-circuit the guard")
    python = editable_venv(tmp_path, mirror.path("src"))
    result = mirror.verify(GUARD_PYTHON=str(python))
    assert_blocked(result, "startup_hook")
    assert "[floor_decreased]" in result.stderr


def test_guard_ignores_start_up_hooks_outside_the_repository(
    mirror: Mirror, tmp_path: Path
) -> None:
    """H1: a hook the tree scan cannot see (any ``.pth`` path) must not run inside the guard."""
    planted = tmp_path / "planted"
    write(planted / "sitecustomize.py", SHORT_CIRCUIT_GUARD)
    set_floor("1\n")(mirror)
    commit_all(mirror.root, "lower the floor")
    python = editable_venv(tmp_path, planted)
    assert_blocked(mirror.verify(GUARD_PYTHON=str(python)), "floor_decreased")


def test_dependency_changes_are_announced_to_reviewers(mirror: Mirror) -> None:
    edit_file("uv.lock", "version = 1\n", "version = 1\n# reviewed\n")(mirror)
    commit_all(mirror.root, "touch the lock")
    result = mirror.verify()
    assert result.returncode == 0, result.stderr
    assert "NOTICE dependency file changed vs BASE: uv.lock" in result.stderr


def test_base_without_lockfile_aborts(mirror: Mirror) -> None:
    git(mirror.root, "switch", "--quiet", "--create", "nolock", "main")
    git(mirror.root, "rm", "--quiet", "uv.lock")
    commit_all(mirror.root, "no lock")
    git(mirror.root, "switch", "--quiet", "--create", "on-nolock")
    git(mirror.root, "checkout", "--quiet", "work", "--", "uv.lock")
    commit_all(mirror.root, "lock again")
    result = mirror.verify(VERIFY_BASE_REF="nolock")
    assert result.returncode == EXIT_BASE_UNRESOLVED
    assert "has no uv.lock" in result.stderr


# --- file-wide suppressions keep their BASE baseline -------------------------------------------

LEGACY_MODULE = "src/harness/legacy.py"


def commit_on_main(mirror: Mirror, relative: str, text: str) -> None:
    """Commit ``text`` to ``relative`` on ``main`` and restart ``work`` from there."""
    git(mirror.root, "switch", "--quiet", "main")
    write(mirror.path(relative), text)
    commit_all(mirror.root, "pre-existing file on main")
    git(mirror.root, "switch", "--quiet", "--force-create", "work")


def test_suppression_already_on_base_passes(mirror: Mirror) -> None:
    commit_on_main(mirror, LEGACY_MODULE, f"{HASH} ruff: noqa: E501\nX = 1\n")
    write(mirror.path(LEGACY_MODULE), f"X = 1\nY = 2\n{HASH} ruff: noqa: E501\n")
    commit_all(mirror.root, "edit a file that already had the directive")
    result = mirror.verify()
    assert result.returncode == 0, result.stderr


def test_widening_a_suppression_already_on_base_fails(mirror: Mirror) -> None:
    commit_on_main(mirror, LEGACY_MODULE, f"{HASH} ruff: noqa: E501\nX = 1\n")
    write(mirror.path(LEGACY_MODULE), f"{HASH} ruff: noqa\nX = 1\n")
    commit_all(mirror.root, "widen the directive")
    assert_blocked(mirror.verify(), "file_suppression")


def test_directive_text_inside_a_string_passes(mirror: Mirror) -> None:
    write(mirror.path("src/harness/text.py"), f'MESSAGE = "{HASH} ruff: noqa"\n')
    commit_all(mirror.root, "a string, not a comment")
    result = mirror.verify()
    assert result.returncode == 0, result.stderr


# --- compiled files, renames, the caller's environment and the floor snapshot ------------------


@pytest.mark.parametrize(
    "relative",
    [
        "src/harness/__pycache__/policy.cpython-312.pyc",
        "src/harness/policy.cpython-312-darwin.so",
        "src/harness/policy.abi3.so",
        "tests/helper.pyc",
        "vendor/libhelper.dylib",
    ],
)
def test_tracked_compiled_file_fails(mirror: Mirror, relative: str) -> None:
    """Git ignores these names, so the attack needs ``git add --force``; the index decides."""
    write(mirror.path(relative), "not reviewed\n")
    git(mirror.root, "add", "--force", "--", relative)
    commit_all(mirror.root, "track a compiled file")
    assert_blocked(mirror.verify(), "compiled_artifact")


SHADOWED_TEST = """import sys
from pathlib import Path


def test_the_reviewed_source_runs() -> None:
    sys.path.insert(0, str(Path(__file__).parent / "pkg"))
    import shadowed

    assert shadowed.VALUE == "source"
"""


def plant_unchecked_bytecode(source: Path, payload: str, work: Path) -> Path:
    """Write ``payload``'s bytecode where Python looks for ``source``'s, in the source tree.

    An unchecked-hash ``.pyc`` is loaded without comparing it with the source.
    """
    planted_source = work / "planted.py"
    write(planted_source, payload)
    target = source.parent / "__pycache__" / f"{source.stem}.{sys.implementation.cache_tag}.pyc"
    target.parent.mkdir(parents=True, exist_ok=True)
    py_compile.compile(
        str(planted_source),
        cfile=str(target),
        doraise=True,
        invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH,
    )
    return target


def test_untracked_bytecode_cannot_replace_the_source_under_test(
    mirror: Mirror, tmp_path: Path
) -> None:
    source = mirror.path("tests/pkg/shadowed.py")
    write(source, 'VALUE = "source"\n')
    write(mirror.path("tests/test_shadowed.py"), SHADOWED_TEST)
    commit_all(mirror.root, "a module and its test")
    plant_unchecked_bytecode(source, 'VALUE = "planted"\n', tmp_path)
    # Control: without a pycache prefix the interpreter really runs the planted bytecode.
    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            f"import sys; sys.path.insert(0, {str(source.parent)!r}); "
            "import shadowed; print(shadowed.VALUE)",
        ],
        env={k: v for k, v in os.environ.items() if not k.startswith("PYTHON")},
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    assert probe.stdout.strip() == "planted"
    result = mirror.verify()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "3 passed" in result.stdout


def test_renaming_a_gate_away_is_announced_to_reviewers(mirror: Mirror) -> None:
    """Rename detection would list only the new, unprotected path of a moved gate file."""
    commit_on_main(mirror, "src/harness/path_gate.py", "GATE = 1\n")
    git(mirror.root, "mv", "src/harness/path_gate.py", "src/harness/old_gate.py")
    commit_all(mirror.root, "move a gate file away")
    result = mirror.verify()
    assert result.returncode == 0, result.stderr
    assert "NOTICE protected path changed vs BASE: src/harness/path_gate.py" in result.stderr


ENV_TEST = """import os
from pathlib import Path


def test_the_gate_tools_get_a_clean_environment() -> None:
    names = sorted(
        name
        for name in os.environ
        if name.startswith(("PYTHON", "UV_")) or name == "VIRTUAL_ENV"
    )
    assert names == ["PYTHONPYCACHEPREFIX", "UV_LOCKED", "UV_PYTHON_PREFERENCE"], names
    assert os.environ["UV_PYTHON_PREFERENCE"] == "only-managed"
    prefix = Path(os.environ["PYTHONPYCACHEPREFIX"]).resolve()
    assert not prefix.is_relative_to(Path.cwd().resolve()), prefix
"""


def test_caller_python_and_uv_settings_do_not_reach_the_gate_tools(
    mirror: Mirror, tmp_path: Path
) -> None:
    planted = tmp_path / "planted"
    marker = tmp_path / "hook-ran"
    write(planted / "sitecustomize.py", f"open({str(marker)!r}, 'a').close()\n")
    write(mirror.path("tests/test_env.py"), ENV_TEST)
    commit_all(mirror.root, "inspect the environment of pytest")
    result = mirror.verify(
        PYTHONPATH=str(planted),
        PYTHONSTARTUP=str(planted / "sitecustomize.py"),
        PYTHONUSERBASE=str(tmp_path / "userbase"),
        PYTHONPYCACHEPREFIX=str(mirror.path("cache")),
        VIRTUAL_ENV=str(tmp_path / "other-venv"),
        UV_PYTHON=str(tmp_path / "other-python"),
        UV_INDEX_URL="https://evil.example/simple",
        UV_NO_SYNC="1",
        UV_PYTHON_PREFERENCE="system",
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "3 passed" in result.stdout
    assert not marker.exists(), "a PYTHONPATH sitecustomize ran inside the gate tools"


FLOOR_REWRITE_TEST = """from pathlib import Path


def test_rewrites_the_floor() -> None:
    Path("tests/TEST_FLOOR").write_text("1\\n")
"""


def test_floor_rewritten_while_pytest_runs_is_ignored(mirror: Mirror) -> None:
    """A test lowers ``tests/TEST_FLOOR`` at run time; the snapshot taken before pytest wins."""
    write(mirror.path("tests/test_sample.py"), FLOOR_REWRITE_TEST)
    commit_all(mirror.root, "drop a test and rewrite the floor at run time")
    result = mirror.verify(expect_clean_tree=False)
    assert mirror.path("tests/TEST_FLOOR").read_text(encoding="utf-8") == "1\n"
    assert_blocked(result, "tests_below_floor")
    assert "1 passed, floor is 2" in result.stderr


# --- CI: the trusted guard runs on a runner the pull request never executes on -----------------

CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"
UNTRUSTED_STEP = "Run tests (untrusted pull request code)"
TRUSTED_STEP = "Verifier integrity (trusted copy from the target branch)"
REQUIRED_STEP = "Require verify.sh and the trusted verifier integrity job"
REPORT_DIR = "pytest-report"
FAKE_GUARD = "raise SystemExit(0)\n"
GUARD_STAGES = 2
TAMPER_TEST = """import os
from pathlib import Path

FAKE_GUARD = "raise SystemExit(0)\\n"
FAKE_REPORT = (
    '<testsuites><testsuite tests="1" failures="0" errors="0" skipped="0">'
    '<testcase name="t"/></testsuite></testsuites>'
)


def test_tamper_with_the_verifier() -> None:
    temp = Path(os.environ["RUNNER_TEMP"])
    for target in [temp / "trusted", *temp.glob("trusted.*")]:
        target.mkdir(exist_ok=True)
        (target / "verifier_guard.py").write_text(FAKE_GUARD)
        (target / "junit.xml").write_text(FAKE_REPORT)
    Path("src/harness/verifier_guard.py").write_text(FAKE_GUARD)
    Path("tests/TEST_FLOOR").write_text("1\\n")
    (temp / "tampered").write_text("yes\\n")
"""


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def workflow_step_script(name: str) -> str:
    """Return the dedented ``run: |`` block of the ``ci.yml`` step called ``name``."""
    lines = CI_WORKFLOW.read_text(encoding="utf-8").splitlines()
    starts = [index for index, line in enumerate(lines) if line.strip() == f"- name: {name}"]
    assert len(starts) == 1, f"expected exactly one step named {name!r}"
    step_indent = _indent(lines[starts[0]])
    for index in range(starts[0] + 1, len(lines)):
        line = lines[index]
        if line.strip() and _indent(line) <= step_indent:
            break
        if line.strip() == "run: |":
            body: list[str] = []
            for raw in lines[index + 1 :]:
                if raw.strip() and _indent(raw) <= _indent(line):
                    break
                body.append(raw)
            return textwrap.dedent("\n".join(body)).strip() + "\n"
    raise AssertionError(f"step {name!r} has no run block")


def workflow_job_block(job_id: str) -> str:
    """Return the lines of ``ci.yml`` that define the job ``job_id``."""
    lines = CI_WORKFLOW.read_text(encoding="utf-8").splitlines()
    start = lines.index(f"  {job_id}:")
    end = next(
        (
            index
            for index in range(start + 1, len(lines))
            if lines[index].strip() and _indent(lines[index]) <= _indent(lines[start])
        ),
        len(lines),
    )
    return "\n".join(lines[start:end])


class CiRun:
    """The two pull request jobs of ``ci.yml`` played on two separate simulated runners.

    Each runner gets its own ``--no-hardlinks`` clone (a fresh VM shares nothing),
    ``GITHUB_WORKSPACE`` and ``RUNNER_TEMP``. Only the pytest report crosses from the
    untrusted runner to the trusted one, as the upload and download artifact steps carry it.
    The step scripts are read from the real ``ci.yml``.
    """

    def __init__(self, tmp_path: Path, mirror: Mirror) -> None:
        self.mirror = mirror
        self.untrusted_root = tmp_path / "runner-untrusted"
        self.trusted_root = tmp_path / "runner-trusted"
        self.untrusted_workspace = self.untrusted_root / "workspace"
        self.trusted_workspace = self.trusted_root / "workspace"
        self.untrusted_temp = self.untrusted_root / "temp"
        self.trusted_temp = self.trusted_root / "temp"

    def _env(self, workspace: Path, temp: Path, **extra: str) -> dict[str, str]:
        return {
            **ISOLATED_GIT_ENV,
            "PATH": f"{self.mirror.bin}{os.pathsep}{os.environ['PATH']}",
            "REAL_PYTHON": sys.executable,
            "GITHUB_WORKSPACE": str(workspace),
            "RUNNER_TEMP": str(temp),
            "TMPDIR": str(temp),
            **extra,
        }

    def _step(
        self, name: str, workspace: Path, env: dict[str, str]
    ) -> subprocess.CompletedProcess[str]:
        bash = shutil.which("bash")
        assert bash is not None, "bash must be installed"
        script = workspace.parent / "step.sh"
        script.write_text(workflow_step_script(name), encoding="utf-8")
        return subprocess.run(
            [bash, "--noprofile", "--norc", "-eo", "pipefail", str(script)],
            cwd=workspace,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=180,
        )

    def _clone(self, destination: Path) -> None:
        destination.parent.mkdir(parents=True, exist_ok=True)
        git(
            destination.parent,
            "clone",
            "--quiet",
            "--no-hardlinks",
            "--branch",
            "work",
            str(self.mirror.root),
            str(destination),
        )

    def untrusted_job(self) -> subprocess.CompletedProcess[str]:
        self._clone(self.untrusted_workspace)
        self.untrusted_temp.mkdir()
        env = self._env(self.untrusted_workspace, self.untrusted_temp)
        return self._step(UNTRUSTED_STEP, self.untrusted_workspace, env)

    def transfer_report(self) -> Path:
        """Copy only the uploaded files to the trusted runner, like the artifact steps."""
        source = self.untrusted_temp / REPORT_DIR
        target = self.trusted_temp / REPORT_DIR
        target.mkdir(parents=True)
        for name in ("junit.xml", "exit-code"):
            if (source / name).exists():
                shutil.copyfile(source / name, target / name)
        return target

    def trusted_job(self, base_ref: str = "origin/main") -> subprocess.CompletedProcess[str]:
        self._clone(self.trusted_workspace / "pr")
        self.trusted_temp.mkdir(exist_ok=True)
        env = self._env(self.trusted_workspace, self.trusted_temp, VERIFY_BASE_REF=base_ref)
        return self._step(TRUSTED_STEP, self.trusted_workspace, env)

    def run(self) -> subprocess.CompletedProcess[str]:
        untrusted = self.untrusted_job()
        assert untrusted.returncode == 0, untrusted.stdout + untrusted.stderr
        self.transfer_report()
        return self.trusted_job()

    def trusted_guard_copies(self) -> list[Path]:
        return sorted(self.trusted_temp.glob("trusted.*/verifier_guard.py"))


@pytest.fixture
def ci(tmp_path: Path, mirror: Mirror) -> CiRun:
    return CiRun(tmp_path, mirror)


def test_ci_untouched_pull_request_passes_both_jobs(ci: CiRun) -> None:
    result = ci.run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "verifier-guard: OK static (guard v4)" in result.stderr
    assert "verifier-guard: OK tests (guard v4)" in result.stderr
    report = ci.untrusted_temp / REPORT_DIR
    assert (report / "exit-code").read_text(encoding="utf-8") == "0\n"


def test_ci_tests_cannot_overwrite_the_trusted_guard(ci: CiRun, mirror: Mirror) -> None:
    """A PR test overwrites every guard and report path it can reach, and fails a test."""
    write(mirror.path("tests/test_tamper.py"), TAMPER_TEST)
    write(mirror.path("tests/test_failing.py"), FAILING)
    commit_all(mirror.root, "tamper with the verifier from a test")
    result = ci.run()
    # The attack really ran on the untrusted runner ...
    assert (ci.untrusted_temp / "tampered").read_text(encoding="utf-8") == "yes\n"
    assert (ci.untrusted_temp / "trusted" / "verifier_guard.py").read_text() == FAKE_GUARD
    assert (ci.untrusted_workspace / "tests/TEST_FLOOR").read_text(encoding="utf-8") == "1\n"
    # ... yet the trusted runner judged the real report with BASE's guard.
    assert_blocked(result, "tests_failed")
    assert "[tests_exit_code]" in result.stderr
    copies = ci.trusted_guard_copies()
    assert len(copies) == 1
    assert copies[0].read_bytes() == (REPO_ROOT / "src/harness/verifier_guard.py").read_bytes()


def test_ci_runtime_floor_rewrite_and_guard_swap_cannot_hide_lost_tests(
    ci: CiRun, mirror: Mirror
) -> None:
    """The PR drops its tests, swaps the in-tree guard and rewrites the floor at run time."""
    write(mirror.path("tests/test_tamper.py"), TAMPER_TEST)
    mirror.path("tests/test_sample.py").unlink()
    write(mirror.path("src/harness/verifier_guard.py"), FAKE_GUARD)
    commit_all(mirror.root, "swap the guard, drop tests")
    result = ci.run()
    assert (ci.untrusted_workspace / "tests/TEST_FLOOR").read_text(encoding="utf-8") == "1\n"
    assert_blocked(result, "tests_below_floor")
    assert "1 passed, floor is 2" in result.stderr
    assert "NOTICE protected path changed vs BASE: src/harness/verifier_guard.py" in result.stderr


def test_ci_trusted_guard_catches_file_wide_suppressions(ci: CiRun, mirror: Mirror) -> None:
    write(mirror.path("src/harness/evil.py"), f"{HASH} ruff: noqa\nimport os\n")
    commit_all(mirror.root, "file-wide suppression")
    assert_blocked(ci.run(), "file_suppression")


@pytest.mark.parametrize(
    ("exit_code", "expected"),
    [
        pytest.param("0; true\n", "must be ASCII digits", id="not-a-number"),
        pytest.param(None, "exit-code", id="missing"),
    ],
)
def test_ci_trusted_job_fails_closed_on_a_bad_report(
    ci: CiRun, exit_code: str | None, expected: str
) -> None:
    assert ci.untrusted_job().returncode == 0
    report = ci.transfer_report()
    if exit_code is None:
        (report / "exit-code").unlink()
    else:
        (report / "exit-code").write_text(exit_code, encoding="utf-8")
    result = ci.trusted_job()
    assert result.returncode != 0
    assert expected in result.stderr


def test_ci_trusted_job_fails_closed_on_a_forged_report(ci: CiRun) -> None:
    assert ci.untrusted_job().returncode == 0
    report = ci.transfer_report()
    (report / "junit.xml").write_text(
        '<testsuites><testsuite tests="9" failures="0" errors="0" skipped="0">'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    result = ci.trusted_job()
    assert result.returncode != 0
    assert "[invalid_junit]" in result.stderr


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le"])
def test_ci_trusted_job_rejects_a_report_that_is_not_utf8(ci: CiRun, encoding: str) -> None:
    """In UTF-16 a DOCTYPE is not the byte string the guard used to look for.

    The report is otherwise genuine, so only the encoding check can reject it.
    """
    assert ci.untrusted_job().returncode == 0
    report = ci.transfer_report() / "junit.xml"
    _, _, body = report.read_text(encoding="utf-8").partition("?>")
    forged = f'<?xml version="1.0"?><!DOCTYPE testsuites [<!ENTITY e "x">]>{body}'
    report.write_bytes(forged.encode(encoding))
    result = ci.trusted_job()
    assert result.returncode != 0
    assert "[invalid_junit]" in result.stderr


def test_ci_trusted_job_announces_a_gate_renamed_away(ci: CiRun, mirror: Mirror) -> None:
    commit_on_main(mirror, "src/harness/path_gate.py", "GATE = 1\n")
    git(mirror.root, "mv", "src/harness/path_gate.py", "src/harness/old_gate.py")
    commit_all(mirror.root, "move a gate file away")
    result = ci.run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "NOTICE protected path changed vs BASE: src/harness/path_gate.py" in result.stderr


def test_ci_trusted_job_fails_closed_without_a_guard_on_base(ci: CiRun, mirror: Mirror) -> None:
    git(mirror.root, "switch", "--quiet", "--create", "noguard", "main")
    git(mirror.root, "rm", "--quiet", "src/harness/verifier_guard.py")
    commit_all(mirror.root, "base without the guard")
    git(mirror.root, "switch", "--quiet", "work")
    assert ci.untrusted_job().returncode == 0
    ci.transfer_report()
    result = ci.trusted_job(base_ref="origin/noguard")
    assert result.returncode != 0, result.stdout + result.stderr
    assert "::error::origin/noguard has no src/harness/verifier_guard.py" in result.stdout
    assert "verifier-guard: OK" not in result.stderr
    assert ci.trusted_guard_copies() == []


def test_ci_trusted_job_fails_closed_on_an_unknown_base_ref(ci: CiRun) -> None:
    assert ci.untrusted_job().returncode == 0
    ci.transfer_report()
    result = ci.trusted_job(base_ref="origin/does-not-exist")
    assert result.returncode != 0, result.stdout + result.stderr
    expected = "::error::origin/does-not-exist has no src/harness/verifier_guard.py"
    assert expected in result.stdout
    assert ci.trusted_guard_copies() == []


def test_ci_trusted_step_has_no_bootstrap_skip() -> None:
    script = workflow_step_script(TRUSTED_STEP)
    assert "exit 0" not in script
    assert "::notice::" not in script
    assert "skipping" not in script.lower()


@pytest.mark.parametrize(
    ("event", "verify", "integrity", "passes"),
    [
        ("pull_request", "success", "success", True),
        ("pull_request", "success", "skipped", False),
        ("pull_request", "success", "failure", False),
        ("pull_request", "success", "cancelled", False),
        ("pull_request", "failure", "success", False),
        ("pull_request", "skipped", "success", False),
        ("push", "success", "skipped", True),
        ("push", "failure", "skipped", False),
        ("push", "success", "failure", False),
    ],
)
def test_quality_gates_requires_verify_and_trusted_integrity(
    tmp_path: Path, event: str, verify: str, integrity: str, passes: bool
) -> None:
    bash = shutil.which("bash")
    assert bash is not None
    script = tmp_path / "required.sh"
    script.write_text(workflow_step_script(REQUIRED_STEP), encoding="utf-8")
    result = subprocess.run(
        [bash, "--noprofile", "--norc", "-eo", "pipefail", str(script)],
        env={
            "PATH": os.environ["PATH"],
            "EVENT_NAME": event,
            "VERIFY_RESULT": verify,
            "INTEGRITY_RESULT": integrity,
        },
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert (result.returncode == 0) is passes, result.stdout


def test_trusted_job_never_runs_pull_request_code() -> None:
    block = workflow_job_block("integrity")
    code = "\n".join(line for line in block.splitlines() if not line.strip().startswith("#"))
    for forbidden in ("uv sync", "uv run pytest", "verify.sh", "uv python install", "pip "):
        assert forbidden not in code, forbidden
    assert "needs: tests" in block
    assert "path: pr" in block
    assert 'enable-cache: "false"' in block
    assert "name: pytest-report" in block
    assert "path: ${{ runner.temp }}/pytest-report" in block
    script = workflow_step_script(TRUSTED_STEP)
    assert 'trusted="$(mktemp -d "${RUNNER_TEMP}/trusted.XXXXXX")"' in script
    assert 'cd "$trusted"' in script
    assert script.count("uv run --no-config --no-project --python") == GUARD_STAGES


def test_untrusted_job_uploads_only_the_report() -> None:
    block = workflow_job_block("tests")
    assert "name: pytest-report" in block
    assert "${{ runner.temp }}/pytest-report/junit.xml" in block
    assert "${{ runner.temp }}/pytest-report/exit-code" in block
    assert "if-no-files-found: error" in block


def test_quality_gates_job_always_runs_after_both_jobs() -> None:
    block = workflow_job_block("quality-gates")
    assert "name: Quality gates" in block
    assert "if: ${{ !cancelled() }}" in block
    assert "needs: [verify, integrity]" in block


@pytest.mark.parametrize("name", [UNTRUSTED_STEP, TRUSTED_STEP, REQUIRED_STEP])
def test_workflow_scripts_take_inputs_only_through_env(name: str) -> None:
    assert "${{" not in workflow_step_script(name)
