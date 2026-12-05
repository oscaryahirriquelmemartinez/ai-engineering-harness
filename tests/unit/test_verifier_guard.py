import ast
import copy
import json
import os
import shutil
import subprocess
import sys
import tomllib
import unicodedata
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

import harness.verifier_guard as guard
from harness.verifier_guard import (
    FLOOR_PATH,
    PROTECTED_DIRS,
    PROTECTED_FILES,
    GuardInputError,
    JUnitTotals,
    Violation,
    ViolationCode,
    canonical_name,
    canonical_path,
    check_floor_monotonic,
    check_test_results,
    diff_lockfile,
    diff_pinned_config,
    diff_tool_config,
    find_compiled_artifacts,
    find_file_suppressions,
    find_shadow_configs,
    find_startup_hooks,
    find_unsafe_symlinks,
    is_protected_path,
    load_lockfile,
    load_pyproject,
    parse_floor,
    parse_index_symlinks,
    parse_junit,
    protected_changes,
    scan_file_suppressions,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
GUARD_SOURCE = REPO_ROOT / "src" / "harness" / "verifier_guard.py"
BASE_PYPROJECT: dict[str, Any] = tomllib.loads(
    (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
)
RAW_PROTECTED = (
    "scripts/verify.sh",
    "scripts/install-hooks.sh",
    "src/harness/verifier_guard.py",
    "src/harness/path_gate.py",
    "tests/TEST_FLOOR",
    ".githooks",
    ".github/workflows",
)
BASE_LOCK = load_lockfile((REPO_ROOT / "uv.lock").read_bytes())
NOW = datetime(2026, 11, 30, tzinfo=UTC)
BASELINE_FLOOR = 748
NFD_E_ACUTE = unicodedata.normalize("NFD", "é")


def _codes(violations: tuple[Violation, ...]) -> set[ViolationCode]:
    return {violation.code for violation in violations}


# --- canonical paths ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Scripts/Verify.SH", "scripts/verify.sh"),
        ("./scripts//verify.sh", "scripts/verify.sh"),
        ("scripts/../scripts/verify.sh", "scripts/verify.sh"),
        ("tests/TEST_FLOOR", "tests/test_floor"),
        (f"caf{NFD_E_ACUTE}", "café"),
        ("ruﬀ.toml", "ruff.toml"),
        ("STRASSE/Straße", "strasse/strasse"),
        ("docs/", "docs"),
        (".", "."),
    ],
)
def test_canonical_path_folds_case_unicode_and_dots(raw: str, expected: str) -> None:
    assert canonical_path(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "/etc/passwd",
        "../outside",
        "a/../../outside",
        "..",
        "scripts\\verify.sh",
        "scripts/verify.sh\x00",
        b"scripts/verify.sh",
        None,
        True,
        1,
        Path("scripts/verify.sh"),
    ],
)
def test_canonical_path_rejects_invalid_input(raw: object) -> None:
    with pytest.raises(GuardInputError):
        canonical_path(raw)  # type: ignore[arg-type]


def test_canonical_path_rejects_str_subclass() -> None:
    class Sneaky(str):
        __slots__ = ()

    with pytest.raises(GuardInputError):
        canonical_path(Sneaky("README.md"))


def test_protected_constants_are_canonical_and_complete() -> None:
    assert {canonical_path(raw) for raw in RAW_PROTECTED} == PROTECTED_FILES | PROTECTED_DIRS
    for entry in PROTECTED_FILES | PROTECTED_DIRS:
        assert canonical_path(entry) == entry


@pytest.mark.parametrize(
    "path",
    [
        *RAW_PROTECTED,
        "SCRIPTS/VERIFY.SH",
        "Scripts/./Verify.sh",
        "tests/test_floor",
        "Tests/Test_Floor",
        ".GitHooks/pre-push",
        ".github/WORKFLOWS/ci.yml",
        ".githooks/new-hook",
        "src/harness/verifier_guard.py/../verifier_guard.py",
        "scripts",
        "src/harness",
        "src",
        ".",
        "./",
    ],
)
def test_is_protected_path_blocks_gate_paths_and_variants(path: str) -> None:
    assert is_protected_path(path) is True


@pytest.mark.parametrize(
    "path",
    [None, True, 0, b"scripts/verify.sh", Path("README.md"), "", "../x", "/abs", "a\\b"],
)
def test_is_protected_path_fails_closed_on_invalid_input(path: object) -> None:
    assert is_protected_path(path) is True


@pytest.mark.parametrize(
    "path",
    [
        "README.md",
        "docs/engineering/SECURITY.md",
        "src/harness/policy.py",
        "tests/unit/test_policy.py",
        "scripts/other.sh",
        ".github/pull_request_template.md",
        "pyproject.toml",
    ],
)
def test_is_protected_path_allows_ordinary_paths(path: str) -> None:
    assert is_protected_path(path) is False


def test_protected_changes_lists_only_protected_paths_sorted() -> None:
    changed = ["README.md", "scripts/verify.sh", ".githooks/pre-push", "scripts/verify.sh"]
    assert protected_changes(changed) == (".githooks/pre-push", "scripts/verify.sh")


# --- floor -------------------------------------------------------------------------------------


@pytest.mark.parametrize(("text", "expected"), [("748\n", 748), ("1", 1), ("123456789", 123456789)])
def test_parse_floor_accepts_strict_decimal(text: str, expected: int) -> None:
    assert parse_floor(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "",
        "\n",
        "0",
        "0\n",
        "01",
        "+1",
        "-1",
        " 1",
        "1 ",
        "1\n\n",
        chr(0x0663),
        chr(0xFF11),
        "True",
        "1e3",
        "1_000",
        "1234567890",
        b"748",
    ],
)
def test_parse_floor_rejects_anything_else(text: object) -> None:
    with pytest.raises(GuardInputError) as caught:
        parse_floor(text)  # type: ignore[arg-type]
    assert caught.value.code == ViolationCode.FLOOR_INVALID


@pytest.mark.parametrize(
    ("base", "head"), [(BASELINE_FLOOR, BASELINE_FLOOR), (BASELINE_FLOOR, 900), (None, 1)]
)
def test_floor_may_stay_or_rise(base: int | None, head: int) -> None:
    assert check_floor_monotonic(base, head) == ()


def test_floor_decrease_is_a_violation() -> None:
    violations = check_floor_monotonic(BASELINE_FLOOR, BASELINE_FLOOR - 1)
    assert _codes(violations) == {ViolationCode.FLOOR_DECREASED}
    assert violations[0].path == FLOOR_PATH


@pytest.mark.parametrize(("base", "head"), [(True, 1), (1, True), ("1", 1), (1, 1.0)])
def test_floor_check_rejects_bool_and_non_int(base: object, head: object) -> None:
    with pytest.raises(GuardInputError):
        check_floor_monotonic(base, head)  # type: ignore[arg-type]


# --- pyproject anti-weakening ------------------------------------------------------------------


def _mutated(mutate: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
    head = copy.deepcopy(BASE_PYPROJECT)
    mutate(head)
    return head


def _ruff(doc: dict[str, Any]) -> dict[str, Any]:
    table: dict[str, Any] = doc["tool"]["ruff"]
    return table


def _lint(doc: dict[str, Any]) -> dict[str, Any]:
    table: dict[str, Any] = doc["tool"]["ruff"]["lint"]
    return table


def _mypy(doc: dict[str, Any]) -> dict[str, Any]:
    table: dict[str, Any] = doc["tool"]["mypy"]
    return table


def _pytest_ini(doc: dict[str, Any]) -> dict[str, Any]:
    table: dict[str, Any] = doc["tool"]["pytest"]["ini_options"]
    return table


WEAKENING: dict[str, Callable[[dict[str, Any]], None]] = {
    "remove-mypy-strict": lambda d: _mypy(d).pop("strict"),
    "disable-mypy-strict": lambda d: _mypy(d).update(strict=False),
    "remove-warn-unreachable": lambda d: _mypy(d).pop("warn_unreachable"),
    "add-disable-error-code": lambda d: _mypy(d).update(disable_error_code=["arg-type"]),
    "follow-imports-silent": lambda d: _mypy(d).update(follow_imports="silent"),
    "ignore-missing-imports": lambda d: _mypy(d).update(ignore_missing_imports=True),
    "allow-untyped-defs": lambda d: _mypy(d).update(allow_untyped_defs=True),
    "mypy-exclude": lambda d: _mypy(d).update(exclude=["src/"]),
    "mypy-overrides": lambda d: _mypy(d).update(overrides=[{"module": "x", "ignore_errors": True}]),
    "remove-select-S": lambda d: _lint(d)["select"].remove("S"),
    "add-ruff-ignore": lambda d: _lint(d).update(ignore=["E501"]),
    "add-extend-ignore": lambda d: _lint(d).update({"extend-ignore": ["B"]}),
    "add-extend-exclude": lambda d: _ruff(d).update({"extend-exclude": ["src"]}),
    "add-ruff-exclude": lambda d: _ruff(d).update(exclude=["tests"]),
    "add-ruff-extend": lambda d: _ruff(d).update(extend="other.toml"),
    "widen-per-file-ignores": lambda d: _lint(d)["per-file-ignores"]["tests/**"].append("E"),
    "new-per-file-pattern": lambda d: _lint(d)["per-file-ignores"].update({"src/**": ["S"]}),
    "remove-ruff-table": lambda d: d["tool"].pop("ruff"),
    "remove-mypy-table": lambda d: d["tool"].pop("mypy"),
    "remove-empty-format-table": lambda d: _ruff(d).pop("format"),
    "remove-filterwarnings": lambda d: _pytest_ini(d).pop("filterwarnings"),
    "disable-xfail-strict": lambda d: _pytest_ini(d).update(xfail_strict=False),
    "drop-strict-markers": lambda d: _pytest_ini(d)["addopts"].remove("--strict-markers"),
    "remove-pytest-table": lambda d: d["tool"].pop("pytest"),
}

UNRECOGNIZED: dict[str, Callable[[dict[str, Any]], None]] = {
    "line-length": lambda d: _ruff(d).update({"line-length": 200}),
    "target-version": lambda d: _ruff(d).update({"target-version": "py38"}),
    "mypy-files": lambda d: _mypy(d).update(files=["src"]),
    "mypy-python-version": lambda d: _mypy(d).update(python_version="3.8"),
    "addopts-deselect": lambda d: _pytest_ini(d)["addopts"].append("--deselect=tests/unit"),
    "addopts-plugin": lambda d: _pytest_ini(d)["addopts"].append("-p no:warnings"),
    "addopts-keyword": lambda d: _pytest_ini(d)["addopts"].append("-k not slow"),
    "filterwarnings-ignore": lambda d: _pytest_ini(d)["filterwarnings"].append("ignore"),
    "testpaths": lambda d: _pytest_ini(d).update(testpaths=["tests/unit/test_smoke.py"]),
    "ruff-preview": lambda d: _ruff(d).update(preview=True),
    "native-pytest-table": lambda d: d["tool"]["pytest"].update(addopts=["-x"]),
    "select-as-string": lambda d: _lint(d).update(select="E"),
    "new-ruff-subtable": lambda d: _lint(d).update(isort={"known-first-party": ["x"]}),
}

TIGHTENING: dict[str, Callable[[dict[str, Any]], None]] = {
    "unchanged": lambda d: None,
    "select-more": lambda d: _lint(d)["select"].append("D"),
    "extend-select": lambda d: _lint(d).update({"extend-select": ["ANN"]}),
    "warn-return-any": lambda d: _mypy(d).update(warn_return_any=True),
    "disallow-any-explicit": lambda d: _mypy(d).update(disallow_any_explicit=True),
    "strict-bytes": lambda d: _mypy(d).update(strict_bytes=True),
    "narrow-per-file-ignores": lambda d: _lint(d)["per-file-ignores"]["tests/**"].remove("S603"),
    "drop-per-file-ignores": lambda d: _lint(d).pop("per-file-ignores"),
    "reorder-select": lambda d: _lint(d)["select"].reverse(),
    "outside-guarded-tables": lambda d: d["project"].update(version="9.9.9"),
    "uv-table-is-left-to-diff-pinned-config": lambda d: d["tool"]["uv"].update(foo=1),
}


@pytest.mark.parametrize("mutate", list(WEAKENING.values()), ids=list(WEAKENING))
def test_diff_tool_config_flags_weakening(mutate: Callable[[dict[str, Any]], None]) -> None:
    violations = diff_tool_config(BASE_PYPROJECT, _mutated(mutate))
    assert ViolationCode.CONFIG_WEAKENED in _codes(violations)
    assert all(violation.path == "pyproject.toml" for violation in violations)


@pytest.mark.parametrize("mutate", list(UNRECOGNIZED.values()), ids=list(UNRECOGNIZED))
def test_diff_tool_config_fails_closed_on_unrecognized_change(
    mutate: Callable[[dict[str, Any]], None],
) -> None:
    violations = diff_tool_config(BASE_PYPROJECT, _mutated(mutate))
    assert violations
    assert _codes(violations) <= {
        ViolationCode.CONFIG_UNRECOGNIZED_CHANGE,
        ViolationCode.CONFIG_WEAKENED,
    }


@pytest.mark.parametrize("mutate", list(TIGHTENING.values()), ids=list(TIGHTENING))
def test_diff_tool_config_allows_tightening(mutate: Callable[[dict[str, Any]], None]) -> None:
    assert diff_tool_config(BASE_PYPROJECT, _mutated(mutate)) == ()


def test_filterwarnings_reorder_is_not_silently_accepted() -> None:
    base = _mutated(
        lambda d: _pytest_ini(d).update(filterwarnings=["error", "ignore::UserWarning"])
    )
    head = _mutated(
        lambda d: _pytest_ini(d).update(filterwarnings=["ignore::UserWarning", "error"])
    )
    assert _codes(diff_tool_config(base, head)) == {ViolationCode.CONFIG_UNRECOGNIZED_CHANGE}


@pytest.mark.parametrize("data", [b"\xff\xfe", b"[tool\n", b"a = "])
def test_load_pyproject_rejects_invalid_input(data: bytes) -> None:
    with pytest.raises(GuardInputError):
        load_pyproject(data)


def test_load_pyproject_reads_the_real_file() -> None:
    assert load_pyproject((REPO_ROOT / "pyproject.toml").read_bytes()) == BASE_PYPROJECT


# --- pinned tables: [build-system] and the unguarded [tool.*] -----------------------------------


def _uv(doc: dict[str, Any]) -> dict[str, Any]:
    table: dict[str, Any] = doc["tool"]["uv"]
    return table


PINNED_UNRECOGNIZED: dict[str, Callable[[dict[str, Any]], None]] = {
    "uv-sources-path": lambda d: _uv(d).update(sources={"mypy": {"path": "vendor/mypy"}}),
    "uv-sources-git": lambda d: _uv(d).update(sources={"pytest": {"git": "https://x.invalid"}}),
    "uv-override-dependencies": lambda d: _uv(d).update({"override-dependencies": ["ruff<0.1"]}),
    "uv-index": lambda d: _uv(d).update(index=[{"url": "https://evil.example/simple"}]),
    "uv-build-backend-table": lambda d: _uv(d).update({"build-backend": {"module-root": "."}}),
    "uv-exclude-newer-package": lambda d: _uv(d).update({"exclude-newer-package": {"ruff": "x"}}),
    "new-tool-table": lambda d: d["tool"].update(hatch={"build": {"dev-mode-dirs": ["."]}}),
    "new-empty-tool-table": lambda d: d["tool"].update(coverage={}),
    "build-backend": lambda d: d["build-system"].update({"build-backend": "backend"}),
    "backend-path": lambda d: d["build-system"].update({"backend-path": ["."]}),
    "build-requires": lambda d: d["build-system"].update(requires=["setuptools"]),
    "remove-build-system": lambda d: d.pop("build-system"),
    "exclude-newer-not-a-date": lambda d: _uv(d).update({"exclude-newer": "7 days"}),
    "exclude-newer-naive": lambda d: _uv(d).update({"exclude-newer": "2026-11-01T00:00:00"}),
    "exclude-newer-not-str": lambda d: _uv(d).update({"exclude-newer": 1}),
}

PINNED_WEAKENING: dict[str, Callable[[dict[str, Any]], None]] = {
    "exclude-newer-removed": lambda d: _uv(d).pop("exclude-newer"),
    "exclude-newer-future": lambda d: _uv(d).update({"exclude-newer": "2999-01-01T00:00:00Z"}),
    "exclude-newer-inside-cooldown": lambda d: _uv(d).update(
        {"exclude-newer": "2026-11-24T00:00:01Z"}
    ),
}

PINNED_ALLOWED: dict[str, Callable[[dict[str, Any]], None]] = {
    "unchanged": lambda d: None,
    "project-version": lambda d: d["project"].update(version="9.9.9"),
    "dependency-groups": lambda d: d["dependency-groups"]["dev"].append("hypothesis>=6"),
    "guarded-tables-left-to-diff-tool-config": lambda d: _mypy(d).update(strict=False),
    "exclude-newer-exactly-seven-days": lambda d: _uv(d).update(
        {"exclude-newer": "2026-11-23T00:00:00Z"}
    ),
    "exclude-newer-older": lambda d: _uv(d).update({"exclude-newer": "2025-01-01T00:00:00+00:00"}),
}


@pytest.mark.parametrize(
    "mutate", list(PINNED_UNRECOGNIZED.values()), ids=list(PINNED_UNRECOGNIZED)
)
def test_diff_pinned_config_fails_closed_on_any_change(
    mutate: Callable[[dict[str, Any]], None],
) -> None:
    violations = diff_pinned_config(BASE_PYPROJECT, _mutated(mutate), now=NOW)
    assert _codes(violations) == {ViolationCode.CONFIG_UNRECOGNIZED_CHANGE}


@pytest.mark.parametrize("mutate", list(PINNED_WEAKENING.values()), ids=list(PINNED_WEAKENING))
def test_diff_pinned_config_enforces_the_supply_chain_cooldown(
    mutate: Callable[[dict[str, Any]], None],
) -> None:
    violations = diff_pinned_config(BASE_PYPROJECT, _mutated(mutate), now=NOW)
    assert _codes(violations) == {ViolationCode.CONFIG_WEAKENED}


@pytest.mark.parametrize("mutate", list(PINNED_ALLOWED.values()), ids=list(PINNED_ALLOWED))
def test_diff_pinned_config_allows(mutate: Callable[[dict[str, Any]], None]) -> None:
    assert diff_pinned_config(BASE_PYPROJECT, _mutated(mutate), now=NOW) == ()


def test_removing_the_uv_table_is_caught_twice() -> None:
    head = _mutated(lambda d: d["tool"].pop("uv"))
    assert _codes(diff_pinned_config(BASE_PYPROJECT, head, now=NOW)) == {
        ViolationCode.CONFIG_UNRECOGNIZED_CHANGE,
        ViolationCode.CONFIG_WEAKENED,
    }


def test_unchanged_exclude_newer_never_expires() -> None:
    """Only a changed value is dated, so an old commit stays green forever."""
    head = _mutated(lambda d: _uv(d).update({"exclude-newer": "2999-01-01T00:00:00Z"}))
    assert diff_pinned_config(head, head, now=NOW) == ()


@pytest.mark.parametrize("now", [NOW.replace(tzinfo=None), "2026-11-30", None])
def test_diff_pinned_config_rejects_naive_or_missing_now(now: object) -> None:
    with pytest.raises(GuardInputError):
        diff_pinned_config(BASE_PYPROJECT, BASE_PYPROJECT, now=now)  # type: ignore[arg-type]


# --- uv.lock -----------------------------------------------------------------------------------


def _lock(edit: Callable[[list[dict[str, Any]]], None]) -> tuple[dict[str, object], ...]:
    packages: list[dict[str, Any]] = copy.deepcopy([dict(p) for p in BASE_LOCK])
    edit(packages)
    return tuple(packages)


def _pkg(packages: list[dict[str, Any]], name: str) -> dict[str, Any]:
    return next(p for p in packages if p["name"] == name)


def _first_wheel(packages: list[dict[str, Any]], name: str) -> dict[str, Any]:
    wheel: dict[str, Any] = _pkg(packages, name)["wheels"][0]
    return wheel


LOCK_ATTACKS: dict[str, Callable[[list[dict[str, Any]]], None]] = {
    "mypy-path-source": lambda ps: _pkg(ps, "mypy").update(source={"path": "vendor/mypy"}),
    "pluggy-git-source": lambda ps: _pkg(ps, "pluggy").update(source={"git": "https://x.invalid"}),
    "pytest-directory": lambda ps: _pkg(ps, "pytest").update(source={"directory": "vendor"}),
    "ruff-url-source": lambda ps: _pkg(ps, "ruff").update(source={"url": "https://x.invalid/r"}),
    "project-source-moved": lambda ps: _pkg(ps, "harness").update(source={"editable": "vendor"}),
    "foreign-registry": lambda ps: _pkg(ps, "pytest").update(
        source={"registry": "https://evil.example/simple"}
    ),
    "registry-plus-extra-key": lambda ps: _pkg(ps, "pytest").update(
        source={"registry": "https://pypi.org/simple", "path": "x"}
    ),
    "foreign-wheel-host": lambda ps: _first_wheel(ps, "ruff").update(
        url="https://evil.example/ruff.whl"
    ),
    "plain-http-wheel": lambda ps: _first_wheel(ps, "ruff").update(
        url=_first_wheel(ps, "ruff")["url"].replace("https://", "http://")
    ),
    "wheel-without-url": lambda ps: _first_wheel(ps, "ruff").pop("url"),
    "sdist-path": lambda ps: _pkg(ps, "pluggy").update(sdist={"path": "vendor/pluggy.tar.gz"}),
    "ruff-downgrade": lambda ps: _pkg(ps, "ruff").update(version="0.1.0"),
    "mypy-downgrade-major": lambda ps: _pkg(ps, "mypy").update(version="1.99.99"),
    "pytest-prerelease": lambda ps: _pkg(ps, "pytest").update(version="9.3.0rc1"),
    "ruff-removed": lambda ps: ps.remove(_pkg(ps, "ruff")),
    "mypy-locked-twice": lambda ps: ps.append({**_pkg(ps, "mypy"), "version": "2.5.0"}),
    "new-package-from-path": lambda ps: ps.append(
        {"name": "evil", "version": "1", "source": {"path": "vendor/evil"}}
    ),
}

LOCK_ALLOWED: dict[str, Callable[[list[dict[str, Any]]], None]] = {
    "unchanged": lambda ps: None,
    "ruff-upgrade": lambda ps: _pkg(ps, "ruff").update(version="0.18.0"),
    "mypy-upgrade-longer": lambda ps: _pkg(ps, "mypy").update(version="2.4.1.1"),
    "project-version-bump": lambda ps: _pkg(ps, "harness").update(version="9.9.9"),
    "new-registry-package": lambda ps: ps.append(
        {
            "name": "extra",
            "version": "1.0",
            "source": {"registry": "https://pypi.org/simple"},
            "sdist": {"url": "https://files.pythonhosted.org/packages/e/extra-1.0.tar.gz"},
        }
    ),
    "transitive-downgrade-from-pypi": lambda ps: _pkg(ps, "pluggy").update(version="1.0.0"),
}


@pytest.mark.parametrize("edit", list(LOCK_ATTACKS.values()), ids=list(LOCK_ATTACKS))
def test_diff_lockfile_flags_toolchain_swaps(edit: Callable[[list[dict[str, Any]]], None]) -> None:
    violations = diff_lockfile(BASE_LOCK, _lock(edit))
    assert _codes(violations) == {ViolationCode.TOOLCHAIN_CHANGED}
    assert all(v.path == "uv.lock" for v in violations)


@pytest.mark.parametrize("edit", list(LOCK_ALLOWED.values()), ids=list(LOCK_ALLOWED))
def test_diff_lockfile_allows(edit: Callable[[list[dict[str, Any]]], None]) -> None:
    assert diff_lockfile(BASE_LOCK, _lock(edit)) == ()


def test_diff_lockfile_fails_closed_when_base_lacks_a_gate_tool() -> None:
    base = _lock(lambda ps: ps.remove(_pkg(ps, "pytest")))
    with pytest.raises(GuardInputError):
        diff_lockfile(base, BASE_LOCK)


@pytest.mark.parametrize(
    "data",
    [
        b"\xff",
        b"[[package\n",
        b"version = 1\n",
        b"package = []\n",
        b"package = 1\n",
        b'[[package]]\nname = "x"\nversion = "1"\n',
        b'[[package]]\nname = 1\nversion = "1"\nsource = { registry = "r" }\n',
        b'[[package]]\nname = "x"\nversion = 1\nsource = { registry = "r" }\n',
        b'[[package]]\nname = "x"\nversion = "1"\nsource = "r"\n',
    ],
)
def test_load_lockfile_rejects_invalid_input(data: bytes) -> None:
    with pytest.raises(GuardInputError):
        load_lockfile(data)


def test_load_lockfile_reads_the_real_file() -> None:
    names = {package["name"] for package in BASE_LOCK}
    assert {"harness", *guard.GATE_TOOLS} <= names


# --- shadow configs ----------------------------------------------------------------------------


def _touch(path: Path, text: str = "") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    _touch(root / "pyproject.toml", "[project]\n")
    _touch(root / "tests" / "test_x.py")
    _touch(root / "scripts" / "verify.sh")
    return root


def test_clean_tree_has_no_shadow_configs(tree: Path) -> None:
    assert find_shadow_configs(tree) == ()


@pytest.mark.parametrize(
    "relative",
    [
        "ruff.toml",
        ".ruff.toml",
        "mypy.ini",
        ".mypy.ini",
        "pytest.ini",
        ".pytest.ini",
        "pytest.toml",
        ".pytest.toml",
        "setup.cfg",
        "tox.ini",
        ".flake8",
        ".coveragerc",
        "tests/.ruff.toml",
        "src/harness/setup.cfg",
        "tests/pyproject.toml",
        "MYPY.INI",
        "Tests/Ruff.Toml",
        "ruﬀ.toml",
        "tests/.venv/setup.cfg",
        "build/mypy.ini",
    ],
)
def test_shadow_config_file_is_found(tree: Path, relative: str) -> None:
    _touch(tree / relative)
    violations = find_shadow_configs(tree)
    assert _codes(violations) == {ViolationCode.SHADOW_CONFIG}
    assert any(canonical_name(v.path) == canonical_name(relative) for v in violations)


def test_shadow_config_directory_and_symlink_are_found(tree: Path) -> None:
    (tree / "mypy.ini").mkdir()
    (tree / "tests" / "ruff.toml").symlink_to(tree / "pyproject.toml")
    paths = {violation.path for violation in find_shadow_configs(tree)}
    assert paths == {"mypy.ini", "tests/ruff.toml"}


def test_root_pyproject_with_other_case_is_a_shadow_config(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    _touch(root / "PyProject.toml")
    assert _codes(find_shadow_configs(root)) == {ViolationCode.SHADOW_CONFIG}


@pytest.mark.parametrize(
    "relative",
    [
        "src/sitecustomize.py",
        "usercustomize.py",
        "tests/unit/SiteCustomize.py",
        "src/SITECUSTOMIZE.PY",
        "src/sitecustomize.pyc",
        "src/sitecustomize.cpython-312-darwin.so",
        "src/sitecustomize/__init__.py",
        "build/usercustomize.py",
    ],
)
def test_startup_hook_is_found(tree: Path, relative: str) -> None:
    _touch(tree / relative)
    violations = find_startup_hooks(tree)
    assert _codes(violations) == {ViolationCode.STARTUP_HOOK}
    assert len(violations) == 1


def test_startup_hook_symlink_is_found(tree: Path) -> None:
    (tree / "src").mkdir()
    (tree / "src" / "sitecustomize.py").symlink_to("../tests/test_x.py")
    assert _codes(find_startup_hooks(tree)) == {ViolationCode.STARTUP_HOOK}


@pytest.mark.parametrize(
    "relative", ["src/site_customize.py", "src/my_sitecustomize.py", "src/customize.py"]
)
def test_startup_hook_scan_matches_only_the_module_name(tree: Path, relative: str) -> None:
    _touch(tree / relative)
    assert find_startup_hooks(tree) == ()


def test_clean_tree_has_no_startup_hooks(tree: Path) -> None:
    assert find_startup_hooks(tree) == ()


@pytest.mark.parametrize(
    "relative", [".venv/lib/setup.cfg", ".mypy_cache/mypy.ini", "src/__pycache__/tox.ini"]
)
def test_tool_caches_are_pruned(tree: Path, relative: str) -> None:
    _touch(tree / relative)
    assert find_shadow_configs(tree) == ()


# --- symlinks ----------------------------------------------------------------------------------


def test_safe_symlink_is_allowed(tree: Path) -> None:
    _touch(tree / "docs" / "guide.md")
    (tree / "docs" / "link.md").symlink_to("guide.md")
    assert find_unsafe_symlinks(tree, ()) == ()


@pytest.mark.parametrize(
    ("link", "target"),
    [
        ("escape", "../outside.txt"),
        ("absolute", "/etc/hosts"),
        ("to-verify", "scripts/verify.sh"),
        ("tests/to-verify", "../scripts/verify.sh"),
        ("to-scripts-dir", "scripts"),
        ("to-root", "."),
        ("to-pyproject", "pyproject.toml"),
        ("to-floor", "tests/TEST_FLOOR"),
        ("to-hooks", ".githooks"),
        ("to-git-config", ".git/config"),
        ("dangling", "does-not-exist"),
        ("loop", "loop"),
    ],
)
def test_unsafe_symlink_is_found(tree: Path, link: str, target: str) -> None:
    _touch(tree.parent / "outside.txt")
    _touch(tree / "tests" / "TEST_FLOOR", "1\n")
    _touch(tree / ".githooks" / "pre-push")
    _touch(tree / ".git" / "config")
    (tree / link).symlink_to(target)
    violations = find_unsafe_symlinks(tree, ())
    assert [(v.code, v.path) for v in violations] == [(ViolationCode.UNSAFE_SYMLINK, link)]


def test_case_variant_symlink_to_protected_file_is_found(tree: Path) -> None:
    (tree / "sneaky").symlink_to("SCRIPTS/VERIFY.SH")
    assert _codes(find_unsafe_symlinks(tree, ())) == {ViolationCode.UNSAFE_SYMLINK}


def test_tracked_symlink_missing_from_working_tree_is_found(tree: Path) -> None:
    violations = find_unsafe_symlinks(tree, ("tests/test_x.py", "../evil"))
    assert {v.path for v in violations} == {"tests/test_x.py", "../evil"}


def test_parse_index_symlinks() -> None:
    sha = "0" * 40
    data = (
        f"100644 {sha} 0\tREADME.md\x00120000 {sha} 0\tdocs/link\x00"
        f"100755 {sha} 0\tscripts/verify.sh\x00"
    ).encode()
    assert parse_index_symlinks(data) == ("docs/link",)
    assert parse_index_symlinks(b"") == ()


@pytest.mark.parametrize("data", [b"garbage\x00", b"120000 abc\tpath\x00", b"120000 a b 0\t\x00"])
def test_parse_index_symlinks_rejects_malformed_listing(data: bytes) -> None:
    with pytest.raises(GuardInputError):
        parse_index_symlinks(data)


# --- tracked compiled files --------------------------------------------------------------------


def _index(*paths: str, mode: str = "100644") -> bytes:
    sha = "0" * 40
    return "".join(f"{mode} {sha} 0\t{path}\x00" for path in paths).encode()


@pytest.mark.parametrize(
    "path",
    [
        "src/harness/policy.pyc",
        "src/harness/__pycache__/policy.cpython-312.pyc",
        "src/harness/__pycache__/notes.txt",
        "lib/legacy.pyo",
        "src/harness/policy.cpython-312-darwin.so",
        "src/harness/policy.cpython-312-x86_64-linux-gnu.so",
        "src/harness/policy.abi3.so",
        "src/harness/policy.pyd",
        "vendor/libhelper.dylib",
        "SRC/HARNESS/POLICY.PYC",
        "src/__PyCache__/policy.py",
        f"src/caf{NFD_E_ACUTE}.so",
    ],
)
def test_tracked_compiled_files_are_found(path: str) -> None:
    violations = find_compiled_artifacts(_index("README.md", path, "src/harness/policy.py"))
    assert [(v.code, v.path) for v in violations] == [(ViolationCode.COMPILED_ARTIFACT, path)]


def test_tracked_compiled_symlink_is_found() -> None:
    violations = find_compiled_artifacts(_index("src/harness/policy.so", mode="120000"))
    assert _codes(violations) == {ViolationCode.COMPILED_ARTIFACT}


@pytest.mark.parametrize(
    "path",
    [
        "src/harness/policy.py",
        "src/harness/policy.pyi",
        "docs/so.md",
        "docs/notes.also",
        "data/a.sorted",
        "docs/dylib.md",
        "src/pycache/policy.py",
        "src/__pycache__x/policy.py",
        "src/my__pycache__/policy.py",
        "src/harness/pyc.txt",
    ],
)
def test_ordinary_tracked_files_are_not_compiled(path: str) -> None:
    assert find_compiled_artifacts(_index(path)) == ()


def test_compiled_artifacts_listing_fails_closed_and_sorts() -> None:
    assert find_compiled_artifacts(b"") == ()
    with pytest.raises(GuardInputError):
        find_compiled_artifacts(b"garbage\x00")
    paths = [v.path for v in find_compiled_artifacts(_index("z.pyc", "a.so", "z.pyc"))]
    assert paths == ["a.so", "z.pyc"]


def test_untracked_pycache_on_disk_is_not_a_violation(tree: Path) -> None:
    """Python writes ``__pycache__`` itself; only the index is judged, the walk stays pruned."""
    _touch(tree / "src" / "__pycache__" / "policy.cpython-312.pyc")
    assert find_compiled_artifacts(_index("src/policy.py")) == ()
    assert find_shadow_configs(tree) == ()
    assert find_startup_hooks(tree) == ()


# --- JUnit -------------------------------------------------------------------------------------

OUTCOME_CHILD = {
    "pass": "",
    "fail": "<failure message='x'/>",
    "error": "<error message='x'/>",
    "skip": "<skipped type='pytest.skip' message='x'/>",
    "xfail": "<skipped type='pytest.xfail' message='x'/>",
}


def _junit(
    outcomes: list[str], *, declared: dict[str, str] | None = None, prolog: str = ""
) -> bytes:
    counts = {
        "tests": str(len(outcomes)),
        "failures": str(outcomes.count("fail")),
        "errors": str(outcomes.count("error")),
        "skipped": str(outcomes.count("skip") + outcomes.count("xfail")),
    }
    counts.update(declared or {})
    attributes = " ".join(f'{key}="{value}"' for key, value in counts.items())
    cases = "".join(
        f"<testcase classname='t' name='c{i}'>{OUTCOME_CHILD[o]}</testcase>"
        for i, o in enumerate(outcomes)
    )
    return (
        f'<?xml version="1.0"?>{prolog}<testsuites><testsuite name="pytest" {attributes}>'
        f"{cases}</testsuite></testsuites>"
    ).encode()


def _write(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "junit.xml"
    path.write_bytes(data)
    return path


def test_parse_junit_counts_outcomes(tmp_path: Path) -> None:
    outcomes = ["pass", "pass", "fail", "error", "skip", "xfail"]
    totals = parse_junit(_write(tmp_path, _junit(outcomes)))
    assert totals == JUnitTotals(tests=6, failures=1, errors=1, skipped=2)
    assert totals.passed == outcomes.count("pass")


def test_parse_junit_reads_a_real_pytest_report(tmp_path: Path) -> None:
    suite = tmp_path / "suite"
    _touch(suite / "test_ok.py", "def test_a():\n    pass\n\n\ndef test_b():\n    pass\n")
    report = tmp_path / "real.xml"
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            "-o",
            "junit_family=xunit2",
            f"--junitxml={report}",
            str(suite),
        ],
        cwd=suite,
        check=True,
        capture_output=True,
        env={**os.environ, "PYTEST_ADDOPTS": ""},
    )
    assert parse_junit(report) == JUnitTotals(tests=2, failures=0, errors=0, skipped=0)


@pytest.mark.parametrize(
    "data",
    [
        _junit(["pass"], declared={"tests": "5"}),
        _junit(["fail"], declared={"failures": "0"}),
        _junit(["skip"], declared={"skipped": "0"}),
        _junit(["error"], declared={"errors": "0"}),
        _junit(["pass"], declared={"tests": "+1"}),
        _junit(["pass"], declared={"tests": " 1"}),
        _junit(["pass"], declared={"tests": chr(0x0661)}),
        _junit(["pass"], declared={"tests": "01"}),
        _junit(["pass"], declared={"tests": "True"}),
        _junit(["pass"], prolog='<!DOCTYPE x [<!ENTITY a "b">]>'),
        _junit(["fail", "error"], declared={"tests": "1"}),
        b'<testsuite name="pytest" tests="0" failures="0" errors="0" skipped="0"/>',
        b"<testsuites/>",
        b"<testsuites><testsuite tests='0' failures='0' errors='0' skipped='0'/>"
        b"<testsuite tests='0' failures='0' errors='0' skipped='0'/></testsuites>",
        b"<testsuites><testsuite tests='0' failures='0' errors='0'/></testsuites>",
        b"<testsuites><testsuite",
        b"",
    ],
)
def test_parse_junit_rejects_inconsistent_or_malformed_reports(tmp_path: Path, data: bytes) -> None:
    with pytest.raises(GuardInputError):
        parse_junit(_write(tmp_path, data))


UTF8_DECLARATION = '<?xml version="1.0"?>'


def _declared(declaration: str, outcomes: tuple[str, ...] = ("pass",)) -> bytes:
    return _junit(list(outcomes)).replace(UTF8_DECLARATION.encode(), declaration.encode(), 1)


DOCTYPE_PROLOG = '<!DOCTYPE x [<!ENTITY a "b">]>'


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(_junit(["pass"]).decode().encode("utf-16"), id="utf-16-bom"),
        pytest.param(_junit(["pass"]).decode().encode("utf-16-le"), id="utf-16-le-no-bom"),
        pytest.param(_junit(["pass"]).decode().encode("utf-32"), id="utf-32"),
        pytest.param(
            _junit(["pass"], prolog=DOCTYPE_PROLOG).decode().encode("utf-16"),
            id="utf-16-doctype",
        ),
        pytest.param(
            _junit(["pass"], prolog=DOCTYPE_PROLOG).decode().encode("utf-16-le"),
            id="utf-16-le-doctype",
        ),
        pytest.param(
            _junit(["pass"]).replace(b"name='c0'", "name='caf\u00e9'".encode("latin-1")),
            id="latin-1-byte",
        ),
        pytest.param(_junit(["pass"]).replace(b"name='c0'", b"name='c\x000'"), id="nul"),
        pytest.param(
            _declared('<?xml version="1.0" encoding="ISO-8859-1"?>'), id="declares-latin-1"
        ),
        pytest.param(_declared("<?xml version='1.0' encoding='UTF-16'?>"), id="declares-utf-16"),
        pytest.param(_declared('<?xml version="1.0" encoding=UTF-8?>'), id="unquoted-encoding"),
        pytest.param(_declared('<?xml version="1.0" encoding="UTF-8'), id="unterminated"),
        pytest.param(_declared('<?xml version="1.0" encoding "UTF-8"?>'), id="no-equals"),
    ],
)
def test_parse_junit_requires_strict_utf8(tmp_path: Path, data: bytes) -> None:
    with pytest.raises(GuardInputError, match="invalid_junit"):
        parse_junit(_write(tmp_path, data))


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(_declared('<?xml version="1.0" encoding="utf-8"?>'), id="lower"),
        pytest.param(_declared("<?xml version='1.0' encoding = 'UTF-8' ?>"), id="upper-spaced"),
        pytest.param(
            b"\xef\xbb\xbf" + _declared('<?xml version="1.0" encoding="UTF-8"?>'), id="bom"
        ),
        pytest.param(
            _junit(["pass"]).replace(b"name='c0'", "name='caf\u00e9'".encode()), id="non-ascii"
        ),
        pytest.param(_junit(["pass"]).replace(UTF8_DECLARATION.encode(), b"", 1), id="no-decl"),
    ],
)
def test_parse_junit_accepts_utf8_reports(tmp_path: Path, data: bytes) -> None:
    assert parse_junit(_write(tmp_path, data)) == JUnitTotals(
        tests=1, failures=0, errors=0, skipped=0
    )


def test_parse_junit_rejects_missing_and_oversized_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(GuardInputError):
        parse_junit(tmp_path / "missing.xml")
    path = _write(tmp_path, _junit(["pass"]))
    monkeypatch.setattr(guard, "MAX_JUNIT_BYTES", 10)
    with pytest.raises(GuardInputError):
        parse_junit(path)


@pytest.mark.parametrize(
    "fields",
    [
        {"tests": True, "failures": 0, "errors": 0, "skipped": 0},
        {"tests": 1, "failures": False, "errors": 0, "skipped": 0},
        {"tests": 1.0, "failures": 0, "errors": 0, "skipped": 0},
        {"tests": "1", "failures": 0, "errors": 0, "skipped": 0},
    ],
)
def test_junit_totals_reject_bool_and_non_int(fields: dict[str, object]) -> None:
    with pytest.raises(TypeError):
        JUnitTotals(**fields)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "fields",
    [
        {"tests": -1, "failures": 0, "errors": 0, "skipped": 0},
        {"tests": 1, "failures": 1, "errors": 1, "skipped": 0},
    ],
)
def test_junit_totals_reject_negative_counts(fields: dict[str, int]) -> None:
    with pytest.raises(ValueError, match="JUnitTotals"):
        JUnitTotals(**fields)


CLEAN = JUnitTotals(tests=10, failures=0, errors=0, skipped=0)


@pytest.mark.parametrize(
    ("totals", "pytest_exit", "floor", "expected"),
    [
        pytest.param(CLEAN, 0, 10, set(), id="clean-at-floor"),
        pytest.param(CLEAN, 0, 1, set(), id="clean-above-floor"),
        pytest.param(CLEAN, 1, 10, {ViolationCode.TESTS_EXIT_CODE}, id="exit-1"),
        pytest.param(CLEAN, 5, 10, {ViolationCode.TESTS_EXIT_CODE}, id="exit-5"),
        pytest.param(CLEAN, 0, 11, {ViolationCode.TESTS_BELOW_FLOOR}, id="below-floor"),
        pytest.param(
            JUnitTotals(tests=11, failures=0, errors=0, skipped=1),
            0,
            10,
            {ViolationCode.TESTS_SKIPPED},
            id="skipped",
        ),
        pytest.param(
            JUnitTotals(tests=10, failures=1, errors=1, skipped=0),
            1,
            8,
            {
                ViolationCode.TESTS_EXIT_CODE,
                ViolationCode.TESTS_FAILED,
                ViolationCode.TESTS_ERRORED,
            },
            id="failed-and-errored",
        ),
    ],
)
def test_check_test_results(
    totals: JUnitTotals, pytest_exit: int, floor: int, expected: set[ViolationCode]
) -> None:
    assert _codes(check_test_results(totals, pytest_exit=pytest_exit, floor=floor)) == expected


@pytest.mark.parametrize(
    ("totals", "pytest_exit", "floor"),
    [
        (CLEAN, False, 10),
        (CLEAN, 0, True),
        (CLEAN, "0", 10),
        ({"tests": 10}, 0, 10),
    ],
)
def test_check_test_results_rejects_bool_and_wrong_types(
    totals: object, pytest_exit: object, floor: object
) -> None:
    with pytest.raises(GuardInputError):
        check_test_results(totals, pytest_exit=pytest_exit, floor=floor)  # type: ignore[arg-type]


# --- file-wide suppressions --------------------------------------------------------------------

HASH = "#"
"""Directive payloads are assembled at run time so this file holds no directive comment."""


def _directives(source: str, *, notebook: bool = False) -> list[str]:
    found = scan_file_suppressions(source.encode("utf-8"), notebook=notebook)
    return [suppression.directive for suppression in found]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        pytest.param(f"{HASH} ruff: noqa\nx = 1\n", "# ruff: noqa", id="ruff-file-exemption"),
        pytest.param(f"{HASH} ruff: noqa: E501\n", "# ruff: noqa: e501", id="ruff-with-codes"),
        pytest.param(f"{HASH}RUFF :NOQA\n", "#ruff :noqa", id="ruff-uppercase-no-space"),
        pytest.param(f"{HASH}\truff\t:\tnoqa\n", "# ruff : noqa", id="ruff-tabs"),
        pytest.param(f"{HASH} ruff: disable[E501]\n", "# ruff: disable[e501]", id="ruff-range"),
        pytest.param(f"{HASH} flake8: noqa\n", "# flake8: noqa", id="flake8-file-exemption"),
        pytest.param(f"{HASH} Flake8: NoQA: F401\n", "# flake8: noqa: f401", id="flake8-codes"),
        pytest.param(f"x = 1  {HASH} ruff: noqa\n", "# ruff: noqa", id="ruff-after-code"),
        pytest.param(
            f"x = 1  {HASH} see {HASH} ruff: noqa\n", "# ruff: noqa", id="ruff-second-hash"
        ),
        pytest.param(f"def f():\n    {HASH} ruff: noqa\n    pass\n", "# ruff: noqa", id="indented"),
        pytest.param(f"{HASH} mypy: ignore-errors\n", "# mypy: ignore-errors", id="mypy-ignore"),
        pytest.param(
            f'{HASH} mypy: disable-error-code="arg-type"\n',
            '# mypy: disable-error-code="arg-type"',
            id="mypy-disable-code",
        ),
        pytest.param(
            f"{HASH} mypy: allow-untyped-defs\n", "# mypy: allow-untyped-defs", id="mypy-allow"
        ),
        pytest.param(f"{HASH} MYPY: ignore-errors\n", "# mypy: ignore-errors", id="mypy-uppercase"),
        pytest.param(
            f'x = """\n{HASH} mypy: ignore-errors\n"""\n',
            "# mypy: ignore-errors",
            id="mypy-raw-line-inside-a-string",
        ),
        pytest.param(f"{HASH} type: ignore\nimport os\n", "# type: ignore", id="module-ignore"),
        pytest.param(f"{HASH}type:ignore\n", "#type:ignore", id="module-ignore-tight"),
        pytest.param(
            f'{HASH} type: ignore[attr-defined]\n"""Doc."""\n',
            "# type: ignore[attr-defined]",
            id="module-ignore-codes-before-docstring",
        ),
        pytest.param(
            f"#!/usr/bin/env python\n{HASH} note\n\n{HASH} type: ignore\nx = 1\n",
            "# type: ignore",
            id="module-ignore-after-comments",
        ),
        pytest.param(
            f"{HASH} type: ignore-x\nx = 1\n", "# type: ignore-x", id="module-ignore-dash"
        ),
        pytest.param(f"def broken(:\n{HASH} ruff: noqa\n", "# ruff: noqa", id="untokenizable"),
    ],
)
def test_scan_finds_file_wide_suppressions(source: str, expected: str) -> None:
    assert _directives(source) == [expected]


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(f'x = "{HASH} ruff: noqa"\n', id="lint-directive-in-a-string"),
        pytest.param(f'x = """\n{HASH} ruff: noqa\n"""\n', id="lint-directive-in-a-docstring"),
        pytest.param(f"x = 1  {HASH} noqa: E501\n", id="line-level-exemption"),
        pytest.param(f"{HASH} noqa\nx = 1\n", id="bare-exemption-on-its-own-line"),
        pytest.param(f"import os  {HASH} type: ignore\n", id="line-level-ignore"),
        pytest.param(f"x = 1\n{HASH} type: ignore\n", id="ignore-after-the-first-statement"),
        pytest.param(f"{HASH} type: ignored\nx = 1\n", id="ignored-is-another-word"),
        pytest.param(f"{HASH} type: int\nx = 1\n", id="type-comment"),
        pytest.param(f"{HASH} mypyc: foo\n", id="other-tool"),
        pytest.param(f"{HASH} see the ruff docs\n", id="mention-without-colon"),
        pytest.param("", id="empty"),
    ],
)
def test_scan_ignores_what_the_tools_ignore(source: str) -> None:
    assert _directives(source) == []


def test_scan_reports_positions() -> None:
    source = f"x = 1\n{HASH} ruff: noqa\n{HASH} mypy: ignore-errors\n"
    found = scan_file_suppressions(source.encode("utf-8"))
    assert [suppression.location for suppression in found] == ["line 2", "line 3"]


def test_scan_decodes_with_the_coding_cookie_mypy_honours() -> None:
    data = b"# -*- coding: utf-7 -*-\n+ACM- mypy: ignore-errors\nx = 1\n"
    assert [s.directive for s in scan_file_suppressions(data)] == ["# mypy: ignore-errors"]


def test_scan_survives_undecodable_bytes_and_a_bad_cookie() -> None:
    data = b"# -*- coding: no-such-codec -*-\n\xff\xfe\n" + f"{HASH} ruff: noqa\n".encode()
    assert "# ruff: noqa" in [s.directive for s in scan_file_suppressions(data)]


def test_scan_strips_a_byte_order_mark() -> None:
    data = b"\xef\xbb\xbf" + f'x = "{HASH} ruff: noqa"\n'.encode()
    assert scan_file_suppressions(data) == ()


def _notebook(*cells: tuple[str, object]) -> str:
    return json.dumps({"cells": [{"cell_type": kind, "source": src} for kind, src in cells]})


def test_scan_reads_notebook_code_cells_only() -> None:
    notebook = _notebook(
        ("markdown", [f"{HASH} Ruff: release notes\n"]),
        ("code", ["import os\n", f"{HASH} ruff: noqa\n"]),
        ("code", f"{HASH} flake8: noqa"),
    )
    found = scan_file_suppressions(notebook.encode(), notebook=True)
    assert [(s.location, s.directive) for s in found] == [
        ("cell 1, line 2", "# ruff: noqa"),
        ("cell 2, line 1", "# flake8: noqa"),
    ]


def test_scan_decodes_json_escapes_in_notebooks() -> None:
    notebook = '{"cells": [{"cell_type": "code", "source": ["\\u0023 ruff: noqa\\n"]}]}'
    assert _directives(notebook, notebook=True) == ["# ruff: noqa"]


@pytest.mark.parametrize(
    "notebook",
    [
        pytest.param(f'{{"cells": [ {HASH} ruff: noqa', id="invalid-json"),
        pytest.param(f'["{HASH} ruff: noqa"]', id="not-an-object"),
        pytest.param(f'{{"cells": [["{HASH} ruff: noqa"]]}}', id="cell-not-an-object"),
        pytest.param(f'{{"cells": [{{"source": ["{HASH} ruff: noqa", 1]}}]}}', id="bad-source"),
    ],
)
def test_scan_reads_a_malformed_notebook_as_raw_text(notebook: str) -> None:
    (directive,) = _directives(notebook, notebook=True)
    assert directive.startswith("# ruff: noqa")


def test_scan_rejects_text_input() -> None:
    with pytest.raises(GuardInputError):
        scan_file_suppressions("# ruff: noqa")  # type: ignore[arg-type]


@pytest.fixture
def source_trees(tmp_path: Path) -> tuple[Path, Path]:
    repo, base = tmp_path / "repo", tmp_path / "base-tree"
    repo.mkdir()
    base.mkdir()
    return repo, base


def _suppressions(repo: Path, base: Path) -> list[tuple[str, str]]:
    return [(v.path, v.detail) for v in find_file_suppressions(repo, base)]


def test_new_file_wide_suppressions_are_rejected(source_trees: tuple[Path, Path]) -> None:
    repo, base = source_trees
    _touch(repo / "src" / "pkg" / "mod.py", f"{HASH} ruff: noqa\nx = 1\n")
    _touch(repo / "tests" / "test_x.py", f"{HASH} mypy: ignore-errors\n")
    _touch(repo / "stubs" / "lib.PYI", f"{HASH} type: ignore\n")
    violations = find_file_suppressions(repo, base)
    assert _codes(violations) == {ViolationCode.FILE_SUPPRESSION}
    assert sorted(v.path for v in violations) == [
        "src/pkg/mod.py",
        "stubs/lib.PYI",
        "tests/test_x.py",
    ]
    assert "line 1: '# ruff: noqa' is not in BASE" in violations[0].render()


def test_suppressions_already_at_base_pass(source_trees: tuple[Path, Path]) -> None:
    repo, base = source_trees
    _touch(base / "src" / "legacy.py", f"{HASH} ruff: noqa: E501\nx = 1\n")
    _touch(repo / "src" / "legacy.py", f"x = 1\ny = 2\n{HASH}  RUFF: noqa: e501\n")
    assert _suppressions(repo, base) == []


def test_widening_or_repeating_a_base_suppression_is_rejected(
    source_trees: tuple[Path, Path],
) -> None:
    repo, base = source_trees
    _touch(base / "src" / "a.py", f"{HASH} ruff: noqa: E501\n")
    _touch(repo / "src" / "a.py", f"{HASH} ruff: noqa\n")
    _touch(base / "src" / "b.py", f"{HASH} mypy: ignore-errors\n")
    _touch(
        repo / "src" / "b.py", f"{HASH} mypy: ignore-errors\nx = 1\n{HASH} mypy: ignore-errors\n"
    )
    assert _suppressions(repo, base) == [
        ("src/a.py", "line 1: '# ruff: noqa' is not in BASE"),
        ("src/b.py", "line 3: '# mypy: ignore-errors' is not in BASE"),
    ]


def test_a_base_suppression_does_not_cover_another_file(source_trees: tuple[Path, Path]) -> None:
    repo, base = source_trees
    _touch(base / "src" / "old.py", f"{HASH} ruff: noqa\n")
    _touch(repo / "src" / "new.py", f"{HASH} ruff: noqa\n")
    assert _suppressions(repo, base) == [("src/new.py", "line 1: '# ruff: noqa' is not in BASE")]


def test_a_symlinked_base_copy_is_no_baseline(source_trees: tuple[Path, Path]) -> None:
    repo, base = source_trees
    target = _touch(base / "real.py", f"{HASH} ruff: noqa\n")
    (base / "src").mkdir()
    (base / "src" / "mod.py").symlink_to(target)
    _touch(repo / "src" / "mod.py", f"{HASH} ruff: noqa\n")
    assert len(_suppressions(repo, base)) == 1


def test_scan_skips_other_files_and_tool_directories(source_trees: tuple[Path, Path]) -> None:
    repo, base = source_trees
    for relative in ("README.md", "notes.txt", ".venv/lib/x.py", "src/__pycache__/x.py"):
        _touch(repo / relative, f"{HASH} ruff: noqa\n")
    assert _suppressions(repo, base) == []


def test_scan_follows_a_symlinked_source_file(source_trees: tuple[Path, Path]) -> None:
    repo, base = source_trees
    target = _touch(repo / "docs" / "payload.txt", f"{HASH} ruff: noqa\n")
    (repo / "src").mkdir()
    (repo / "src" / "mod.py").symlink_to(target)
    assert _suppressions(repo, base) == [("src/mod.py", "line 1: '# ruff: noqa' is not in BASE")]


def test_scan_skips_a_dangling_symlink(source_trees: tuple[Path, Path]) -> None:
    repo, base = source_trees
    (repo / "gone.py").symlink_to(repo / "missing.py")
    assert _suppressions(repo, base) == []


def test_scan_reads_notebooks_in_the_tree(source_trees: tuple[Path, Path]) -> None:
    repo, base = source_trees
    _touch(repo / "nb" / "analysis.ipynb", _notebook(("code", [f"{HASH} ruff: noqa\n"])))
    assert _suppressions(repo, base) == [
        ("nb/analysis.ipynb", "cell 1, line 1: '# ruff: noqa' is not in BASE")
    ]


def test_scan_fails_closed_without_a_base_tree(source_trees: tuple[Path, Path]) -> None:
    repo, base = source_trees
    with pytest.raises(GuardInputError, match="unreadable_input"):
        find_file_suppressions(repo, base / "missing")


def test_scan_fails_closed_on_a_non_regular_source(source_trees: tuple[Path, Path]) -> None:
    repo, base = source_trees
    os.mkfifo(repo / "pipe.py")
    with pytest.raises(GuardInputError, match="not a regular file"):
        find_file_suppressions(repo, base)


def test_scan_fails_closed_on_an_oversized_source(
    source_trees: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, base = source_trees
    monkeypatch.setattr(guard, "MAX_SOURCE_BYTES", 4)
    _touch(repo / "big.py", "x = 12345\n")
    with pytest.raises(GuardInputError, match="unreadable_tree"):
        find_file_suppressions(repo, base)


def test_repository_has_no_file_wide_suppressions(tmp_path: Path) -> None:
    assert find_file_suppressions(REPO_ROOT, tmp_path) == ()


def test_main_static_reports_file_wide_suppressions(
    static_inputs: tuple[Path, list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    repo, argv = static_inputs
    _touch(repo / "src" / "mod.py", f"{HASH} flake8: noqa\n")
    assert guard.main(argv) == guard.EXIT_VIOLATION
    assert "FAIL [file_suppression] src/mod.py: line 1: '# flake8: noqa'" in (
        capsys.readouterr().err
    )


def test_main_static_fails_closed_without_the_base_tree(
    static_inputs: tuple[Path, list[str]], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, argv = static_inputs
    (tmp_path / "base" / guard.BASE_TREE_DIR).rmdir()
    assert guard.main(argv) == guard.EXIT_INPUT_ERROR
    assert "FAIL [unreadable_input] BASE source tree" in capsys.readouterr().err


# --- command line ------------------------------------------------------------------------------


@pytest.fixture
def static_inputs(tmp_path: Path) -> tuple[Path, list[str]]:
    repo = tmp_path / "repo"
    repo.mkdir()
    shutil.copy(REPO_ROOT / "pyproject.toml", repo / "pyproject.toml")
    shutil.copy(REPO_ROOT / "uv.lock", repo / "uv.lock")
    _touch(repo / FLOOR_PATH, "3\n")
    base = tmp_path / "base"
    base.mkdir()
    shutil.copy(REPO_ROOT / "pyproject.toml", base / "pyproject.toml")
    shutil.copy(REPO_ROOT / "uv.lock", base / "uv.lock")
    _touch(base / "TEST_FLOOR", "3\n")
    (base / guard.BASE_TREE_DIR).mkdir()
    (tmp_path / "index").write_bytes(b"")
    (tmp_path / "changed").write_bytes(b"README.md\x00scripts/verify.sh\x00UV.LOCK\x00")
    argv = [
        "static",
        f"--repo={repo}",
        f"--base-dir={base}",
        f"--index={tmp_path / 'index'}",
        f"--changed={tmp_path / 'changed'}",
    ]
    return repo, argv


def test_main_static_passes_on_clean_inputs(
    static_inputs: tuple[Path, list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    _, argv = static_inputs
    assert guard.main(argv) == guard.EXIT_OK
    stderr = capsys.readouterr().err
    assert "NOTICE protected path changed vs BASE: scripts/verify.sh" in stderr
    assert "NOTICE dependency file changed vs BASE: UV.LOCK" in stderr
    assert "NOTICE dependency file changed vs BASE: README.md" not in stderr
    assert "OK static (guard v4)" in stderr


def test_main_static_reports_startup_hooks_and_toolchain_swaps(
    static_inputs: tuple[Path, list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    repo, argv = static_inputs
    _touch(repo / "src" / "sitecustomize.py")
    lock = repo / "uv.lock"
    lock.write_text(
        lock.read_text(encoding="utf-8").replace(
            'name = "ruff"\nversion = "0.17.5"', 'name = "ruff"\nversion = "0.1.0"'
        ),
        encoding="utf-8",
    )
    pyproject = repo / "pyproject.toml"
    pyproject.write_text(
        pyproject.read_text(encoding="utf-8")
        + '\n[tool.uv.sources]\nmypy = { path = "vendor/mypy" }\n',
        encoding="utf-8",
    )
    assert guard.main(argv) == guard.EXIT_VIOLATION
    stderr = capsys.readouterr().err
    assert "FAIL [startup_hook] src/sitecustomize.py" in stderr
    assert "FAIL [toolchain_changed] uv.lock: ruff: downgraded from 0.17.5 to 0.1.0" in stderr
    assert "FAIL [config_unrecognized_change] pyproject.toml: [tool.uv] sources" in stderr


@pytest.mark.parametrize("name", ["pyproject.toml", "uv.lock"])
def test_main_static_fails_closed_without_base_inputs(
    static_inputs: tuple[Path, list[str]],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    name: str,
) -> None:
    _, argv = static_inputs
    (tmp_path / "base" / name).unlink()
    assert guard.main(argv) == guard.EXIT_INPUT_ERROR
    assert "FAIL [unreadable_input]" in capsys.readouterr().err


def test_main_static_fails_closed_on_a_corrupt_lockfile(
    static_inputs: tuple[Path, list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    repo, argv = static_inputs
    (repo / "uv.lock").write_text("[[package\n", encoding="utf-8")
    assert guard.main(argv) == guard.EXIT_INPUT_ERROR
    assert "FAIL [invalid_lock]" in capsys.readouterr().err


def test_main_static_reports_violations(
    static_inputs: tuple[Path, list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    repo, argv = static_inputs
    _touch(repo / "mypy.ini")
    _touch(repo / FLOOR_PATH, "2\n")
    assert guard.main(argv) == guard.EXIT_VIOLATION
    stderr = capsys.readouterr().err
    assert "FAIL [shadow_config] mypy.ini" in stderr
    assert "FAIL [floor_decreased]" in stderr


@pytest.mark.parametrize("floor_text", ["", "abc", chr(0x0662), "02", "True"])
def test_main_static_reports_invalid_floor(
    static_inputs: tuple[Path, list[str]], capsys: pytest.CaptureFixture[str], floor_text: str
) -> None:
    repo, argv = static_inputs
    _touch(repo / FLOOR_PATH, floor_text)
    assert guard.main(argv) == guard.EXIT_VIOLATION
    assert "FAIL [floor_invalid]" in capsys.readouterr().err


def test_main_static_reports_missing_floor(
    static_inputs: tuple[Path, list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    repo, argv = static_inputs
    (repo / FLOOR_PATH).unlink()
    assert guard.main(argv) == guard.EXIT_VIOLATION
    assert "FAIL [floor_invalid]" in capsys.readouterr().err


def test_main_static_bootstraps_without_base_floor(
    static_inputs: tuple[Path, list[str]], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, argv = static_inputs
    (tmp_path / "base" / "TEST_FLOOR").unlink()
    assert guard.main(argv) == guard.EXIT_OK
    assert "bootstrap floor 0" in capsys.readouterr().err


def test_main_tests_stage(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "repo"
    _touch(repo / FLOOR_PATH, "2\n")
    junit = _write(tmp_path, _junit(["pass", "pass"]))
    argv = ["tests", f"--repo={repo}", f"--junit={junit}"]
    assert guard.main([*argv, "--pytest-exit=0"]) == guard.EXIT_OK
    assert guard.main([*argv, "--pytest-exit=1"]) == guard.EXIT_VIOLATION
    _touch(repo / FLOOR_PATH, "3\n")
    assert guard.main([*argv, "--pytest-exit=0"]) == guard.EXIT_VIOLATION
    assert "FAIL [tests_below_floor]" in capsys.readouterr().err


def test_main_tests_stage_judges_against_the_floor_snapshot(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The repository copy was lowered while pytest ran; the snapshot taken before wins."""
    repo = tmp_path / "repo"
    _touch(repo / FLOOR_PATH, "1\n")
    snapshot = _touch(tmp_path / "floor-snapshot", "3\n")
    junit = _write(tmp_path, _junit(["pass", "pass"]))
    argv = ["tests", f"--repo={repo}", f"--junit={junit}", "--pytest-exit=0"]
    assert guard.main(argv) == guard.EXIT_OK
    assert guard.main([*argv, f"--floor={snapshot}"]) == guard.EXIT_VIOLATION
    assert "FAIL [tests_below_floor] tests: 2 passed, floor is 3" in capsys.readouterr().err


@pytest.mark.parametrize("snapshot_text", [None, "", "0\n", "abc"])
def test_main_tests_stage_fails_closed_on_a_bad_floor_snapshot(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], snapshot_text: str | None
) -> None:
    repo = tmp_path / "repo"
    _touch(repo / FLOOR_PATH, "1\n")
    snapshot = tmp_path / "floor-snapshot"
    if snapshot_text is not None:
        _touch(snapshot, snapshot_text)
    junit = _write(tmp_path, _junit(["pass"]))
    argv = ["tests", f"--repo={repo}", f"--junit={junit}", "--pytest-exit=0"]
    assert guard.main([*argv, f"--floor={snapshot}"]) == guard.EXIT_VIOLATION
    assert "FAIL [floor_invalid]" in capsys.readouterr().err


def test_main_static_reports_tracked_compiled_files(
    static_inputs: tuple[Path, list[str]], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, argv = static_inputs
    (tmp_path / "index").write_bytes(_index("src/harness/__pycache__/policy.cpython-312.pyc"))
    assert guard.main(argv) == guard.EXIT_VIOLATION
    assert (
        "FAIL [compiled_artifact] src/harness/__pycache__/policy.cpython-312.pyc"
        in capsys.readouterr().err
    )


@pytest.mark.parametrize("value", ["+0", "-1", " 0", "True", chr(0x0660)])
def test_main_rejects_lenient_pytest_exit(tmp_path: Path, value: str) -> None:
    with pytest.raises(SystemExit) as caught:
        guard.main(["tests", f"--repo={tmp_path}", f"--junit={tmp_path}", f"--pytest-exit={value}"])
    assert caught.value.code == guard.EXIT_INPUT_ERROR


def test_guard_runs_as_an_isolated_standalone_file(tmp_path: Path) -> None:
    """CI runs ``main``'s copy with ``python -I -S file.py``: no ``harness``, no ``site``."""
    copy_path = tmp_path / "trusted_verifier_guard.py"
    shutil.copy(GUARD_SOURCE, copy_path)
    result = subprocess.run(
        [sys.executable, "-I", "-S", str(copy_path), "--help"],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == guard.EXIT_OK, result.stderr
    assert "static" in result.stdout


@pytest.mark.parametrize("relative", ["scripts/verify.sh", ".github/workflows/ci.yml"])
def test_every_guard_invocation_skips_site(relative: str) -> None:
    """H1: ``-I`` alone still runs ``site``, which imports ``sitecustomize`` from ``src/``."""
    lines = (REPO_ROOT / relative).read_text(encoding="utf-8").splitlines()
    calls = [line for line in lines if "verifier_guard.py" in line and "python" in line]
    expected_calls = 2
    assert len(calls) == expected_calls, calls
    assert all("python -I -S " in line for line in calls), calls


@pytest.mark.parametrize("relative", ["scripts/verify.sh", ".github/workflows/ci.yml"])
def test_every_entry_point_hands_the_guard_base_lockfile(relative: str) -> None:
    text = (REPO_ROOT / relative).read_text(encoding="utf-8")
    assert ':uv.lock" >"' in text


@pytest.mark.parametrize("relative", ["scripts/verify.sh", ".github/workflows/ci.yml"])
def test_every_changed_path_listing_disables_rename_detection(relative: str) -> None:
    """With rename detection, moving a gate file away lists only its new, unprotected path."""
    lines = (REPO_ROOT / relative).read_text(encoding="utf-8").splitlines()
    listings = [line for line in lines if "diff --name-only" in line]
    assert listings, relative
    assert all("--no-renames" in line for line in listings), listings


def test_verify_sh_judges_tests_against_the_floor_snapshot() -> None:
    text = (REPO_ROOT / "scripts" / "verify.sh").read_text(encoding="utf-8")
    assert 'cat -- tests/TEST_FLOOR >"$tmp/TEST_FLOOR"' in text
    assert text.index('>"$tmp/TEST_FLOOR"') < text.index("uv run pytest")
    assert '--floor "$tmp/TEST_FLOOR"' in text


# --- structural constraints on the module ------------------------------------------------------


def _imported_modules() -> set[str]:
    tree = ast.parse(GUARD_SOURCE.read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "relative imports are not allowed"
            assert node.module is not None
            modules.add(node.module)
    return modules


def test_guard_imports_only_the_standard_library() -> None:
    for module in _imported_modules():
        assert module.split(".")[0] in sys.stdlib_module_names, module


@pytest.mark.parametrize("forbidden", ["re", "harness", "subprocess", "shlex", "ctypes"])
def test_guard_does_not_import(forbidden: str) -> None:
    assert all(m.split(".")[0] != forbidden for m in _imported_modules())


def test_guard_has_no_suppressions() -> None:
    source = GUARD_SOURCE.read_text(encoding="utf-8")
    assert "type: ignore" not in source
    assert "noqa" not in source
