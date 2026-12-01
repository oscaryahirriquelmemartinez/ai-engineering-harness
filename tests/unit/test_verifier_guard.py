import ast
import copy
import os
import shutil
import subprocess
import sys
import tomllib
import unicodedata
from collections.abc import Callable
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
    diff_tool_config,
    find_shadow_configs,
    find_unsafe_symlinks,
    is_protected_path,
    load_pyproject,
    parse_floor,
    parse_index_symlinks,
    parse_junit,
    protected_changes,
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
    "uv-table-untouched-by-guard": lambda d: d["tool"]["uv"].update(foo=1),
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


# --- command line ------------------------------------------------------------------------------


@pytest.fixture
def static_inputs(tmp_path: Path) -> tuple[Path, list[str]]:
    repo = tmp_path / "repo"
    repo.mkdir()
    shutil.copy(REPO_ROOT / "pyproject.toml", repo / "pyproject.toml")
    _touch(repo / FLOOR_PATH, "3\n")
    base = tmp_path / "base"
    base.mkdir()
    shutil.copy(REPO_ROOT / "pyproject.toml", base / "pyproject.toml")
    _touch(base / "TEST_FLOOR", "3\n")
    (tmp_path / "index").write_bytes(b"")
    (tmp_path / "changed").write_bytes(b"README.md\x00scripts/verify.sh\x00")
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
    assert "OK static" in stderr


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


def test_main_static_fails_closed_without_base_pyproject(
    static_inputs: tuple[Path, list[str]], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, argv = static_inputs
    (tmp_path / "base" / "pyproject.toml").unlink()
    assert guard.main(argv) == guard.EXIT_INPUT_ERROR
    assert "FAIL [unreadable_input]" in capsys.readouterr().err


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


@pytest.mark.parametrize("value", ["+0", "-1", " 0", "True", chr(0x0660)])
def test_main_rejects_lenient_pytest_exit(tmp_path: Path, value: str) -> None:
    with pytest.raises(SystemExit) as caught:
        guard.main(["tests", f"--repo={tmp_path}", f"--junit={tmp_path}", f"--pytest-exit={value}"])
    assert caught.value.code == guard.EXIT_INPUT_ERROR


def test_guard_runs_as_an_isolated_standalone_file(tmp_path: Path) -> None:
    """CI runs ``main``'s copy with ``python -I file.py``: it must not need ``harness``."""
    copy_path = tmp_path / "trusted_verifier_guard.py"
    shutil.copy(GUARD_SOURCE, copy_path)
    result = subprocess.run(
        [sys.executable, "-I", str(copy_path), "--help"],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == guard.EXIT_OK, result.stderr
    assert "static" in result.stdout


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
