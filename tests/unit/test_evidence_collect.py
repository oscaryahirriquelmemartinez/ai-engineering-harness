"""Tests for evidence collection from git, verify.sh and the ledger, and the CLI (P3-04).

Real-git tests run in throwaway repositories under ``tmp_path`` with the user's global and
system git configuration disabled. ``verify.sh`` is always a small fake script: the real
gates are never run from inside the test suite.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path

import pytest

from harness.actions import Action
from harness.autonomy import AutonomyLevel
from harness.evidence.__main__ import main
from harness.evidence.collect import (
    EvidenceRequest,
    GitEvidenceReader,
    VerifyResult,
    collect_evidence,
    generate_evidence,
    run_verify_script,
    write_evidence_package,
)
from harness.evidence.errors import EvidenceCollectionError
from harness.evidence.package import EvidencePackage
from harness.evidence.schema import load_json_strict, pretty_json
from harness.loop.state import (
    LedgerError,
    LoopLedger,
    PlanBinding,
    PolicyDeniedError,
    save_ledger_atomic,
)
from harness.policy import Verdict

_TOKEN = "ghp_" + "T" * 36
_VERIFY_EXIT = 3
_FAKE_VERIFY = f"""#!/usr/bin/env bash
echo "Interpreter: Python 3.12.16"
echo "Verifier BASE: ${{VERIFY_BASE_REF}}"
echo "cwd=$(pwd)"
echo "GITHUB_TOKEN={_TOKEN}" >&2
exit {_VERIFY_EXIT}
"""


@pytest.fixture(autouse=True)
def _isolated_git(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in list(os.environ):
        if key.startswith("GIT_"):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_AUTHOR_NAME", "Evidence Test")
    monkeypatch.setenv("GIT_AUTHOR_EMAIL", "author@test.invalid")
    monkeypatch.setenv("GIT_COMMITTER_NAME", "Evidence Test")
    monkeypatch.setenv("GIT_COMMITTER_EMAIL", "author@test.invalid")


def _git(repo: Path, *args: str) -> str:
    git = shutil.which("git")
    assert git is not None, "git must be installed"
    completed = subprocess.run(
        [git, "-C", str(repo), *args], check=True, capture_output=True, text=True
    )
    return completed.stdout.strip()


def _commit_all(repo: Path, message: str) -> str:
    _git(repo, "add", "-A")
    _git(repo, "commit", "--quiet", f"--message={message}")
    return _git(repo, "rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path: Path) -> tuple[Path, str, str]:
    """A repository with BASE, one middle commit and HEAD; returns (root, base, head)."""
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "--quiet", "--initial-branch=work")
    (root / ".gitignore").write_text("/evidence/\n", encoding="utf-8")
    (root / "a.txt").write_text("one\n", encoding="utf-8")
    script = root / "scripts" / "verify.sh"
    script.parent.mkdir()
    script.write_text(_FAKE_VERIFY, encoding="utf-8")
    script.chmod(0o755)
    base = _commit_all(root, "base")
    (root / "a.txt").write_text("one\ntwo\n", encoding="utf-8")
    _commit_all(root, "Add line, ping dev@example.com")
    (root / "b.bin").write_bytes(b"\x00\x01\x02")
    (root / "c.txt").write_text("x\ny\n", encoding="utf-8")
    head = _commit_all(root, f"Leak {_TOKEN} | fix")
    return root, base, head


def _fake_verify(repo_root: Path, base_sha: str) -> VerifyResult:
    return VerifyResult(exit_code=0, output=f"Interpreter: Python 3.12.16\nbase {base_sha}\n")


def _request(root: Path, base: str, **kwargs: object) -> EvidenceRequest:
    return EvidenceRequest(repo_root=root, base_ref=base, **kwargs)  # type: ignore[arg-type]


# --- end to end with real git ------------------------------------------------------------------


def test_generate_writes_json_and_markdown_with_the_real_verify_runner(
    repo: tuple[Path, str, str],
) -> None:
    root, base, head = repo
    artifacts = generate_evidence(_request(root, base))

    stem = f"{base[:7]}..{head[:7]}"
    assert artifacts.json_path == root.resolve() / "evidence" / f"{stem}.json"
    assert artifacts.markdown_path == root.resolve() / "evidence" / f"{stem}.md"
    raw = artifacts.json_path.read_bytes()
    package = EvidencePackage.from_dict(load_json_strict(raw))
    assert package == artifacts.package
    assert raw.decode("utf-8") == pretty_json(package.to_dict())
    assert artifacts.markdown_path.read_text(encoding="utf-8").startswith(
        f"## Evidence package `{stem}`"
    )

    assert (package.base_sha, package.head_sha) == (base, head)
    assert [commit.subject for commit in package.evidence.commits] == [
        "Add line, ping [REDACTED:email]",
        "Leak [REDACTED:secret] | fix",
    ]
    rows = {change.path: (change.added, change.deleted) for change in package.evidence.files}
    assert rows == {"a.txt": (1, 0), "b.bin": (None, None), "c.txt": (2, 0)}

    verify = package.evidence.verify
    assert verify is not None
    assert (verify.exit_code, verify.passed, verify.worktree_clean) == (_VERIFY_EXIT, False, True)
    assert verify.interpreter == "Python 3.12.16"
    assert f"Verifier BASE: {base}" in verify.output
    assert "cwd=<repo>" in verify.output
    assert "GITHUB_TOKEN=[REDACTED:secret]" in verify.output
    assert _TOKEN not in raw.decode("utf-8")

    actions = [decision.action for decision in package.evidence.policy_decisions]
    assert actions == [
        Action.READ_REPOSITORY,
        Action.EDIT_FILES,
        Action.EDIT_FILES,
        Action.RUN_LOCAL_TOOLING,
    ]
    assert all(d.verdict is Verdict.ALLOW for d in package.evidence.policy_decisions)
    assert [entry.item for entry in package.missing_evidence] == [
        "ledger",
        "reviews.quality",
        "reviews.spec_compliance",
    ]


def test_generation_is_byte_for_byte_reproducible(repo: tuple[Path, str, str]) -> None:
    root, base, _ = repo
    first = generate_evidence(_request(root, base), verify_runner=_fake_verify)
    json_bytes = first.json_path.read_bytes()
    md_bytes = first.markdown_path.read_bytes()
    second = generate_evidence(_request(root, base), verify_runner=_fake_verify)
    assert second.json_path.read_bytes() == json_bytes
    assert second.markdown_path.read_bytes() == md_bytes
    assert list(first.json_path.parent.glob("*.tmp")) == []


def test_ledger_is_included_and_its_read_is_authorized(
    repo: tuple[Path, str, str], tmp_path: Path
) -> None:
    root, base, _ = repo
    ledger_path = tmp_path / "ledger.json"
    ledger = LoopLedger.new(PlanBinding("plan", "hash"), ("s1",), created_at="2026-12-02T00:00:00Z")
    save_ledger_atomic(ledger_path, ledger)

    package, _, _ = collect_evidence(
        _request(root, base, ledger_path=ledger_path, run_verify=False)
    )

    assert package.evidence.ledger == ledger
    assert [d.action for d in package.evidence.policy_decisions].count(Action.READ_REPOSITORY) == 2  # noqa: PLR2004
    assert "verify" in {entry.item for entry in package.missing_evidence}


def test_corrupt_ledger_fails_closed(repo: tuple[Path, str, str], tmp_path: Path) -> None:
    root, base, _ = repo
    ledger_path = tmp_path / "ledger.json"
    ledger_path.write_text('{"schema_version": "1"}', encoding="utf-8")
    with pytest.raises(EvidenceCollectionError, match="ledger rejected"):
        collect_evidence(_request(root, base, ledger_path=ledger_path, run_verify=False))
    with pytest.raises(EvidenceCollectionError, match="ledger rejected"):
        collect_evidence(_request(root, base, ledger_path=tmp_path / "absent.json"))


def test_dirty_worktree_is_recorded_as_missing_evidence(repo: tuple[Path, str, str]) -> None:
    root, base, _ = repo
    (root / "untracked.txt").write_text("x", encoding="utf-8")
    package, _, _ = collect_evidence(_request(root, base), verify_runner=_fake_verify)
    assert package.evidence.verify is not None
    assert package.evidence.verify.worktree_clean is False
    assert "verify.worktree_clean" in {entry.item for entry in package.missing_evidence}


def test_empty_range_is_explicit(repo: tuple[Path, str, str]) -> None:
    root, _, head = repo
    package, _, _ = collect_evidence(_request(root, head, run_verify=False))
    assert package.evidence.commits == ()
    assert package.evidence.files == ()
    assert "commits" in {entry.item for entry in package.missing_evidence}


def test_verify_only_attests_the_checked_out_head(repo: tuple[Path, str, str]) -> None:
    root, base, _ = repo
    with pytest.raises(EvidenceCollectionError, match="checked-out HEAD"):
        collect_evidence(_request(root, base, head_ref="HEAD~1"), verify_runner=_fake_verify)
    package, _, _ = collect_evidence(_request(root, base, head_ref="HEAD~1", run_verify=False))
    assert len(package.evidence.commits) == 1


def test_base_must_be_an_ancestor_of_head(repo: tuple[Path, str, str]) -> None:
    root, base, _ = repo
    _git(root, "checkout", "--quiet", "-b", "side", base)
    (root / "side.txt").write_text("s", encoding="utf-8")
    _commit_all(root, "side")
    with pytest.raises(EvidenceCollectionError, match="ancestor"):
        collect_evidence(_request(root, "side", head_ref="work", run_verify=False))


@pytest.mark.parametrize("ref", ["", "-x", "a b", "HEAD\n", "does-not-exist"])
def test_bad_refs_fail_closed(repo: tuple[Path, str, str], ref: str) -> None:
    root, _, _ = repo
    with pytest.raises(EvidenceCollectionError):
        collect_evidence(_request(root, ref, run_verify=False))


# --- policy and output paths -------------------------------------------------------------------


def test_output_outside_the_repository_is_refused(
    repo: tuple[Path, str, str], tmp_path: Path
) -> None:
    root, base, _ = repo
    for out_dir in (tmp_path / "elsewhere", Path("../escape")):
        with pytest.raises(EvidenceCollectionError, match="inside the repository"):
            collect_evidence(_request(root, base, out_dir=out_dir, run_verify=False))


@pytest.mark.parametrize("out_dir", [".github/workflows", ".githooks", ".github/workflows/nested"])
def test_output_into_gate_paths_is_denied_by_the_path_gate(
    repo: tuple[Path, str, str], out_dir: str
) -> None:
    root, base, _ = repo
    with pytest.raises(PolicyDeniedError) as caught:
        collect_evidence(_request(root, base, out_dir=Path(out_dir), run_verify=False))
    assert caught.value.decision.action is Action.TAMPER_WITH_VERIFICATION_GATES
    assert not (root / out_dir).exists()


def test_symlinked_output_dir_is_gated_where_it_lands(repo: tuple[Path, str, str]) -> None:
    root, base, _ = repo
    (root / ".githooks").mkdir()
    (root / "evidence-link").symlink_to(root / ".githooks")
    with pytest.raises(PolicyDeniedError):
        collect_evidence(_request(root, base, out_dir=Path("evidence-link"), run_verify=False))


def test_write_failures_fail_closed(repo: tuple[Path, str, str]) -> None:
    root, base, _ = repo
    (root / "blocker").write_text("a file, not a directory", encoding="utf-8")
    request = _request(root, base, out_dir=Path("blocker"), run_verify=False)
    with pytest.raises(EvidenceCollectionError, match="cannot write") as caught:
        generate_evidence(request)
    assert caught.value.__cause__ is None


def test_write_regates_a_directory_swapped_for_a_symlink(repo: tuple[Path, str, str]) -> None:
    root, base, _ = repo
    request = _request(root, base, run_verify=False)
    package, json_path, markdown_path = collect_evidence(request)
    (root / ".githooks").mkdir()
    json_path.parent.symlink_to(root / ".githooks")
    with pytest.raises(PolicyDeniedError):
        write_evidence_package(package, request, json_path, markdown_path)
    assert list((root / ".githooks").iterdir()) == []


def test_granted_level_is_capped_at_level_2(repo: tuple[Path, str, str]) -> None:
    root, base, _ = repo
    with pytest.raises(ValueError, match="Level 2 only"):
        collect_evidence(_request(root, base, granted=AutonomyLevel.EXTERNAL_SIDE_EFFECTS))
    with pytest.raises(PolicyDeniedError) as caught:
        collect_evidence(_request(root, base, granted=AutonomyLevel.READ_ONLY))
    assert caught.value.decision.rule == "ceiling"


def test_write_rechecks_the_path_gate(repo: tuple[Path, str, str]) -> None:
    root, base, _ = repo
    request = _request(root, base, run_verify=False)
    package, json_path, _ = collect_evidence(request)
    with pytest.raises(PolicyDeniedError):
        write_evidence_package(package, request, json_path, root.resolve() / "scripts/verify.sh")
    with pytest.raises(TypeError, match="EvidencePackage"):
        write_evidence_package({}, request, json_path, json_path)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"repo_root": "repo"},
        {"out_dir": "evidence"},
        {"ledger_path": "ledger.json"},
        {"run_verify": 1},
    ],
)
def test_request_rejects_wrong_types(kwargs: dict[str, object]) -> None:
    values: dict[str, object] = {"repo_root": Path(), "base_ref": "main", **kwargs}
    with pytest.raises(TypeError):
        EvidenceRequest(**values)  # type: ignore[arg-type]


def test_collect_requires_a_request() -> None:
    with pytest.raises(TypeError, match="EvidenceRequest"):
        collect_evidence({})  # type: ignore[arg-type]


# --- verify runner -----------------------------------------------------------------------------


def test_run_verify_script_accepts_a_relative_repo_root(
    repo: tuple[Path, str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    root, base, _ = repo
    monkeypatch.chdir(root.parent)
    result = run_verify_script(Path(root.name), base)
    assert result.exit_code == _VERIFY_EXIT
    assert f"Verifier BASE: {base}" in result.output


def test_run_verify_script_requires_the_script(tmp_path: Path) -> None:
    with pytest.raises(EvidenceCollectionError, match="not found"):
        run_verify_script(tmp_path, "a" * 40)


def test_run_verify_script_times_out_without_leaking(tmp_path: Path) -> None:
    script = tmp_path / "scripts" / "verify.sh"
    script.parent.mkdir()
    script.write_text("#!/usr/bin/env bash\nsleep 5\n", encoding="utf-8")
    script.chmod(0o755)
    with pytest.raises(EvidenceCollectionError, match="timed out") as caught:
        run_verify_script(tmp_path, "a" * 40, timeout=0.2)
    assert caught.value.__cause__ is None
    assert caught.value.__suppress_context__


def test_run_verify_script_reports_unexecutable_script(tmp_path: Path) -> None:
    script = tmp_path / "scripts" / "verify.sh"
    script.parent.mkdir()
    script.write_text("#!/usr/bin/env bash\n", encoding="utf-8")
    script.chmod(0o644)
    with pytest.raises(EvidenceCollectionError, match="could not be executed"):
        run_verify_script(tmp_path, "a" * 40)


def test_verify_runner_must_return_a_result(repo: tuple[Path, str, str]) -> None:
    root, base, _ = repo

    def bad_runner(repo_root: Path, base_sha: str) -> VerifyResult:
        return "ok"  # type: ignore[return-value]

    with pytest.raises(EvidenceCollectionError, match="VerifyResult"):
        collect_evidence(_request(root, base), verify_runner=bad_runner)


# --- git reader with a fake runner -------------------------------------------------------------


class _FakeGit:
    def __init__(self, outputs: dict[str, str]) -> None:
        self.outputs = outputs
        self.calls: list[tuple[str, ...]] = []

    def __call__(self, arguments: Sequence[str]) -> str:
        args = tuple(arguments)
        self.calls.append(args)
        return self.outputs[args[2]]


def test_git_reader_uses_fixed_non_interactive_arguments() -> None:
    fake = _FakeGit({"log": "", "diff": ""})
    reader = GitEvidenceReader(Path("/srv/repo"), fake)
    assert reader.commits("a" * 40, "b" * 40) == ()
    assert reader.diff_numstat("a" * 40, "b" * 40) == ()
    assert fake.calls[0][:3] == ("-C", "/srv/repo", "log")
    assert fake.calls[0][-2:] == (f"{'a' * 40}..{'b' * 40}", "--")
    assert "--no-ext-diff" in fake.calls[1]
    assert "--no-textconv" in fake.calls[1]


@pytest.mark.parametrize(
    ("command", "output", "match"),
    [
        ("log", "no-tab-here\0", "malformed git log"),
        ("log", "nothex\tsubject\0", "full commit id"),
        ("diff", "1\t2\0", "malformed git diff"),
        ("diff", "x\t2\tpath\0", "counts"),
        ("diff", "-\t3\tpath\0", "counts"),
    ],
)
def test_git_reader_rejects_malformed_output(command: str, output: str, match: str) -> None:
    reader = GitEvidenceReader(Path("/srv/repo"), _FakeGit({command: output}))
    call = reader.commits if command == "log" else reader.diff_numstat
    with pytest.raises(EvidenceCollectionError, match=match):
        call("a" * 40, "b" * 40)


def test_git_failures_are_wrapped_without_leaking() -> None:
    def failing(arguments: Sequence[str]) -> str:
        raise LedgerError("git exited with status 128")

    reader = GitEvidenceReader(Path("/srv/repo"), failing)
    with pytest.raises(EvidenceCollectionError, match="git rev-parse failed") as caught:
        reader.resolve("main")
    assert caught.value.__cause__ is None


def test_git_reader_rejects_non_sha_rev_parse_output() -> None:
    reader = GitEvidenceReader(Path("/srv/repo"), _FakeGit({"rev-parse": "main\n"}))
    with pytest.raises(EvidenceCollectionError, match="full commit id"):
        reader.resolve("main")


# --- CLI ---------------------------------------------------------------------------------------


def test_cli_writes_package_and_reports(
    repo: tuple[Path, str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    root, base, head = repo
    status = main(["--repo", str(root), "--base", base, "--skip-verify"])
    out = capsys.readouterr().out
    assert status == 0
    assert f"{base[:7]}..{head[:7]}.json" in out
    assert "verify not run; 4 missing evidence item(s)" in out
    written = root / "evidence" / f"{base[:7]}..{head[:7]}.json"
    assert json.loads(written.read_text(encoding="utf-8"))["verify"] is None


def test_cli_runs_verify_by_default(
    repo: tuple[Path, str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    root, base, _ = repo
    assert main(["--repo", str(root), "--base", base]) == 0
    assert "verify FAILED" in capsys.readouterr().out


def test_cli_fails_closed_with_one_line(
    repo: tuple[Path, str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    root, _, _ = repo
    status = main(["--repo", str(root), "--base", "nope", "--skip-verify"])
    err = capsys.readouterr().err
    assert status == 2  # noqa: PLR2004
    assert err.startswith("evidence: FAIL EvidenceCollectionError: git rev-parse failed")
    assert "Traceback" not in err
    assert not (root / "evidence").exists()
