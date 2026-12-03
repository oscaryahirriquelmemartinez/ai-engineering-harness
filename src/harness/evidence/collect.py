"""Collect evidence from git, ``verify.sh`` and the P3-03 ledger, then write it (P3-04).

``generate_evidence`` is the only part of ``harness.evidence`` that performs I/O. Every read,
execution and write is authorized first through P3-01 at the Level 2 ceiling, reusing
``harness.loop.state.authorize_loop_action`` and, for the two output files,
``harness.path_gate.evaluate_path_edit`` (so a package can never be written over a gate file).
Every receipt is sealed into the package's ``policy_decisions``.

BASE and HEAD are resolved to full object ids once, up front, and BASE must be an ancestor of
HEAD; ``HEAD~1`` is never assumed. ``verify.sh`` runs only for the checked-out HEAD, with
``VERIFY_BASE_REF`` set to the recorded BASE so its integrity guard compares against the
same commit the package names. Failures raise ``EvidenceCollectionError`` (or
``PolicyDeniedError``) carrying only the failure kind; no partial package is written.
"""

from __future__ import annotations

import contextlib
import os
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Final, Protocol

from harness.actions import Action
from harness.autonomy import AutonomyLevel
from harness.evidence.errors import EvidenceCollectionError
from harness.evidence.markdown import render_markdown
from harness.evidence.package import (
    VERIFY_COMMAND,
    CommitEntry,
    EvidenceInputs,
    EvidencePackage,
    FileChange,
    VerifyRun,
    assemble_evidence_package,
    is_commit_sha,
)
from harness.evidence.redaction import Redactor
from harness.evidence.schema import pretty_json
from harness.loop.controller import GitRunner, is_safe_revision, run_git
from harness.loop.state import (
    MAX_LOOP_AUTONOMY,
    LedgerError,
    PolicyDeniedError,
    authorize_loop_action,
    load_ledger,
)
from harness.path_gate import evaluate_path_edit
from harness.policy import Decision, Verdict

__all__ = [
    "DEFAULT_EVIDENCE_DIR",
    "VERIFY_TIMEOUT_SECONDS",
    "EvidenceArtifacts",
    "EvidenceRequest",
    "GitEvidenceReader",
    "VerifyResult",
    "VerifyRunner",
    "collect_evidence",
    "generate_evidence",
    "run_verify_script",
    "write_evidence_package",
]

DEFAULT_EVIDENCE_DIR: Final[Path] = Path("evidence")
"""Output directory, relative to the repository root, for ``<base7>..<head7>.{json,md}``."""
VERIFY_TIMEOUT_SECONDS: Final[float] = 1800.0
"""Wall-clock limit for one ``scripts/verify.sh`` run."""

_BINARY_COUNT: Final[str] = "-"
_NUMSTAT_FIELDS: Final[int] = 3


@dataclass(frozen=True, slots=True)
class VerifyResult:
    """Exit code and combined stdout/stderr of one ``verify.sh`` run, undecoded of meaning."""

    exit_code: int
    output: str


class VerifyRunner(Protocol):
    """Runs ``scripts/verify.sh`` in ``repo_root`` against the recorded ``base_sha``."""

    def __call__(self, repo_root: Path, base_sha: str) -> VerifyResult:
        """Run the quality gates once and return their exit code and output."""
        ...


def run_verify_script(
    repo_root: Path, base_sha: str, *, timeout: float = VERIFY_TIMEOUT_SECONDS
) -> VerifyResult:
    """Run ``<repo_root>/scripts/verify.sh`` non-interactively with a bounded timeout.

    stderr is merged into stdout, stdin is closed and ``VERIFY_BASE_REF=base_sha``. A timeout
    or a failure to start raises ``EvidenceCollectionError`` without chaining the original
    exception; a non-zero exit is a result, not an error.
    """
    root = Path(os.path.abspath(repo_root))
    # Absolute: with ``cwd`` set, a relative executable path would resolve against ``cwd``.
    script = root / VERIFY_COMMAND
    if not script.is_file():
        raise EvidenceCollectionError(f"{VERIFY_COMMAND} not found in the repository")
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "VERIFY_BASE_REF": base_sha}
    try:
        # Fixed argv (the repository's own gate script), no shell; authorized by the caller.
        completed = subprocess.run(  # noqa: S603
            [os.fspath(script)],
            cwd=root,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=env,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise EvidenceCollectionError(f"{VERIFY_COMMAND} timed out after {timeout:g}s") from None
    except OSError as exc:
        raise EvidenceCollectionError(
            f"{VERIFY_COMMAND} could not be executed ({type(exc).__name__}, errno={exc.errno})"
        ) from None
    return VerifyResult(
        exit_code=completed.returncode,
        output=completed.stdout.decode("utf-8", errors="replace"),
    )


def _require_sha(text: str, what: str) -> str:
    sha = text.strip()
    if not is_commit_sha(sha):
        raise EvidenceCollectionError(f"git returned no full commit id for {what}")
    return sha


@dataclass(frozen=True, slots=True)
class GitEvidenceReader:
    """Read-only git queries for one repository, through the P3-03 bounded ``git`` runner."""

    repo_root: Path
    runner: GitRunner = run_git

    def _git(self, *arguments: str) -> str:
        try:
            return self.runner(("-C", os.fspath(self.repo_root), *arguments))
        except LedgerError as exc:
            raise EvidenceCollectionError(f"git {arguments[0]} failed: {exc}") from None

    def resolve(self, ref: str) -> str:
        """Resolve ``ref`` to the full object id of a commit."""
        if type(ref) is not str or not ref or not is_safe_revision(ref):
            raise EvidenceCollectionError("revision must be a non-option ref without whitespace")
        output = self._git("rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}")
        return _require_sha(output, ref)

    def merge_base(self, base_sha: str, head_sha: str) -> str:
        """Best common ancestor of two commits."""
        return _require_sha(self._git("merge-base", base_sha, head_sha), "merge-base")

    def commits(self, base_sha: str, head_sha: str) -> tuple[CommitEntry, ...]:
        """Commits in ``base..head``, oldest first, as id and subject (no author identity)."""
        output = self._git(
            "log", "-z", "--topo-order", "--reverse", "--no-color", "--format=%H%x09%s",
            f"{base_sha}..{head_sha}", "--",
        )  # fmt: skip
        entries: list[CommitEntry] = []
        for raw_record in output.split("\0"):
            record = raw_record.strip("\n")
            if not record:
                continue
            sha, separator, subject = record.partition("\t")
            if not separator:
                raise EvidenceCollectionError("malformed git log record")
            entries.append(CommitEntry(sha=_require_sha(sha, "git log"), subject=subject))
        return tuple(entries)

    def diff_numstat(self, base_sha: str, head_sha: str) -> tuple[FileChange, ...]:
        """``git diff --numstat`` rows between the two commits, sorted by path."""
        output = self._git(
            "diff", "--numstat", "-z", "--no-renames", "--no-color", "--no-ext-diff",
            "--no-textconv", base_sha, head_sha, "--",
        )  # fmt: skip
        changes: list[FileChange] = []
        for raw_record in output.split("\0"):
            record = raw_record.strip("\n")
            if not record:
                continue
            fields = record.split("\t", _NUMSTAT_FIELDS - 1)
            if len(fields) != _NUMSTAT_FIELDS:
                raise EvidenceCollectionError("malformed git diff --numstat record")
            added, deleted, path = fields
            changes.append(_file_change(added, deleted, path))
        return tuple(sorted(changes, key=lambda change: change.path))

    def worktree_clean(self) -> bool:
        """Whether the working tree and index match HEAD (untracked files count as dirty)."""
        return not self._git("status", "--porcelain=v1", "-z", "--untracked-files=normal")


def _file_change(added: str, deleted: str, path: str) -> FileChange:
    if added == _BINARY_COUNT and deleted == _BINARY_COUNT:
        return FileChange(path=path, added=None, deleted=None)
    if not (added.isdecimal() and deleted.isdecimal()):
        raise EvidenceCollectionError("malformed git diff --numstat counts")
    return FileChange(path=path, added=int(added), deleted=int(deleted))


@dataclass(frozen=True, slots=True)
class EvidenceRequest:
    """What to collect: the commit range, optional ledger, whether to run the gates, where.

    ``base_ref`` is required, so BASE is always chosen explicitly (for example
    ``origin/main``), never inferred as ``HEAD~1``. ``out_dir`` is relative to ``repo_root``
    or an absolute path inside it.
    """

    repo_root: Path
    base_ref: str
    head_ref: str = "HEAD"
    ledger_path: Path | None = None
    run_verify: bool = True
    out_dir: Path = DEFAULT_EVIDENCE_DIR
    granted: AutonomyLevel = MAX_LOOP_AUTONOMY

    def __post_init__(self) -> None:
        if not isinstance(self.repo_root, Path) or not isinstance(self.out_dir, Path):
            raise TypeError("EvidenceRequest.repo_root and out_dir must be pathlib.Path")
        if self.ledger_path is not None and not isinstance(self.ledger_path, Path):
            raise TypeError("EvidenceRequest.ledger_path must be a pathlib.Path or None")
        if type(self.run_verify) is not bool:
            raise TypeError("EvidenceRequest.run_verify must be a bool")


@dataclass(frozen=True, slots=True)
class EvidenceArtifacts:
    """A written package and the paths of its JSON and Markdown files."""

    package: EvidencePackage
    json_path: Path
    markdown_path: Path


def _output_paths(request: EvidenceRequest, name: str) -> tuple[Path, Path]:
    root = request.repo_root.resolve()
    out_dir = request.out_dir if request.out_dir.is_absolute() else root / request.out_dir
    # ``realpath`` follows symlinks, so a linked output directory is gated where it lands.
    out_dir = Path(os.path.realpath(out_dir))
    if not out_dir.is_relative_to(root):
        raise EvidenceCollectionError("out_dir must be inside the repository")
    return out_dir / f"{name}.json", out_dir / f"{name}.md"


def _authorize_write(request: EvidenceRequest, path: Path) -> Decision:
    """Gate ``path`` where it lands now: its parent is re-resolved through symlinks."""
    root = request.repo_root.resolve()
    landing = Path(os.path.realpath(path.parent)) / path.name
    if not landing.is_relative_to(root):
        raise EvidenceCollectionError("out_dir must be inside the repository")
    relative = PurePosixPath(landing.relative_to(root).as_posix())
    decision = evaluate_path_edit(str(relative), request.granted)
    if decision.verdict is not Verdict.ALLOW:
        raise PolicyDeniedError(decision)
    return decision


def _verify_run(
    request: EvidenceRequest,
    git: GitEvidenceReader,
    shas: tuple[str, str],
    runner: VerifyRunner,
) -> VerifyRun:
    base_sha, head_sha = shas
    if git.resolve("HEAD") != head_sha:
        raise EvidenceCollectionError(
            f"{VERIFY_COMMAND} can only attest the checked-out HEAD; check out the head ref"
        )
    clean = git.worktree_clean()
    result = runner(request.repo_root, base_sha)
    if type(result) is not VerifyResult:
        raise EvidenceCollectionError("verify runner must return a VerifyResult")
    return VerifyRun.from_output(
        exit_code=result.exit_code, output=result.output, head_sha=head_sha, worktree_clean=clean
    )


def collect_evidence(
    request: EvidenceRequest,
    *,
    git_runner: GitRunner = run_git,
    verify_runner: VerifyRunner | None = None,
) -> tuple[EvidencePackage, Path, Path]:
    """Gather, redact and assemble the package; return it with its two output paths.

    Nothing is written. The output paths are authorized here, so their receipts are part of
    the package they will hold.
    """
    if type(request) is not EvidenceRequest:
        raise TypeError("request must be an EvidenceRequest")
    receipts = [authorize_loop_action(Action.READ_REPOSITORY, request.granted)]
    git = GitEvidenceReader(request.repo_root, git_runner)
    base_sha = git.resolve(request.base_ref)
    head_sha = git.resolve(request.head_ref)
    if git.merge_base(base_sha, head_sha) != base_sha:
        raise EvidenceCollectionError("BASE must be an ancestor of HEAD")
    json_path, markdown_path = _output_paths(request, f"{base_sha[:7]}..{head_sha[:7]}")
    receipts += [_authorize_write(request, json_path), _authorize_write(request, markdown_path)]
    ledger = None
    if request.ledger_path is not None:
        receipts.append(authorize_loop_action(Action.READ_REPOSITORY, request.granted))
        try:
            ledger = load_ledger(request.ledger_path, granted=request.granted)
        except LedgerError as exc:
            raise EvidenceCollectionError(f"ledger rejected: {type(exc).__name__}") from None
    verify = None
    if request.run_verify:
        receipts.append(authorize_loop_action(Action.RUN_LOCAL_TOOLING, request.granted))
        runner: VerifyRunner = verify_runner if verify_runner is not None else run_verify_script
        verify = _verify_run(request, git, (base_sha, head_sha), runner)
    evidence = EvidenceInputs(
        base_sha=base_sha,
        head_sha=head_sha,
        commits=git.commits(base_sha, head_sha),
        files=git.diff_numstat(base_sha, head_sha),
        verify=verify,
        policy_decisions=tuple(receipts),
        ledger=ledger,
    )
    package = assemble_evidence_package(
        evidence, redactor=Redactor.for_repository(request.repo_root)
    )
    return package, json_path, markdown_path


def _write_atomic(path: Path, text: str) -> None:
    """Write via ``mkstemp`` in the target directory, ``fsync`` and ``os.replace``."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    except OSError as exc:
        raise EvidenceCollectionError(
            f"cannot write evidence ({type(exc).__name__}, errno={exc.errno})"
        ) from None
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except OSError as exc:
        raise EvidenceCollectionError(
            f"cannot write evidence ({type(exc).__name__}, errno={exc.errno})"
        ) from None
    finally:
        with contextlib.suppress(OSError):
            tmp_path.unlink()


def write_evidence_package(
    package: EvidencePackage, request: EvidenceRequest, json_path: Path, markdown_path: Path
) -> EvidenceArtifacts:
    """Atomically write the JSON package and its Markdown summary, re-checking the path gate."""
    if type(package) is not EvidencePackage:
        raise TypeError("package must be an EvidencePackage")
    for path in (json_path, markdown_path):
        _authorize_write(request, path)
    _write_atomic(json_path, pretty_json(package.to_dict()))
    _write_atomic(markdown_path, render_markdown(package))
    return EvidenceArtifacts(package=package, json_path=json_path, markdown_path=markdown_path)


def generate_evidence(
    request: EvidenceRequest,
    *,
    git_runner: GitRunner = run_git,
    verify_runner: VerifyRunner | None = None,
) -> EvidenceArtifacts:
    """Collect, assemble and write ``evidence/<base7>..<head7>.{json,md}``."""
    package, json_path, markdown_path = collect_evidence(
        request, git_runner=git_runner, verify_runner=verify_runner
    )
    return write_evidence_package(package, request, json_path, markdown_path)
