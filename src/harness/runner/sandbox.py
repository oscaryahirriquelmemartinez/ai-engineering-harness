"""Ephemeral per-run sandbox: confined home, temp dir and a detached git worktree (P3-05).

Layout, created with mode 0700 under ``parent`` by ``tempfile.mkdtemp``::

    <run_root>/.harness-run      marker file holding the run id (mode 0600)
    <run_root>/home/...          HOME, XDG_*, CLAUDE_CONFIG_DIR, CODEX_HOME
    <run_root>/tmp               TMPDIR
    <run_root>/wt                git worktree add --detach <base_sha>

``--detach`` creates no branch, so nothing can be left behind in ``refs/heads``. Creation is
atomic in effect: if any step fails, ``Sandbox.create`` runs the same cleanup before raising.
``Sandbox.cleanup`` is idempotent and never raises; it is called from the runner's
``finally``. It removes ``run_root`` only after checking that it is not a symlink, resolves
to a direct child of ``parent``, is neither the repository nor an ancestor of it, and holds a
regular (non-symlink) marker whose content is this run id. Removal never follows symlinks
and only changes permissions of entries inside ``run_root``. It then runs
``git worktree prune`` to drop the worktree's administrative entry. ``--force`` is never used.
"""

import contextlib
import os
import secrets
import shutil
import stat
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from harness.runner.env import RunPaths
from harness.runner.model import RUN_ID_PATTERN, CleanupReport, RunnerError

__all__ = ["MARKER_NAME", "RUN_ROOT_PREFIX", "Sandbox", "remove_run_root"]

MARKER_NAME: Final[str] = ".harness-run"
RUN_ROOT_PREFIX: Final[str] = "harness-run-"
_DIR_MODE: Final[int] = 0o700
_FILE_MODE: Final[int] = 0o600

GitCall = Callable[[Path, Sequence[str]], str]


def _is_within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def remove_run_root(run_root: Path, *, parent: Path, repo_root: Path, run_id: str) -> None:
    """Delete ``run_root`` after every safety check of the module docstring, or raise."""
    if RUN_ID_PATTERN.fullmatch(run_id) is None:
        raise RunnerError("refusing removal: invalid run id")
    if run_root.is_symlink() or not run_root.is_dir():
        raise RunnerError("refusing removal: run root is not a real directory")
    resolved = run_root.resolve(strict=True)
    parent_resolved = parent.resolve(strict=True)
    repo_resolved = repo_root.resolve(strict=True)
    if resolved.parent != parent_resolved or not resolved.name.startswith(RUN_ROOT_PREFIX):
        raise RunnerError("refusing removal: run root is not a direct child of the parent")
    if _is_within(repo_resolved, resolved) or _is_within(resolved, repo_resolved):
        raise RunnerError("refusing removal: run root overlaps the repository")
    marker = resolved / MARKER_NAME
    if marker.is_symlink() or not marker.is_file():
        raise RunnerError("refusing removal: marker is missing or not a regular file")
    if marker.read_text(encoding="ascii", errors="replace") != run_id:
        raise RunnerError("refusing removal: marker does not match the run id")

    def on_error(function: Callable[..., object], path: str, _exc: BaseException) -> None:
        target = Path(path)
        if not _is_within(Path(os.path.abspath(target)), resolved) or target.is_symlink():
            raise RunnerError("refusing removal: path outside the run root")
        with contextlib.suppress(OSError):
            os.chmod(target.parent, _DIR_MODE)
        mode = os.lstat(target).st_mode
        if stat.S_ISDIR(mode):
            os.chmod(target, _DIR_MODE)
        function(path)

    shutil.rmtree(resolved, onexc=on_error)


@dataclass(frozen=True, slots=True, kw_only=True)
class Sandbox:
    """One run's directories and detached worktree; create with ``Sandbox.create``."""

    run_id: str
    paths: RunPaths
    worktree: Path
    parent: Path
    repo_root: Path
    base_sha: str

    def __post_init__(self) -> None:
        """Reject an invalid run id or a worktree outside the run root."""
        if type(self.run_id) is not str or RUN_ID_PATTERN.fullmatch(self.run_id) is None:
            raise ValueError("Sandbox.run_id must be 32 lowercase hex characters")
        if self.worktree.parent != self.paths.run_root:
            raise ValueError("Sandbox.worktree must live directly in the run root")

    @classmethod
    def create(cls, *, parent: Path, repo_root: Path, base_sha: str, git: GitCall) -> "Sandbox":
        """Create the run root, its directories and the detached worktree, or clean and raise."""
        run_id = secrets.token_hex(16)
        run_root = Path(tempfile.mkdtemp(prefix=RUN_ROOT_PREFIX, dir=parent)).resolve()
        sandbox = cls(
            run_id=run_id,
            paths=RunPaths(run_root=run_root),
            worktree=run_root / "wt",
            parent=parent,
            repo_root=repo_root,
            base_sha=base_sha,
        )
        try:
            os.chmod(run_root, _DIR_MODE)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(run_root / MARKER_NAME, flags, _FILE_MODE)
            with os.fdopen(fd, "w", encoding="ascii") as handle:
                handle.write(run_id)
            for directory in sandbox.paths.directories():
                directory.mkdir(mode=_DIR_MODE, parents=True, exist_ok=False)
            git(repo_root, ["worktree", "add", "--detach", str(sandbox.worktree), base_sha])
        except BaseException:
            sandbox.cleanup(git)
            raise
        return sandbox

    def cleanup(self, git: GitCall) -> CleanupReport:
        """Remove the run root and prune the worktree entry; never raises."""
        errors: list[str] = []
        removed = False
        try:
            if self.paths.run_root.exists():
                remove_run_root(
                    self.paths.run_root,
                    parent=self.parent,
                    repo_root=self.repo_root,
                    run_id=self.run_id,
                )
            removed = not self.paths.run_root.exists()
        except (OSError, RunnerError) as exc:
            errors.append(f"run_root: {type(exc).__name__}")
        pruned = False
        try:
            git(self.repo_root, ["worktree", "prune"])
            listing = git(self.repo_root, ["worktree", "list", "--porcelain", "-z"])
            pruned = f"worktree {self.worktree}" not in listing.split("\x00")
        except (OSError, RunnerError) as exc:
            errors.append(f"worktree_prune: {type(exc).__name__}")
        if not pruned and "worktree_prune" not in " ".join(errors):
            errors.append("worktree_prune: entry still listed")
        return CleanupReport(run_root_removed=removed, worktree_pruned=pruned, errors=tuple(errors))
