"""The runner's own git commands, under the same confinement as an agent (P3-05).

The runner needs a few fixed git commands (``rev-parse``, ``config --file``, ``ls-tree``,
``worktree add --detach``, ``diff --numstat``, ``worktree prune``). They are not agent argv,
so they are not judged by ``evaluate_argv``; they are fixed in code, run without a shell,
with ``stdin`` closed, a timeout, and the ``build_env`` environment (``binary=None``: no
credentials, no system or global config, hardened git settings). Failures raise
``RunnerError`` with only the failure kind, never argv or output.
"""

import math
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from harness.runner.model import RunnerError

__all__ = ["GIT_TIMEOUT_SECONDS", "ConfinedGit"]

GIT_TIMEOUT_SECONDS: Final[float] = 60.0
"""Wall-clock limit of each internal git command."""


@dataclass(frozen=True, slots=True, kw_only=True)
class ConfinedGit:
    """Runs ``<git_path> -C <cwd> <args>`` with a fixed environment and timeout."""

    git_path: Path
    env: Mapping[str, str] = field(repr=False)
    timeout_seconds: float = GIT_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        """Require an absolute git executable, a str environment and a sane timeout."""
        if not isinstance(self.git_path, Path) or not self.git_path.is_absolute():
            raise ValueError("ConfinedGit.git_path must be an absolute path")
        if any(type(k) is not str or type(v) is not str for k, v in self.env.items()):
            raise TypeError("ConfinedGit.env must map str to str")
        timeout = self.timeout_seconds
        if type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("ConfinedGit.timeout_seconds must be finite and > 0")

    def __call__(self, cwd: Path, arguments: Sequence[str]) -> str:
        """Run git in ``cwd`` and return its standard output, or raise ``RunnerError``."""
        if any(type(argument) is not str for argument in arguments):
            raise TypeError("git arguments must be str")
        argv = [str(self.git_path), "-C", str(cwd), *arguments]
        try:
            # Fixed argv built in code, absolute executable, no shell, closed stdin.
            completed = subprocess.run(  # noqa: S603
                argv,
                check=True,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                stdin=subprocess.DEVNULL,
                env=dict(self.env),
                timeout=float(self.timeout_seconds),
                start_new_session=True,
            )
        except subprocess.TimeoutExpired:
            raise RunnerError(f"internal git {list(arguments[:1])} timed out") from None
        except subprocess.CalledProcessError as exc:
            raise RunnerError(
                f"internal git {list(arguments[:1])} exited with status {exc.returncode}"
            ) from None
        except OSError as exc:
            raise RunnerError(f"internal git could not run ({type(exc).__name__})") from None
        return completed.stdout
