"""Preflight of repository configuration an agent run would inherit (P3-05, ADR 0006 part 2).

A worktree shares the repository's ``config`` (and ``config.worktree``). Settings there can
run programs (``core.fsmonitor``, ``core.sshCommand``, ``alias.*``, ``filter.*``,
``diff.external``, ``credential.helper``), pull in other files (``include.*``) or redirect
hooks, which would bypass the argv classifier. The runner therefore reads those files with
``--no-includes`` and accepts only the keys below; any other key, or an allowed key with a
disallowed value, rejects the run before anything is created. Errors name keys, never values.

Tracked agent configuration files (``.claude/settings.json``, ``.mcp.json``, ``.codex/``,
``.gemini/settings.json``) are rejected the same way, because the agent CLIs read them from
the working directory.
"""

import re
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import Final

from harness.runner.model import RunnerError

__all__ = [
    "AGENT_CONFIG_DIRS",
    "AGENT_CONFIG_FILES",
    "ALLOWED_CONFIG_KEYS",
    "PreflightRejectedError",
    "check_config_entries",
    "check_tracked_paths",
    "parse_config_list",
    "preflight_repository",
]

ALLOWED_CONFIG_KEYS: Final[frozenset[str]] = frozenset(
    {
        "core.repositoryformatversion",
        "core.filemode",
        "core.bare",
        "core.logallrefupdates",
        "core.ignorecase",
        "core.precomposeunicode",
        "core.symlinks",
        "core.autocrlf",
        "core.hookspath",
        "extensions.objectformat",
        "extensions.worktreeconfig",
        "user.name",
        "user.email",
    }
)
"""Keys without a subsection that the repository configuration may set."""

_FIXED_VALUES: Final[dict[str, frozenset[str]]] = {
    "core.bare": frozenset({"false"}),
    "core.hookspath": frozenset({".githooks"}),
}
_REMOTE_KEY: Final[re.Pattern[str]] = re.compile(r"remote\.[A-Za-z0-9._-]+\.(url|pushurl|fetch)")
_BRANCH_KEY: Final[re.Pattern[str]] = re.compile(
    r"branch\.[A-Za-z0-9._/-]+\.(remote|merge|rebase|pushremote|description|vscode-merge-base)"
)
_SAFE_URL: Final[re.Pattern[str]] = re.compile(
    r"(?:https://|ssh://)[^\s]+|[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:[^\s:][^\s]*"
)

AGENT_CONFIG_FILES: Final[frozenset[str]] = frozenset(
    {
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".mcp.json",
        ".gemini/settings.json",
    }
)
"""Tracked files an agent CLI would read as configuration from its working directory."""
AGENT_CONFIG_DIRS: Final[tuple[str, ...]] = (".codex/",)
"""Tracked directories whose every file an agent CLI may read as configuration."""


class PreflightRejectedError(RunnerError):
    """The repository holds configuration that could bypass the argv classifier."""

    def __init__(self, kind: str, names: Sequence[str]) -> None:
        super().__init__(f"preflight rejected {kind}: {', '.join(names)}")
        self.kind = kind
        self.names = tuple(names)


def parse_config_list(output: str) -> tuple[tuple[str, str], ...]:
    """Parse ``git config --list -z`` output into ``(key, value)`` pairs."""
    entries: list[tuple[str, str]] = []
    for record in output.split("\x00"):
        if not record:
            continue
        key, _, value = record.partition("\n")
        entries.append((key, value))
    return tuple(entries)


def _entry_problem(key: str, value: str) -> bool:
    lowered = key.lower()
    if lowered in _FIXED_VALUES:
        return value not in _FIXED_VALUES[lowered]
    if lowered in ALLOWED_CONFIG_KEYS:
        return False
    remote = _REMOTE_KEY.fullmatch(key)
    if remote is not None:
        return remote.group(1) != "fetch" and _SAFE_URL.fullmatch(value) is None
    return _BRANCH_KEY.fullmatch(key) is None


def check_config_entries(entries: Iterable[tuple[str, str]]) -> tuple[str, ...]:
    """Return the sorted, unique keys that the allowlist rejects (values are never returned)."""
    return tuple(sorted({key for key, value in entries if _entry_problem(key, value)}))


def check_tracked_paths(paths: Iterable[str]) -> tuple[str, ...]:
    """Return the sorted tracked paths that are agent CLI configuration."""
    found = {
        path
        for path in paths
        if path in AGENT_CONFIG_FILES or any(path.startswith(d) for d in AGENT_CONFIG_DIRS)
    }
    return tuple(sorted(found))


GitCall = Callable[[Path, Sequence[str]], str]
"""Runs a fixed internal git command in a directory and returns its standard output."""


def _config_files(repo_root: Path, git: GitCall) -> tuple[Path, ...]:
    def resolve(flag: str) -> Path:
        return Path(git(repo_root, ["rev-parse", "--path-format=absolute", flag]).strip())

    common, own = resolve("--git-common-dir"), resolve("--git-dir")
    candidates = (common / "config", common / "config.worktree", own / "config.worktree")
    return tuple(dict.fromkeys(path for path in candidates if path.is_file()))


def preflight_repository(repo_root: Path, base_sha: str, git: GitCall) -> None:
    """Raise ``PreflightRejectedError`` unless repository config and tracked files are allowed."""
    entries: list[tuple[str, str]] = []
    for path in _config_files(repo_root, git):
        output = git(repo_root, ["config", "--no-includes", "--file", str(path), "--list", "-z"])
        entries.extend(parse_config_list(output))
    rejected = check_config_entries(entries)
    if rejected:
        raise PreflightRejectedError("repository git config keys", rejected)
    tracked = git(repo_root, ["ls-tree", "-r", "--name-only", "-z", base_sha]).split("\x00")
    agent_files = check_tracked_paths(path for path in tracked if path)
    if agent_files:
        raise PreflightRejectedError("tracked agent configuration", agent_files)
