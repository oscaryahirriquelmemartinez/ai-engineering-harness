"""Explicit-allowlist environment for confined processes (P3-05, ADR 0006 part 2).

``build_env`` never copies the host environment. It writes a fixed set of variables that
point every home, config, cache and temporary directory into the per-run ``run_root``,
disables system and global git configuration, hardens the git settings a repository could
otherwise use to run code, and adds only:

- the credential variables cataloged for the binary being run (``CREDENTIAL_ENV``) that the
  caller opted into, and
- network variables from ``PASSTHROUGH_ALLOWED`` that the caller opted into.

Values of both are returned by ``secret_values`` so captured output can be scrubbed of them.
"""

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Final

from harness.agents import CliBinary

__all__ = [
    "CREDENTIAL_ENV",
    "FIXED_ENV",
    "GIT_HARDENING",
    "INVARIANT_ENV",
    "PASSTHROUGH_ALLOWED",
    "EnvPolicy",
    "RunPaths",
    "build_env",
    "secret_values",
]

CREDENTIAL_ENV: Final[MappingProxyType[CliBinary, frozenset[str]]] = MappingProxyType(
    {
        CliBinary.CLAUDE: frozenset({"ANTHROPIC_API_KEY"}),
        CliBinary.CODEX: frozenset({"OPENAI_API_KEY"}),
        CliBinary.GEMINI: frozenset({"GEMINI_API_KEY", "GOOGLE_API_KEY"}),
        CliBinary.GIT: frozenset(),
    }
)
"""The only credential variables each binary may receive, and only when opted into."""
_ALL_CREDENTIALS: Final[frozenset[str]] = frozenset().union(*CREDENTIAL_ENV.values())

PASSTHROUGH_ALLOWED: Final[frozenset[str]] = frozenset(
    {
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "NO_PROXY",
        "https_proxy",
        "http_proxy",
        "no_proxy",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "NODE_EXTRA_CA_CERTS",
    }
)
"""Host variables a caller may opt into passing through (proxies and CA bundles)."""

FIXED_ENV: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TZ": "UTC",
        "TERM": "dumb",
        "NO_COLOR": "1",
        "PAGER": "cat",
        "GIT_PAGER": "cat",
        "EDITOR": "false",
        "VISUAL": "false",
        "GIT_EDITOR": "false",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "DISABLE_AUTOUPDATER": "1",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
)
"""Variables with the same value in every run.

``PYTHONDONTWRITEBYTECODE=1`` keeps a Python process inside a worktree (a reviewer running
``python``) from creating ``__pycache__`` or ``.pyc`` files that would dirty it. It is not in
``PASSTHROUGH_ALLOWED`` or ``CREDENTIAL_ENV``, and ``build_env`` re-asserts it last, so no
host value or ``EnvPolicy`` can unset or change it."""

INVARIANT_ENV: Final[MappingProxyType[str, str]] = MappingProxyType(
    {"PYTHONDONTWRITEBYTECODE": FIXED_ENV["PYTHONDONTWRITEBYTECODE"]}
)
"""Variables ``build_env`` writes last, so nothing before it can change them."""

GIT_HARDENING: Final[tuple[tuple[str, str], ...]] = (
    ("core.fsmonitor", "false"),
    ("core.sshCommand", "false"),
    ("core.pager", "cat"),
    ("core.editor", "false"),
    ("core.askPass", ""),
    ("credential.helper", ""),
    ("protocol.ext.allow", "never"),
    ("protocol.file.allow", "never"),
    ("commit.gpgSign", "false"),
    ("tag.gpgSign", "false"),
)
"""Git settings forced through ``GIT_CONFIG_COUNT``; they outrank every config file."""


@dataclass(frozen=True, slots=True, kw_only=True)
class RunPaths:
    """The per-run directories ``build_env`` points HOME, XDG and TMPDIR at."""

    run_root: Path

    def __post_init__(self) -> None:
        """Require an absolute run root."""
        if not isinstance(self.run_root, Path) or not self.run_root.is_absolute():
            raise ValueError("RunPaths.run_root must be an absolute pathlib.Path")

    @property
    def home(self) -> Path:
        """The confined ``HOME``."""
        return self.run_root / "home"

    @property
    def tmp(self) -> Path:
        """The confined ``TMPDIR``."""
        return self.run_root / "tmp"

    def directories(self) -> tuple[Path, ...]:
        """Every directory the sandbox must create (mode 0700) before a process starts."""
        home = self.home
        return (
            home,
            home / ".config",
            home / ".cache",
            home / ".local" / "share",
            home / ".local" / "state",
            home / ".claude",
            home / ".codex",
            self.tmp,
        )


def _check_names(names: object, allowed: frozenset[str], what: str) -> frozenset[str]:
    if type(names) is not frozenset or any(type(name) is not str for name in names):
        raise TypeError(f"{what} must be a frozenset of str")
    unknown = sorted(names - allowed)
    if unknown:
        raise ValueError(f"{what} not allowed: {', '.join(unknown)}")
    return names


def _usable(value: str | None) -> bool:
    return value is not None and value != "" and "\x00" not in value


@dataclass(frozen=True, slots=True, kw_only=True)
class EnvPolicy:
    """What a run may take from the host: executable search path and opted-in variables.

    ``credentials`` may only name variables of ``CREDENTIAL_ENV``; ``build_env`` further
    restricts them to the binary being run. ``passthrough`` may only name
    ``PASSTHROUGH_ALLOWED`` variables. ``search_path`` entries must be absolute.
    """

    search_path: tuple[Path, ...]
    credentials: frozenset[str] = frozenset()
    passthrough: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        """Reject relative or ambiguous search paths and uncataloged variable names."""
        if type(self.search_path) is not tuple or not self.search_path:
            raise ValueError("EnvPolicy.search_path must be a non-empty tuple of paths")
        for entry in self.search_path:
            if not isinstance(entry, Path) or not entry.is_absolute() or os.pathsep in str(entry):
                raise ValueError("EnvPolicy.search_path entries must be absolute, without ':'")
        _check_names(self.credentials, _ALL_CREDENTIALS, "EnvPolicy.credentials")
        _check_names(self.passthrough, PASSTHROUGH_ALLOWED, "EnvPolicy.passthrough")


def build_env(
    *,
    binary: CliBinary | None,
    paths: RunPaths,
    policy: EnvPolicy,
    host_env: Mapping[str, str],
) -> dict[str, str]:
    """Return the complete environment of one confined process.

    ``binary=None`` builds the environment of the runner's own git commands, which never
    receive credentials or passthrough variables. Only the names the policy opts into (and,
    for credentials, that the binary is cataloged for) are read from ``host_env``.
    """
    if binary is not None and type(binary) is not CliBinary:
        raise TypeError("binary must be a CliBinary or None")
    if type(paths) is not RunPaths or type(policy) is not EnvPolicy:
        raise TypeError("paths must be RunPaths and policy EnvPolicy")
    search_path = policy.search_path
    if binary is None:
        names: frozenset[str] = frozenset()
    else:
        names = (policy.credentials & CREDENTIAL_ENV[binary]) | policy.passthrough

    home = str(paths.home)
    env = dict(FIXED_ENV)
    env.update(
        {
            "HOME": home,
            "XDG_CONFIG_HOME": str(paths.home / ".config"),
            "XDG_CACHE_HOME": str(paths.home / ".cache"),
            "XDG_DATA_HOME": str(paths.home / ".local" / "share"),
            "XDG_STATE_HOME": str(paths.home / ".local" / "state"),
            "CLAUDE_CONFIG_DIR": str(paths.home / ".claude"),
            "CODEX_HOME": str(paths.home / ".codex"),
            "TMPDIR": str(paths.tmp),
            "TMP": str(paths.tmp),
            "TEMP": str(paths.tmp),
            "PATH": os.pathsep.join(str(entry) for entry in search_path),
            "GIT_CONFIG_COUNT": str(len(GIT_HARDENING)),
        }
    )
    for index, (key, value) in enumerate(GIT_HARDENING):
        env[f"GIT_CONFIG_KEY_{index}"] = key
        env[f"GIT_CONFIG_VALUE_{index}"] = value
    for name in sorted(names):
        host_value = host_env.get(name)
        if host_value is not None and _usable(host_value):
            env[name] = host_value
    env.update(INVARIANT_ENV)
    return env


def secret_values(env: Mapping[str, str], names: frozenset[str]) -> tuple[str, ...]:
    """Return the values of ``names`` in ``env``, longest first, for literal scrubbing."""
    values = {env[name] for name in names if _usable(env.get(name))}
    return tuple(sorted(values, key=lambda value: (-len(value), value)))
