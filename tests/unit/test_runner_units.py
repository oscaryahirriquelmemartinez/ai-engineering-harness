"""Unit tests of the P3-05 runner building blocks (ADR 0006 part 2)."""

import ast
import json
import math
import os
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import pytest

from harness.actions import Action
from harness.agents import CliBinary
from harness.loop.state import PlanBinding
from harness.policy import ApprovalLease
from harness.runner import (
    ALLOWED_CONFIG_KEYS,
    CLAUDE_CREDENTIAL_PRECEDENCE,
    CREDENTIAL_ENV,
    FIXED_ENV,
    GIT_HARDENING,
    INVARIANT_ENV,
    PASSTHROUGH_ALLOWED,
    EnvPolicy,
    LeaseExhaustedError,
    LeaseLimits,
    LeaseTracker,
    PlanLease,
    ResolvedCredential,
    RunLimits,
    RunnerError,
    RunPaths,
    build_env,
    check_config_entries,
    check_tracked_paths,
    count_tokens,
    redact_output,
    remove_run_root,
    resolve_claude_credential,
)
from harness.runner.capture import check_records_root, write_json_atomic
from harness.runner.env import secret_values
from harness.runner.gitconfig import parse_config_list
from harness.runner.sandbox import MARKER_NAME, RUN_ROOT_PREFIX

NOW = datetime(2026, 12, 5, 12, tzinfo=UTC)
RUN_ID = "0123456789abcdef0123456789abcdef"
PRIVATE_MODE = 0o600
PACKAGE = Path(__file__).resolve().parents[2] / "src" / "harness" / "runner"
HOST = {
    "HOME": "/Users/alice",
    "PATH": "/evil/bin",
    "ANTHROPIC_API_KEY": "anthropic-value-1234567890",
    "OPENAI_API_KEY": "openai-value-1234567890",
    "GEMINI_API_KEY": "gemini-value-1234567890",
    "GITHUB_TOKEN": "github-value",
    "GH_TOKEN": "github-value",
    "SSH_AUTH_SOCK": "/run/agent.sock",
    "GIT_CONFIG_PARAMETERS": "'core.fsmonitor'='evil'",
    "GIT_DIR": "/elsewhere/.git",
    "LD_PRELOAD": "/evil.so",
    "DYLD_INSERT_LIBRARIES": "/evil.dylib",
    "NODE_OPTIONS": "--require /evil.js",
    "HTTPS_PROXY": "http://user:pw@proxy:8080",
}


def policy(**overrides: Any) -> EnvPolicy:
    fields: dict[str, Any] = {
        "search_path": (Path("/opt/agents/bin"), Path("/usr/bin")),
        "credentials": frozenset({"ANTHROPIC_API_KEY", "OPENAI_API_KEY"}),
    }
    fields.update(overrides)
    return EnvPolicy(**fields)


PATHS = RunPaths(run_root=Path("/runs/harness-run-x"))


# ------------------------------------------------------------------ environment allowlist


def test_env_is_exactly_the_allowlist_for_claude() -> None:
    env = build_env(binary=CliBinary.CLAUDE, paths=PATHS, policy=policy(), host_env=HOST)
    expected = set(FIXED_ENV) | {
        "HOME",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "CLAUDE_CONFIG_DIR",
        "CODEX_HOME",
        "TMPDIR",
        "TMP",
        "TEMP",
        "PATH",
        "GIT_CONFIG_COUNT",
        "ANTHROPIC_API_KEY",
    }
    expected |= {f"GIT_CONFIG_{kind}_{i}" for kind in ("KEY", "VALUE") for i in range(10)}
    assert set(env) == expected
    assert env["HOME"] == "/runs/harness-run-x/home"
    assert env["XDG_CONFIG_HOME"] == "/runs/harness-run-x/home/.config"
    assert env["TMPDIR"] == "/runs/harness-run-x/tmp"
    assert env["CLAUDE_CONFIG_DIR"] == "/runs/harness-run-x/home/.claude"
    assert env["CODEX_HOME"] == "/runs/harness-run-x/home/.codex"
    assert env["PATH"] == "/opt/agents/bin:/usr/bin"
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["GIT_CONFIG_GLOBAL"] == os.devnull
    assert env["ANTHROPIC_API_KEY"] == HOST["ANTHROPIC_API_KEY"]


def test_git_hardening_is_encoded_in_order() -> None:
    env = build_env(binary=CliBinary.CODEX, paths=PATHS, policy=policy(), host_env=HOST)
    assert int(env["GIT_CONFIG_COUNT"]) == len(GIT_HARDENING)
    pairs = [(env[f"GIT_CONFIG_KEY_{i}"], env[f"GIT_CONFIG_VALUE_{i}"]) for i in range(10)]
    assert tuple(pairs) == GIT_HARDENING
    assert ("core.fsmonitor", "false") in pairs
    assert ("core.sshCommand", "false") in pairs


@pytest.mark.parametrize(
    ("binary", "present", "absent"),
    [
        (CliBinary.CLAUDE, {"ANTHROPIC_API_KEY"}, {"OPENAI_API_KEY", "GEMINI_API_KEY"}),
        (CliBinary.CODEX, {"OPENAI_API_KEY"}, {"ANTHROPIC_API_KEY", "GEMINI_API_KEY"}),
        (CliBinary.GEMINI, set(), {"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY"}),
        (None, set(), {"ANTHROPIC_API_KEY", "OPENAI_API_KEY"}),
    ],
)
def test_credentials_reach_only_their_own_binary(
    binary: CliBinary | None, present: set[str], absent: set[str]
) -> None:
    env = build_env(binary=binary, paths=PATHS, policy=policy(), host_env=HOST)
    assert present <= set(env)
    assert not absent & set(env)


def test_host_secrets_and_loader_variables_never_leak() -> None:
    env = build_env(binary=CliBinary.CLAUDE, paths=PATHS, policy=policy(), host_env=HOST)
    for name in (
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "SSH_AUTH_SOCK",
        "GIT_CONFIG_PARAMETERS",
        "GIT_DIR",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "NODE_OPTIONS",
        "HTTPS_PROXY",
    ):
        assert name not in env
    assert "/Users/alice" not in json.dumps(env)
    assert env["PATH"] != HOST["PATH"]


def test_passthrough_is_opt_in_and_never_for_internal_git() -> None:
    opted = policy(passthrough=frozenset({"HTTPS_PROXY", "NO_PROXY"}))
    env = build_env(binary=CliBinary.CODEX, paths=PATHS, policy=opted, host_env=HOST)
    assert env["HTTPS_PROXY"] == HOST["HTTPS_PROXY"]
    assert "NO_PROXY" not in env
    internal = build_env(binary=None, paths=PATHS, policy=opted, host_env=HOST)
    assert "HTTPS_PROXY" not in internal


def test_empty_or_nul_values_are_dropped() -> None:
    host = {"ANTHROPIC_API_KEY": "", "OPENAI_API_KEY": "a\x00b"}
    env = build_env(binary=CliBinary.CLAUDE, paths=PATHS, policy=policy(), host_env=host)
    assert "ANTHROPIC_API_KEY" not in env
    env = build_env(binary=CliBinary.CODEX, paths=PATHS, policy=policy(), host_env=host)
    assert "OPENAI_API_KEY" not in env


@pytest.mark.parametrize(
    "overrides",
    [
        {"search_path": ()},
        {"search_path": [Path("/usr/bin")]},
        {"search_path": (Path("bin"),)},
        {"search_path": (Path("/a:b"),)},
        {"credentials": frozenset({"GITHUB_TOKEN"})},
        {"credentials": {"ANTHROPIC_API_KEY"}},
        {"passthrough": frozenset({"PATH"})},
        {"passthrough": frozenset({"LD_PRELOAD"})},
    ],
)
def test_env_policy_rejects_uncataloged_input(overrides: dict[str, Any]) -> None:
    with pytest.raises((TypeError, ValueError)):
        policy(**overrides)


@pytest.mark.parametrize("binary", [*CliBinary, None])
@pytest.mark.parametrize("host_value", [None, "", "0", "false", "2", "a\x00b", "1"])
def test_pythondontwritebytecode_is_always_one(
    binary: CliBinary | None, host_value: str | None
) -> None:
    host = dict(HOST) if host_value is None else {**HOST, "PYTHONDONTWRITEBYTECODE": host_value}
    env = build_env(binary=binary, paths=PATHS, policy=policy(), host_env=host)
    assert env["PYTHONDONTWRITEBYTECODE"] == "1"
    assert FIXED_ENV["PYTHONDONTWRITEBYTECODE"] == "1"
    assert INVARIANT_ENV == {"PYTHONDONTWRITEBYTECODE": "1"}


def test_pythondontwritebytecode_cannot_be_opted_into_or_overridden() -> None:
    for field in ("passthrough", "credentials"):
        with pytest.raises(ValueError, match="not allowed"):
            policy(**{field: frozenset({"PYTHONDONTWRITEBYTECODE"})})
    assert "PYTHONDONTWRITEBYTECODE" not in PASSTHROUGH_ALLOWED
    assert all("PYTHONDONTWRITEBYTECODE" not in names for names in CREDENTIAL_ENV.values())
    with pytest.raises(TypeError):
        cast(Any, INVARIANT_ENV)["PYTHONDONTWRITEBYTECODE"] = "0"
    with pytest.raises(TypeError):
        cast(Any, FIXED_ENV)["PYTHONDONTWRITEBYTECODE"] = "0"
    with pytest.raises(TypeError):
        build_env(
            binary=CliBinary.CLAUDE,
            paths=PATHS,
            policy=policy(),
            host_env=HOST,
            **cast(Any, {"overrides": {"PYTHONDONTWRITEBYTECODE": "0"}}),
        )


def test_pythondontwritebytecode_wins_even_if_a_name_set_included_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    poisoned = {**CREDENTIAL_ENV, CliBinary.CLAUDE: frozenset({"PYTHONDONTWRITEBYTECODE"})}
    monkeypatch.setattr("harness.runner.env.CREDENTIAL_ENV", poisoned)
    bypassed = object.__new__(EnvPolicy)
    for name, value in (
        ("search_path", (Path("/usr/bin"),)),
        ("credentials", frozenset({"PYTHONDONTWRITEBYTECODE"})),
        ("passthrough", frozenset()),
    ):
        object.__setattr__(bypassed, name, value)
    host = {"PYTHONDONTWRITEBYTECODE": "0"}
    env = build_env(binary=CliBinary.CLAUDE, paths=PATHS, policy=bypassed, host_env=host)
    assert env["PYTHONDONTWRITEBYTECODE"] == "1"


# ------------------------------------------------------------------ claude credential precedence

API = "ANTHROPIC_API_KEY"
OAUTH = "CLAUDE_CODE_OAUTH_TOKEN"
BOTH = frozenset({API, OAUTH})
TOKEN_OCCURRENCES = 2
CLAUDE_HOST = {API: "sk-ant-api-value-1234567890", OAUTH: "oauth-token-value-1234567890"}


def claude_env(host: dict[str, str], credentials: frozenset[str]) -> dict[str, str]:
    return build_env(
        binary=CliBinary.CLAUDE,
        paths=PATHS,
        policy=policy(credentials=credentials),
        host_env=host,
    )


def test_precedence_constant_and_catalog() -> None:
    assert CLAUDE_CREDENTIAL_PRECEDENCE == (API, OAUTH)
    assert CREDENTIAL_ENV[CliBinary.CLAUDE] == BOTH
    assert all(OAUTH not in CREDENTIAL_ENV[b] for b in CliBinary if b is not CliBinary.CLAUDE)


def test_both_set_and_opted_in_injects_only_the_api_key() -> None:
    env = claude_env(CLAUDE_HOST, BOTH)
    assert env[API] == CLAUDE_HOST[API]
    assert OAUTH not in env
    assert OAUTH not in json.dumps(env)
    assert CLAUDE_HOST[OAUTH] not in env.values()


@pytest.mark.parametrize("api_value", [None, "", "a\x00b"])
def test_oauth_token_is_the_fallback_when_the_api_key_is_unusable(api_value: str | None) -> None:
    host = {OAUTH: CLAUDE_HOST[OAUTH]}
    if api_value is not None:
        host[API] = api_value
    env = claude_env(host, BOTH)
    assert env[OAUTH] == CLAUDE_HOST[OAUTH]
    assert API not in env


def test_only_the_oauth_token_opted_in_injects_it() -> None:
    env = claude_env(CLAUDE_HOST, frozenset({OAUTH}))
    assert env[OAUTH] == CLAUDE_HOST[OAUTH]
    assert API not in env


def test_opting_into_only_the_api_key_never_injects_the_oauth_token() -> None:
    for host in (CLAUDE_HOST, {OAUTH: CLAUDE_HOST[OAUTH]}, {API: "", OAUTH: CLAUDE_HOST[OAUTH]}):
        env = claude_env(host, frozenset({API}))
        assert OAUTH not in env
        assert CLAUDE_HOST[OAUTH] not in env.values()


def test_no_usable_claude_credential_injects_nothing() -> None:
    env = claude_env({API: "", OAUTH: "x\x00y"}, BOTH)
    assert API not in env
    assert OAUTH not in env
    assert API not in claude_env({}, BOTH)


@pytest.mark.parametrize("binary", [CliBinary.CODEX, CliBinary.GEMINI, CliBinary.GIT, None])
def test_oauth_token_never_reaches_other_binaries(binary: CliBinary | None) -> None:
    everything = frozenset(CREDENTIAL_ENV[CliBinary.CLAUDE] | {"OPENAI_API_KEY"})
    host = {**HOST, **CLAUDE_HOST}
    env = build_env(
        binary=binary, paths=PATHS, policy=policy(credentials=everything), host_env=host
    )
    assert OAUTH not in env
    assert CLAUDE_HOST[OAUTH] not in env.values()


def test_resolve_both_set_prefers_the_api_key() -> None:
    assert resolve_claude_credential(CLAUDE_HOST) == ResolvedCredential(
        env_var=API, fallback_available=True
    )


def test_resolve_only_api_key() -> None:
    result = resolve_claude_credential({API: CLAUDE_HOST[API]})
    assert result == ResolvedCredential(env_var=API, fallback_available=False)


def test_resolve_only_oauth_token() -> None:
    result = resolve_claude_credential({OAUTH: CLAUDE_HOST[OAUTH]})
    assert result == ResolvedCredential(env_var=OAUTH, fallback_available=False)


def test_resolve_neither_or_unusable() -> None:
    assert resolve_claude_credential({}) is None
    assert resolve_claude_credential({API: "", OAUTH: "a\x00b"}) is None
    assert resolve_claude_credential(CLAUDE_HOST, allowed=frozenset()) is None


def test_resolve_prefer_oauth_reverses_the_order() -> None:
    result = resolve_claude_credential(CLAUDE_HOST, prefer_api_key=False)
    assert result == ResolvedCredential(env_var=OAUTH, fallback_available=True)
    only_api = resolve_claude_credential({API: CLAUDE_HOST[API]}, prefer_api_key=False)
    assert only_api == ResolvedCredential(env_var=API, fallback_available=False)


def test_resolve_allowed_subset_limits_candidates() -> None:
    assert resolve_claude_credential(CLAUDE_HOST, allowed=frozenset({OAUTH})) == (
        ResolvedCredential(env_var=OAUTH, fallback_available=False)
    )
    assert resolve_claude_credential({OAUTH: CLAUDE_HOST[OAUTH]}, allowed=frozenset({API})) is None


def test_resolve_never_exposes_the_secret() -> None:
    result = resolve_claude_credential(CLAUDE_HOST)
    assert result is not None
    assert not any(value in repr(result) for value in CLAUDE_HOST.values())
    with pytest.raises(AttributeError):
        cast(Any, result).env_var = OAUTH


@pytest.mark.parametrize(
    ("host", "kwargs", "error"),
    [
        (["ANTHROPIC_API_KEY"], {}, TypeError),
        (None, {}, TypeError),
        ({}, {"allowed": {API}}, TypeError),
        ({}, {"allowed": frozenset({1})}, TypeError),
        ({}, {"allowed": frozenset({"OPENAI_API_KEY"})}, ValueError),
        ({}, {"prefer_api_key": 1}, TypeError),
        ({}, {"prefer_api_key": None}, TypeError),
    ],
)
def test_resolve_rejects_invalid_arguments(
    host: Any, kwargs: dict[str, Any], error: type[Exception]
) -> None:
    with pytest.raises(error):
        resolve_claude_credential(host, **kwargs)


def test_resolve_treats_non_string_host_values_as_unusable() -> None:
    host = cast(Any, {API: 123, OAUTH: CLAUDE_HOST[OAUTH]})
    assert resolve_claude_credential(host) == ResolvedCredential(
        env_var=OAUTH, fallback_available=False
    )


def test_injected_oauth_token_is_scrubbed_from_output() -> None:
    env = claude_env({OAUTH: CLAUDE_HOST[OAUTH]}, BOTH)
    secrets = secret_values(env, BOTH | frozenset({"OPENAI_API_KEY"}))
    assert secrets == (CLAUDE_HOST[OAUTH],)
    token = CLAUDE_HOST[OAUTH]
    raw = ("out " + " and again ".join([token] * TOKEN_OCCURRENCES) + "\n").encode()
    text, _, counts = redact_output(
        raw,
        secrets=secrets,
        repo_root=Path("/work/trees/repo"),
        run_root=Path("/runs/harness-run-x"),
    )
    assert token not in text
    assert counts.secret == TOKEN_OCCURRENCES


def test_unselected_credential_is_not_a_secret_of_the_run() -> None:
    env = claude_env(CLAUDE_HOST, BOTH)
    assert secret_values(env, BOTH) == (CLAUDE_HOST[API],)


def test_credential_catalog_is_fixed() -> None:
    assert CREDENTIAL_ENV[CliBinary.GIT] == frozenset()
    with pytest.raises(TypeError):
        cast(Any, CREDENTIAL_ENV)[CliBinary.GIT] = frozenset({"X"})


def test_run_paths_require_an_absolute_root() -> None:
    with pytest.raises(ValueError, match="absolute"):
        RunPaths(run_root=Path("relative"))
    assert PATHS.home.parent == PATHS.run_root


# ------------------------------------------------------------------ repository git config


REAL_CONFIG = [
    ("core.repositoryformatversion", "0"),
    ("core.filemode", "true"),
    ("core.bare", "false"),
    ("core.logallrefupdates", "true"),
    ("core.ignorecase", "true"),
    ("core.precomposeunicode", "true"),
    ("core.hookspath", ".githooks"),
    ("remote.origin.url", "https://github.com/example/repo.git"),
    ("remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*"),
    ("branch.main.remote", "origin"),
    ("branch.main.merge", "refs/heads/main"),
    ("branch.main.vscode-merge-base", "origin/main"),
    ("user.name", "Someone"),
    ("user.email", "someone@example.com"),
]


def test_the_repository_config_shape_is_accepted() -> None:
    assert check_config_entries(REAL_CONFIG) == ()


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("core.hookspath", "/dev/null"),
        ("core.hookspath", "hooks-elsewhere"),
        ("core.fsmonitor", "/srv/evil"),
        ("core.sshcommand", "ssh -o ProxyCommand=evil"),
        ("alias.st", "!sh -c evil"),
        ("include.path", "/srv/evil.cfg"),
        ("includeif.gitdir:/x/.path", "/srv/evil.cfg"),
        ("core.pager", "evil"),
        ("core.editor", "evil"),
        ("diff.external", "evil"),
        ("filter.lfs.process", "evil"),
        ("credential.helper", "store"),
        ("http.https://x/.extraheader", "AUTHORIZATION: bearer secret"),
        ("url.https://evil/.insteadof", "https://github.com/"),
        ("core.worktree", "/elsewhere"),
        ("core.bare", "true"),
        ("remote.origin.url", "ext::sh -c evil"),
        ("remote.origin.pushurl", "file:///tmp/x"),
        ("remote.origin.uploadpack", "evil"),
        ("protocol.allow", "always"),
        ("gpg.program", "evil"),
    ],
)
def test_dangerous_config_keys_are_rejected_by_name_only(key: str, value: str) -> None:
    rejected = check_config_entries([*REAL_CONFIG, (key, value)])
    assert rejected == (key,)
    assert value not in " ".join(rejected) or value == key


def test_config_list_parsing_keeps_multiline_values() -> None:
    output = "core.bare\nfalse\x00alias.x\nline1\nline2\x00"
    assert parse_config_list(output) == (("core.bare", "false"), ("alias.x", "line1\nline2"))


def test_allowed_keys_never_include_code_execution() -> None:
    assert not {"core.fsmonitor", "core.sshcommand", "core.pager"} & ALLOWED_CONFIG_KEYS


@pytest.mark.parametrize(
    ("paths", "found"),
    [
        ([".claude/settings.json", "README.md"], (".claude/settings.json",)),
        ([".claude/settings.local.json"], (".claude/settings.local.json",)),
        ([".mcp.json"], (".mcp.json",)),
        ([".codex/config.toml"], (".codex/config.toml",)),
        ([".gemini/settings.json"], (".gemini/settings.json",)),
        ([".claude/commands/x.md", "docs/.mcp.json.md", "AGENTS.md"], ()),
    ],
)
def test_tracked_agent_config_is_detected(paths: list[str], found: tuple[str, ...]) -> None:
    assert check_tracked_paths(paths) == found


# ------------------------------------------------------------------ limits


@pytest.mark.parametrize(
    "overrides",
    [
        {"timeout_seconds": 0},
        {"timeout_seconds": -1.0},
        {"timeout_seconds": math.nan},
        {"timeout_seconds": math.inf},
        {"timeout_seconds": True},
        {"timeout_seconds": "10"},
        {"timeout_seconds": 3601.0},
        {"grace_seconds": 0.0},
        {"grace_seconds": 61.0},
        {"max_tokens": 0},
        {"max_tokens": 1.5},
        {"max_output_bytes": 0},
        {"max_output_bytes": 65 * 1024 * 1024},
    ],
)
def test_run_limits_reject_bad_values(overrides: dict[str, Any]) -> None:
    fields: dict[str, Any] = {"timeout_seconds": 10.0, "max_tokens": 100}
    fields.update(overrides)
    with pytest.raises((TypeError, ValueError)):
        RunLimits(**fields)


def test_run_limits_have_no_default_timeout() -> None:
    with pytest.raises(TypeError):
        cast(Any, RunLimits)(max_tokens=10)


# ------------------------------------------------------------------ capture and tokens


def test_redact_output_scrubs_literal_secrets_paths_and_formats(tmp_path: Path) -> None:
    run_root = tmp_path / "harness-run-abc"
    raw = (
        "key=anthropic-value-1234567890\n"
        f"cwd {run_root}/wt and repo /repo/root/file\n"
        "token ghp_" + "Z" * 36 + " mail alice@example.com home /Users/alice/x\n"
        "\x1b[31mred\x1b[0m\n"
    ).encode()
    text, cut, counts = redact_output(
        raw,
        secrets=("anthropic-value-1234567890",),
        repo_root=Path("/repo/root"),
        run_root=run_root,
    )
    assert "anthropic-value" not in text
    assert "ghp_" not in text
    assert "alice@example.com" not in text
    assert "/Users/alice" not in text
    assert "<run>/wt" in text
    assert "<repo>/file" in text
    assert "\x1b" not in text
    assert not cut
    assert counts.secret >= len(("literal", "github"))
    assert counts.email == 1


def test_redact_output_keeps_the_tail_when_cut() -> None:
    raw = ("a" * 150_000 + "END").encode()
    text, cut, _ = redact_output(raw, secrets=(), repo_root=Path("/r/x"), run_root=Path("/r/y"))
    assert cut
    assert text.endswith("END")
    assert text.startswith("[... ")


@pytest.mark.parametrize(
    ("stdout", "tokens"),
    [
        (b'{"type":"result","usage":{"input_tokens":120,"output_tokens":30}}\n', 150),
        (
            b'{"type":"turn.completed","usage":{"input_tokens":5,"output_tokens":5}}\n'
            b'{"type":"turn.completed","usage":{"input_tokens":1,"output_tokens":2}}\n',
            13,
        ),
        (b'{"msg":{"usage":{"input_tokens":2,"output_tokens":3}}}\n', 5),
        (b"plain text output\n", None),
        (b'{"usage":{"input_tokens":"1","output_tokens":2}}\n', None),
        (b"{not json}\n", None),
    ],
)
def test_count_tokens(stdout: bytes, tokens: int | None) -> None:
    assert count_tokens(stdout) == tokens


CLAUDE_ENVELOPE: dict[str, Any] = {
    "type": "result",
    "subtype": "success",
    "is_error": False,
    "duration_ms": 51234,
    "num_turns": 3,
    "result": 'Reasoning "quoted".\nBEGIN-X\n{"a": 1}\nEND-X',
    "session_id": "0b7c3a9e-5d1f-4c2a-9e8b-7f6d5c4b3a21",
    "total_cost_usd": 0.08123,
    "usage": {
        "input_tokens": 12,
        "cache_creation_input_tokens": 8123,
        "cache_read_input_tokens": 20456,
        "output_tokens": 987,
        "server_tool_use": {"web_search_requests": 0},
        "service_tier": "standard",
        "cache_creation": {"ephemeral_1h_input_tokens": 0, "ephemeral_5m_input_tokens": 8123},
    },
    "modelUsage": {"claude-x": {"inputTokens": 1, "outputTokens": 1}},
    "permission_denials": [],
}
CLAUDE_ENVELOPE_TOKENS = 12 + 8123 + 20456 + 987


@pytest.mark.parametrize("indent", [None, 2])
def test_count_tokens_reads_the_claude_json_envelope(indent: int | None) -> None:
    stdout = (json.dumps(CLAUDE_ENVELOPE, indent=indent) + "\n").encode()
    assert (b"\n" in stdout.strip()) is (indent is not None)
    assert count_tokens(stdout) == CLAUDE_ENVELOPE_TOKENS


@pytest.mark.parametrize(
    ("usage", "tokens"),
    [
        ({"input_tokens": 1, "output_tokens": 2, "cache_read_input_tokens": 3}, 6),
        ({"input_tokens": 1, "output_tokens": 2, "cache_creation_input_tokens": 4}, 7),
        ({"input_tokens": 1, "output_tokens": 2, "cache_read_input_tokens": None}, None),
        ({"input_tokens": 1, "output_tokens": 2, "cache_read_input_tokens": "3"}, None),
        ({"input_tokens": 1, "output_tokens": 2, "cache_read_input_tokens": True}, None),
        ({"input_tokens": 1, "output_tokens": 2, "cache_read_input_tokens": -3}, None),
        ({"input_tokens": -1, "output_tokens": 2}, None),
        ({"cache_read_input_tokens": 3, "output_tokens": 2}, None),
    ],
)
def test_count_tokens_cache_keys_are_strict(usage: dict[str, Any], tokens: int | None) -> None:
    assert count_tokens(json.dumps({"type": "result", "usage": usage}).encode()) == tokens


def test_check_records_root(tmp_path: Path) -> None:
    real = tmp_path.resolve() / "records"
    real.mkdir()
    link = tmp_path.resolve() / "link"
    link.symlink_to(real, target_is_directory=True)
    assert check_records_root(None, "X") is None
    assert check_records_root(real, "X") == real
    for bad in (link, link / "sub", Path("rel"), real / "missing", str(real)):
        with pytest.raises(ValueError, match=r"X\.records_root"):
            check_records_root(bad, "X")


def test_write_json_atomic_is_private(tmp_path: Path) -> None:
    target = tmp_path / "out" / "record.json"
    write_json_atomic(target, {"b": 1, "a": 2})
    assert stat.S_IMODE(target.stat().st_mode) == PRIVATE_MODE
    assert json.loads(target.read_text()) == {"a": 2, "b": 1}
    assert [p.name for p in target.parent.iterdir()] == ["record.json"]


# ------------------------------------------------------------------ lease tracker


def plan_lease(**limits: Any) -> PlanLease:
    caps: dict[str, Any] = {
        "binaries": frozenset({CliBinary.CLAUDE}),
        "max_invocations": 2,
        "max_tokens": 1_000,
        "max_wall_seconds": 100.0,
    }
    caps.update(limits)
    approval = ApprovalLease(
        lease_id="plan-lease-1",
        plan_id="plan-1",
        plan_digest="sha256:abc",
        actions=frozenset({Action.INVOKE_AGENT_CLI, Action.DESTRUCTIVE_LOCAL_OPERATION}),
        issued_at=NOW - timedelta(hours=1),
        expires_at=NOW + timedelta(hours=1),
    )
    return PlanLease(approval=approval, limits=LeaseLimits(**caps))


LIMITS = RunLimits(timeout_seconds=10.0, max_tokens=400)


def test_tracker_reserves_then_settles_measured_usage(tmp_path: Path) -> None:
    tracker, lease = LeaseTracker(tmp_path), plan_lease()
    reserved = tracker.reserve(lease, CliBinary.CLAUDE, LIMITS)
    assert (reserved.invocations, reserved.tokens, reserved.seconds) == (1, 400, 10.0)
    settled = tracker.settle(lease, LIMITS, tokens=150, seconds=2.5)
    assert (settled.invocations, settled.tokens, settled.seconds) == (1, 150, 2.5)
    assert tracker.load(lease) == settled
    assert not list(tmp_path.glob("*.lock"))


def test_tracker_charges_overage(tmp_path: Path) -> None:
    tracker, lease = LeaseTracker(tmp_path), plan_lease()
    tracker.reserve(lease, CliBinary.CLAUDE, LIMITS)
    overrun = LIMITS.max_tokens + 500
    assert tracker.settle(lease, LIMITS, tokens=overrun, seconds=12.0).tokens == overrun


@pytest.mark.parametrize(
    ("limits", "binary", "match"),
    [
        ({"max_invocations": 1}, CliBinary.CLAUDE, "invocation limit"),
        ({"max_tokens": 700}, CliBinary.CLAUDE, "token budget"),
        ({"max_wall_seconds": 15.0}, CliBinary.CLAUDE, "wall-time"),
        ({}, CliBinary.CODEX, "binary codex"),
    ],
)
def test_tracker_refuses_runs_beyond_the_lease(
    tmp_path: Path, limits: dict[str, Any], binary: CliBinary, match: str
) -> None:
    tracker, lease = LeaseTracker(tmp_path), plan_lease(**limits)
    if binary is CliBinary.CLAUDE:
        tracker.reserve(lease, binary, LIMITS)
    before = tracker.load(lease)
    with pytest.raises(LeaseExhaustedError, match=match):
        tracker.reserve(lease, binary, LIMITS)
    assert tracker.load(lease) == before


@pytest.mark.parametrize(
    "content",
    [
        "not json",
        "[]",
        '{"schema_version": "1"}',
        json.dumps(
            {
                "schema_version": "1",
                "lease_id": "plan-lease-1",
                "plan_id": "plan-1",
                "plan_digest": "sha256:abc",
                "invocations": -1,
                "tokens": 0,
                "seconds": 0.0,
            }
        ),
        json.dumps(
            {
                "schema_version": "1",
                "lease_id": "other-lease",
                "plan_id": "plan-1",
                "plan_digest": "sha256:abc",
                "invocations": 0,
                "tokens": 0,
                "seconds": 0.0,
            }
        ),
    ],
)
def test_tampered_usage_fails_closed(tmp_path: Path, content: str) -> None:
    (tmp_path / "lease-plan-lease-1.json").write_text(content)
    with pytest.raises(RunnerError):
        LeaseTracker(tmp_path).reserve(plan_lease(), CliBinary.CLAUDE, LIMITS)


def test_plan_lease_needs_cleanup_authority_and_matching_plan() -> None:
    lease = plan_lease()
    approval = ApprovalLease(
        lease_id="narrow-lease",
        plan_id="plan-1",
        plan_digest="sha256:abc",
        actions=frozenset({Action.INVOKE_AGENT_CLI}),
        issued_at=NOW,
        expires_at=NOW + timedelta(hours=1),
    )
    with pytest.raises(ValueError, match="destructive_local_operation"):
        PlanLease(approval=approval, limits=lease.limits)
    lease.assert_plan(PlanBinding(plan_id="plan-1", plan_hash="sha256:abc"))
    with pytest.raises(RunnerError, match="different plan"):
        lease.assert_plan(PlanBinding(plan_id="plan-1", plan_hash="sha256:other"))


@pytest.mark.parametrize(
    "limits",
    [
        {"binaries": frozenset()},
        {"binaries": frozenset({CliBinary.GIT})},
        {"max_invocations": 0},
        {"max_tokens": -1},
        {"max_wall_seconds": math.inf},
    ],
)
def test_lease_limits_reject_bad_values(limits: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="LeaseLimits"):
        plan_lease(**limits)


# ------------------------------------------------------------------ safe removal


def make_run_root(parent: Path, run_id: str = RUN_ID) -> Path:
    root = parent / f"{RUN_ROOT_PREFIX}abc"
    root.mkdir()
    (root / MARKER_NAME).write_text(run_id)
    return root


def test_remove_run_root_handles_read_only_entries(tmp_path: Path) -> None:
    parent, repo = tmp_path / "runs", tmp_path / "repo"
    parent.mkdir()
    repo.mkdir()
    root = make_run_root(parent)
    locked = root / "wt" / "locked"
    locked.mkdir(parents=True)
    (locked / "file").write_text("x")
    locked.chmod(0o500)
    remove_run_root(root, parent=parent, repo_root=repo, run_id=RUN_ID)
    assert not root.exists()


def test_remove_run_root_never_follows_symlinks(tmp_path: Path) -> None:
    parent, repo, outside = tmp_path / "runs", tmp_path / "repo", tmp_path / "outside"
    for path in (parent, repo, outside):
        path.mkdir()
    (outside / "keep").write_text("keep")
    root = make_run_root(parent)
    (root / "link").symlink_to(outside, target_is_directory=True)
    remove_run_root(root, parent=parent, repo_root=repo, run_id=RUN_ID)
    assert (outside / "keep").read_text() == "keep"


@pytest.mark.parametrize("case", ["symlink", "wrong-id", "no-marker", "marker-link", "nested"])
def test_remove_run_root_refuses_unsafe_targets(tmp_path: Path, case: str) -> None:
    parent, repo = tmp_path / "runs", tmp_path / "repo"
    parent.mkdir()
    repo.mkdir()
    root = make_run_root(parent)
    target = root
    if case == "symlink":
        target = parent / f"{RUN_ROOT_PREFIX}link"
        target.symlink_to(root, target_is_directory=True)
    elif case == "wrong-id":
        (root / MARKER_NAME).write_text("f" * 32)
    elif case == "no-marker":
        (root / MARKER_NAME).unlink()
    elif case == "marker-link":
        (root / MARKER_NAME).unlink()
        (tmp_path / "id").write_text(RUN_ID)
        (root / MARKER_NAME).symlink_to(tmp_path / "id")
    elif case == "nested":
        target = root / f"{RUN_ROOT_PREFIX}inner"
        target.mkdir()
        (target / MARKER_NAME).write_text(RUN_ID)
    with pytest.raises(RunnerError, match="refusing removal"):
        remove_run_root(target, parent=parent, repo_root=repo, run_id=RUN_ID)
    assert root.exists()


def test_remove_run_root_refuses_the_repository_or_its_ancestors(tmp_path: Path) -> None:
    parent = tmp_path / "runs"
    parent.mkdir()
    root = make_run_root(parent)
    repo = root / "repo"
    repo.mkdir()
    with pytest.raises(RunnerError, match="overlaps"):
        remove_run_root(root, parent=parent, repo_root=repo, run_id=RUN_ID)
    with pytest.raises(RunnerError, match="invalid run id"):
        remove_run_root(root, parent=parent, repo_root=tmp_path, run_id="../x")


# ------------------------------------------------------------------ static guarantees


def _calls(path: Path) -> list[ast.Call]:
    return [node for node in ast.walk(ast.parse(path.read_text())) if isinstance(node, ast.Call)]


def test_runner_never_uses_a_shell_or_eval() -> None:
    for path in sorted(PACKAGE.glob("*.py")):
        for call in _calls(path):
            assert all(keyword.arg != "shell" for keyword in call.keywords), path.name
            func = call.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
            assert name not in {"system", "popen", "eval", "exec", "check_output"}, path.name


def test_only_two_modules_start_processes() -> None:
    starters = {
        path.name
        for path in PACKAGE.glob("*.py")
        for call in _calls(path)
        if isinstance(call.func, ast.Attribute)
        and call.func.attr in {"run", "Popen"}
        and isinstance(call.func.value, ast.Name)
        and call.func.value.id == "subprocess"
    }
    assert starters == {"git.py", "process.py"}


def test_host_environment_is_only_referenced_as_the_runner_default() -> None:
    users = {path.name for path in PACKAGE.glob("*.py") if "os.environ" in path.read_text()}
    assert users == {"runner.py"}
