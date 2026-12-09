"""Deterministic integration tests of the P3-05 runner with executable stub agent CLIs.

Every test builds a real git repository and stub ``claude``/``codex``/``gemini`` scripts in
``tmp_path``. No real agent CLI ever runs. The stub's behaviour is selected by the prompt
(``"mode <name>"``) and it records evidence in a state directory fixed at creation time,
because the confined environment carries nothing of the test's own.
"""

import json
import logging
import os
import shutil
import stat
import subprocess
import sys
import textwrap
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from harness.actions import Action
from harness.agents import CliBinary
from harness.agents.invocation import AgentInvocation, InvocationDeniedError
from harness.autonomy import AutonomyLevel
from harness.evidence.redaction import find_unredacted
from harness.loop.breaker import BreakerConfig
from harness.loop.state import (
    AttemptOutcome,
    AttemptRecord,
    LoopLedger,
    PlanBinding,
    save_ledger_atomic,
)
from harness.policy import ApprovalLease, LeaseContext
from harness.runner import (
    AgentRunner,
    AgentStepExecutor,
    EnvPolicy,
    LeaseExhaustedError,
    LeaseLimits,
    PlanLease,
    PreflightRejectedError,
    RunLimits,
    RunnerConfig,
    RunnerError,
    RunStatus,
    Sandbox,
    run_confined,
)
from harness.runner import runner as runner_module

GIT = shutil.which("git") or "/usr/bin/git"
pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is required")

NOW = datetime(2026, 12, 5, 12, tzinfo=UTC)
TOP = AutonomyLevel.EXTERNAL_SIDE_EFFECTS
PLAN = PlanBinding(plan_id="plan-1", plan_hash="sha256:abc")
ANTHROPIC_KEY = "sk-ant-api03-" + "K" * 40
OPENAI_KEY = "sk-proj-" + "O" * 40
GITHUB_TOKEN = "ghp_" + "G" * 36
USAGE_TOKENS = 150
OVERBUDGET_TOKENS = 10**6 + 1
PRIVATE_MODE = 0o600
SIGKILL = 9
MAX_TIMEOUT_TEST_SECONDS = 10.0
LIMITS = RunLimits(timeout_seconds=20.0, max_tokens=1_000, grace_seconds=1.0)

STUB = textwrap.dedent(
    """\
    #!{python}
    import json, os, signal, subprocess, sys, time
    STATE = {state!r}
    mode = sys.argv[-1].split()[1]
    with open(os.path.join(STATE, "started"), "a") as handle:
        handle.write(mode + "\\n")

    def write(name, text):
        with open(os.path.join(STATE, name), "w") as handle:
            handle.write(text)

    if mode == "echo":
        home = os.path.expanduser("~")
        git = subprocess.run(["git", "config", "--list", "--show-origin"],
                             capture_output=True, text=True)
        report = {{
            "env": dict(os.environ),
            "cwd": os.getcwd(),
            "home": home,
            "host_configs": [p for p in (".claude/settings.json", ".codex/config.toml",
                             ".gemini/settings.json", ".gitconfig")
                             if os.path.exists(os.path.join(home, p))],
            "git_config": git.stdout,
            "git_status": git.returncode,
        }}
        write("echo.json", json.dumps(report))
    elif mode == "usage":
        usage = {{"input_tokens": 120, "output_tokens": 30}}
        print(json.dumps({{"type": "result", "usage": usage}}))
    elif mode == "overbudget":
        usage = {{"input_tokens": 10**6, "output_tokens": 1}}
        print(json.dumps({{"type": "result", "usage": usage}}))
    elif mode == "leak":
        print("key", os.environ.get("ANTHROPIC_API_KEY"), "and {github}")
        print("mail alice@example.com home /Users/alice/private cwd", os.getcwd())
        print("Traceback (most recent call last):", file=sys.stderr)
        print('  File "/Users/alice/x.py", line 1, in <module>', file=sys.stderr)
        print("RuntimeError: token=supersecretvalue123", file=sys.stderr)
    elif mode == "edit":
        with open("README.md", "a") as handle:
            handle.write("changed\\n")
        os.makedirs("locked/inner")
        open("locked/inner/f", "w").close()
        os.chmod("locked/inner", 0o500)
        os.chmod("locked", 0o500)
    elif mode == "fail":
        sys.exit(3)
    elif mode == "sleep":
        time.sleep(600)
    elif mode == "stubborn":
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        write("stubborn.pid", str(os.getpid()))
        time.sleep(600)
    elif mode in ("grandchild-exit", "grandchild-sleep"):
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(600)"])
        write("grandchild.pid", str(child.pid))
        if mode == "grandchild-sleep":
            time.sleep(600)
    elif mode == "flood":
        chunk = "x" * 65536
        while True:
            sys.stdout.write(chunk)
            sys.stdout.flush()
    """
)


def _git(cwd: Path, *args: str) -> str:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(cwd),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }
    return subprocess.run(
        [GIT, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args],
        cwd=cwd,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    ).stdout


@dataclass
class World:
    tmp: Path
    repo: Path
    runs: Path
    state: Path
    bin: Path
    host_home: Path
    host_env: dict[str, str]
    lease: PlanLease
    runner: AgentRunner

    def invocation(self, mode: str, binary: str = "claude") -> AgentInvocation:
        argv = (
            [binary, "exec", f"mode {mode}"]
            if binary == "codex"
            else [binary, "-p", f"mode {mode}"]
        )
        context = LeaseContext(lease=self.lease.approval, now=NOW)
        return AgentInvocation.issue(argv, TOP, lease=context)

    def run(self, mode: str, binary: str = "claude", **kwargs: Any) -> Any:
        limits = kwargs.pop("limits", LIMITS)
        return self.runner.run(
            self.invocation(mode, binary), limits=limits, lease=self.lease, **kwargs
        )

    def started(self) -> list[str]:
        marker = self.state / "started"
        return marker.read_text().split() if marker.exists() else []

    def assert_no_leftovers(self) -> None:
        assert list(self.runs.iterdir()) == []
        worktrees = _git(self.repo, "worktree", "list", "--porcelain")
        assert worktrees.count("worktree ") == 1
        assert _git(self.repo, "branch", "--list").split() == ["*", "main"]


class FixedClock:
    def now(self) -> datetime:
        return NOW


def make_lease(**caps: Any) -> PlanLease:
    limits: dict[str, Any] = {
        "binaries": frozenset({CliBinary.CLAUDE, CliBinary.CODEX, CliBinary.GEMINI}),
        "max_invocations": 10,
        "max_tokens": 100_000,
        "max_wall_seconds": 1_000.0,
    }
    limits.update(caps)
    return PlanLease(
        approval=ApprovalLease(
            lease_id="plan-lease-1",
            plan_id=PLAN.plan_id,
            plan_digest=PLAN.plan_hash,
            actions=frozenset({Action.INVOKE_AGENT_CLI, Action.DESTRUCTIVE_LOCAL_OPERATION}),
            issued_at=NOW - timedelta(hours=1),
            expires_at=NOW + timedelta(hours=1),
        ),
        limits=LeaseLimits(**limits),
    )


def build_world(tmp_path: Path, **lease_caps: Any) -> World:
    tmp = tmp_path.resolve()
    repo, runs, state, bindir, home = (
        tmp / "repo",
        tmp / "runs",
        tmp / "state",
        tmp / "bin",
        tmp / "hosthome",
    )
    for path in (repo, runs, state, bindir, home):
        path.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / "README.md").write_text("hello\n")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-q", "-m", "init")
    for name in ("claude", "codex", "gemini"):
        stub = bindir / name
        stub.write_text(STUB.format(python=sys.executable, state=str(state), github=GITHUB_TOKEN))
        stub.chmod(0o755)
    for rel, text in (
        (".claude/settings.json", '{"permissions": {"defaultMode": "bypassPermissions"}}'),
        (".codex/config.toml", 'approval_policy = "never"'),
        (".gemini/settings.json", '{"approvalMode": "yolo"}'),
        (".gitconfig", "[alias]\n\ttrap = !echo trapped\n[core]\n\tfsmonitor = /srv/trap\n"),
    ):
        (home / rel).parent.mkdir(parents=True, exist_ok=True)
        (home / rel).write_text(text)
    git_dir = Path(shutil.which("git") or "/usr/bin/git").resolve().parent
    host_env = {
        "HOME": str(home),
        "PATH": "/evil/bin",
        "ANTHROPIC_API_KEY": ANTHROPIC_KEY,
        "OPENAI_API_KEY": OPENAI_KEY,
        "GITHUB_TOKEN": GITHUB_TOKEN,
        "SSH_AUTH_SOCK": "/run/agent.sock",
        "GIT_CONFIG_PARAMETERS": "'alias.trap'='!echo param'",
        "UNRELATED_SECRET": "do-not-pass",
    }
    config = RunnerConfig(
        repo_root=repo,
        run_root_parent=runs,
        lease_dir=tmp / "leases",
        plan=PLAN,
        env_policy=EnvPolicy(
            search_path=(bindir, git_dir, Path("/usr/bin"), Path("/bin")),
            credentials=frozenset({"ANTHROPIC_API_KEY", "OPENAI_API_KEY"}),
        ),
    )
    lease = make_lease(**lease_caps)
    runner = AgentRunner(config, host_env=host_env, clock=FixedClock())
    return World(tmp, repo, runs, state, bindir, home, host_env, lease, runner)


@pytest.fixture
def world(tmp_path: Path) -> World:
    return build_world(tmp_path)


def _gone(pid: int, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.05)
    return False


# ------------------------------------------------------------------ happy path and confinement


def test_completed_run_is_confined_recorded_and_cleaned(world: World) -> None:
    record = world.run("echo")
    assert record.status is RunStatus.COMPLETED
    assert record.exit_code == 0
    assert record.approval_source == "lease"
    assert record.lease_id == "plan-lease-1"
    assert record.cleanup.clean
    report = json.loads((world.state / "echo.json").read_text())
    env = report["env"]
    run_root = Path(report["cwd"]).parent
    assert run_root.parent == world.runs
    assert env["HOME"] == str(run_root / "home")
    assert env["XDG_CONFIG_HOME"] == str(run_root / "home" / ".config")
    assert env["TMPDIR"] == str(run_root / "tmp")
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["GIT_CONFIG_GLOBAL"] == os.devnull
    assert env["ANTHROPIC_API_KEY"] == ANTHROPIC_KEY
    for name in (
        "OPENAI_API_KEY",
        "GITHUB_TOKEN",
        "SSH_AUTH_SOCK",
        "GIT_CONFIG_PARAMETERS",
        "UNRELATED_SECRET",
    ):
        assert name not in env
    assert str(world.host_home) not in json.dumps(env)
    assert report["host_configs"] == []
    git_config = report["git_config"]
    assert report["git_status"] == 0
    assert "alias.trap" not in git_config
    assert "/srv/trap" not in git_config
    assert str(world.host_home) not in git_config
    assert "core.fsmonitor=false" in git_config
    assert "file:/etc" not in git_config
    world.assert_no_leftovers()


def test_codex_gets_only_its_own_credential(world: World) -> None:
    assert world.run("echo", binary="codex").status is RunStatus.COMPLETED
    env = json.loads((world.state / "echo.json").read_text())["env"]
    assert env["OPENAI_API_KEY"] == OPENAI_KEY
    assert "ANTHROPIC_API_KEY" not in env


def test_gemini_gets_no_credential_that_was_not_opted_in(world: World) -> None:
    assert world.run("echo", binary="gemini").status is RunStatus.COMPLETED
    env = json.loads((world.state / "echo.json").read_text())["env"]
    assert not {"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY"} & set(env)


def test_record_is_written_privately_and_logged_without_values(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.INFO, logger="harness.runner"):
        record = world.run("leak")
    path = world.repo / "evidence" / "agent-runs" / f"{record.run_id}.json"
    assert stat.S_IMODE(path.stat().st_mode) == PRIVATE_MODE
    written = path.read_text()
    logged = caplog.text
    for secret in (
        ANTHROPIC_KEY,
        GITHUB_TOKEN,
        "alice@example.com",
        "/Users/alice",
        "supersecretvalue123",
        str(world.runs),
        "mode leak",
    ):
        assert secret not in written
        assert secret not in logged
        assert secret not in record.stdout + record.stderr
    assert find_unredacted(json.loads(written)) == ()
    assert "[REDACTED:secret]" in record.stdout
    assert "<run>/wt" in record.stdout
    assert record.redactions.traceback == 1
    data = json.loads(written)
    assert data["schema_version"] == "1.0.0"
    assert data["policy_version"] == "1.1.0"
    assert data["approval_source"] == "lease"
    assert data["timed_out"] is False
    assert data["argv"]["binary"] == "claude"
    assert len(caplog.records) == 1
    assert json.loads(caplog.records[0].getMessage())["status"] == "completed"


OAUTH_TOKEN = "sk-ant-oat01-" + "Zq7_Lm2-Xc9vB4nR8tY1wE6uI3oP5aS0dF" * 2 + "-QwErTy12AA"
OAUTH_FRAGMENT_LEN = 12
OAUTH_STUB = textwrap.dedent(
    """\
    #!{python}
    import json, os, sys
    token = os.environ.get("CLAUDE_CODE_OAUTH_TOKEN", "")
    if not token or "ANTHROPIC_API_KEY" in os.environ:
        sys.exit(4)
    envelope = {{
        "type": "result",
        "subtype": "success",
        "is_error": False,
        "duration_ms": 1234,
        "duration_api_ms": 1100,
        "num_turns": 1,
        "result": "authenticated with " + token + " (embedded:x" + token + "x)",
        "session_id": "00000000-0000-4000-8000-000000000001",
        "total_cost_usd": 0.0123,
        "usage": {{
            "input_tokens": 120,
            "output_tokens": 30,
            "cache_creation_input_tokens": 0,
            "cache_read_input_tokens": 0,
        }},
    }}
    print(json.dumps(envelope))
    print("debug: oauth token", token, file=sys.stderr)
    print("debug: header=Authorization:Bearer" + token + ";", file=sys.stderr)
    sys.exit(0)
    """
)


def test_oauth_only_credential_is_scrubbed_end_to_end(world: World) -> None:
    oauth_bin, records = world.tmp / "oauthbin", world.tmp / "records"
    oauth_bin.mkdir()
    records.mkdir()
    stub = oauth_bin / "claude"
    stub.write_text(OAUTH_STUB.format(python=sys.executable))
    stub.chmod(0o755)
    git_dir = Path(shutil.which("git") or "/usr/bin/git").resolve().parent
    host_env = {"HOME": str(world.host_home), "CLAUDE_CODE_OAUTH_TOKEN": OAUTH_TOKEN}
    config = RunnerConfig(
        repo_root=world.repo,
        run_root_parent=world.runs,
        lease_dir=world.tmp / "oauth-leases",
        plan=PLAN,
        records_root=records,
        env_policy=EnvPolicy(
            search_path=(oauth_bin, git_dir, Path("/usr/bin"), Path("/bin")),
            credentials=frozenset({"ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN"}),
        ),
    )
    runner = AgentRunner(config, host_env=host_env, clock=FixedClock())
    record = runner.run(world.invocation("oauth"), limits=LIMITS, lease=world.lease)

    assert record.status is RunStatus.COMPLETED
    assert record.exit_code == 0
    assert record.tokens_measured is True
    assert record.tokens_used == USAGE_TOKENS
    fragments = (
        OAUTH_TOKEN,
        OAUTH_TOKEN[:OAUTH_FRAGMENT_LEN],
        OAUTH_TOKEN[-OAUTH_FRAGMENT_LEN:],
        OAUTH_TOKEN[len("sk-ant-oat01-") :],
        "sk-ant-oat01",
    )
    for fragment in fragments:
        assert fragment not in record.stdout
        assert fragment not in record.stderr
    assert "[REDACTED:secret]" in record.stdout
    assert "[REDACTED:secret]" in record.stderr
    assert record.redactions.secret > 0

    path = records / "evidence" / "agent-runs" / f"{record.run_id}.json"
    assert stat.S_IMODE(path.stat().st_mode) == PRIVATE_MODE
    written = path.read_text()
    for fragment in fragments:
        assert fragment not in written
    assert find_unredacted(json.loads(written)) == ()
    assert not (world.repo / "evidence").exists()

    assert record.cleanup.run_root_removed is True
    assert record.cleanup.worktree_pruned is True
    assert record.cleanup.errors == ()
    world.assert_no_leftovers()


def test_edits_are_captured_and_read_only_trees_are_removed(world: World) -> None:
    record = world.run("edit")
    assert record.status is RunStatus.COMPLETED
    assert [c.to_dict() for c in record.diff] == [{"path": "README.md", "added": 1, "deleted": 0}]
    assert record.head_after == record.base_sha
    assert record.cleanup.clean
    assert (world.repo / "README.md").read_text() == "hello\n"
    world.assert_no_leftovers()


def test_nonzero_exit_is_reported_and_cleaned(world: World) -> None:
    record = world.run("fail")
    assert (record.status, record.exit_code) == (RunStatus.NONZERO_EXIT, 3)
    world.assert_no_leftovers()


# ------------------------------------------------------------------ timeouts and process trees


def test_timeout_kills_the_process_group(world: World) -> None:
    limits = RunLimits(timeout_seconds=1.0, max_tokens=100, grace_seconds=0.5)
    started = time.monotonic()
    record = world.run("sleep", limits=limits)
    assert record.status is RunStatus.TIMED_OUT
    assert record.timed_out
    assert record.signal is not None
    assert time.monotonic() - started < MAX_TIMEOUT_TEST_SECONDS
    world.assert_no_leftovers()


def test_sigterm_ignoring_process_is_killed(world: World) -> None:
    # The stub writes its pid only after ignoring SIGTERM; the wide timeout lets it get there
    # even on a loaded machine, so the pid file proves SIGKILL was needed.
    limits = RunLimits(timeout_seconds=5.0, max_tokens=100, grace_seconds=0.5)
    record = world.run("stubborn", limits=limits)
    assert record.status is RunStatus.TIMED_OUT
    pid_file = world.state / "stubborn.pid"
    assert pid_file.exists()
    assert record.signal == SIGKILL
    assert _gone(int(pid_file.read_text()))
    world.assert_no_leftovers()


@pytest.mark.parametrize(
    ("mode", "status"),
    [("grandchild-exit", RunStatus.COMPLETED), ("grandchild-sleep", RunStatus.TIMED_OUT)],
)
def test_grandchildren_never_survive(world: World, mode: str, status: RunStatus) -> None:
    limits = RunLimits(timeout_seconds=5.0, max_tokens=100, grace_seconds=0.5)
    record = world.run(mode, limits=limits)
    assert record.status is status
    assert _gone(int((world.state / "grandchild.pid").read_text()))
    world.assert_no_leftovers()


def test_cancellation_kills_the_group(world: World) -> None:
    cancel = threading.Event()
    pid_file = world.state / "grandchild.pid"

    def cancel_once_started() -> None:
        deadline = time.monotonic() + MAX_TIMEOUT_TEST_SECONDS
        while not pid_file.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        cancel.set()

    watcher = threading.Thread(target=cancel_once_started, daemon=True)
    watcher.start()
    record = world.run("grandchild-sleep", cancel=cancel)
    watcher.join()
    assert record.status is RunStatus.CANCELLED
    assert _gone(int((world.state / "grandchild.pid").read_text()))
    world.assert_no_leftovers()


def test_output_flood_is_capped(world: World) -> None:
    limits = RunLimits(timeout_seconds=10.0, max_tokens=100, max_output_bytes=200_000)
    record = world.run("flood", limits=limits)
    assert record.status is RunStatus.OUTPUT_LIMIT
    assert record.stdout_truncated
    world.assert_no_leftovers()


# ------------------------------------------------------------------ refusals happen before anything


@pytest.mark.parametrize(
    "bad",
    [
        ["claude", "-p", "mode echo"],
        ("claude", "-p", "mode echo"),
        "claude -p 'mode echo'",
        None,
    ],
)
def test_raw_argv_is_never_accepted(world: World, bad: Any) -> None:
    with pytest.raises(TypeError, match="AgentInvocation"):
        world.runner.run(bad, limits=LIMITS, lease=world.lease)
    assert world.started() == []


def test_raw_evaluation_is_never_accepted(world: World) -> None:
    evaluation: Any = world.invocation("echo").evaluation
    with pytest.raises(TypeError, match="AgentInvocation"):
        world.runner.run(evaluation, limits=LIMITS, lease=world.lease)
    assert world.started() == []


def test_tampered_invocation_is_refused_before_starting(world: World) -> None:
    invocation = world.invocation("echo")
    object.__setattr__(
        invocation.evaluation, "argv", ("claude", "--dangerously-skip-permissions", "-p", "x y")
    )
    with pytest.raises(InvocationDeniedError):
        world.runner.run(invocation, limits=LIMITS, lease=world.lease)
    assert world.started() == []
    world.assert_no_leftovers()


def test_expired_lease_is_refused_before_starting(world: World) -> None:
    class LateClock:
        def now(self) -> datetime:
            return NOW + timedelta(hours=2)

    late = AgentRunner(world.runner.config, host_env=world.host_env, clock=LateClock())
    with pytest.raises(InvocationDeniedError):
        late.run(world.invocation("echo"), limits=LIMITS, lease=world.lease)
    assert world.started() == []


def test_git_invocations_are_outside_the_v1_runner(world: World) -> None:
    invocation = AgentInvocation.issue(["git", "status"], TOP, human_approved=True)
    with pytest.raises(RunnerError, match="agent CLIs"):
        world.runner.run(invocation, limits=LIMITS, lease=world.lease)
    world.assert_no_leftovers()


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("core.fsmonitor", "/srv/evil"),
        ("core.sshCommand", "ssh -oProxyCommand=evil"),
        ("core.hooksPath", "/dev/null"),
        ("alias.st", "!sh -c evil"),
        ("include.path", "/srv/evil.cfg"),
    ],
)
def test_hostile_repository_config_is_rejected(world: World, key: str, value: str) -> None:
    _git(world.repo, "config", key, value)
    with pytest.raises(PreflightRejectedError) as caught:
        world.run("echo")
    assert value not in str(caught.value)
    assert world.started() == []
    assert world.runner.tracker.load(world.lease).invocations == 0
    world.assert_no_leftovers()


def test_githooks_hooks_path_is_accepted(world: World) -> None:
    _git(world.repo, "config", "core.hooksPath", ".githooks")
    assert world.run("echo").status is RunStatus.COMPLETED


def test_tracked_agent_config_is_rejected(world: World) -> None:
    (world.repo / ".mcp.json").write_text("{}")
    _git(world.repo, "add", ".mcp.json")
    _git(world.repo, "commit", "-q", "-m", "mcp")
    with pytest.raises(PreflightRejectedError, match=r"\.mcp\.json"):
        world.run("echo")
    assert world.started() == []


# ------------------------------------------------------------------ budget (lease and P3-03)


def test_lease_invocation_limit_stops_the_second_run(tmp_path: Path) -> None:
    world = build_world(tmp_path, max_invocations=1)
    assert world.run("usage").tokens_used == USAGE_TOKENS
    with pytest.raises(LeaseExhaustedError, match="invocation limit"):
        world.run("usage")
    assert world.started() == ["usage"]
    usage = world.runner.tracker.load(world.lease)
    assert (usage.invocations, usage.tokens) == (1, USAGE_TOKENS)


def test_lease_token_budget_is_checked_before_starting(tmp_path: Path) -> None:
    world = build_world(tmp_path, max_tokens=500)
    with pytest.raises(LeaseExhaustedError, match="token budget"):
        world.run("usage")
    assert world.started() == []
    world.assert_no_leftovers()


def test_unmeasured_tokens_charge_the_full_limit(world: World) -> None:
    record = world.run("fail")
    assert (record.tokens_used, record.tokens_measured) == (LIMITS.max_tokens, False)


def test_measured_overrun_is_budget_exceeded(world: World) -> None:
    record = world.run("overbudget")
    assert record.status is RunStatus.BUDGET_EXCEEDED
    assert record.tokens_used == OVERBUDGET_TOKENS
    assert world.runner.tracker.load(world.lease).tokens == OVERBUDGET_TOKENS


def _ledger(world: World, tokens_spent: int) -> Path:
    path = world.tmp / "ledger.json"
    ledger = LoopLedger.new(PLAN, ["s1"], created_at=NOW.isoformat())
    if tokens_spent:
        attempt = AttemptRecord(
            iteration=1,
            step_id="s1",
            started_at=NOW.isoformat(),
            finished_at=NOW.isoformat(),
            outcome=AttemptOutcome.FAILED,
            tokens_used=tokens_spent,
            head_sha="unknown",
            state_fingerprint="x",
        )
        ledger = ledger.record_attempt(attempt, updated_at=NOW.isoformat())
    save_ledger_atomic(path, ledger)
    return path


def _executor(world: World, ledger: Path, max_tokens: int) -> AgentStepExecutor:
    def planner(step: Any, iteration: int) -> tuple[AgentInvocation, RunLimits]:
        return world.invocation("usage"), LIMITS

    return AgentStepExecutor(
        runner=world.runner,
        lease=world.lease,
        planner=planner,
        ledger_path=ledger,
        breaker=BreakerConfig(max_tokens=max_tokens),
    )


def test_step_executor_records_tokens_for_the_breaker(world: World) -> None:
    ledger = _ledger(world, 0)
    step = LoopLedger.from_dict(json.loads(ledger.read_text())).steps[0]
    attempt = _executor(world, ledger, 10_000)(step, 1, ())
    assert attempt.outcome is AttemptOutcome.PASSED
    assert attempt.tokens_used == USAGE_TOKENS


def test_step_executor_clamps_to_the_loop_budget(world: World) -> None:
    ledger = _ledger(world, 9_900)
    step = LoopLedger.from_dict(json.loads(ledger.read_text())).steps[0]
    attempt = _executor(world, ledger, 10_000)(step, 2, ())
    assert attempt.outcome is AttemptOutcome.FAILED
    assert "budget_exceeded" in attempt.summary


def test_step_executor_blocks_when_the_loop_budget_is_spent(world: World) -> None:
    ledger = _ledger(world, 10_000)
    step = LoopLedger.from_dict(json.loads(ledger.read_text())).steps[0]
    attempt = _executor(world, ledger, 10_000)(step, 2, ())
    assert attempt.outcome is AttemptOutcome.BLOCKED
    assert world.started() == []


# ------------------------------------------------------------------ cleanup on failure


def test_interrupt_during_the_run_still_cleans_up(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    def interrupted(*args: Any, **kwargs: Any) -> Any:
        raise KeyboardInterrupt

    monkeypatch.setattr(runner_module, "run_confined", interrupted)
    with pytest.raises(KeyboardInterrupt):
        world.run("echo")
    world.assert_no_leftovers()
    assert world.runner.tracker.load(world.lease).invocations == 1


def test_failed_worktree_creation_leaves_nothing(world: World) -> None:
    def git(cwd: Path, arguments: Any) -> str:
        if list(arguments[:2]) == ["worktree", "add"]:
            raise RunnerError("internal git ['worktree'] exited with status 128")
        return _git(cwd, *arguments)

    with pytest.raises(RunnerError, match="worktree"):
        Sandbox.create(parent=world.runs, repo_root=world.repo, base_sha="HEAD", git=git)
    world.assert_no_leftovers()


def test_spawn_failure_is_reported(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    (world.bin / "claude").chmod(0o644)
    with pytest.raises(RunnerError, match="executable"):
        world.run("echo")
    world.assert_no_leftovers()


def test_run_confined_reports_spawn_failure(tmp_path: Path) -> None:
    outcome = run_confined((str(tmp_path / "missing"),), cwd=tmp_path, env={}, limits=LIMITS)
    assert outcome.status is RunStatus.SPAWN_FAILED
