"""Sandboxed agent CLI runner (P3-05 part 2, ADR 0006 part 2).

- ``harness.runner.runner``: ``AgentRunner`` (only accepts a sealed ``AgentInvocation``) and
  ``AgentStepExecutor`` for the P3-03 loop.
- ``harness.runner.env``: explicit-allowlist environment, confined HOME/XDG/TMPDIR, git hardening.
- ``harness.runner.gitconfig``: preflight of repository git config and tracked agent config.
- ``harness.runner.sandbox``: per-run root and detached worktree, removed in ``finally``.
- ``harness.runner.process``: own process group, timeout, SIGTERM then SIGKILL, output caps.
- ``harness.runner.lease``: plan lease limits and persisted consumption.
- ``harness.runner.capture``: redacted output, token accounting, private atomic writes.
"""

from harness.runner.capture import AGENT_RUNS_DIR, count_tokens, redact_output, write_run_record
from harness.runner.env import (
    CLAUDE_CREDENTIAL_PRECEDENCE,
    CREDENTIAL_ENV,
    FIXED_ENV,
    GIT_HARDENING,
    INVARIANT_ENV,
    PASSTHROUGH_ALLOWED,
    EnvPolicy,
    ResolvedCredential,
    RunPaths,
    build_env,
    resolve_claude_credential,
)
from harness.runner.gitconfig import (
    ALLOWED_CONFIG_KEYS,
    PreflightRejectedError,
    check_config_entries,
    check_tracked_paths,
)
from harness.runner.lease import (
    LeaseExhaustedError,
    LeaseLimits,
    LeaseTracker,
    LeaseUsage,
    PlanLease,
)
from harness.runner.model import (
    RECORD_SCHEMA_VERSION,
    AgentRunRecord,
    CleanupReport,
    ProcessOutcome,
    RunLimits,
    RunnerError,
    RunStatus,
)
from harness.runner.process import run_confined
from harness.runner.runner import (
    LOGGER_NAME,
    RUNNER_ACTIONS,
    AgentRunner,
    AgentStepExecutor,
    RunnerConfig,
)
from harness.runner.sandbox import Sandbox, remove_run_root

__all__ = [
    "AGENT_RUNS_DIR",
    "ALLOWED_CONFIG_KEYS",
    "CLAUDE_CREDENTIAL_PRECEDENCE",
    "CREDENTIAL_ENV",
    "FIXED_ENV",
    "GIT_HARDENING",
    "INVARIANT_ENV",
    "LOGGER_NAME",
    "PASSTHROUGH_ALLOWED",
    "RECORD_SCHEMA_VERSION",
    "RUNNER_ACTIONS",
    "AgentRunRecord",
    "AgentRunner",
    "AgentStepExecutor",
    "CleanupReport",
    "EnvPolicy",
    "LeaseExhaustedError",
    "LeaseLimits",
    "LeaseTracker",
    "LeaseUsage",
    "PlanLease",
    "PreflightRejectedError",
    "ProcessOutcome",
    "ResolvedCredential",
    "RunLimits",
    "RunPaths",
    "RunStatus",
    "RunnerConfig",
    "RunnerError",
    "Sandbox",
    "build_env",
    "check_config_entries",
    "check_tracked_paths",
    "count_tokens",
    "redact_output",
    "remove_run_root",
    "resolve_claude_credential",
    "run_confined",
    "write_run_record",
]
