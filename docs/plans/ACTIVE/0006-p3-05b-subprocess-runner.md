# Plan 0006: P3-05b Subprocess Runner, Worktree Isolation and CLI Config Confinement

- **Phase:** 3 (iterative construction), fifth backlog item, part 2 of 2
- **Branch:** `feat/p3-05b-runner`
- **Issue:** #16 (follow-up to #4)
- **ADR:** [0006 Agent CLI Argument Allowlist and Bypass-Flag Classifier](../../architecture/ADR/0006-agent-cli-argv-allowlist.md), part 2 (points 7 to 13)
- **Source of truth:** [`docs/audit/audit.md`](../../audit/audit.md) section 5.4, row P3-05
- **Depends on:** P3-01 (`evaluate`), P3-03 (`harness.loop`), P3-04 (`harness.evidence`), P3-05 part 1

## Owner decisions

1. **Location:** I/O lives in the new package `src/harness/runner/`; `AgentInvocation` is a
   pure module in `src/harness/agents/invocation.py`, so `harness.agents` stays pure and its
   purity test is unchanged. The invocation can only be issued by `evaluate_argv` with an
   `ALLOW` verdict.
2. **Lease:** `policy.evaluate(..., lease=LeaseContext)`, `POLICY_VERSION` 1.1.0. The lease
   satisfies rule 3 only, never a hard `DENY`; expiry is fail-closed against an injected
   clock; scope is a plan id and digest plus Level 3 actions; `approval_source` and
   `lease_id` are recorded in `Decision`.
3. **Cleanup:** `git worktree add --detach` and `git worktree prune`. Before deleting the
   run root: it is not a symlink, it resolves strictly inside the run parent and is neither
   the repository nor an ancestor of it, and its marker is a regular file holding the run
   id. Deletion never follows symlinks and only touches permissions inside the run root.
   The lease's `destructive_local_operation` is used for that run root only.
4. **Evidence:** `AgentRunRecord` schema 1.0.0 in `evidence/agent-runs/<run_id>.json`
   (strict run id), with `policy_version`, `approval_source`, `lease_id`, exit code,
   `timed_out`, duration, limits and truncation; redaction and `find_unredacted` fail
   closed before writing; atomic write with mode 0600.

## Owner constraints

No new dependency. These files are not touched: `AGENTS.md`, `docs/product/PRD.md`,
`tests/TEST_FLOOR`, `src/harness/verifier_guard.py`, `scripts/verify.sh`,
`.github/workflows/ci.yml`, `pyproject.toml` and `uv.lock`.

## Scope

| Deliverable | Content |
|---|---|
| `src/harness/policy.py` | `ApprovalLease`, `LeaseContext`, `evaluate(lease=)`, `Decision.approval_source`/`lease_id`, versions 1.1.0 / schema 2 |
| `src/harness/loop/state.py` | `decision_from_dict` for schema 2, schema 1 still parsed |
| `src/harness/evidence/` | Decision schema with the two fields; evidence schema version 2 |
| `src/harness/agents/` | `evaluate_argv(lease=)`, `invocation.py` (`AgentInvocation`, `InvocationDeniedError`) |
| `src/harness/runner/` | `env`, `gitconfig`, `git`, `sandbox`, `process`, `lease`, `capture`, `model`, `runner` |
| Tests | `test_policy_lease.py`, `test_agents_invocation.py`, `test_runner_units.py`, `test_runner_integration.py` (stub `claude`/`codex`/`gemini` executables and a real git repository in `tmp_path`); updated golden evidence files and `Decision` shape tests |
| Docs | ADR 0006 part 2, ADR 0002 point 6, `SECURITY.md`, `SYSTEM_ARCHITECTURE.md`, this plan |

## Non-goals

- No real agent CLI runs, in code paths under test or in CI.
- The runner does not run `git` invocations (pushes stay with the human and `pre-push`).
- No container: descendants that call `setsid` themselves are out of reach.
- Run records are not yet embedded in the P3-04 evidence package.
- No change to `tests/TEST_FLOOR`: it is a protected gate path, so a human raises it after
  the merge.

## Exit criteria

1. `./scripts/verify.sh` exits 0.
2. The runner rejects anything but a sealed `AgentInvocation`, and a tampered or expired one
   before starting a process.
3. A lease never changes a decision outside rule 3, over every action and level.
4. Stub runs prove: confined `HOME`, `XDG_*`, `TMPDIR` and git configuration; per-binary
   credentials; timeout, `SIGTERM`-ignoring and grandchild processes are killed; cancellation
   and output caps; hostile repository config and tracked agent config are rejected before
   anything is created; lease and loop budgets are enforced; no worktree, branch or run root
   is left after success, failure, interrupt or failed creation; records and logs hold no
   secret.
