# System Architecture: Engineering Harness

## Overview

The harness has no runtime services yet. Its architecture is the development system itself:
how code is installed, checked and documented so that later phases inherit the same
guarantees. Phase 3 adds pure library components, starting with policy as code (P3-01)
and the verifier integrity guard (P3-02), and including the skill and manifest contract
(P3-07).

```
Developer / Agent
      |
      v
uv (Python 3.12, uv.lock, exclude-newer)
      |
      v
scripts/verify.sh  --->  BASE -> guard static -> ruff check -> ruff format --check
      ^                    -> mypy --strict -> pytest (JUnit) -> guard tests
      |
GitHub Actions (ci.yml, SHA-pinned, contents: read; trusted guard copy from main on its own runner)
```

## Components

| Component | Responsibility |
|---|---|
| `pyproject.toml` | Project metadata, dependency groups and tool configuration |
| `uv.lock` | Exact, hash-verified dependency set |
| `.python-version` | Interpreter version consumed by uv |
| `src/harness/autonomy.py` | `AutonomyLevel` and `requires_human_approval()` |
| `src/harness/actions.py` | Immutable `Action` catalog: `REQUIRED_LEVEL` and `FORBIDDEN` partition |
| `src/harness/policy.py` | Pure, fail-closed `evaluate()` returning `Decision` receipts ([ADR 0002](ADR/0002-policy-as-code.md)) |
| `src/harness/verifier_guard.py` | Stdlib-only guard run under `python -I -S`: anti-weakening, pinned `[build-system]`/`[tool.*]`, `uv.lock` toolchain, shadow configs, start-up hooks, symlinks, file-wide suppressions, JUnit and floor checks ([ADR 0003](ADR/0003-verifier-integrity-guard.md)) |
| `src/harness/path_gate.py` | `evaluate_path_edit()`: protected gate paths are `TAMPER_WITH_VERIFICATION_GATES` |
| `src/harness/loop/` | Level 2 loop controller with persistent ledger and pure circuit breaker ([ADR 0004](ADR/0004-loop-controller.md)) |
| `src/harness/evidence/` | Deterministic, redacted, schema-validated evidence package per change ([ADR 0005](ADR/0005-evidence-package.md)) |
| `src/harness/agents/` | Pure, stdlib-only argv allowlist and bypass-flag classifier for `claude`, `codex`, `gemini` and `git`; every derived action goes through `evaluate()` ([ADR 0006](ADR/0006-agent-cli-argv-allowlist.md)) |
| `src/harness/runner/` | Agent CLI runner: accepts only a sealed `AgentInvocation`, plan lease, allowlisted environment, repository config preflight, detached worktree per run, process-group timeout, redacted `AgentRunRecord` ([ADR 0006](ADR/0006-agent-cli-argv-allowlist.md) part 2) |
| `src/harness/review/` | Independent reviewer: `ReviewRequest` (package plus binding constraints only), nonce-fenced prompt, strict fail-closed `ReviewVerdict` parser, slot filling for evidence schema v2, `ReviewRecord`, `IndependentReviewer` over `AgentRunner`, `ReviewGatedStepExecutor` with a capped fix loop ([ADR 0007](ADR/0007-independent-reviewer.md)) |
| `src/harness/skills/` | Pure, stdlib-only skill and manifest contract: strict frontmatter parser, layout and budget checks, content scanner, manifest validator; `__init__.py` is the only I/O ([ADR 0008](ADR/0008-skill-manifest-contract.md)) |
| `tests/TEST_FLOOR` | Committed minimum number of passing tests; may only rise |
| `tests/unit/` | Unit tests for the package |
| `scripts/verify.sh` | Single quality-gate entry point |
| `.github/workflows/ci.yml` | Runs the same script on GitHub-hosted runners |
| `docs/` | Requirements, architecture, decisions, policies and plans |

## Autonomy model

`harness.AutonomyLevel` is an ordered `IntEnum`:

- `READ_ONLY` (0), `SUGGEST` (1), `EXECUTE_LOCAL` (2) - no approval required.
- `EXTERNAL_SIDE_EFFECTS` (3) - `requires_human_approval()` returns `True`.

Ordering lets later phases compare levels (`level >= AutonomyLevel.EXECUTE_LOCAL`) instead
of maintaining allow-lists.

## Policy as code (P3-01)

```
Action ──> required_level() ──> evaluate(action, granted, human_approved) ──> Decision
            REQUIRED_LEVEL        1. FORBIDDEN            -> DENY
            FORBIDDEN             2. required > granted   -> DENY  (approval never raises it)
                                  3. Level 3, no approval -> REQUIRE_APPROVAL
                                  4. otherwise            -> ALLOW
```

- `Decision` is a frozen, slotted, self-validating receipt: `action`, `granted`, `required`,
  `verdict`, `reason`, `missing_requirements`, `human_approved`, `rule`, `policy_version`
  and `schema_version`, with a JSON-safe `to_dict()`.
- `actions.py` and `policy.py` perform no I/O and read no clock or randomness, so the same
  inputs always give equal receipts.
- `harness.loop` (P3-03) is the first runtime consumer: it calls `evaluate()` at Level 2,
  without approval, before every read, write and dispatch. `harness.agents` (P3-05 part 1)
  is the second: it maps each CLI argv to actions and evaluates every one of them. The
  P3-05 runner (`harness.runner`) executes only argv it allowed, re-evaluated at execution
  time; a plan-level `ApprovalLease` may satisfy rule 3 only.
- `.githooks/pre-push` enforces the `main` rules independently in Bash. Tests keep the two in
  parity (ADR 0002).

## Loop controller (P3-03)

```
LoopController.run()  (SessionLock held for the whole run, ADR 0004)
  load_ledger ──> reconcile_git_log ──> stop file ──> check_circuit_breaker (pure, Clock)
      │               │ persist                            │
      │               v                                    v
      │        COMPLETED steps never revert    stop_file > max_iterations > token_budget
      │                                        > wall_time_budget > stagnation > no_progress
      v
  evaluate(step actions) ──> mark IN_PROGRESS (persist) ──> StepExecutor
      ──> verify on-disk ledger unchanged ──> record AttemptRecord + receipts (persist)
```

- `state.py`: versioned JSON ledger bound to `(plan_id, plan_hash)`; frozen dataclasses with
  exact-key, exact-type validation; `mkstemp` + `fsync` + `os.replace` (+ directory `fsync`);
  `O_CREAT | O_EXCL` lockfile with a random token that `verify_held()`/`release()` check.
- `breaker.py`: `check_circuit_breaker()` performs no I/O; time comes from an injected `Clock`.
- `controller.py`: `LoopConfig` rejects any level above `EXECUTE_LOCAL` and any step action
  not allowed at that level; each `AttemptRecord` seals the P3-01 receipts of its iteration,
  exported through `LoopLedger.to_dict()` for P3-04.

## Evidence package (P3-04)

```
python -m harness.evidence --base <ref>         (Level 2; every step through P3-01)
  git: rev-parse BASE, HEAD ──> BASE ancestor of HEAD ──> path gate on both output files
  load_ledger (P3-03) ──> verify.sh at checked-out HEAD (VERIFY_BASE_REF=BASE)
  ──> log, diff --numstat ──> EvidenceInputs
  ──> assemble: redact every string ──> truncate output ──> derive missing evidence
  ──> EvidencePackage (schema + no leaks + P3-01/P3-03 parsers + invariants; digest)
  ──> evidence/<base7>..<head7>.json + .md  (mkstemp + fsync + os.replace)
```

- `schema.py`: `evidence.schema.json` (Draft 2020-12) and a stdlib validator for exactly the
  keywords it uses; unknown keywords fail closed.
- `redaction.py`: ordered, idempotent rules; only per-kind counts are kept.
- `package.py`: `EvidencePackage` is valid by construction; `missing_evidence` must equal the
  derived list; `package_digest` is computed, never stored.
- `markdown.py`: deterministic pull request summary; untrusted text stays in code spans.
- `collect.py`: the only I/O; reuses `run_git`, `authorize_loop_action`, `load_ledger` and
  `evaluate_path_edit` ([ADR 0005](ADR/0005-evidence-package.md)).

## Skill and manifest contract (P3-07)

```
python -m harness.skills <root>        (Level 2; reads only, never follows symlinks)
  lstat root ──> snapshot_tree (os.scandir, no symlink follow, entry cap)
      ├─ check_tree_integrity   symlink, special file, shadow manifest
      ├─ check_tree_layout      names, depth, file count, SKILL.md, sizes, shadow SKILL.md
      └─ per regular file: open O_NOFOLLOW + fstat, strict UTF-8, no NUL
           ├─ SKILL.md: check_skill_md (strict parser + schema + budgets)
           │            + check_references + scan_text
           ├─ other files: scan_text
           └─ root manifest.json: check_manifest (+ find_secrets)
  ──> Report (sorted, deduplicated findings)  ──> exit 0 / 1
```

- `model.py`, `frontmatter.py`, `scanner.py` and `manifest.py` perform no I/O; the same text
  always gives the same findings. `__init__.py` is the only module that touches the
  filesystem, and `validate_skills_tree` never raises.
- Every finding has a `Code`, and its severity comes from the code: critical findings
  block, warnings are reported (ADR 0008).
- The validator is not wired into `scripts/verify.sh` yet; that follow-up needs verifier
  guard approval.

## Verifier integrity (P3-02)

```
path ──> classify_path_edit() ──> evaluate()      protected or invalid -> TAMPER (FORBIDDEN)
                                                  otherwise            -> EDIT_FILES

verify.sh: BASE snapshot (mktemp) ──> guard static ──> lint/types ──> pytest --junitxml
                                                                        ──> guard tests
```

- `verifier_guard.py` imports only the standard library and nothing from `harness`. It
  never runs git; `verify.sh` passes it a snapshot of `BASE`.
- `path_gate.py` is pure, like `policy.py`. Symlinks that would alias a protected path are
  rejected by the guard, not by the gate.

## Data flow of a change

1. Agent or engineer edits code under `src/` or `tests/`.
2. `scripts/verify.sh` runs with `UV_LOCKED=1`, failing if `uv.lock` is stale.
3. A local commit is created (`Action.COMMIT_LOCAL`, Level 2).
4. Push to the remote is Level 3 (`Action.PUSH_WORK_BRANCH`) and needs human approval.
   `Action.PUSH_MAIN` is `FORBIDDEN`.
5. CI re-runs `scripts/verify.sh` on a clean runner.

## CLI argument allowlist (P3-05)

```
evaluate_argv(argv, granted, *, human_approved)          (pure; never raises, never executes)
  validate list/tuple of str ──> parse_argv against CATALOG (per binary, subcommand, scope)
    ──> findings (bypass categories carry a FORBIDDEN action; others are structural)
    ──> actions = command action + finding actions ──> policy.evaluate() for each
    ──> unknown binary / structural finding: DENY;  else most restrictive decision
  ArgvEvaluation (frozen receipt) ──> log_evaluation(): one JSON line, no argument values
                                  ──> argv_for_execution(): argv tuple, only when ALLOW
```

- Flags are resolved in the scope they appear in, so `git commit -n` (skip hooks) and
  `git push -n` (dry run) differ; `--flag=value`, `--flag value` and short clusters are
  equivalent; anything not declared is denied (ADR 0006).

```
AgentInvocation.issue(argv, granted, lease=LeaseContext)   (pure; ALLOW only, sealed)
AgentRunner.run(invocation, limits=RunLimits, lease=PlanLease)
  revalidate (fresh clock) ──> v1 scope: agent CLI, invoke_agent_cli only
  ──> evaluate(destructive_local_operation, lease) for cleanup ──> resolve executables
  ──> preflight repo git config + tracked agent config ──> LeaseTracker.reserve
  ──> Sandbox.create (run_root 0700, marker, confined HOME/TMPDIR, worktree --detach)
  ──> run_confined (argv list, new session, timeout, SIGTERM -> SIGKILL, output cap)
  finally: Sandbox.cleanup (safe removal, worktree prune) ──> LeaseTracker.settle
  ──> AgentRunRecord (redacted, find_unredacted == ()) ──> evidence/agent-runs/<id>.json
```

## Independent reviewer (P3-06)

```
ReviewRequest(package: EvidencePackage, constraints: C1..Cn)      (both slots pending)
IndependentReviewer.review(request, implementer)
  check_independence ──> repo clean and at package HEAD ──> render_review_prompt(nonce)
  ──> build_reviewer_argv (claude plan / codex read-only) ──> AgentInvocation.issue(L3, lease)
  ──> AgentRunner.run(limits with explicit timeout; worktree --detach at HEAD)
  ──> repo HEAD/status unchanged; worktree diff and status --ignored empty
  ──> parse_review_output: run checks ──> one nonce block ──> strict JSON, key order, schema
      ──> ReviewVerdict decision table ──> digest, constraints, missing evidence, verify
  ──> accepted: apply_verdict -> EvidencePackage v2 with filled slots
      rejected: RejectionReason, slots stay pending
  ──> ReviewRecord ──> evidence/reviews/<record_id>.json (0600, atomic)
ReviewGatedStepExecutor (P3-03 StepExecutor)
  implementer(brief) ──> PASSED? ──> evidence_source() ──> review
  approve: PASSED | edit: FAILED (FixBrief next round) | otherwise: BLOCKED review:escalated:*
```

- Only `approve` completes a loop step; escalations repeat a fixed fingerprint so the
  `stagnation` breaker halts the loop (ADR 0007).

## Extension points

- New packages live under `src/` and are added to mypy `files` and ruff `src`.
- New gates are added to `scripts/verify.sh` only, so CI picks them up automatically.
- New tests raise `tests/TEST_FLOOR` in the same change.
- New decisions are recorded as ADRs under `docs/architecture/ADR/`.
- New actions are added to `harness.actions` together with their `SECURITY.md` statement and
  the parity table in `tests/unit/test_actions.py`.
- Bounded plan-level approval leases (P3-05b) satisfy only rule 3 of `evaluate()` (ADR
  0002 point 6, ADR 0006 point 8).
