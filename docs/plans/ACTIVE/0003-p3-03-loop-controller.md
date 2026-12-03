# Plan 0003: P3-03 Loop Controller with Persistent State

- **Status:** Active
- **Source of truth:** `docs/audit/audit.md` section 5.4, row P3-03
- **ADR:** `docs/architecture/ADR/0004-loop-controller.md`
- **Depends on:** P3-01 (`harness.policy`), P3-02 (`harness.verifier_guard`)

## Scope

1. Versioned on-disk JSON attempt ledger bound to a `PlanBinding` (`plan_id`, `plan_hash`).
2. Atomic persistence (`tempfile.mkstemp` in the target directory + `os.fsync` + `os.replace`)
   and atomic session locking (`O_CREAT | O_EXCL`).
3. Pure circuit breaker (`check_circuit_breaker`) with an injected `Clock`, enforcing in order:
   stop file, max iterations, token budget, wall-time budget, stagnation and no progress.
4. Resume rules: completed steps are never re-dispatched, and ledger state reconciled with
   verified `git log` commits wins over recollection.
5. Level 2 (`EXECUTE_LOCAL`) ceiling: every read, write and execution step is evaluated through
   `harness.policy.evaluate()` with `human_approved=False`.

## Implementation

- `src/harness/loop/state.py`: `PlanBinding`, `StepRecord`, `AttemptRecord`, `LoopLedger`,
  `save_ledger_atomic()` (`mkstemp` in the target directory, `fsync`, `os.replace`, directory
  `fsync`; `exclusive=True` refuses to clobber), `load_ledger()` (fails closed on unreadable,
  non-UTF-8, malformed, `NaN`, duplicate-key, unknown/missing-key or schema-violating input),
  `decision_from_dict()` (persisted receipts must rebuild a canonical `Decision`) and
  `SessionLock` (`O_CREAT | O_EXCL`, random token, `verify_held()`, ownership-checked
  `release()`).
- `src/harness/loop/breaker.py`: pure `check_circuit_breaker()` and `BREAKER_PRIORITY`.
- `src/harness/loop/controller.py`: `LoopConfig`, `LoopController` (`initialize`,
  `prepare_next_iteration`, `run`, `run_single_iteration`), `GitLogReader`, `GitLogCommand`
  and `parse_git_log_trailers()` for `Loop-Step:` commit trailers.
- Each iteration's P3-01 receipts (lock, ledger reads and writes, git log, stop file, step
  actions) are sealed into its `AttemptRecord` by the controller; executors cannot supply
  their own.

## Out of Scope

- Agent CLI invocation (P3-05).
- Deterministic PR evidence bundle generation (P3-04); P3-03 only stores serialized P3-01
  decision receipts per attempt for P3-04 to consume.

## Verification

- `./scripts/verify.sh` exits 0 with zero new runtime dependencies.
- Pure unit tests cover atomic writes, corruption handling, plan-binding mismatch, lock
  contention, resume reconciliation, every breaker trip condition and P3-01 Level 2 enforcement.
