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

## Out of Scope

- Agent CLI invocation (P3-05).
- Deterministic PR evidence bundle generation (P3-04); P3-03 only stores serialized P3-01
  decision receipts per attempt for P3-04 to consume.

## Verification

- `./scripts/verify.sh` exits 0 with zero new runtime dependencies.
- Pure unit tests cover atomic writes, corruption handling, plan-binding mismatch, lock
  contention, resume reconciliation, every breaker trip condition and P3-01 Level 2 enforcement.
