# ADR 0004: Loop Controller with Persistent State (P3-03)

- **Status:** Accepted
- **Date:** 2026-12-01
- **Backlog item:** P3-03 (renumbered from ADR 0003 in `docs/audit/audit.md` because P3-02
  took ADR 0003)

## Context

Unattended multi-iteration runs fail silently when state lives only in model context or when
crash recovery re-runs completed work. P3-03 introduces a deterministic, Level 2-only loop
controller whose state persists atomically on disk and whose stop conditions are pure functions.

## Decisions

1. **Zero runtime dependencies:** Ledger models and schema validation use Python 3.12 stdlib
   frozen dataclasses with strict runtime type checks (rejecting `bool` as `int`, naive
   timestamps, and unknown schema versions).
2. **Atomic persistence and locking:** Ledger writes create a temporary file in the target
   directory, call `os.fsync()`, and swap atomically via `os.replace()`. Concurrent runs are
   blocked via an `O_CREAT | O_EXCL` lockfile carrying a random ownership token.
3. **Pure circuit breaker with injected clock:** `check_circuit_breaker()` performs no disk or
   network I/O and evaluates trip conditions in a fixed priority order:
   `stop_file` -> `max_iterations` -> `token_budget` -> `wall_time_budget` -> `stagnation` ->
   `no_progress`.
   `wall_time_budget` is measured from `ledger.created_at`, so elapsed time accumulates across
   resumptions and a restart never resets the budget (fail-closed).
4. **Resume precedence:** Ledgers are bound to `(plan_id, plan_hash)`. Completed steps cannot be
   re-dispatched. `reconcile_git_log()` marks steps with verified commits as `COMPLETED`, so
   the persisted ledger plus `git log` always prevail over in-memory recollection.
5. **Level 2 ceiling via P3-01:** `LoopConfig` refuses any autonomy level above
   `AutonomyLevel.EXECUTE_LOCAL`, and every controller operation queries
   `harness.policy.evaluate(action, granted, human_approved=False)`.

## Consequences

- `P3-04` can read `LoopLedger.to_dict()` directly to include attempt history and P3-01
  decision receipts in evidence packages.
- `P3-05` can inherit token and iteration budgets from `BreakerConfig` while keeping Level 3
  agent execution isolated behind its own adapter.
