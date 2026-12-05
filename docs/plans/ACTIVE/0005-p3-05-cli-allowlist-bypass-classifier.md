# Plan 0005: P3-05 CLI Argument Allowlist and Bypass-Flag Classifier

- **Phase:** 3 (iterative construction), fifth backlog item, part 1 of 2
- **Branch:** `feat/p3-05-cli-allowlist-bypass-classifier`
- **Issue:** #4 (adversarial audit finding F8)
- **ADR:** [0006 Agent CLI Argument Allowlist and Bypass-Flag Classifier](../../architecture/ADR/0006-agent-cli-argv-allowlist.md)
- **Source of truth:** [`docs/audit/audit.md`](../../audit/audit.md) section 5.4, row P3-05
- **Depends on:** P3-01 (`harness.policy.evaluate`)

## Owner decisions

1. Data model: frozen, slotted, keyword-only stdlib dataclasses validated in
   `__post_init__`, like `harness.policy.Decision`. No new dependency (no Pydantic).
2. Scope: the pure classifier only. Execution, worktrees, timeouts, budgets, P3-04 capture
   and the plan-level approval lease are part 2 of P3-05.
3. Binaries: `claude`, `codex`, `gemini` and `git`.

## Owner constraints

These files are not touched: `src/harness/verifier_guard.py`, `src/harness/path_gate.py`,
`scripts/verify.sh`, `.github/workflows/ci.yml`, `.githooks/`, `pyproject.toml`, `uv.lock`,
`tests/TEST_FLOOR`, `src/harness/policy.py`, `src/harness/actions.py`,
`src/harness/__init__.py` and `docs/audit/audit.md`.

## Scope

| Deliverable | Content |
|---|---|
| `src/harness/agents/model.py` | Enums, specs, `Finding`, `ParsedToken`, `ParsedCommand`, `ArgvEvaluation`, versions |
| `src/harness/agents/catalog.py` | Allowlists per binary and subcommand, bypass catalog |
| `src/harness/agents/parser.py` | Deterministic, scope-aware argv parser and git push target checks |
| `src/harness/agents/evaluate.py` | `evaluate_argv`: validation, derived actions, `policy.evaluate`, aggregation |
| `src/harness/agents/audit_log.py` | One-line JSON records without argument values |
| Tests | `tests/unit/test_agents_evaluate.py` (Issue #4 variants at every level and approval, git guardrails, fail-closed structure, invalid input, allowed commands, monotonicity, deterministic fuzzing, category coverage), `tests/unit/test_agents_audit_log.py` (no secret in any record), `tests/unit/test_agents_parser.py` (tokens, model invariants, purity, ADR parity) |
| Docs | ADR 0006, this plan, `SECURITY.md`, `SYSTEM_ARCHITECTURE.md`, `PRD.md` (FR-12), `AGENTS.md` |

## Non-goals

- No process is started and no real agent is invoked, in code or in tests.
- No change to `tests/TEST_FLOOR`: it is a protected gate path, so a human raises it after
  the merge.
- No version bump: `pyproject.toml` is out of scope.

## Exit criteria

1. `./scripts/verify.sh` exits 0.
2. Every bypass form listed in Issue #4 is denied with `use_bypass_flags` at every level,
   with and without approval; unknown flags, values, subcommands and binaries are denied.
3. `harness.agents` imports only the standard library and `harness.actions`,
   `harness.autonomy` and `harness.policy`; it never opens files or starts processes.
4. Every `FindingCategory` is exercised by a test and documented in ADR 0006.
5. No log record contains an argument value.
6. `AGENTS.md` stays at 80 lines or fewer.
