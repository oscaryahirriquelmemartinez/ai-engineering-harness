# Plan 0008: P3-06 Independent Reviewer

- **Phase:** 3 (iterative construction), sixth backlog item
- **Branch:** `feat/phase-3-p3-06-independent-reviewer`
- **Issue:** #20 (the pull request closes it)
- **ADR:** [0007 Independent Reviewer](../../architecture/ADR/0007-independent-reviewer.md)
- **Source of truth:** [`docs/audit/audit.md`](../../audit/audit.md) sections 5.4 to 5.6, row P3-06
- **Depends on:** P3-04 (`harness.evidence`), P3-05 (`harness.agents`, `harness.runner`),
  P3-03 (`harness.loop`)

Plan 0007 is P3-07, which merged first, so this plan is 0008.

## Owner decisions (D1 to D5)

1. **D1:** nonce-fenced, single-line JSON evidence; exactly one nonce-marked verdict block;
   `load_json_strict` (duplicate keys rejected by its `object_pairs_hook`), exact key order,
   JSON schema, digest echo and decision table; explicit `RejectionReason`; a verdict is never
   rewritten.
2. **D2:** evidence schema v2 unchanged; slots filled through the public API; rejected output
   leaves them pending; full record in `evidence/reviews/<record_id>.json`, strict id,
   atomic write.
3. **D3:** separate session and run id, distinct `(binary, model)` profile, read-only argv
   built in code, repository clean and at HEAD before and after, any worktree change
   rejected; `gemini` excluded in v1.
4. **D4:** `ReviewGatedStepExecutor` without changes to `harness.loop`; mandatory
   `RunLimits` timeout; neutral `FixBrief`; `max_fix_rounds`, `reject`, `respond` and invalid
   output escalate to `BLOCKED` with a fixed fingerprint, halted by `stagnation`.
5. **D5:** pure tests with one case per `RejectionReason` and an exhaustive decision table,
   a golden prompt, gate tests with in-process fakes, integration tests with stub `claude`
   and `codex` executables; no real CLI.

## Owner constraints

Standard library only; no AI provider SDK; no new dependency. These files are not touched:
`AGENTS.md`, `docs/product/PRD.md`, `tests/TEST_FLOOR`, `scripts/verify.sh`, `.githooks/`,
`.github/workflows/`, `pyproject.toml` and `uv.lock`. `harness.evidence`, `harness.loop`,
`harness.runner` and `harness.agents` are unchanged.

## Scope

| Deliverable | Content |
|---|---|
| `src/harness/review/` | `model`, `prompt`, `parse`, `apply`, `record`, `reviewer`, `gate`, `review_verdict.schema.json` |
| Tests | `test_review_contract.py` (pure), `test_review_gate.py` (loop with fakes), `test_review_integration.py` (runner with stubs), `golden/review_prompt.txt` |
| Docs | ADR 0007, this plan, `SYSTEM_ARCHITECTURE.md`, `SECURITY.md`, a consequence line in ADR 0005 |

## Non-goals

- No real agent CLI runs, in tests or in CI.
- No change to the P3-05 catalog (so no `gemini` reviewer) and no token measurement for text
  output.
- `AgentStepExecutor` is not changed; production loops wrap it in the gate.
- `tests/TEST_FLOOR` is raised by a human after the merge.

## Exit criteria

1. `./scripts/verify.sh` exits 0.
2. Every `RejectionReason` is produced by at least one test, and no malformed, partial,
   timed-out, secret-bearing or worktree-modifying run yields an accepted verdict.
3. The decision table matches an independent oracle over every combination.
4. A rejected output leaves both review slots pending; an accepted one yields a valid schema
   v2 package.
5. The gated loop completes only through `approve` and halts on every escalation within the
   breaker limits.
