# Plan 0002: P3-02 Verifier Integrity Guard

- **Phase:** 3 (iterative construction), second backlog item
- **Branch:** `feat/p3-02-verifier-integrity-guard`
- **ADR:** [0003 Verifier Integrity Guard](../../architecture/ADR/0003-verifier-integrity-guard.md)
- **Source of truth:** [`docs/audit/audit.md`](../../audit/audit.md) section 5.4, row P3-02
- **Depends on:** P3-01 (merged at `60fc3a6`)

## Owner decisions

1. CI also runs the guard copy from the target branch against every pull request.
2. Anti-weakening fails closed on any change it does not recognise.
3. `[tool.pytest]` is guarded together with `[tool.ruff]` and `[tool.mypy]`.

## Scope

| Deliverable | Content |
|---|---|
| `src/harness/verifier_guard.py` | Stdlib-only guard with the `static` and `tests` stages (ADR 0003, decisions 1 to 5) |
| `src/harness/path_gate.py` | `evaluate_path_edit()` and `classify_path_edit()`; protected paths map to `TAMPER_WITH_VERIFICATION_GATES` |
| `tests/TEST_FLOOR` | Committed floor: 748 (the verified baseline at `60fc3a6`), raised to the final count (1386), then 1492 with the review fixes and 1590 with the red-team fixes |
| `scripts/verify.sh` | Fail-closed `BASE`, trap-cleaned snapshot, guard stages, explicit configs, JUnit report |
| `.github/workflows/ci.yml` | `fetch-depth: 0`, `VERIFY_BASE_REF` via `env`; untrusted test job, trusted guard job on its own runner, `Quality gates` aggregate |
| Tests | `test_verifier_guard.py` (unit), `test_path_gate.py` (policy and parity), `test_verify_sabotage.py` (real `verify.sh` against attacks (a) to (f) in mirror repositories) |
| Docs | ADR 0003, this plan, `QUALITY_GATES.md`, `SECURITY.md`, `SYSTEM_ARCHITECTURE.md`, `PRD.md` (FR-8, FR-9), `README.md`, `AGENTS.md`, PR template |
| Version | `0.3.0`; `uv.lock` changes only the root package |

## Commits

| # | Commit | Floor |
|---|---|---|
| C1 | Guard core and unit tests | 748 |
| C2 | `verify.sh` and CI wiring; mirror harness, control and `BASE` tests | 748 |
| C3 | Path gate, exports, version 0.3.0, `SECURITY.md` rule 8 | 748 |
| C4 | Sabotage matrix (a) to (f); `AGENTS.md` length test | 748 |
| C5 | Docs; floor raised to the real final count | 1386 |
| C6 | Review fixes H1 (`python -I -S`, start-up hooks) and H2 (pinned tables, `uv.lock` toolchain) | 1492 |
| C7 | Red-team fixes: trusted guard on its own CI runner; file-wide suppressions | 1590 |

Every commit passes `./scripts/verify.sh`.

## Non-goals

- No change to `.githooks/pre-push`, `scripts/install-hooks.sh` or `harness.policy`.
- No new dependency, no AI SDK.
- No runtime consumer of `evaluate_path_edit()` yet; P3-03 and P3-05 will call it.
- No detection of `conftest.py` outcome rewriting or line-level suppressions (residual risks
  in ADR 0003).

## Exit criteria

1. `./scripts/verify.sh` exits 0 locally and in CI (`Quality gates`), with no `noqa` or
   `type: ignore` in `src/`.
2. Every sabotage case exits non-zero with its specific code, and the untouched mirror
   passes.
3. `BASE` that is unset without `main`, empty, unknown or not an ancestor exits 2.
4. Every protected path and its case, Unicode and dot variants are denied by
   `evaluate_path_edit()` at every level, with and without approval. `bool`/`int` confusion
   is denied.
5. `verifier_guard.py` imports only the standard library, never `re`, `subprocess` or
   `harness`, and runs as a standalone file under `python -I -S`.
6. `AGENTS.md` stays at 80 lines or fewer.
7. The trusted CI job logs the bootstrap notice on this PR. The PR is merged only by
   a human.
