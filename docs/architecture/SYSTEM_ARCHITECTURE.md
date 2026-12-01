# System Architecture: Engineering Harness

## Overview

The harness has no runtime services yet. Its architecture is the development system itself:
how code is installed, checked and documented so that later phases inherit the same
guarantees. Phase 3 adds pure library components, starting with policy as code (P3-01)
and the verifier integrity guard (P3-02).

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
- There is no runtime consumer yet. P3-03 (loop controller) and P3-05 (agent CLI adapter)
  will call `evaluate()` before every action.
- `.githooks/pre-push` enforces the `main` rules independently in Bash. Tests keep the two in
  parity (ADR 0002).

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

## Extension points

- New packages live under `src/` and are added to mypy `files` and ruff `src`.
- New gates are added to `scripts/verify.sh` only, so CI picks them up automatically.
- New tests raise `tests/TEST_FLOOR` in the same change.
- New decisions are recorded as ADRs under `docs/architecture/ADR/`.
- New actions are added to `harness.actions` together with their `SECURITY.md` statement and
  the parity table in `tests/unit/test_actions.py`.
- Bounded plan-level approval leases (P3-05) may only satisfy rule 3 of `evaluate()` (ADR
  0002).
