# System Architecture: Phase 1 Engineering Harness

## Overview

Phase 1 has no runtime services. Its architecture is the development system itself: how code
is installed, checked and documented so that later phases inherit the same guarantees.

```
Developer / Agent
      |
      v
uv (Python 3.12, uv.lock, exclude-newer)
      |
      v
scripts/verify.sh  --->  ruff check -> ruff format --check -> mypy --strict -> pytest
      ^
      |
GitHub Actions (ci.yml, SHA-pinned, contents: read)
```

## Components

| Component | Responsibility |
|---|---|
| `pyproject.toml` | Project metadata, dependency groups and tool configuration |
| `uv.lock` | Exact, hash-verified dependency set |
| `.python-version` | Interpreter version consumed by uv |
| `src/harness/` | Typed package; currently the autonomy model |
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

## Data flow of a change

1. Agent or engineer edits code under `src/` or `tests/`.
2. `scripts/verify.sh` runs with `UV_LOCKED=1`, failing if `uv.lock` is stale.
3. A local commit is created (Level 2).
4. Push to the remote is Level 3 and needs human approval.
5. CI re-runs `scripts/verify.sh` on a clean runner.

## Extension points

- New packages live under `src/` and are added to mypy `files` and ruff `src`.
- New gates are added to `scripts/verify.sh` only, so CI picks them up automatically.
- New decisions are recorded as ADRs under `docs/architecture/ADR/`.
