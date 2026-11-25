# Engineering Harness

Phase 1 of the AI Engineering Operating System: a deterministic Python environment,
automated quality gates and source-of-truth documentation that every later phase builds on.

## Requirements

- [uv](https://docs.astral.sh/uv/) 0.13.x (CI pins 0.13.9)
- Python 3.12 (installed automatically by uv from `.python-version`)

## Quick start

```bash
uv sync --locked        # create .venv from uv.lock
./scripts/verify.sh     # run every quality gate
```

## Repository layout

| Path | Purpose |
|---|---|
| `src/harness/` | Typed Python package (`AutonomyLevel`, `requires_human_approval`) |
| `tests/unit/` | Fast, isolated unit tests |
| `scripts/verify.sh` | Single entry point for all quality gates (local and CI) |
| `.github/workflows/ci.yml` | CI pipeline running `scripts/verify.sh` |
| `docs/product/` | Product requirements |
| `docs/architecture/` | System architecture and ADRs |
| `docs/engineering/` | Quality gates and security policy |
| `docs/plans/` | Active and completed execution plans |
| `AGENTS.md` | Operating rules for AI coding agents |

## Quality gates

`ruff check`, `ruff format --check`, `mypy --strict` and `pytest` (warnings are errors).
See [docs/engineering/QUALITY_GATES.md](docs/engineering/QUALITY_GATES.md).

## Security

Dependency cooldown, SHA-pinned CI actions and human approval for pushes.
See [docs/engineering/SECURITY.md](docs/engineering/SECURITY.md).
