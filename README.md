# Engineering Harness

Foundation of the AI Engineering Operating System: a deterministic Python environment,
automated quality gates, source-of-truth documentation and a fail-closed autonomy policy
that every later phase builds on. See the roadmap in
[docs/product/PRD.md](docs/product/PRD.md#roadmap).

## Requirements

- [uv](https://docs.astral.sh/uv/) 0.13.x (CI pins 0.13.9)
- Python 3.12.16, uv-managed (installed automatically by uv from `.python-version`)

## Quick start

```bash
./scripts/install-hooks.sh  # enable the versioned pre-push guardrail
uv sync --locked            # create .venv from uv.lock
./scripts/verify.sh         # run every quality gate
```

To attach evidence to a pull request, run `uv run python -m harness.evidence --base origin/main`
and paste `evidence/<base7>..<head7>.md` into the PR body (see
[ADR 0005](docs/architecture/ADR/0005-evidence-package.md)).

Changes reach `main` only through pull requests; see
[docs/engineering/SECURITY.md](docs/engineering/SECURITY.md#protection-of-main).

## Repository layout

| Path | Purpose |
|---|---|
| `src/harness/` | Typed Python package: autonomy levels, `Action` catalog, fail-closed `evaluate()` policy, path gate, verifier integrity guard, loop controller and evidence package |
| `tests/TEST_FLOOR` | Minimum number of passing tests; may only rise |
| `tests/unit/` | Fast, isolated unit tests |
| `scripts/verify.sh` | Single entry point for all quality gates (local and CI) |
| `scripts/install-hooks.sh` | Points `core.hooksPath` at `.githooks/` |
| `.githooks/pre-push` | Blocks pushes to `main`; runs `verify.sh` before other pushes |
| `.github/workflows/ci.yml` | CI pipeline running `scripts/verify.sh` |
| `docs/product/` | Product requirements |
| `docs/architecture/` | System architecture and ADRs |
| `docs/engineering/` | Quality gates and security policy |
| `docs/plans/` | Active and completed execution plans |
| `AGENTS.md` | Operating rules for AI coding agents |

## Quality gates

`ruff check`, `ruff format --check`, `mypy --strict` and `pytest` (warnings are errors),
wrapped by a verifier integrity guard that rejects weakened configs, shadow configs, unsafe
symlinks, new file-wide suppressions, skipped tests and a shrinking test count.
See [docs/engineering/QUALITY_GATES.md](docs/engineering/QUALITY_GATES.md).

## Security

Dependency cooldown, SHA-pinned CI actions and human approval for pushes.
See [docs/engineering/SECURITY.md](docs/engineering/SECURITY.md).
