# AGENTS.md

Operating rules for AI coding agents working in this repository.

## Purpose

Engineering Harness of the AI Engineering Operating System. Phases 1 (bootstrap) and 2
(read-only audit) are complete; Phase 3 builds the ratified backlog `P3-01`..`P3-11` one
item per branch. Roadmap: `docs/product/PRD.md`.

## Layout

- `src/harness/` - typed package: `autonomy.py` (levels), `actions.py` (catalog), `policy.py`
  (fail-closed `evaluate()`; ask it before acting, ADR 0002), `path_gate.py` + `verifier_guard.py`
  (ADR 0003), `loop/` (0004), `evidence/` (0005), `agents/` (argv allowlist, 0006), `skills/` (0008)
- `tests/unit/` - unit tests (pytest, `--import-mode=importlib`)
- `scripts/verify.sh` - the only supported way to run quality gates; `tests/TEST_FLOOR` only rises
- `scripts/install-hooks.sh` - enables versioned hooks (`core.hooksPath=.githooks`)
- `.githooks/pre-push` - blocks pushes/deletions of `main`, runs `verify.sh` otherwise
- `.github/workflows/ci.yml` - CI, runs `scripts/verify.sh`
- `docs/` - PRD, architecture, ADRs, quality gates, security, plans

## Commands

```bash
./scripts/install-hooks.sh        # once per clone: activate the pre-push guardrail
uv sync --locked                  # install exact locked environment
./scripts/verify.sh               # interpreter check, lint, format, mypy, pytest
uv add --dev <pkg>                # add a dev dependency (updates uv.lock)
uv run pytest tests/unit -k name  # run a subset of tests
```

Behind a TLS-intercepting proxy, add `--system-certs` to uv commands that hit the network.

## Definition of done

1. `./scripts/verify.sh` exits 0.
2. New behaviour has tests; public functions are fully typed.
3. Docs in `docs/` are updated when behaviour or policy changes.
4. No placeholder markers left in code or docs.

## Autonomy levels

| Level | Name | Human approval |
|---|---|---|
| 0 | READ_ONLY | No |
| 1 | SUGGEST | No |
| 2 | EXECUTE_LOCAL | No |
| 3 | EXTERNAL_SIDE_EFFECTS | **Yes** |

`requires_human_approval(level)` encodes this table. `git push`, publishing, deploying
and calling external services are Level 3.

## Rules

- Python exactly 3.12.16 (`.python-version`), uv-managed only
  (`UV_PYTHON_PREFERENCE=only-managed`) locally and in CI. Never use `pip install`.
- Never push to `main`: push a work branch, open a PR, wait for `Quality gates`.
- Keep `[tool.uv] exclude-newer` at least 7 days in the past; do not loosen it to
  pull a fresh release.
- No AI provider SDKs or LLM client libraries in Phase 1.
- Pin every GitHub Action to a full commit SHA with a version comment.
- Never modify `git config` (local or global) except `core.hooksPath` via
  `scripts/install-hooks.sh`; pass identity with `git -c` per commit.
- Never use `--force`, `--force-with-lease` or `--no-verify`; no approval unlocks them.
- `git reset --hard`, `rm -rf` and other destructive local operations are Level 3
  (`destructive_local_operation`): each needs explicit human approval.
- Never commit secrets; `.env*` files are ignored.
- Never edit gate paths (`evaluate_path_edit()` denies them) or weaken `[tool.*]`,
  `[build-system]` or `uv.lock` (`verify.sh` rejects it), per ADR 0003.

## References

- `docs/product/PRD.md`
- `docs/architecture/SYSTEM_ARCHITECTURE.md`
- `docs/architecture/ADR/0001-engineering-harness.md`
- `docs/architecture/ADR/0003-verifier-integrity-guard.md`
- `docs/engineering/QUALITY_GATES.md`
- `docs/engineering/SECURITY.md`
- `docs/audit/audit.md` (Phase 2 verdicts and ordered Phase 3 backlog)
