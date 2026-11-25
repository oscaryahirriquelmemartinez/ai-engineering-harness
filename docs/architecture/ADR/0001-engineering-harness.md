# ADR 0001: Engineering Harness Toolchain

- **Status:** Accepted
- **Date:** 2026-11-24

## Context

The AI Engineering Operating System will be developed largely by AI agents. Agents need a
reproducible environment, fast and unambiguous feedback, and written rules they can read.
Without these, regressions and supply-chain risk grow with every autonomous change.

## Decision

1. **Python 3.12 managed by uv.** uv provides interpreter management, dependency
   resolution, a cross-platform lockfile and fast installs in a single tool.
2. **Supply-chain cooldown.** `[tool.uv] exclude-newer` is set at least 7 days in the past,
   so freshly published (and possibly compromised) releases are never resolved.
3. **ruff** for linting and formatting, with a broad rule set including security (`S`) and
   pylint (`PL`) checks.
4. **mypy in strict mode** over `src` and `tests`.
5. **pytest** with `--strict-markers`, `--strict-config` and warnings treated as errors.
6. **One gate script.** `scripts/verify.sh` is the only entry point; CI calls it verbatim.
7. **GitHub Actions pinned by full commit SHA** with `contents: read` permissions.
8. **Explicit autonomy levels** in code, with Level 3 (external side effects, including
   `git push`) requiring human approval.

## Consequences

- Positive: identical results locally and in CI; strict typing catches agent mistakes early;
  policy is testable code rather than prose only.
- Negative: strict rules slow down quick experiments; the cooldown delays urgent upgrades,
  which must be handled by an explicit, reviewed change to `exclude-newer`.
- Follow-up: later phases add integration tests and new gates through `scripts/verify.sh`.

## Alternatives considered

- **pip + venv + requirements.txt:** no native lockfile with hashes for all platforms.
- **Poetry:** slower resolution and separate interpreter management.
- **flake8 + black + isort:** three tools where ruff provides one.
