# Product Requirements: Phase 1 Engineering Harness

## Problem

Agent-driven development fails silently when the environment is not reproducible, quality
checks are optional and project rules live only in people's heads. Later phases of the AI
Engineering Operating System need a foundation where every change is verified the same way,
locally and in CI.

## Goals

1. **Deterministic environment** - one Python version, one lockfile, one install command.
2. **Mandatory quality gates** - lint, formatting, strict typing and tests behind a single
   script that both humans and agents run.
3. **Source of truth** - architecture, decisions, quality and security policy written down
   in the repository, readable by agents.
4. **Safe autonomy** - an explicit, testable model of what an agent may do without a human.

## Non-goals

- Business features, services or user interfaces.
- Integration with any AI provider, model or SDK.
- Deployment infrastructure.

## Users

- Engineers who review and approve agent work.
- AI coding agents that read `AGENTS.md` and run `scripts/verify.sh`.

## Functional requirements

| ID | Requirement |
|---|---|
| FR-1 | `uv sync --locked` reproduces the environment from `uv.lock`. |
| FR-2 | `scripts/verify.sh` runs all gates and exits non-zero on any failure. |
| FR-3 | CI runs `scripts/verify.sh` on every push to `main` and every pull request. |
| FR-4 | The package exposes `AutonomyLevel` and `requires_human_approval()`. |
| FR-5 | Level 3 actions (push, publish, deploy, external calls) require human approval. |

## Non-functional requirements

- Dependencies resolve only to releases at least 7 days old (`exclude-newer`).
- CI uses least-privilege tokens and SHA-pinned actions.
- `scripts/verify.sh` completes in under one minute on a developer laptop.

## Success metrics

- `scripts/verify.sh` exits 0 on a clean checkout.
- CI is green on `main`.
- `AGENTS.md` stays at or below 80 lines.
