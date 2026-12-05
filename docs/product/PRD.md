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

## Roadmap

The sections above define Phase 1. The project follows this canonical three-phase roadmap:

| Phase | Status | Autonomy | Scope | Exit criterion |
|---|---|---|---|---|
| 1. Harness bootstrap | Complete (`main` at `0aa11f2`) | Level 2 locally, Level 3 push with human approval | Deterministic environment, quality gates, source-of-truth docs, `pre-push` guardrail | FR-1 to FR-5 met; `Quality gates` green on `main` |
| 2. Repository audit | Complete (`main` at `be2cc5f`) | Level 1 (read-only inspection and report) | Audit 16 initial candidates + 2 authorized addenda = 18 repositories evaluated with the 10-dimension weighted matrix; produce Adopt / Adapt / Discard verdicts in [`docs/audit/audit.md`](../audit/audit.md); no code in `src/` | Human approval of the audit and its ordered Phase 3 backlog |
| 3. Iterative construction | Current: backlog `P3-01` to `P3-11` ratified; P3-01 merged; P3-02 in review | Level 2 to 3 | Integrate one approved backlog item at a time (policy as code, loop with persistent state, independent reviewer, ...) in an isolated branch or worktree, each with its own ADR and PR | Per item: ADR accepted, `Quality gates` green, PR merged by a human |

The project owner ratified the Phase 3 backlog order `P3-01` to `P3-11` (Decision 1,
[`docs/audit/audit.md`](../audit/audit.md) section 5.4). Items are built one at a time, each
in its own branch with its own ADR and pull request.

## Phase 3 functional requirements

| ID | Item | Requirement |
|---|---|---|
| FR-6 | P3-01 | `harness.actions` defines an immutable catalog of every agent `Action`. `REQUIRED_LEVEL` (a read-only mapping) and `FORBIDDEN` (a frozen set) form an exhaustive, disjoint partition of it. Agent CLI invocation is Level 3, and approval/sandbox bypass flags are `FORBIDDEN`. |
| FR-7 | P3-01 | `harness.policy.evaluate(action, granted, *, human_approved)` is pure, deterministic and total, and fails closed: malformed inputs and internal errors return `DENY` instead of raising. Forbidden actions are always denied. A required level above `granted` is denied, and approval never raises it. A Level 3 action without approval returns `REQUIRE_APPROVAL`. Every result is a frozen `Decision` receipt with a non-empty `reason` and exact `missing_requirements` ([ADR 0002](../architecture/ADR/0002-policy-as-code.md)). |
| FR-8 | P3-02 | `scripts/verify.sh` fails closed when, against `BASE`, `[tool.ruff]`, `[tool.mypy]` or `[tool.pytest]` is weakened or changed in an unrecognised way, a shadow configuration file or unsafe symlink exists, a Python source gains a file-wide suppression absent at `BASE`, or `tests/TEST_FLOOR` drops. Test results are read from a JUnit report: any failure, error, skip or xfail, a non-zero pytest exit, or fewer passed tests than the floor fails the gate ([ADR 0003](../architecture/ADR/0003-verifier-integrity-guard.md)). |
| FR-9 | P3-02 | `harness.path_gate.evaluate_path_edit(path, granted, *, human_approved)` denies edits to the verification gates (`scripts/verify.sh`, `scripts/install-hooks.sh`, `src/harness/verifier_guard.py`, `src/harness/path_gate.py`, `tests/TEST_FLOOR`, `.githooks/`, `.github/workflows/`) at every level even with approval, across case and Unicode variants, and denies malformed input. |
| FR-10 | P3-04 | `python -m harness.evidence --base <ref>` writes a deterministic, redacted evidence package for `BASE..HEAD` (`evidence/<base7>..<head7>.json` plus a Markdown summary). It holds full BASE and HEAD ids (never `HEAD~1`), commits, the diff stat, the full `verify.sh` output with exit code and interpreter, P3-01 receipts, the P3-03 ledger and reviewer verdict slots. Missing evidence is always listed and derived, never omitted. The package is valid against `evidence.schema.json` by construction, and secrets, e-mails, internal paths and raw tracebacks are redacted before it is validated or written ([ADR 0005](../architecture/ADR/0005-evidence-package.md)). |
| FR-11 | P3-07 | `python -m harness.skills <root>` validates a skills directory (one subdirectory per skill, optional `manifest.json`) against a deterministic contract and never raises. `SKILL.md` frontmatter is read by a strict stdlib parser that rejects anything YAML could read differently: duplicate keys, anchors, aliases, tags, flow and block scalars, and ambiguous plain scalars. Names, sizes, layout and progressive-disclosure budgets are checked, text files are scanned for literal secrets, dangerous execution, dynamic code, mining, hidden Unicode, suspicious network use and exfiltration, and `manifest.json` must pin every source by a full commit SHA over `https`. Symlinks, special files and shadow files are never followed. Exit 0 means no critical finding ([ADR 0008](../architecture/ADR/0008-skill-manifest-contract.md)). |
| FR-12 | P3-05 | `harness.agents.evaluate_argv(argv, granted, *, human_approved)` judges the argv of `claude`, `codex`, `gemini` and `git` against a per-binary, per-subcommand allowlist and never raises. It accepts only a list or tuple of strings, never splits a string and never executes. Every spelling of a bypass (`--flag=value` and `--flag value`, short clusters, case variants, abbreviations and operands after `--`) maps to its `FORBIDDEN` action, including `--dangerously-skip-permissions`, `--yolo`, `--approval-mode yolo`, `--sandbox danger-full-access`, `--ask-for-approval never` and `--permission-mode bypassPermissions` (`use_bypass_flags`). Each derived action goes through `harness.policy.evaluate`; any undeclared binary, subcommand, flag or value is denied. The JSON log record of an evaluation never contains an argument value ([ADR 0006](../architecture/ADR/0006-agent-cli-argv-allowlist.md)). |
