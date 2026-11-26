# Phase 2 Repository Audit

- **Phase:** 2 (Level 1: read-only inspection and report)
- **Snapshot:** 2026-11-25, metadata from `gh api repos/{owner}/{repo}`, code from shallow clones
- **Candidates:** 18 repositories evaluated, made up of 16 initial candidates supplied by the
  project owner and 2 owner-authorized addendum candidates (#17 and #18). 17 are reachable and
  1 is unreachable.
- **Outcome:** 0 Adopt, 12 Adapt, 6 Discard. No dependency, file or submodule from any audited
  repository was added to this repository. The Phase 3 backlog at the end of this report
  re-implements selected patterns from scratch and still needs human approval before any code
  is written.
- **Addendum:** #17 `obra/superpowers` corrects the unreachable slug #4 `obra/superpowerss`.
  #18 `openclaw/openclaw` is the upstream of the stale fork #9 `bcherny/openclaw`. Both
  original entries are kept unchanged for traceability.

## 1. Executive Summary and Ranking

| Rank | # | Repository | Status / HEAD | Archetype | License | Score | Verdict | Primary takeaway |
|---|---|---|---|---|---|---|---|---|
| 1 | 17 | [obra/superpowers](https://github.com/obra/superpowers) (Authorized Addendum) | OK `22f0b46` | Skill / Tool Standard | MIT | 76.6 | Adapt | Implementer vs task-reviewer protocol (spec and quality verdicts) and TDD for skills: no skill without a failing baseline first |
| 2 | 10 | [maxmilian/loop-engineering](https://github.com/maxmilian/loop-engineering) | OK `da0030b` | Skill / Tool Standard | MIT | 74.8 | Adapt | Compact, eval-backed loop design and review checklist; verifier must stay out of the agent's reach |
| 3 | 1 | [cobusgreyling/loop-engineering](https://github.com/cobusgreyling/loop-engineering) | OK `a3dfedf` | Agent Harness / Loop | MIT | 69.8 | Adapt | Fail-closed path gate (`loop-gate`) and attempt ledger with circuit breaker (`loop-context`) |
| 4 | 18 | [openclaw/openclaw](https://github.com/openclaw/openclaw) (Authorized Addendum) | OK `40146bc` | Framework / Runtime | MIT | 66.2 | Adapt | Attributed, snapshot-backed skill change ledger and decision receipts with missing-evidence tracking; sandbox still `off` by default |
| 5 | 12 | [langchain-ai/langchain](https://github.com/langchain-ai/langchain) | OK `9d461bb` | Framework / Runtime | MIT | 65.2 | Adapt | Typed human-in-the-loop decision contract (`approve`/`edit`/`reject`/`respond`); never a dependency |
| 6 | 14 | [CognitionAI/devin-vuln-fixes](https://github.com/CognitionAI/devin-vuln-fixes) | OK `39a0400` | Security / Workflow | MIT | 64.2 | Adapt | Read-only inventory, explicit approval stop, verified patch, one focused PR per repo |
| 7 | 2 | [SantanderAI/ralph](https://github.com/SantanderAI/ralph) | OK `0b710b2` | Agent Harness / Loop | Apache-2.0 | 63.8 | Adapt | Evidence-gated independent judge (`juez`) and stop-file loop; default permission bypass is a red flag |
| 8 | 15 | [agentskills/agentskills](https://github.com/agentskills/agentskills) | OK `83021e2` | Skill / Tool Standard | Apache-2.0 | 63.4 | Adapt | Canonical `SKILL.md` format with progressive disclosure and a small reference validator |
| 9 | 16 | [NVIDIA/NeMo-Relay](https://github.com/NVIDIA/NeMo-Relay) | OK `211de3a` | Framework / Runtime | Apache-2.0 | 61.8 | Adapt | Guardrails evaluated before tool or model execution; strongest supply-chain posture audited |
| 10 | 13 | [CognitionAI/devin-marketplace](https://github.com/CognitionAI/devin-marketplace) | OK `e574c81` | Skill / Tool Standard | MIT | 58.4 | Adapt | Stdlib manifest validator enforcing full-SHA pins, HTTPS-only URLs and no secrets |
| 11 | 3 | [HKUDS/CLI-Anything](https://github.com/HKUDS/CLI-Anything) | OK `34f5195` | Skill / Tool Standard | Apache-2.0 | 57.4 | Adapt | Agent-native CLI contract (`--json`, REPL plus subcommands) and locked session writes |
| 12 | 5 | [affaan-m/ECC](https://github.com/affaan-m/ECC) | OK `4adeee6` | Agent Harness / Loop | MIT | 55.8 | Adapt | Config-protection hook that stops agents editing linter configs; everything else is bloat |
| 13 | 6 | [cobusgreyling/goal-engineering](https://github.com/cobusgreyling/goal-engineering) | OK `c914ad3` | Curated Reference / Guide | MIT | 50.8 | Discard | Grok-specific `/goal` patterns that overlap candidate 1 |
| 14 | 9 | [bcherny/openclaw](https://github.com/bcherny/openclaw) | OK `c6d8318` (stale fork) | Framework / Runtime | MIT | 50.4 | Discard | Fork 110,141 commits behind `openclaw/openclaw` (see #18); sandbox is off by default |
| 15 | 11 | [tt-a1i/archify](https://github.com/tt-a1i/archify) | OK `aff5c2b` | Skill / Tool Standard | Apache-2.0 | 50.2 | Discard | Mature diagram skill, but off-domain for this harness |
| 16 | 8 | [walkinglabs/learn-harness-engineering](https://github.com/walkinglabs/learn-harness-engineering) | OK `fe2c4eb` | Curated Reference / Guide | MIT | 46.6 | Discard | Course material; evaluator rubric is the only reusable artifact |
| 17 | 7 | [walkinglabs/awesome-harness-engineering](https://github.com/walkinglabs/awesome-harness-engineering) | OK `ae9024f` | Curated Reference / Guide | CC0-1.0 | 34.6 | Discard | Link list (191 links); useful reading, nothing to integrate |
| 18 | 4 | [obra/superpowerss](https://github.com/obra/superpowerss) | UNREACHABLE (HTTP 404) | n/a | n/a | n/a | Discard | Slug not found; the corrected slug was audited as #17 (see dossier 4.4) |

`#` is the candidate number. Candidates 1 to 16 are the initial list; 17 and 18 are the
Authorized Addendum.

Key findings:

1. **No candidate qualifies for Adopt.** The highest score is 76.6 (#17), below the 78
   threshold. The rubric weights loop and isolation design (D1, D2) heavily, and no
   specification or framework scores high on both.
2. **The Phase 3 pieces each have direct prior art:**
   - Policy as code: #1, #12, #16, #18.
   - A loop with persistent state: #1, #2, #17.
   - An independent reviewer: #17, #2, #14.
   - Verified skill distillation, where agents educate each other: #17 and #18.

   Section 5 orders them into a backlog.
3. **Every framework or runtime candidate (#9, #12, #16, #18) fails the anti-bloat dimension
   (D6 = 1).** Each would pull in a large dependency tree, and #12 would also pull in AI
   provider SDKs. Their value is in contracts to re-implement, not in code to import.
4. **Fail-open defaults are common.**
   - #2 passes permission-bypass flags to agent CLIs by default.
   - #9 and its current upstream #18 both run exec on the host, with sandbox mode `off` by
     default.
   - In #18, `isCliNativeToolCallable` allows every native tool when no availability list is
     configured.
   - #12's tool-call limit defaults to `exit_behavior="continue"`.

   Phase 3 must be fail-closed by design, which matches closed Decisions 2 and 3 in
   section 5.2.

## 2. Methodology and 10-Dimension Rubric

### 2.1 Procedure

1. Read the metadata for each slug: HTTP status, `full_name` (to detect redirects), visibility,
   fork and archive flags, license SPDX, `pushed_at`, stars, default branch and size. No slug
   was redirected or substituted.
2. Clone each reachable repository into an ephemeral directory outside this repository:
   `GIT_TERMINAL_PROMPT=0 GIT_LFS_SKIP_SMUDGE=1 git -c core.hooksPath=/dev/null clone --depth 1 --no-recurse-submodules`.
   The three largest (`bcherny/openclaw`, `tt-a1i/archify`, `langchain-ai/langchain`) also used
   `--filter=blob:none --sparse` and were read with `git ls-tree` and `git show HEAD:<path>`.
3. Inspect statically: file inventory, README, agent instruction files, manifests, core
   modules, tests, CI workflows (action pinning, `permissions`), security policy and license.
   Inspection used only read commands (`git ls-tree`, `git show`, `cat`, `sed`, `grep`,
   `wc`). **No script, installer, test suite, hook or build of any audited repository was
   executed.**
4. Score each reachable repository 0 to 5 on ten dimensions against the anchors below, compute
   the weighted total, and apply the verdict rules in section 2.4.
5. Delete the ephemeral directory before committing this report.
6. **Authorized Addendum (#17, #18):**
   - Audited on the same snapshot date, with the same rubric, anchors and rules, in a separate
     ephemeral directory.
   - Both clones added `--filter=blob:none`. `openclaw/openclaw` (about 17.6 GB on GitHub)
     also used `--sparse`.
   - The fork relationship between #9 and #18 was measured with
     `gh api repos/openclaw/openclaw/compare/<fork HEAD>...<upstream HEAD>`, which reads
     metadata only.

### 2.2 Untrusted content handling

Every file in the audited repositories was treated as untrusted data. Several contained
instructions addressed to AI agents. They were recorded as evidence and never followed:

- `SantanderAI/ralph:CLAUDE.md` (project rules for agents editing that repository).
- `langchain-ai/langchain:AGENTS.md` (an instruction to call an external "Corridor" analysis tool
  before generating code).
- `agentskills/agentskills:.claude/settings.json` registers a `SessionStart` hook that runs
  `.claude/hooks/session-start.sh` automatically in Claude Code sessions.
- `affaan-m/ECC:hooks/hooks.json` registers 28 hook commands, 16 of them on the `.*` matcher.
- `obra/superpowers:hooks/hooks.json` registers a `SessionStart` hook (matcher
  `startup|clear|compact`). Through `hooks/session-start`, it injects the full text of
  `skills/using-superpowers/SKILL.md` into every agent session. That text uses coercive
  directives ("EXTREMELY-IMPORTANT", "YOU DO NOT HAVE A CHOICE. YOU MUST USE IT"), so this is
  a deliberate instruction-injection surface that runs at every startup, clear and compaction.
- `obra/superpowers:AGENTS.md` opens with "If You Are an AI Agent. Stop." and gives
  PR-submission rules addressed to agents.
- `openclaw/openclaw:AGENTS.md` gives behavioral rules to agents, including "After a restart,
  reconcile prior effects and resume already-authorized work under current authority; do not
  ask for the same approval again solely because the process restarted".

### 2.3 Rubric

| ID | Dimension | Weight | What is assessed |
|---|---|---|---|
| D1 | Loop architecture and persistent state | 12% | Deterministic agent cycle, persistence/checkpoints, failure recovery, context window management and compaction |
| D2 | Isolation, sandboxing and autonomy control | 14% | Fail-closed design, autonomy levels, explicit permissions, worktrees/containers, prompt-injection mitigation, barriers against destructive actions |
| D3 | Verifiability and eval-driven engineering | 12% | Quality gates, deterministic tests, reproducible evals, independent verification of results, no self-certification |
| D4 | Context architecture and skill/tool contracts | 12% | Typed tool schemas, progressive disclosure of skills/docs, token economy, ergonomics for frontier agents |
| D5 | Independent review and governance | 10% | Generator/verifier separation, human-in-the-loop at critical boundaries, traceable and auditable decisions |
| D6 | Simplicity, modularity and anti-bloat | 10% | Composable, atomic patterns extractable without monolithic frameworks or opaque abstractions |
| D7 | Stack and workflow compatibility | 8% | Python 3.12+, `uv`, `mypy --strict`, Git/CLI, compatibility with Anthropic/OpenAI models and Devin |
| D8 | Supply-chain security and license | 8% | OSI-compatible permissive license, dependency hygiene, CI pinning, security policy |
| D9 | Operational maturity and real evidence | 7% | Runnable code and real CI versus README-only, maintenance cadence, documentation clarity |
| D10 | Marginal value for Phase 3 | 7% | Concrete specification, pattern or code that adds something Phase 3 does not already have |
| | **Total** | **100%** | |

Scale (all dimensions):

| Score | Anchor |
|---|---|
| 0 | Absent or not applicable, no evidence |
| 1 | Mentioned in prose only, no mechanism, or an actively unsafe default |
| 2 | Partial mechanism or unenforced convention |
| 3 | Working mechanism with evidence and notable gaps |
| 4 | Robust, tested and documented mechanism with minor gaps |
| 5 | Exemplary reference: fail-closed, tested, reusable as-is |

Weighted score: `score = sum(weight_i * D_i / 5)` over the ten dimensions, giving a range of
0 to 100. It is rounded to one decimal place.

### 2.4 Verdict rules and disqualification criteria

Rules are applied in order; the first match wins.

1. **Discard:** repository unreachable (HTTP 404/403 or clone failure).
2. **Discard:** license blocker, meaning no license or a restrictive copyleft license (GPL,
   AGPL).
3. **Discard:** score below 55, or README-only/vaporware with no verifiable technical
   contribution.
4. **Adopt:** score of 78 or more, and all of the following hold:
   - The archetype is directly integrable, meaning it can be used here as-is without importing
     a runtime (specifications, skills, workflow templates; never Framework / Runtime).
   - D2 is at least 2 and D8 is at least 2.
5. **Adapt:** score from 55 to 77. Also Adapt: a score of 78 or more where the value lies only
   in extracting patterns, specifications or submodules.

A **critical flag** means D2 ≤ 1 or D8 ≤ 1. A critical flag prevents Adopt. It forces Discard
only when the piece to be extracted depends on the failing control. Flags raised in this
audit:

- Candidate #2 (D2 = 1): the extracted judge protocol does not depend on the bypass flags, so
  the verdict stays Adapt.
- Candidates #8 and #7 (D2 = 1): already Discard on score.
- The addendum candidates #17 and #18 raise no critical flag.

## 3. Score Matrix

| # | Repository | D1 | D2 | D3 | D4 | D5 | D6 | D7 | D8 | D9 | D10 | Total |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 17 | obra/superpowers (Addendum) | 3 | 3 | 3 | 5 | 5 | 4 | 4 | 3 | 4 | 5 | **76.6** |
| 10 | maxmilian/loop-engineering | 3 | 3 | 4 | 5 | 4 | 5 | 4 | 3 | 2 | 4 | **74.8** |
| 1 | cobusgreyling/loop-engineering | 4 | 4 | 3 | 3 | 4 | 3 | 2 | 3 | 4 | 5 | **69.8** |
| 18 | openclaw/openclaw (Addendum) | 4 | 3 | 4 | 4 | 4 | 1 | 1 | 3 | 5 | 4 | **66.2** |
| 12 | langchain-ai/langchain | 3 | 3 | 4 | 4 | 3 | 1 | 4 | 3 | 5 | 3 | **65.2** |
| 14 | CognitionAI/devin-vuln-fixes | 0 | 4 | 3 | 4 | 4 | 5 | 4 | 3 | 2 | 3 | **64.2** |
| 2 | SantanderAI/ralph | 4 | 1 | 3 | 3 | 4 | 4 | 3 | 4 | 3 | 4 | **63.8** |
| 15 | agentskills/agentskills | 0 | 2 | 3 | 5 | 3 | 5 | 4 | 4 | 3 | 4 | **63.4** |
| 16 | NVIDIA/NeMo-Relay | 2 | 4 | 4 | 3 | 3 | 1 | 2 | 5 | 4 | 3 | **61.8** |
| 13 | CognitionAI/devin-marketplace | 0 | 3 | 3 | 4 | 2 | 4 | 4 | 4 | 3 | 3 | **58.4** |
| 3 | HKUDS/CLI-Anything | 2 | 3 | 3 | 4 | 1 | 3 | 3 | 3 | 4 | 3 | **57.4** |
| 5 | affaan-m/ECC | 3 | 3 | 4 | 2 | 3 | 1 | 2 | 3 | 4 | 3 | **55.8** |
| 6 | cobusgreyling/goal-engineering | 2 | 2 | 3 | 3 | 3 | 4 | 1 | 3 | 2 | 2 | **50.8** |
| 9 | bcherny/openclaw | 4 | 2 | 4 | 3 | 3 | 1 | 1 | 2 | 2 | 2 | **50.4** |
| 11 | tt-a1i/archify | 1 | 2 | 4 | 3 | 4 | 2 | 1 | 3 | 4 | 1 | **50.2** |
| 8 | walkinglabs/learn-harness-engineering | 2 | 1 | 2 | 3 | 3 | 3 | 2 | 3 | 3 | 2 | **46.6** |
| 7 | walkinglabs/awesome-harness-engineering | 1 | 1 | 1 | 1 | 1 | 3 | 3 | 3 | 2 | 3 | **34.6** |
| 4 | obra/superpowerss | - | - | - | - | - | - | - | - | - | - | **n/a** |

`#` is the candidate number in the owner's list. Weights: D1 12, D2 14, D3 12, D4 12, D5 10,
D6 10, D7 8, D8 8, D9 7, D10 7.

Totals: 18 entries, 17 of them scored.

| Verdict | Count | Candidates |
|---|---|---|
| Adopt | 0 | |
| Adapt | 12 | #17, #10, #1, #18, #12, #14, #2, #15, #16, #13, #3, #5 |
| Discard | 6 | #6, #9, #11, #8, #7 (score below 55); #4 (unreachable) |

Fork versus upstream: #18 scores 15.8 points above #9. The gains are D2 +1, D4 +1, D5 +1,
D8 +1, D9 +3 and D10 +2. D1, D3, D6 and D7 are unchanged.

## 4. Per-Repository Technical Dossiers

All paths are relative to the root of the audited repository at the listed HEAD commit.
Star counts and `pushed_at` are as of the snapshot.

### 4.1 cobusgreyling/loop-engineering (candidate 1)

- **Snapshot:** `a3dfedf3493265e439b9f935dc007293956c8ca6`; MIT; 11,834 stars; pushed 2026-11-25; 730 files (TypeScript and Markdown).
- **Inspected:** `AGENTS.md`, `LOOP.md`, `gate.yaml`, `package.json`, `tools/loop-gate/src/gate.ts`, `tools/loop-gate/test/gate.test.mjs`, `tools/loop-context/src/context-manager.ts`, `tools/loop-context/src/cli.ts`, `tools/loop-worktree/src/lock.ts`, `.github/workflows/*.yml`.
- **Strengths:**
  - `checkGate()` in `tools/loop-gate/src/gate.ts` evaluates policy in this order: denylist
    first, then `maxFiles`, then the auto-merge allowlist. It returns a structured
    `GateDecision {allowed, trigger, reason, matchedPaths}`.
  - A missing or invalid `gate.yaml` throws, so the gate is fail-closed.
  - The gate code documents the dot-file glob pitfall (`dot: true`).
  - `context-manager.ts` keeps an attempt `Ledger` and `checkCircuitBreaker()`, which triggers
    on max iterations, stagnation, no progress or token budget. It also compares error
    signatures by similarity.
  - `cli.ts` rejects flag values that would silently disable the breaker.
  - `lock.ts` implements worktree locks with deadlock detection.
  - `LOOP.md` assigns L1/L2 autonomy per loop, requires worktrees for unattended changes and
    provides a kill switch.
- **Risks:**
  - Actions are pinned by tag (`actions/checkout@v7`), not by SHA.
  - 102 compiled files under `tools/*/dist/` are committed next to their sources.
  - Tool tests run only in the `release-*.yml` and `publish-*.yml` workflows, not in PR CI
    (`validate-patterns.yml`, `audit.yml`).
  - The stack is Node/TypeScript.
- **Verdict:** Adapt (69.8). Re-implement the gate decision shape and the circuit-breaker
  triggers in Python for backlog items P3-01 and P3-03.

### 4.2 SantanderAI/ralph (candidate 2)

- **Snapshot:** `0b710b21802913fea395b7db7fa9b886518eee1b`; Apache-2.0; 99 stars; pushed 2026-10-03; 44 files (Bash, PowerShell, Markdown).
- **Inspected:** `README.md`, `CLAUDE.md`, `ralph-loop.sh` (853 lines), `prompt.md`, `tests/ralph-loop.bats`, `skills/juez/SKILL.md`, `skills/juez/juzgar.md`, `skills/maestro/review.md`, `.github/workflows/*.yml`.
- **Strengths:**
  - The loop starts a fresh agent session on every iteration. It stops on `stop.md`, a
    `MAX_ITERATIONS` cap or token-exhaustion detection with a tool switch, and rotates logs
    under `.ralph/logs/`.
  - `skills/juez/SKILL.md` defines an independent judge:
    - It never implements code.
    - It judges exactly one block per invocation (`juzgar.md`).
    - Without collectable evidence the result is "not evaluable", never positive.
    - It re-runs a persistent evidence suite as a regression gate.
  - CI pins every action to a full SHA and runs ShellCheck, PSScriptAnalyzer, bats, OpenSSF
    Scorecard and SBOM generation.
- **Risks (critical flag, D2 = 1):**
  - The default agent flags are `--dangerously-bypass-approvals-and-sandbox` for Codex and
    `--permission-mode bypassPermissions` for Claude (`ralph-loop.sh` lines 69, 80, 386-387).
  - Installation is `curl | sh` (`README.md`).
  - The bats suite covers only paths that exit before any agent launches.
  - `skills/maestro/review.md` rewrites skills autonomously with no human approval.
- **Verdict:** Adapt (63.8). Extract the judge protocol (P3-06) and the stop-file and
  iteration-cap controller (P3-03). Never adopt the permission-bypass defaults. They are the
  reference negative example for the P3-05 agent CLI adapter.

### 4.3 HKUDS/CLI-Anything (candidate 3)

- **Snapshot:** `34f519533bc175d2fe287ab8316b0dd99bb9cc43`; Apache-2.0; 65,506 stars; pushed 2026-11-20; 1,872 files (1,267 Python).
- **Inspected:** `README.md`, `SECURITY.md`, `cli-anything-plugin/HARNESS.md` (747 lines), `cli-anything-plugin/guides/session-locking.md`, `cli-anything-plugin/skill_generator.py`, `audacity/agent-harness/cli_anything/audacity/core/session.py`, `audacity/agent-harness/cli_anything/audacity/eval/runner.py`, `.github/workflows/*.yml`.
- **Strengths:**
  - `HARNESS.md` defines a 7-phase procedure for turning GUI software into agent-usable CLIs.
    Its contract covers a stateful REPL plus subcommands, JSON session state, `--json`
    machine output and a generated `SKILL.md`.
  - `session-locking.md` documents why `open("w")` truncates before a lock is held and gives
    the locked-write fix.
  - `SECURITY.md` has a threat model covering subprocess argument allowlists, Script-Fu and
    XML escaping, path normalization and `0o600` credential files.
- **Risks:**
  - About 298 test files exist, but no workflow runs them; only `publish-cli-hub.yml` invokes
    Python.
  - Actions are tag-pinned, and `check-root-skills.yml` has no `permissions` block.
  - The repository contains 80+ application harnesses.
  - There is no generator/verifier separation (D5 = 1).
- **Verdict:** Adapt (57.4). Reference the `--json`/REPL contract and the locked-write pattern
  when Phase 3 defines tool contracts and the state file (P3-03).

### 4.4 obra/superpowerss (candidate 4)

- **Status:** UNREACHABLE.
  - `gh api repos/obra/superpowerss` returned `HTTP 404` (`"Not Found"`).
  - An unauthenticated request to `https://github.com/obra/superpowerss` returned `404`.
  - `git ls-remote` with credentials disabled failed (`could not read Username`). That is
    GitHub's response for repositories that do not exist or are not visible.
- **URL verification note:** a repository named `obra/superpowers` (one fewer `s`) exists
  (HTTP 200, MIT). It was **not** audited in the initial pass because it is not the authorized
  slug. Auditing it required an explicit decision by the project owner.
- **Verdict:** Discard (automatic, rule 1). No content was inspected or inferred.
- **Addendum:** the project owner then authorized the corrected slug. It is audited as
  candidate #17 in section 4.17. This entry is kept unchanged for traceability.

### 4.5 affaan-m/ECC (candidate 5)

- **Snapshot:** `4adeee6732a12d1540f49a4d50a38ce8c97f9a53`; MIT; 310,581 stars; pushed 2026-11-23; 4,951 files.
- **Inspected:** `AGENTS.md`, `hooks/hooks.json`, `scripts/hooks/config-protection.js`, `.claude/rules/ecc-guardrails.md`, `ecc2/Cargo.toml`, `ecc2/src/session/store.rs`, `.github/workflows/*.yml`.
- **Strengths:**
  - `config-protection.js` blocks (exit 2) modifications to existing linter and formatter
    configs. Its stated reason is that agents edit configs to make checks pass. This is a
    concrete defense against reward hacking.
  - CI pins actions by full SHA and adds SLSA provenance, npmscan and supply-chain-watch
    workflows.
  - There are 646 test files.
- **Risks:**
  - `AGENTS.md` advertises 72 agents, 328 skills and 99 commands, plus more than 30
    tool-specific dot-directories.
  - `hooks/hooks.json` runs 28 hook commands, 16 of them on every tool call (`.*`). Some are
    minified inline `node -e` loaders, which makes the execution surface opaque.
  - `ecc2/src/session/store.rs` is a single file of 8,986 lines.
  - There is a large mixed npm, cargo and pip dependency surface (D6 = 1).
- **Verdict:** Adapt (55.8, borderline). Extract only the verifier-integrity idea (P3-02).

### 4.6 cobusgreyling/goal-engineering (candidate 6)

- **Snapshot:** `c914ad3e95f6cefa43795df3fbeced03710047f3`; MIT; 54 stars; pushed 2026-11-15; 153 files.
- **Inspected:** `GOAL.md`, `.grok/skills/goal-completion-check/SKILL.md`, `tools/goal-audit/src/auditor.ts`, `.github/workflows/*.yml`.
- **Strengths:**
  - `goal-completion-check` refuses completion unless the verifier returned PASS, tests ran and
    the `GOAL.md` checklist is complete.
  - `auditor.ts` caps the score at G2 when no test harness exists.
- **Risks:**
  - It is bound to the Grok Build CLI `update_goal` API (D7 = 1).
  - The deny list in `GOAL.md` is prose only.
  - Most content is dated 2026-06-23 in its own progress log.
  - Actions are tag-pinned.
  - Its patterns overlap candidate 1 by the same author.
- **Verdict:** Discard (50.8, rule 3). The completion pre-flight idea is already covered by
  candidates 2 and 10.

### 4.7 walkinglabs/awesome-harness-engineering (candidate 7)

- **Snapshot:** `ae9024f0bffff9fd394f6a385f05811a1e973ab1`; CC0-1.0; 4,801 stars; pushed 2026-11-09; 8 files.
- **Inspected:** `README.md` (329 lines, 191 links, taxonomy from "Foundations" to "Runtimes, Harnesses & Reference Implementations"), `.github/workflows/link-check.yml`.
- **Strengths:** a curated taxonomy aligned with D1 to D5, and a link-check CI.
- **Risks:**
  - It contains no mechanisms.
  - `link-check.yml` uses tag-pinned actions (`actions/checkout@v4`,
    `lycheeverse/lychee-action@v2`) and has no `permissions` block.
- **Verdict:** Discard (34.6, rule 3) as an integration candidate. It remains a reading list
  for Phase 3 research.

### 4.8 walkinglabs/learn-harness-engineering (candidate 8)

- **Snapshot:** `fe2c4ebd2010aa877b504e141437729296c934e8`; MIT; 26,099 stars; pushed 2026-11-24; 2,881 files (mostly translated lectures).
- **Inspected:** `README.md`, `docs/en/lectures/` (14 lectures, for example `lecture-09-why-agents-declare-victory-too-early`), `projects/project-05/solution/gen-eval/evaluator-rubric.md`, `projects/project-05/solution/gen-eval/clean-state-checklist.md`, `.github/workflows/deploy-pages.yml`.
- **Strengths:**
  - `evaluator-rubric.md` shows a separate evaluator agent scoring generator output 1 to 5
    per criterion.
  - `clean-state-checklist.md` defines session-end hygiene.
- **Risks:**
  - It is teaching material: there are no CI tests, and the example projects use
    TypeScript/Electron.
  - Actions are tag-pinned.
- **Verdict:** Discard (46.6, rule 3). The rubric format is noted as an input to P3-06.

### 4.9 bcherny/openclaw (candidate 9)

- **Snapshot:** `c6d8318d07f5479f5e6a66c548f6bb67b62f1f09`; MIT; 69 stars; pushed 2026-04-04.
  - Its HEAD commit is dated 2026-03-25 ("Trigger preflight compaction from transcript
    estimates when usage is stale").
  - It is a fork of `openclaw/openclaw` (395,194 stars, pushed 2026-11-25).
  - The repository has 10,178 files.
- **Inspected:** `SECURITY.md`, `VISION.md`, `AGENTS.md`, the `src/agents/` file list (for example `bash-tools.exec-approval-request.ts`), `.github/workflows/ci.yml` (via `git show`).
- **Strengths:**
  - It has a mature exec-approval request/follow-up flow and transcript-based compaction.
  - There are about 3,304 test files, and CI runs them.
- **Risks:**
  - `SECURITY.md` states that exec runs on the host by default, with
    `agents.defaults.sandbox.mode` defaulting to `off`, and declares prompt injection out of
    scope.
  - The fork is about 8 months behind upstream, so security fixes have not been propagated.
    The addendum measured this exactly: upstream `main` is 110,141 commits ahead of
    `c6d8318`, and `c6d8318` is the merge base, so the fork is a strict, stale prefix of
    upstream.
  - It is a TypeScript/Swift/Kotlin monolith.
  - Actions are tag-pinned.
- **Verdict:** Discard (50.4, rule 3).
- **Addendum:** the project owner authorized the upstream `openclaw/openclaw`. It is audited
  as candidate #18 in section 4.18. This entry is kept unchanged for traceability.

### 4.10 maxmilian/loop-engineering (candidate 10)

- **Snapshot:** `da0030b2fabbed7a6f8e7f18f5f9157bf63db7b3`; MIT; 30 stars; pushed 2026-06-24; 19 files.
- **Inspected:** `SKILL.md` (178 lines), `references/loop-patterns.md`, `references/context-engineering.md`, `references/review-checklist.md`, `evals/evals.json`, `evals/RESULTS.md`, `evals/files/*.py` (intentionally flawed review fixtures).
- **Strengths:**
  - Seven principles are each phrased as a checkable design rule, including:
    - Done is a machine-checkable endpoint.
    - Verify with deterministic tools, not self-report.
    - Budget and no-progress caps live in controller code.
    - Irreversible or external actions are gated to a human.
    - The verifier and its configuration stay out of the agent's reach, for example by
      requiring that the test count never drops.
  - It applies progressive disclosure through `references/`.
  - `RESULTS.md` reports with-skill versus baseline evals honestly: the lift is about 0 on
    well-posed cases and +13% on subtle ones.
- **Risks:**
  - There is no CI and no security policy.
  - It is maintained by a single author with no push since June.
  - The evals depend on one LLM run per cell, so they are not reproducible offline.
- **Verdict:** Adapt (74.8, highest score). Use `references/review-checklist.md` as the
  review checklist for every Phase 3 loop PR (P3-10), and use its principles as acceptance
  criteria for P3-03. Its honest with-skill versus baseline reporting is the reporting format
  for P3-08.

### 4.11 tt-a1i/archify (candidate 11)

- **Snapshot:** `aff5c2b2a0f8b6cdb187f5f121e965a495833f10`; Apache-2.0 (with MIT carve-outs in `NOTICE` and `LICENSE-MIT`); 99,843 stars; pushed 2026-11-25; 2,017 files; repository size about 1.9 GB.
- **Inspected:** `AGENTS.md`, `REVIEWING.md`, `NOTICE`, `LICENSE-MIT`, `README_EN.md`, `.github/workflows/ci.yml` (via `git show`).
- **Strengths:**
  - `REVIEWING.md` has a readiness gate before detailed review and checks AI-assistance
    disclosure.
  - `AGENTS.md` forbids installation unless explicitly requested and forbids force flags.
  - CI pins every action to a full SHA and runs the tests.
- **Risks:**
  - It is off-domain: diagram and visual generation (D10 = 1).
  - A 5,493,974-byte `archify.zip` is committed as an opaque binary.
  - Licensing is mixed across history.
- **Verdict:** Discard (50.2, rule 3).

### 4.12 langchain-ai/langchain (candidate 12)

- **Snapshot:** `9d461bb46a40fcd5673e8d3417dad8b10e731557`; MIT; 149,983 stars; pushed 2026-11-25; default branch `master`; 3,308 files.
- **Inspected:** `AGENTS.md`, `libs/langchain_v1/pyproject.toml`, `libs/langchain_v1/langchain/agents/middleware/human_in_the_loop.py`, `libs/langchain_v1/langchain/agents/middleware/tool_call_limit.py`, the middleware directory listing, `.github/workflows/_test.yml`.
- **Strengths:**
  - `human_in_the_loop.py` defines typed decisions, `DecisionType = Literal["approve", "edit",
    "reject", "respond"]`, with `TypedDict` payloads and batched or per-call interrupt modes.
  - The middleware set includes model and tool call limits, summarization, context editing
    and PII handling.
  - `pyproject.toml` uses `uv`, `ruff` and `mypy` with `strict = true` on Python 3.11 to
    3.14, the closest stack to this harness.
- **Risks:**
  - It requires `langgraph` and `pydantic`, and the optional extras pull in AI provider SDKs,
    which the Phase 1 rules forbid.
  - `ToolCallLimitMiddleware` defaults to `exit_behavior="continue"`.
  - `_test.yml` pins `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1` with the
    comment `# v6`, although that SHA is tag `v7.0.1`, so the comment is stale.
  - The abstraction depth is high (D6 = 1).
- **Verdict:** Adapt (65.2). Mirror the four-way decision contract in P3-01 and P3-06.
  Never take a dependency on it.

### 4.13 CognitionAI/devin-marketplace (candidate 13)

- **Snapshot:** `e574c81a07ffe01da38545c316604cad377b00bd`; MIT; 34 stars; pushed 2026-11-25; 229 plugin manifests.
- **Inspected:** `README.md`, `scripts/validate.py` (382 lines, standard library only), `.github/workflows/ci.yml`, `plugins/notion/.devin-plugin/plugin.json`, `.agents/skills/adding-a-plugin/SKILL.md` (listing).
- **Strengths:**
  - `validate.py` enforces:
    - full 40-character lowercase SHA pins for upstream plugins;
    - HTTPS-only server URLs;
    - checks on credential placeholders;
    - no symlinks and no shadow manifest files.
  - A nightly `--fetch` run confirms that every pinned SHA exists upstream.
  - CI pins `actions/checkout` by SHA with `permissions: contents: read`, and the README states
    that the repository holds no credentials.
- **Risks:**
  - It is a catalog with no loop (D1 = 0) and few tests.
  - Review governance is limited to a PR template and a CLA.
- **Verdict:** Adapt (58.4). Reuse the validation rules (SHA pins, HTTPS, no secrets) for any
  manifest Phase 3 introduces (P3-07).

### 4.14 CognitionAI/devin-vuln-fixes (candidate 14)

- **Snapshot:** `39a04007a1cb19aafd3c487d615c524479963ebf`; MIT; 14 stars; pushed 2026-10-22; 16 files.
- **Inspected:** `README.md`, `skills/fix-gitlab-vuln/SKILL.md`, `skills/fix-node-vuln/SKILL.md`, `skills/fix-php-vuln/SKILL.md`, plugin manifests.
- **Strengths:** every skill follows the same procedure:
  1. A read-only inventory table.
  2. "Stop. Show the table and ask which repos to patch. Change nothing during discovery."
  3. Confirm that the fixed target exists before editing.
  4. Build and test before and after.
  5. One focused PR per repository, with a rollback target.
  - At most five subagents run at once.
  - The frontmatter follows the Agent Skills format.
- **Risks:**
  - There is no CI or test of its own.
  - The content is tied to specific October 2026 advisories.
- **Verdict:** Adapt (64.2). This is the template for approval-gated playbooks that move from
  Level 1 to Level 3 (P3-09).

### 4.15 agentskills/agentskills (candidate 15)

- **Snapshot:** `83021e2be457a9b6679148719c1f6074f0ad975e`; Apache-2.0 (documentation CC-BY-4.0 per `GOVERNANCE.md`); 27,628 stars; pushed 2026-11-04; 142 files.
- **Inspected:** `README.md`, `docs/specification.mdx` (247 lines), `GOVERNANCE.md`, `skills-ref/pyproject.toml`, `skills-ref/src/skills_ref/validator.py`, `skills-ref/src/skills_ref/parser.py`, `skills-ref/tests/test_validator.py`, `.claude/settings.json`, `.claude/hooks/session-start.sh`.
- **Strengths:**
  - The specification defines progressive disclosure: about 100 tokens of metadata at
    startup, and a recommended body under 5,000 tokens on activation.
  - The reference validator checks names (64 characters at most, lowercase, hyphens, must
    match the directory) and descriptions (1,024 characters at most), and restricts
    frontmatter to an allowed set of fields.
  - It depends only on `click` and `strictyaml`, and has pytest tests.
  - It is under LF Projects governance.
- **Risks:**
  - It has no CI workflows.
  - `allowed-tools` is marked experimental and is not enforced.
  - It ships a Claude Code `SessionStart` hook that runs automatically.
- **Verdict:** Adapt (63.4). Conform to the format (P3-07) rather than importing
  `skills-ref`.

### 4.16 NVIDIA/NeMo-Relay (candidate 16)

- **Snapshot:** `211de3ac25573d891466b61cedf25314ac5a7ccd`; Apache-2.0; 260 stars; pushed 2026-11-25; 2,202 files (1,119 Rust).
- **Inspected:** `README.md`, `AGENTS.md`, `deny.toml`, `pyproject.toml`, `crates/runtime/src/api/tool.rs`, `crates/runtime/src/context/registries.rs`, `crates/runtime/src/stream.rs`, `.github/workflows/*.y*ml`.
- **Strengths:**
  - Scope-local guardrail and intercept registries can block, sanitize or redact tool and
    model calls before they run (`registries.rs`, `stream.rs`).
  - Events use a trajectory format (ATOF) and can be exported to OpenTelemetry.
  - `deny.toml` runs cargo-deny for advisories, licenses and bans.
  - CI pins every action to a full SHA, and there are about 815 test files.
  - `AGENTS.md` forbids opening PRs or issues without explicit approval.
- **Risks:**
  - It has 20 crates, multi-language FFI and a native Python extension (D6 = 1, D7 = 2).
  - It is a young repository (260 stars).
- **Verdict:** Adapt (61.8). Mirror the "evaluate before execute" guardrail ordering in P3-01
  and the event-trail idea in P3-04 and P3-11. Do not depend on it.

### 4.17 obra/superpowers (candidate 17, Authorized Addendum)

- **Snapshot:**
  - HEAD `22f0b463e7a5e579904dd6211a520321035526f7` (2026-11-03, "Release v7.0.2"); MIT;
    326,498 stars; pushed 2026-11-24; default branch `main`, with contributions targeting
    `dev` per `AGENTS.md`.
  - 236 files. The 15 skills total 3,358 `SKILL.md` lines.
  - The repository has **no `.github/workflows/` directory**.
- **Inspected:**
  - Root and governance: `AGENTS.md`, `.gitignore`, `docs/testing.md`.
  - Hooks: `hooks/hooks.json`, `hooks/session-start`.
  - Skills: `skills/using-superpowers/SKILL.md`, `skills/verification-before-completion/SKILL.md`,
    `skills/finishing-a-development-branch/SKILL.md`.
  - Subagent-driven development (SDD), under `skills/subagent-driven-development/`:
    `SKILL.md`, `task-reviewer-prompt.md`, `references/cannot-verify.md`,
    `references/resuming.md`, `scripts/review-package`.
  - Skill authoring: `skills/writing-skills/SKILL.md`,
    `skills/writing-skills/references/testing-skills-with-subagents.md`.
  - Tests: the `tests/` inventory, including `tests/skill-size/`, `tests/skill-layout/`,
    `tests/claude-code/test-worktree-path-policy.sh` and `tests/devin/test-devin-plugin.sh`.
- **Strengths (generator/verifier separation and agents educating agents):**
  - **Subagent-driven development.** `skills/subagent-driven-development/SKILL.md` defines
    the roles:
    - A fresh implementer subagent runs per task and never dispatches subagents, including
      reviewers.
    - A task reviewer returns **two mandatory verdicts, spec compliance AND task quality**.
    - A whole-branch final review follows, plus a fix loop with a cap.
  - Its review rules:
    - "Implementer self-review never replaces the task review."
    - The coordinator must never pre-judge findings ("do not flag", "at most Minor").
    - "Cannot verify from diff" items must be resolved before completion
      (`references/cannot-verify.md`).
  - **Review package.** `scripts/review-package` builds it from a **recorded BASE, never
    `HEAD~1`**, so multi-commit tasks are reviewed whole and the diff never enters the
    coordinator's context.
  - **Persistent state.** A per-plan ledger (`<workspace>/progress.md`) has explicit resume
    rules (`references/resuming.md`): completed tasks are never re-dispatched, and the ledger
    and `git log` win over recollection.
  - **TDD for skills, which is verified self-improvement.** `skills/writing-skills/SKILL.md`
    maps RED (a baseline scenario fails without the skill), GREEN (the agent complies with
    the skill) and REFACTOR (close loopholes), under the rule "NO SKILL WITHOUT A FAILING TEST
    FIRST". `testing-skills-with-subagents.md` runs pressure scenarios with subagents.
  - **Evidence before claims.** `skills/verification-before-completion/SKILL.md` states "NO
    COMPLETION CLAIMS WITHOUT FRESH VERIFICATION EVIDENCE" and gives a five-step gate
    function: identify, run, read, verify, then claim.
  - **Context economy.** Skills load progressively through `references/`. Test suites check
    skill size and layout (`tests/skill-size/`, `tests/skill-layout/`). A single bootstrap
    skill routes to the rest.
  - **Small footprint.** `AGENTS.md` states it is "a zero-dependency plugin by design".
    Isolation uses git worktrees, with a tested path policy. The branch-finishing step
    presents the human with fixed options: merge, PR or keep.
  - A Devin plugin manifest ships (`.devin-plugin/plugin.json`).
- **Risks:**
  - **No CI.** Plugin tests in `tests/` exist but no workflow runs them.
  - **Behavior evals live outside the repository.** They are in
    `prime-radiant-inc/superpowers-evals`, cloned into a git-ignored `evals/` (`.gitignore`
    lines 10 to 13), so the eval claims cannot be verified from this snapshot.
  - **Prompt-level enforcement only.** Caps, ledgers and review gates are enforced by prompt
    text, not by controller code.
  - **Auto-run hook.** The `SessionStart` hook runs a bash script automatically and injects
    coercive directives into every session (section 2.2).
  - **No autonomy model.** There is no autonomy-level or permission model; the plugin relies
    on the host agent's permissions.
- **Verdict:** Adapt (76.6, highest score; 1.4 below Adopt).
  - Extract the implementer/reviewer protocol and the review package for P3-04 and P3-06.
  - Extract the RED/GREEN/REFACTOR skill-evaluation loop for P3-08.
  - Extract the skill size and layout checks for P3-07.
  - Do not install the plugin or its `SessionStart` hook.

### 4.18 openclaw/openclaw (candidate 18, Authorized Addendum)

- **Snapshot:**
  - HEAD `40146bcf19e8bca13f61e7ae2db653629e8f9855` (2026-11-25); MIT; 395,201 stars; pushed
    2026-11-25; default branch `main`.
  - Size is about 17.6 GB on GitHub, with 66,996 files (about 24,996 matching test
    patterns), 189 `extensions/` and 133 workflow files.
- **Inspected:**
  - Root documents and manifests: `SECURITY.md` (408 lines), `AGENTS.md` (123 lines),
    `VISION.md`, `package.json` (76 runtime and 59 dev dependencies), `pnpm-lock.yaml` (19,521
    lines).
  - Workflows: all 133 files in `.github/workflows/`, read via `git show`.
  - Agents, audit and security sources: `src/agents/cli-runner/tool-policy.ts`,
    `src/audit/execution-decision-receipts.ts`, `src/audit/audit-event-types.ts`,
    `src/security/dangerous-config-flags-core.ts`.
  - Skills sources: `src/skills/workshop-changes/changes.kernel.ts`,
    `src/skills/security/scanner.ts`.
  - File listings of `src/agents/` (`agent-hooks/compaction-safeguard-*.ts`,
    `bash-tools.exec-approval-*.ts`) and `src/routing/`.
- **Strengths:**
  - **Skill change ledger.** `src/skills/workshop-changes/changes.kernel.ts` records every
    skill change with:
    - an action (`create`, `patch`, `write_file`, `remove_file`, `archive`, `restore`);
    - an **actor** (`agent`, `review`, `curator`, `user`);
    - a pre-change snapshot `versionId`.

    These values are enforced by database `CHECK` constraints. It is an attributed,
    reversible record of agents editing their own skills.
  - **Decision receipts.** `src/audit/execution-decision-receipts.ts` projects bounded
    decision receipts across approval, message, cron and generic stages. It tracks **missing
    evidence explicitly** (`decision.missing_evidence_truncated`).
  - **Skill content scanner.** `src/skills/security/scanner.ts` runs static rules over skill
    content: `literal-secret`, `dangerous-exec`, `dynamic-code-execution` and `crypto-mining`
    are critical; `suspicious-network` and `potential-exfiltration` are warnings.
  - **Dangerous configuration audit.** `src/security/dangerous-config-flags-core.ts` audits
    dangerous configuration flags, including sandbox Docker keys and plugin-declared
    contracts.
  - **Fail-closed executor selection.** `SECURITY.md` lines 158 to 169 describe a hardened
    QuickJS-WASI code-mode executor. If the selected executor is unavailable, "execution fails
    rather than falling back to Node".
  - **Compaction and approvals.** A compaction-safeguard suite exists
    (`src/agents/agent-hooks/compaction-safeguard-*.ts`), along with exec-approval request
    and follow-up flows and operator scopes (`operator.admin`, `read`, `write`, `approvals`,
    `pairing`).
  - **CI pinning.** All 1,175 external `uses:` references across the 133 workflow files are
    pinned to full SHAs (0 tag pins), and 121 files declare top-level `permissions`.
- **Risks:**
  - **Fail-open defaults remain.**
    - `SECURITY.md` line 146: exec is "host-first by default: `agents.defaults.sandbox.mode`
      defaults to `off`".
    - `isCliNativeToolCallable` in `src/agents/cli-runner/tool-policy.ts` returns `true` when
      no `cliToolAvailability` is configured.
    - Prompt injection without a boundary bypass is out of scope (lines 52 and 93).
  - **Trust model.** It assumes one trusted operator; plugins run with operator trust.
  - **Scale.** It is a TypeScript/Swift/Kotlin monolith with a very large dependency and
    extension surface (D6 = 1, D7 = 1).
- **Comparison with the stale fork #9:**

  | Aspect | #9 `bcherny/openclaw` @ `c6d8318` | #18 `openclaw/openclaw` @ `40146bc` |
  |---|---|---|
  | Relationship | Strict prefix (merge base) | 110,141 commits ahead |
  | HEAD date | 2026-03-25 | 2026-11-25 |
  | Files | 10,178 | 66,996 |
  | Action pinning | Tag pins (`actions/checkout@v6`) | 1,175/1,175 external refs SHA-pinned |
  | Sandbox default | `agents.defaults.sandbox.mode` = `off` | Unchanged: `off` |
  | `tools.exec.host` default | `sandbox`, falling back to the gateway host | Renamed `auto`, same fallback to the gateway host |
  | New in upstream | n/a | Skill change ledger, skill content scanner, decision receipts, dangerous-flag audit, fail-closed QuickJS executor |
  | Score | 50.4 (Discard) | 66.2 (Adapt) |

- **Verdict:** Adapt (66.2).
  - Re-implement the attributed, snapshot-backed skill change ledger (P3-08) and the
    missing-evidence receipt idea (P3-04).
  - Reuse the static skill-scan rule set (P3-07) and the "fail instead of fallback" executor
    rule (P3-01, P3-05).
  - Never inherit its host-first or allow-when-unset defaults.

## 5. Phase 3 Extraction Blueprint (Ordered Backlog)

### 5.1 System objective

The project owner set this objective:

- **Full agent autonomy.** Agents can audit, correct and educate each other through
  independent peer review and verified distillation of skills and harness rules.
- **Zero-code human role.** The human supervises, reviews verifiable evidence and approves
  critical boundaries only.

### 5.2 Closed decisions

| Decision | Status | Binding rule for Phase 3 |
|---|---|---|
| 2. Approval semantics | Closed | Strict fail-closed ceiling: `human_approved=True` only unlocks Level 3 actions inside the `granted` level. It never raises `granted` and never overrides `FORBIDDEN`. |
| 3. Agent CLI invocation | Closed | Allowed only as a Level 3 action through a typed adapter governed by `policy.py`. Runs in an isolated worktree or sandbox with explicit budgets and timeouts. Bypass flags (`--dangerously-bypass-approvals-and-sandbox`, `bypassPermissions`) are `FORBIDDEN`. |
| 4. YAML parsing of `SKILL.md` | Closed | The parser choice (minimal stdlib parser vs `strictyaml` or another safe parser) is deferred to an explicit ADR at the skill-contract item, now P3-07. Phase 2 adds zero dependencies. |
| 6. Merge of PR #2 | Closed | PR #2 stays open until this addendum is complete and CI is green. |

### 5.3 Renumbering

The initial backlog had 8 items. The consolidated backlog inserts three items driven by the
addendum and by Decision 3, so some items moved:

| Initial | Consolidated |
|---|---|
| P3-01, P3-02, P3-03 | Unchanged |
| P3-04 (independent reviewer) | P3-06 |
| P3-05 (playbook template) | P3-09 |
| P3-06 (skill and manifest contract; Decision 4 applies here) | P3-07 |
| P3-07 (loop review checklist) | P3-10 |
| P3-08 (audit trail) | P3-11 |

New items: P3-04 (evidence package), P3-05 (agent CLI adapter) and P3-08 (verified skill
distillation).

### 5.4 Ordered backlog

Rules for every item:

- One item per branch (`feat/phase-3-<item>`) or isolated worktree, with one PR each.
- Patterns are re-implemented from scratch in typed Python. No third-party code is copied,
  so no attribution obligations arise.
- No new runtime dependency is added unless an ADR approves it.
- No AI provider SDK is used. Agent CLIs are invoked only through P3-05, under Decision 3.

| Order | Item | Pattern and source evidence | Target in this repository | Gate, ADR and dependencies |
|---|---|---|---|---|
| P3-01 | **Policy as code (fail-closed ceiling)** | `evaluate(action, granted, human_approved)` returns a structured decision, checked in this order: (1) `FORBIDDEN`: deny, approval ignored. (2) The required level exceeds `granted`: deny, approval never raises it. (3) Level 3 without approval: requires approval. (4) Otherwise allow. A path gate (forbidden, denylist, size, allowlist) and forbidden argument patterns, including the Decision 3 bypass flags, run inside step (1). Sources: `tools/loop-gate/src/gate.ts` (#1), the `human_in_the_loop.py` decision literals (#12), pre-execution guardrails in `registries.rs` (#16), the "fail instead of fallback" executor rule in `SECURITY.md` (#18) | `src/harness/actions.py`, `src/harness/policy.py`; exhaustive tests (every action is classified), monotonicity tests (allowed at L implies allowed at L+1), approval-never-raises tests; patterns must match dot-files | ADR 0002 implementing Decision 2; no dependencies |
| P3-02 | **Verifier integrity guard** | Gate files must not be editable by the agent being gated: block edits to existing linter configs, and require that the test count never drops. Sources: `scripts/hooks/config-protection.js` (#5), `SKILL.md` "Beware the agent gaming the proxy" (#10) | P3-01 denylist entries for `scripts/verify.sh`, `.githooks/`, `.github/workflows/`, `[tool.*]` in `pyproject.toml`; a `verify.sh` gate comparing the collected test count against a committed floor | PR updating `QUALITY_GATES.md`; depends on P3-01 |
| P3-03 | **Loop controller with persistent state** | Each iteration starts with fresh context, and state lives on disk. The attempt ledger has a circuit breaker covering max iterations, stagnation, no progress and token budget. The loop stops on a stop file, and the ledger is written atomically. Resume rules: the ledger is bound to its plan, completed steps are never re-dispatched, and the ledger plus `git log` win over recollection. Sources: `context-manager.ts` `checkCircuitBreaker()` (#1), `ralph-loop.sh` `stop.md`/`MAX_ITERATIONS` (#2), `session-locking.md` (#3), principles 4 and 6 (#10), `references/resuming.md` (#17) | `src/harness/loop/state.py` (JSON ledger, `os.replace` atomic write), `src/harness/loop/breaker.py`; pure-function tests with an injected clock | ADR 0003; Level 2 only; every action goes through P3-01 |
| P3-04 | **Deterministic evidence package per PR** | One machine-generated bundle per change: recorded BASE and HEAD SHAs (never `HEAD~1`), commit list, diff stat, full `verify.sh` output with exit code and interpreter, P3-01 decisions, ledger excerpt and reviewer verdict slots. Missing evidence is listed explicitly and never silently omitted. Sources: `scripts/review-package` and `verification-before-completion/SKILL.md` (#17), missing-evidence tracking in `execution-decision-receipts.ts` (#18), the persistent evidence suite in `skills/juez/juzgar.md` (#2) | `src/harness/evidence.py` writing `evidence/<base7>..<head7>.json` plus a Markdown summary for the PR body; golden-file tests | ADR 0004; depends on P3-01 and P3-03 |
| P3-05 | **Agent CLI adapter (Level 3, sandboxed)** | Implements Decision 3. A typed `AgentInvocation` carries the CLI, an allowlisted argument template, a dedicated worktree, a hard timeout and a token/iteration budget taken from P3-03. Every call is a P3-01 Level 3 decision. Bypass flags are `FORBIDDEN`. Tool availability fails closed: an empty or unset allowlist means nothing is callable. One worktree per attempt, discarded on rejection, and output is captured into P3-04. Sources: fresh session per iteration and token-exhaustion detection (#2, `ralph-loop.sh`), whose default bypass flags at lines 386 to 387 are the negative example; native-tool normalization in `src/agents/cli-runner/tool-policy.ts` (#18), whose allow-when-unset default is the negative example; `skills/using-git-worktrees/SKILL.md` and `test-worktree-path-policy.sh` (#17); worktree locks in `lock.ts` (#1) | `src/harness/agents/adapter.py`; tests use a fake CLI binary and never invoke a real agent in CI | ADR 0005; depends on P3-01, P3-03 and P3-04 |
| P3-06 | **Independent reviewer (agents audit agents)** | Generator and reviewer are separate sessions. The reviewer never implements and receives only the P3-04 package plus the binding constraints. It returns two mandatory verdicts, spec compliance and quality, plus findings and "cannot verify" items, which block completion until resolved. The coordinator must not pre-judge findings, and a capped fix loop follows. Missing evidence counts as "not evaluable", never a pass. Sources: SDD `SKILL.md` and `task-reviewer-prompt.md` (#17), `skills/juez/SKILL.md` (#2), the `approve`/`edit`/`reject`/`respond` vocabulary (#12), `evaluator-rubric.md` (#8, idea only) | `src/harness/review.py` (`ReviewRequest`, `ReviewVerdict`); the reviewer runs through P3-05 in a different session, and may use a different model, than the implementer | ADR 0006; depends on P3-04 and P3-05 |
| P3-07 | **Skill and manifest contract** | `SKILL.md` frontmatter constraints and progressive disclosure (#15 `docs/specification.mdx`, `validator.py`); skill size and layout checks (#17 `tests/skill-size/`, `tests/skill-layout/`); a static content scan with rules for literal secrets, dangerous exec, dynamic code execution and exfiltration (#18 `src/skills/security/scanner.ts`); SHA-pinned, HTTPS-only, secret-free manifests (#13 `scripts/validate.py`) | A `verify.sh` gate over `.devin/skills/*/SKILL.md`, introduced together with the first skill | ADR 0007 decides the YAML parser (Decision 4); depends on P3-01 |
| P3-08 | **Verified skill distillation (agents educate agents)** | A P3-03 ledger postmortem or a P3-06 rejection leads to a curator agent proposing a skill or rule change. RED: a baseline scenario fails without the change. GREEN: the scenario passes with it. REFACTOR: close loopholes. P3-06 then reviews it, and it is recorded in an attributed change ledger (actor `agent`, `review`, `curator` or `user`; action; pre-change snapshot; restore). A human approves the merge from the P3-04 package. Sources: `skills/writing-skills/SKILL.md` "NO SKILL WITHOUT A FAILING TEST FIRST" and `testing-skills-with-subagents.md` (#17); `src/skills/workshop-changes/changes.kernel.ts` (#18); with-skill versus baseline reporting in `evals/RESULTS.md` (#10); `skills/maestro/review.md` (#2), whose autonomous rewrites without approval are the negative example | `src/harness/skills/ledger.py`, an eval scenario format and `.devin/skills/`; scenarios that drive real agents are Level 3 through P3-05 and are accepted only with deterministic post-checks and recorded transcripts in P3-04 | ADR 0008; depends on P3-06 and P3-07 |
| P3-09 | **Approval-gated playbook template** | Read-only inventory, then stop for approval, then verify the target exists, then patch, then test before and after, then one focused PR with rollback. Source: `skills/fix-*-vuln/SKILL.md` (#14) | `docs/engineering/PLAYBOOK_TEMPLATE.md`, mapping each step to an `AutonomyLevel` | Docs-only PR |
| P3-10 | **Loop design review checklist** | The seven principles and the review checklist. Source: `references/review-checklist.md` (#10) | A loop-review section in `.github/pull_request_template.md` for PRs touching `src/harness/loop/` | Docs-only PR |
| P3-11 | **Decision and run audit trail** (deferred) | Append-only, schema-versioned event log of policy decisions, invocations, reviews and skill changes, with retention. Sources: ATOF trajectories (#16), `loop-run-log.md` (#1), `src/audit/audit-event-types.ts` (`AUDIT_EVENT_SCHEMA_VERSION`) (#18) | A JSONL writer fed by P3-01, P3-03, P3-05, P3-06 and P3-08 | ADR; scheduled only after P3-08 is merged |

### 5.5 Causal chain to the system objective

| Item | (i) Executable full autonomy | (ii) Cross-agent audit and education | (iii) Zero-code human supervision |
|---|---|---|---|
| P3-01 | Every action gets a machine decision; no human is needed below Level 3 | All agents and reviewers evaluate the same explicit rules | The human approves Level 3 decisions shown with reason and matched paths, and never edits code |
| P3-02 | Closes the main way an autonomous agent "passes" without doing the work | Reviewers can trust gate results, because the gated agent cannot edit the gates | Green gates stay meaningful evidence |
| P3-03 | Unattended multi-iteration runs with budgets, a stop file and resume from the ledger | The ledger of attempts and failures is the raw material for postmortems (P3-08) | Runs stop and escalate instead of looping silently |
| P3-04 | Every run ends with machine-generated proof instead of self-report | Reviewers receive a fixed, complete input, and missing evidence is explicit | The human reads one deterministic package per PR |
| P3-05 | Agents can launch implementer, reviewer and curator agents | Makes separate sessions and models for generator and reviewer possible | Only approved, budgeted, sandboxed invocations run, and bypass flags cannot be expressed |
| P3-06 | A verifier decides completion, not the implementer | Agents audit each other with spec and quality verdicts and a fix loop | The human sees two verdicts plus evidence and approves the merge |
| P3-07 | Skills become loadable, validated contracts | Agent-authored skills are linted and scanned before review | Unsafe skill content is blocked before it reaches a human |
| P3-08 | The harness improves itself between runs | Agents educate each other: postmortem, skill change, RED/GREEN eval, review, ledger | The human approves skill changes on eval evidence and can restore any snapshot |
| P3-09 | Repeatable Level 1 to Level 3 procedures | A shared procedure that reviewers check against | One approval stop per playbook |
| P3-10 | No direct contribution | A shared review checklist for loop PRs | The checklist outcome appears in the PR evidence |
| P3-11 | Long-horizon memory of decisions | Cross-run trend data for distillation | Audit history without reading code |

### 5.6 Where the requested capabilities fit

- **Policy as code** is P3-01, the root dependency. P3-02 hardens it, and every later item
  calls it. P3-05 makes it the only path to an agent CLI.
- **The loop with persistent state** is P3-03. Its controller enforces budgets and
  no-progress detection in code, never in the prompt. It executes agent work only through
  P3-05.
- **The independent reviewer** is P3-06. It consumes the P3-04 evidence package, cannot
  write production code, and is the only path to a "done" state.
- **Cross-agent education** is P3-08. It turns P3-03 and P3-06 failures into skill changes
  that are eval-verified, peer-reviewed, attributed and reversible.

### 5.7 Remaining open items

1. **Decision 1 (open):** approve or reorder P3-01 to P3-11.
2. ADR-level choices deferred by design, all bound by Decisions 2 and 3:
   - **P3-05 approval scope:** per invocation, or per approved plan with an explicit
     invocation count, budget and CLI allowlist. Both keep the strict ceiling.
   - **P3-05 isolation mechanism:** git worktree only, or worktree plus container.
   - **P3-07 YAML parser:** Decision 4.
   - **P3-08:** eval budget and determinism criteria.

## 6. Reproducing This Audit

```bash
gh api repos/<owner>/<repo> --jq '[.full_name, .license.spdx_id, .pushed_at, .stargazers_count]'
GIT_TERMINAL_PROMPT=0 GIT_LFS_SKIP_SMUDGE=1 \
  git -c core.hooksPath=/dev/null clone --depth 1 --no-recurse-submodules \
  https://github.com/<owner>/<repo>.git "$(mktemp -d)/<repo>"
git -C <clone> checkout <HEAD SHA from section 4>  # requires a deeper fetch if upstream moved

# Authorized Addendum (#17, #18): blobless clones; sparse checkout for the 17.6 GB upstream
git -c core.hooksPath=/dev/null clone --depth 1 --no-recurse-submodules --filter=blob:none \
  https://github.com/obra/superpowers.git "$(mktemp -d)/superpowers"
git -c core.hooksPath=/dev/null clone --depth 1 --no-recurse-submodules --filter=blob:none --sparse \
  https://github.com/openclaw/openclaw.git "$(mktemp -d)/openclaw"
gh api repos/openclaw/openclaw/compare/c6d8318d07f5479f5e6a66c548f6bb67b62f1f09...40146bcf19e8bca13f61e7ae2db653629e8f9855 \
  --jq '{status, ahead_by, behind_by, merge_base: .merge_base_commit.sha}'
```

Scores are expert judgments against the anchors in section 2.3. Any re-scoring must cite the
file paths that justify the change, and the weighted totals must be recomputed with the
formula in section 2.3.
