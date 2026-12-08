# ADR 0007: Independent Reviewer (Agents Audit Agents)

- **Status:** Accepted (implemented in P3-06, Issue #20, plan
  [0008](../../plans/ACTIVE/0008-p3-06-independent-reviewer.md))
- **Date:** 2026-12-05
- **Backlog item:** P3-06 ([`docs/audit/audit.md`](../../audit/audit.md) section 5.4). The audit
  names "ADR 0006"; the shift recorded in [ADR 0008](0008-skill-manifest-contract.md) makes it
  ADR 0007.
- **Depends on:** [ADR 0005 Evidence package](0005-evidence-package.md),
  [ADR 0006 Agent CLI allowlist and runner](0006-agent-cli-argv-allowlist.md),
  [ADR 0004 Loop controller](0004-loop-controller.md)

## Context

Under the zero-code human role (audit section 5.1), a change is done when a verifier says
so, not when its implementer does. Before this ADR, `AgentStepExecutor` marked a loop step
`PASSED` as soon as the agent process exited cleanly: the implementer certified itself. The
audit asks for a reviewer that runs in a separate session, never implements, receives only
the P3-04 evidence package plus the binding constraints, returns two mandatory verdicts
(spec compliance and quality) with findings and "cannot verify" items, treats missing
evidence as "not evaluable", and drives a capped fix loop through a coordinator that does not
pre-judge findings.

The reviewer reads untrusted data: diffs, commit subjects, `verify.sh` output and the code
itself may all carry prompt injection. The harness cannot make a model immune to that, so
every guarantee below is mechanical and does not depend on the model's behaviour.

## Decisions

### 1. Package `harness.review`, stdlib only, pure core

| Module | I/O | Content |
|---|---|---|
| `model.py` | none | `ReviewRequest`, `ReviewVerdict`, `ReviewFinding`, `CannotVerifyItem`, `SlotAssessment`, profiles, `RejectionReason`, decision table |
| `prompt.py` | none | `render_review_prompt(request, nonce)` |
| `parse.py` | none | `parse_review_output(...)`, `review_verdict.schema.json` |
| `apply.py` | none | `apply_verdict(package, verdict, label=...)` |
| `record.py` | writes | `ReviewRecord` (schema 1.0.0) in `evidence/reviews/<record_id>.json` |
| `reviewer.py` | runs | `IndependentReviewer` over the P3-05 `AgentRunner` |
| `gate.py` | ledger | `ReviewGatedStepExecutor` and the capped fix loop |

No dependency and no AI provider SDK is added. The name `ReviewVerdict` belongs to the
structured verdict; the evidence slot enum `harness.evidence.ReviewVerdict` is unchanged and
is re-exported here as `SlotVerdict`.

### 2. Bounded input and passive evidence (D1)

- `ReviewRequest` has exactly two fields, `package` (an `EvidencePackage`) and
  `constraints` (1 to 50 `BindingConstraint`, ids `C1..Cn`, redacted). Both review slots must
  be pending, so the reviewer never sees an earlier verdict. There is no field through which
  implementer history, transcripts or reasoning could travel, and the prompt is a pure
  function of `(request, nonce)`. The ledger block omits attempt summaries and fingerprints.
- Each artifact (constraints, package identity, commits, diff stat, `verify.sh` run,
  policy decisions, ledger, blocking missing evidence) is one JSON value encoded with
  `ensure_ascii=True` (no raw newline, control, bidi or homoglyph character survives),
  alone on a line between `<<<HARNESS-DATA-<nonce> name=<block>>>>` and
  `<<<END-HARNESS-DATA-<nonce>>>>`. The nonce is 128 random bits drawn after the package is
  sealed; rendering fails if it occurs in any payload.
- The prompt is one argv operand, which `evaluate_argv` caps at 65,536 characters. It is
  kept within 60,000 characters by sending the longest tail of the `verify.sh` output that
  fits, with the number of omitted characters and the SHA-256 of the full output. A prompt
  that does not fit without any output is refused (`prompt_too_large`).
- The reviewer reads the code in its worktree (point 4); repository files are not fenced,
  and the prompt says they are untrusted data too.

### 3. Strict, fail-closed output contract (D1)

The verdict is the JSON object between a line that is exactly
`BEGIN-HARNESS-REVIEW-VERDICT-<nonce>` and a line that is exactly
`END-HARNESS-REVIEW-VERDICT-<nonce>`. The prompt only describes these markers inline, so an
echoed prompt never forms a block, and evidence cannot forge one because it cannot know the
nonce. `parse_review_output` checks, in order, and the first failure is the rejection:

| Stage | Rejection reasons |
|---|---|
| Run | `timed_out`, `run_failed` (any other status than `completed`), `output_truncated`, `secret_in_output` (the run's redaction removed a secret), `sandbox_not_clean`, `wrong_base`, `worktree_modified`, `session_reuse` |
| Envelope (`claude` only) | `malformed_json` (stdout is not exactly one strict JSON object with `"type": "result"`, a boolean `is_error` and a string `result`), `run_failed` (`is_error` true, or a `subtype` other than `success`), `secret_in_output` (the decoded `result` still holds a secret, e.g. behind JSON escapes) |
| Block | `no_verdict_block`, `multiple_verdict_blocks`, `block_too_large` (over 256 KiB) |
| JSON | `duplicate_key` (the `object_pairs_hook` of `load_json_strict`), `malformed_json` (also `NaN`, `Infinity`), `key_order`, `schema_violation` (schema and length bounds) |
| Contract | `inconsistent_decision`, `unredacted_content`, `digest_mismatch`, `unknown_constraint`, `pass_with_missing_evidence`, `approve_with_failing_verify` |

The top-level keys must appear exactly as `schema_version, package_digest, justification,
spec_compliance, quality, findings, cannot_verify, decision`, and each assessment as
`rationale, verdict`: the justification is mechanically written before every verdict.

`claude` runs with `--output-format json`, so its stdout is the CLI's result envelope
(`{"type": "result", "is_error": false, "result": "<text>", "usage": {...}, ...}`). When the
run's own argv asked for it (`ReviewerObservation.json_envelope`, derived by `from_record`),
the envelope is unwrapped before the block search and only its `result` text is searched;
a malformed or error envelope is rejected and never falls back to the raw stdout. Plain-text
output (`codex`, or an observation built without the flag) is searched as is.

### 4. Decision table (D1)

With B a blocking finding (`critical` or `important`), CV a `cannot_verify` item, and the
slot verdicts `pass`, `fail` or `not_evaluable`:

- `fail` needs a blocking finding in that slot; `pass` allows no blocking finding and no
  CV item in that slot; `not_evaluable` needs a CV item in that slot.
- A spec compliance finding must cite an existing constraint id.
- `approve` only if both verdicts are `pass` and there is no CV item; `edit` only if a
  verdict is `fail` and none is `not_evaluable`; `reject` only if a verdict is `fail`;
  `respond` only if a verdict is `not_evaluable` or a CV item exists.
- Missing evidence other than the pending review slots forbids any `pass` (so it is
  `not_evaluable`, never `pass` or `approve`); a `verify.sh` run that failed forbids
  `approve`.

The harness never rewrites, upgrades or downgrades a verdict: a violation rejects the whole
output. An exhaustive test checks every combination against an independent oracle.

### 5. Evidence integration (D2)

`EVIDENCE_SCHEMA_VERSION` stays "2" and `harness.evidence` is unchanged. `apply_verdict`
replaces the two pending slots through the public API (`dataclasses.replace`,
`derive_missing_evidence`, `EvidencePackage(...)`, which re-validates schema, redaction and
invariants): the slot verdict is the assessment verdict, the reviewer is
`<binary>:<model|default>:run-<12 hex>`, findings and CV items become one deterministic line
each. A rejected output leaves both slots pending. The full verdict, the rejection, the
request and package digests, the nonce and the prompt digest are kept in a `ReviewRecord`,
written to `evidence/reviews/<record_id>.json` under the records root
(`ReviewerConfig.records_root`, else `RunnerConfig.records_root`, else the repository root;
absolute, existing and symlink-free). The record id is the reviewer's run id (or a
random id for a review refused before any process started) and must be exactly 32 lowercase
hex characters, so it cannot contain `/`, `\` or `..`. The target passes the P3-02 path gate,
the real path of the directory must be exactly `<records root>/evidence/reviews`, and the write is
atomic (`mkstemp` in the same directory, mode 0600, `fsync`, `os.replace`).

### 6. Independence and read-only execution (D3)

- **Separate session.** Every review is a new `AgentRunner.run`: a new random run id, run
  root, confined `HOME` and agent configuration, and a new detached worktree. The catalog
  allows no resume or continue flag. The reviewer's run id must not be one of the
  implementer's run ids nor a state fingerprint of the package ledger (`session_reuse`).
- **Distinct profile.** `IndependencePolicy.require_distinct_profile` (default `True`)
  refuses a reviewer whose `(binary, model)` pair equals the implementer's: a different
  binary, or the same binary with a different model, is required; `None` (the CLI default
  model) counts as a model value. `require_distinct_binary` (default `False`) additionally
  refuses the same binary. A violation is `independence_violation`, before anything runs.
- **Read-only argv, built in code.** `claude -p --permission-mode plan --output-format json
  --restricted --strict-mcp-config --setting-sources user --disable-slash-commands
  --max-turns N [--model M] <prompt>` or `codex exec --sandbox read-only --ask-for-approval
  untrusted [--model M] <prompt>`. It is issued with `AgentInvocation.issue` at Level 3 under
  the plan lease; the issued argv must equal the built one (`invocation_denied` otherwise).
- **`gemini` is excluded in v1.** The P3-05 catalog allows `gemini` only
  `--approval-mode default`, which has no read-only meaning; `--approval-mode plan` or a
  sandbox flag would be a catalog change with a `CATALOG_VERSION` bump in its own reviewed
  change. Without a read-only mode, a `gemini` reviewer would rely only on the post-run
  checks below, which detect writes but do not prevent them. `ReviewerProfile` accepts only
  `claude` and `codex`.
- **Clean before and after.** Before the run, the repository must be at the package HEAD
  with an empty `git status --porcelain=v1 --untracked-files=all` (`worktree_not_ready`).
  The reviewer's worktree is detached at the package HEAD (`wrong_base` otherwise). After the
  run, the repository HEAD and status must be identical, the worktree HEAD must be unchanged,
  `git diff --numstat` must be empty, and `git status --ignored` of the worktree must list
  nothing, so creating, modifying or deleting any file (in `evidence/` too), or committing,
  is `worktree_modified`.
- **Own records after the check.** The reviewer runs `AgentRunner` with `write_records`
  off and writes the `AgentRunRecord` itself only after the post-run repository state is
  measured, so the harness's own record never reads as a reviewer modification. With the
  default records root (the repository), the records then make the repository dirty for the
  next round unless `/evidence/` is ignored; a records root outside the repository lets
  consecutive rounds run against an audited worktree that does not ignore it.

### 7. Capped fix loop and neutral coordinator (D4)

`ReviewGatedStepExecutor` implements the P3-03 `StepExecutor` protocol without changes to
`harness.loop`. It wraps the implementer, collects the package (`evidence_source`), builds
the request (`constraints_for`) and reviews it. Only `approve` produces a `PASSED` attempt,
which is what completes a step. The state lives in the attempt fingerprint:

| Outcome | Attempt | Fingerprint |
|---|---|---|
| `approve` | `PASSED` | `review:approve:<record_id>` |
| `edit`, rounds left | `FAILED` (re-dispatched) | `review:edit:<record_id>` |
| `edit` at `max_fix_rounds` | `BLOCKED` | `review:escalated:fix_cap` |
| `reject` / `respond` | `BLOCKED` | `review:escalated:reject` / `respond` |
| rejected output (incl. timeout) | `BLOCKED` | `review:escalated:invalid:<reason>` |
| HEAD mismatch, invalid request, unreadable record | `BLOCKED` | `review:escalated:head_mismatch` / `request_invalid` / `record_unavailable` |

After an escalation the next call returns the same `BLOCKED` fingerprint without starting
any process, so the `stagnation` breaker halts the loop. `max_fix_rounds` is 1 to 5
(default 3), every run has the mandatory `RunLimits` timeout, attempts record implementer
plus reviewer tokens, and `max_iterations`, `no_progress` and the lease budget still apply:
the loop cannot run forever. The coordinator is neutral: a fix round receives a `FixBrief`
with every finding and every CV item of the previous review, in order, with the reviewer's
severities, rendered as a fenced data block (`render_fix_brief`).

## Consequences

- Positive: completion is decided by an independent, read-only reviewer; every failure has a
  deterministic `RejectionReason`, and no malformed, partial, timed-out or secret-bearing
  output can become `approve`.
- Positive: the evidence contract and the loop are unchanged; existing packages and ledgers
  stay valid.
- Negative: the slot strings are a lossy view; the structured verdict lives in the review
  record.
- Positive: `claude` reviews report measured tokens (input, output and prompt-cache) from
  the JSON envelope instead of being charged their full `max_tokens`; `codex` text output is
  still charged in full.
- Negative: `AgentStepExecutor` still marks `PASSED` on its own; loops that need P3-06 must
  wrap the implementer in `ReviewGatedStepExecutor`.
- Negative: an escalation costs up to `max_stagnant_attempts - 1` empty iterations before
  the loop halts.
- Residual risk: the reviewer reads unfenced repository files. Containment does not depend
  on the model: read-only flags, the post-run checks, the strict contract and a lease that
  covers only `invoke_agent_cli`.
- Residual risk: the `codex` argv (`--sandbox read-only --ask-for-approval untrusted`) matches
  the P3-05 catalog but has not been live-verified against an installed `codex` binary.
  `profile.max_turns` is passed to `claude` only (`--max-turns`) and is a no-op for `codex`.
- Closed follow-up (hardening, `CATALOG_VERSION` 1.1.0): the `claude` reviewer is confined
  with four flags, each confirmed in `claude --help` of Claude Code 2.1.337:
  `--restricted` (removes the command-running tools and `WebFetch`, ignores user, project and
  local settings files, confines the file tools to the working directories),
  `--strict-mcp-config` (no `--mcp-config` is ever passed, so no MCP server loads and a
  repository `.mcp.json` is inert), `--setting-sources user` (project and local settings,
  and the hooks they define, are not read; the `user` source is the empty confined
  `CLAUDE_CONFIG_DIR`) and `--disable-slash-commands` (no skills or commands). The catalog
  allows each exactly once; `--setting-sources` accepts only `user`, and `--settings`,
  `--mcp-config` and `--add-dir` stay bypass flags. `build_env` also sets
  `PYTHONDONTWRITEBYTECODE=1` as an invariant, so a Python process in the reviewer's worktree
  cannot create `__pycache__` or `.pyc` files. The flags were verified against the help text;
  no real `claude` run is part of the tests (they use fake binaries).
- Residual risk: `codex` has no confinement flag beyond `--sandbox read-only
  --ask-for-approval untrusted`, and none is claimed or catalogued, because no `codex` binary
  was inspected. Any further `codex` flag needs its own verification and catalog change.

## Alternatives considered

- **Embedding diff hunks in the prompt:** rejected; a medium diff exceeds the argv limit.
- **Evidence schema v3 with typed findings:** rejected; it would break v2 packages and the
  golden files without need, since the review record keeps the structure.
- **A `REVIEW_ESCALATION` breaker reason:** rejected for now; it would change ADR 0004.
- **Retrying the reviewer on invalid output:** rejected; escalating is simpler and fail-closed.
