# ADR 0005: Deterministic Evidence Package per Change (P3-04)

- **Status:** Accepted
- **Date:** 2026-12-02
- **Backlog item:** P3-04 (renumbered from ADR 0004 in `docs/audit/audit.md`, because P3-03
  took ADR 0004)
- **Depends on:** P3-01 (`harness.policy`), P3-02 (`harness.path_gate`), P3-03
  (`harness.loop`)

## Context

Under the zero-code human role (audit section 5.1), the human approves a change from
evidence, not from code. P3-06 reviewers will receive only that evidence. The evidence must
therefore be complete, reproducible, explicit about what is missing, and safe to paste into
a pull request: it must not carry secrets, personal data, internal paths or raw stack traces.

## Decisions

1. **Zero runtime dependencies; the JSON Schema is the contract.** The owner chose stdlib
   validation over Pydantic v2, keeping ADR 0004's zero-dependency rule.
   `src/harness/evidence/evidence.schema.json` (JSON Schema Draft 2020-12) is the single
   structural contract. `harness.evidence.schema.validate` implements exactly the keywords
   that schema uses (`SUPPORTED_KEYWORDS`). It meta-validates every schema node first and
   rejects any other keyword, so it never half-checks a schema it does not understand. JSON
   types match exactly: `bool` is not `integer`, `1.0` is not `integer`, and `NaN` is not a
   `number`. Untrusted bytes are decoded with `load_json_strict`, which rejects duplicate
   keys, `NaN`/`Infinity` and invalid UTF-8.
2. **Reuse, never duplicate, the P3-01 and P3-03 contracts.** Receipts are stored as
   `Decision.to_dict()` and rebuilt with `harness.loop.state.decision_from_dict`. The ledger
   excerpt is `LoopLedger.to_dict()`, rebuilt with `LoopLedger.from_dict`. Git calls go
   through P3-03's bounded, non-interactive `run_git` (now public), and authorization goes
   through `authorize_loop_action`. Tests pin the schema's required keys to these
   `to_dict()` outputs, so the two cannot drift apart silently.
3. **Valid by construction.** `EvidencePackage.__post_init__` runs the schema, the redaction
   check, the reused P3-01/P3-03 parsers and the semantic invariants. The invariants are:
   - Commits run oldest first and end at HEAD, never repeat and never include BASE. An empty
     list requires BASE == HEAD.
   - Files are sorted and unique, and the diff totals are derived from them.
   - `verify.passed` equals `exit_code == 0`, and `verify.head_sha` equals HEAD.
   - There are exactly two review slots, `spec_compliance` then `quality`.

   `package_digest` (`sha256:` over canonical JSON) is computed, never stored. `from_dict`
   also requires the input to be canonical, so a re-serialized package reproduces its bytes.
4. **Missing evidence is derived, not declared.** `missing_evidence` must equal
   `derive_missing_evidence(...)` exactly. An entry is required for each of these conditions:
   - No commits.
   - `verify.sh` not run, its interpreter line missing, its output truncated, or the working
     tree dirty when it ran.
   - No P3-01 receipts.
   - No ledger.
   - A review slot pending or `not_evaluable`, or carrying `cannot_verify` items.

   A producer cannot omit an entry, and a reader can trust that the list is complete. A
   failing `verify.sh` is evidence, not missing evidence.
5. **Redact before anything else, deterministically.** `Redactor` runs fixed rules in a fixed
   order:
   1. Python tracebacks keep only a frame count and the final exception line.
   2. Known absolute paths, such as the repository root, become `<repo>`.
   3. Secrets: private keys, GitHub, GitLab, OpenAI, Anthropic, AWS, Slack, Google, npm and
      PyPI tokens, JWTs, `Bearer`/`Basic` credentials, URL userinfo, and `key=value`
      assignments to secret-like names.
   4. E-mail addresses.
   5. Temporary directories and per-user home directories.

   Placeholders never match a rule, so redaction is idempotent. The package records only
   per-kind counts. Every constructed package is checked with `find_unredacted`, so one that
   still holds a match cannot exist. Commits carry the id and subject only: author names and
   e-mails are never collected. Output over 1,000,000 characters is truncated after
   redaction (so no secret is split into an unrecognizable fragment), with an explicit marker
   and a `verify.output` missing-evidence entry.
6. **Recorded BASE, never `HEAD~1`.** `EvidenceRequest.base_ref` is required. BASE and HEAD
   are resolved once to full object ids, and BASE must be an ancestor of HEAD. `verify.sh`
   runs only when HEAD is the checked-out commit, with `VERIFY_BASE_REF` set to the recorded
   BASE, so the integrity guard judges the same range the package names.
7. **Level 2 only, every step authorized.** The collector reads (`READ_REPOSITORY`), runs
   `verify.sh` (`RUN_LOCAL_TOOLING`) and writes (`EDIT_FILES`), always at or below
   `EXECUTE_LOCAL`. Both output paths go through `harness.path_gate.evaluate_path_edit`
   after `realpath`, both when the package is collected and again before writing. A package
   can therefore never be written into `.github/workflows/`, `.githooks/` or another gate
   path, even through a symlinked directory. The receipts are sealed into the package.
   Writes are atomic (`mkstemp`, `fsync`, `os.replace`).
8. **No clock, no randomness.** The package holds no generation timestamp. Equal inputs give
   byte-identical JSON and Markdown, which the golden-file tests pin.

## Consequences

- `python -m harness.evidence --base origin/main` writes `evidence/<base7>..<head7>.json`
  and a Markdown summary for the pull request body. `/evidence/` is git-ignored.
- P3-05 can add agent transcripts as new evidence fields under a new `schema_version`.
- P3-06 receives the package and fills the two review slots. A pending or `not_evaluable`
  slot keeps an entry in `missing_evidence`, so a change with missing evidence is never
  presented as passed.
  [ADR 0007](0007-independent-reviewer.md) fills them through the public API without changing
  the schema version.
- Redaction is pattern-based. An unknown token format with no secret-like key name next to
  it is not caught. Adding a rule is a contract change covered by the redaction tests.
