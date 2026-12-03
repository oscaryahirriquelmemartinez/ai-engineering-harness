# Plan 0004: P3-04 Deterministic Evidence Package per Change

- **Status:** Active
- **Branch:** `feat/p3-04-evidence-package`
- **Source of truth:** `docs/audit/audit.md` section 5.4, row P3-04
- **ADR:** `docs/architecture/ADR/0005-evidence-package.md`
- **Depends on:** P3-01 (`harness.policy`), P3-02 (`harness.path_gate`), P3-03
  (`harness.loop`)

## Owner decisions

1. Boundary validation uses a committed JSON Schema (Draft 2020-12) checked by a stdlib
   validator, not Pydantic: zero runtime dependencies (ADR 0004, decision 1).

## Scope

| Deliverable | Content |
|---|---|
| `src/harness/evidence/evidence.schema.json` | Structural contract of a package |
| `src/harness/evidence/schema.py` | Strict validator for exactly the keywords used, schema meta-validation, `load_json_strict`, canonical and pretty JSON |
| `src/harness/evidence/redaction.py` | Ordered, idempotent redaction of tracebacks, known paths, secrets, e-mails, temporary and home paths; `find_unredacted` |
| `src/harness/evidence/package.py` | `EvidenceInputs`, `EvidencePackage` (valid by construction, computed digest), `derive_missing_evidence`, pure `assemble_evidence_package` |
| `src/harness/evidence/markdown.py` | Deterministic pull request summary; untrusted text only inside code spans or fences |
| `src/harness/evidence/collect.py` | Level 2 collection: git (`run_git`), `verify.sh` (`VERIFY_BASE_REF`), ledger (`load_ledger`), path-gated atomic writes |
| `src/harness/evidence/__main__.py` | `python -m harness.evidence --base <ref>` |
| `src/harness/loop/controller.py` | Exports `run_git` and `is_safe_revision` for reuse (no behaviour change) |
| Tests | `test_evidence_schema.py`, `test_evidence_redaction.py`, `test_evidence_package.py` (golden JSON and Markdown in `tests/unit/golden/`), `test_evidence_collect.py` (throwaway git repositories, fake `verify.sh`, CLI) |
| Docs | ADR 0005, this plan, `SYSTEM_ARCHITECTURE.md`, `SECURITY.md`, `PRD.md` (FR-10), `AGENTS.md`, `.gitignore` (`/evidence/`) |

## Package contents

BASE and HEAD as full object ids, commits (id and subject), `git diff --numstat` rows with
totals, the `verify.sh` run (exit code, `passed`, interpreter, attested HEAD, clean-tree
flag, redacted output, truncation), P3-01 receipts, the P3-03 ledger, two reviewer verdict
slots, the derived missing-evidence list, redaction counts and `package_digest`.

## Out of Scope

- Filling reviewer verdicts (P3-06) and agent transcripts (P3-05).
- Publishing the package to a pull request: opening or editing a pull request is Level 3.
- Raising `tests/TEST_FLOOR`: it is a protected gate path, so a human raises it.

## Verification

- During development: `uv run pytest tests/unit/test_evidence*.py`,
  `uv run mypy src/harness/evidence* tests/unit/test_evidence*.py`, `uv run ruff check`.
- Once at the end: `./scripts/verify.sh` exits 0.
