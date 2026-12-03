# Plan 0007: P3-07 Skill and Manifest Contract

- **Phase:** 3 (iterative construction), seventh backlog item
- **Branch:** `feat/p3-07-skill-contract`
- **ADR:** [0008 Skill and Manifest Contract](../../architecture/ADR/0008-skill-manifest-contract.md)
- **Source of truth:** [`docs/audit/audit.md`](../../audit/audit.md) section 5.4, row P3-07
- **Depends on:** P3-01 (`harness.policy`; ADR 0002 rule 4 sets the purity rule)

The plan number follows the backlog number (plans 0001 to 0004 are P3-01 to P3-04).

## Owner constraints

1. These files are not touched: `src/harness/loop/`, `src/harness/evidence/`, `scripts/verify.sh`,
   `.github/workflows/ci.yml`, `src/harness/verifier_guard.py`, `src/harness/path_gate.py`,
   `pyproject.toml`, `uv.lock`, `tests/TEST_FLOOR`, `scripts/install-hooks.sh`,
   `.githooks/`, `docs/audit/audit.md` and `src/harness/__init__.py`.
2. Zero new dependencies: Python 3.12 standard library only.
3. Wiring the validator into `scripts/verify.sh` is deferred to a follow-up (ADR 0008,
   decision 8).
4. Frozen, slotted, keyword-only dataclasses for every data type; `mypy --strict` and
   `ruff` clean; no inline suppression comments anywhere.

## Scope

| Deliverable | Content |
|---|---|
| `src/harness/skills/model.py` | `Code` catalog, `Severity`, exhaustive `SEVERITY`, `Finding`, `Report`, `TreeEntry`, `CONTRACT_VERSION` |
| `src/harness/skills/frontmatter.py` | Strict YAML-subset parser, schema, links, layout and budgets |
| `src/harness/skills/scanner.py` | Ordered, bounded, redacting content rules |
| `src/harness/skills/manifest.py` | Fail-closed `manifest.json` validator and tree integrity |
| `src/harness/skills/__init__.py` | Public API, `snapshot_tree`, `validate_skills_tree`, `main` (the only I/O) |
| `src/harness/skills/__main__.py` | `python -m harness.skills ROOT [--json]` |
| Tests | `tests/unit/test_skill_contract.py`: valid trees, every parser verdict, every scanner rule with positive and negative examples, manifest rules, real-filesystem integrity cases, robustness and determinism, model invariants, one reproducer per code, documentation parity, purity, command line |
| Docs | ADR 0008, this plan, `SYSTEM_ARCHITECTURE.md`, `SECURITY.md`, `PRD.md` (FR-11), `AGENTS.md` |

## Non-goals

- No change to `scripts/verify.sh` or CI: the validator is not a gate yet.
- No `.devin/skills/` content: the first real skill comes with the wiring follow-up.
- No version bump: `pyproject.toml` is out of scope, so the package stays at 0.3.0.
- No change to `tests/TEST_FLOOR`: it is a protected gate path, so a human raises it.
- No fetching of manifest sources and no execution of anything the validator reads.

## Exit criteria

1. `./scripts/verify.sh` exits 0.
2. `harness.skills` imports only the standard library; `model`, `frontmatter`, `scanner`
   and `manifest` import no I/O module and never call `open`.
3. Every `Code` has a severity, a reproducer in the tests and an entry in ADR 0008.
4. Every scanner rule has a positive and a negative example; no finding contains matched
   text.
5. A symlink, FIFO, shadow file, non-UTF-8 file or NUL byte never reaches the scanner.
6. `validate_skills_tree` never raises and returns equal reports for equal trees.
7. `AGENTS.md` stays at 80 lines or fewer.
