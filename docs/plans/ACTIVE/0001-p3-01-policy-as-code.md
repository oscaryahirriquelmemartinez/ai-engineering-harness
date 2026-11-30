# Plan 0001: P3-01 Policy as Code

- **Phase:** 3 (iterative construction), first backlog item
- **Branch:** `feat/p3-01-policy-as-code`
- **ADR:** [0002 Policy as Code](../../architecture/ADR/0002-policy-as-code.md)
- **Source of truth:** [`docs/audit/audit.md`](../../audit/audit.md) sections 5.2 to 5.7

## Ratified inputs

The project owner has ratified the following:

1. **Phase 2 closure.** The audit merged into `main` at `be2cc5f`.
2. **Decision 1.** The backlog order `P3-01 -> P3-11` stands as written in `docs/audit/audit.md`
   section 5.4, including the renumbering that moves Decision 4 to P3-07.
3. **Decision 2.** The approval ceiling is strict and fail-closed: `human_approved=True` only
   unlocks Level 3 actions inside the `granted` level. It never raises `granted` and never
   overrides `FORBIDDEN`.
4. **Decision 3.** Agent CLI invocation is a Level 3 action. Approval and sandbox bypass flags
   are `FORBIDDEN`.
5. **Strategic direction for P3-05.** Approval will later be scoped to a bounded plan, covering
   budget, maximum invocations, allowed CLIs and an isolated sandbox. P3-01 must stay
   extensible for this without weakening the ceiling. P3-01 does not implement it.
6. **Versioning.** The root package moves from `0.1.0` to `0.2.0`, with no third-party
   dependencies and no AI SDKs.

## Scope

| Deliverable | Content |
|---|---|
| `src/harness/autonomy.py` | `AutonomyLevel` and `requires_human_approval`, moved unchanged out of `__init__.py` so that `actions.py` can import them without a cycle |
| `src/harness/actions.py` | `Action(StrEnum)` catalog; `REQUIRED_LEVEL` (immutable `MappingProxyType`) and `FORBIDDEN` (`frozenset`), which form an exhaustive, disjoint partition of `Action`; `required_level()` |
| `src/harness/policy.py` | `Verdict(StrEnum)`; frozen, slotted, self-validating `Decision` receipt with `missing_requirements`, `human_approved`, `rule`, `policy_version`, `schema_version` and `to_dict()`; pure, total `evaluate()` that denies invalid input and internal errors, with the fail-closed precedence of ADR 0002 |
| `src/harness/__init__.py` | Re-exports the public surface; `__version__ = "0.2.0"` |
| `pyproject.toml`, `uv.lock` | Version `0.2.0`; the lockfile diff is limited to the root package version |
| `tests/unit/test_actions.py`, `tests/unit/test_policy.py` | Partition, the full `Action x AutonomyLevel x {False, True}` matrix, monotonicity, immutability, and parity with `SECURITY.md` |
| `tests/unit/test_git_hooks.py` | Behavioral parity: `.githooks/pre-push` and `evaluate()` both reject pushes and deletions of `main` |
| Docs | ADR 0002; `PRD.md` (Phase 2 complete, FR-6, FR-7); `SYSTEM_ARCHITECTURE.md`; `SECURITY.md`; `AGENTS.md` (80 lines at most); `README.md` |

## Non-goals

- **No I/O.** `actions.py` and `policy.py` never touch the filesystem, network, subprocesses,
  environment, clock or randomness.
- **No runtime consumer.** Nothing calls `evaluate()` yet. P3-03 and P3-05 will.
- **No plan-level approval leases.** The extension point is reserved in ADR 0002 and designed
  in the P3-05 ADR.
- **No path gate.** The denylist, size and allowlist checks over changed paths, listed in
  audit section 5.4, move to P3-02, which first needs the protected gate paths. P3-01 models
  gate tampering as the action-level prohibition `TAMPER_WITH_VERIFICATION_GATES`.
- **No change to the Bash `pre-push` hook.** Parity is enforced by tests instead (ADR 0002).
- **No new dependency, gate or CI change.**

## Exit criteria

1. **Local and CI gates.** `./scripts/verify.sh` exits 0 locally and in CI (`Quality gates`)
   on Python `3.12.16`, with `mypy --strict` and `ruff` clean and no `type: ignore` or `noqa`
   in `src/`.
2. **Partition.** Every `Action` member is in exactly one of `REQUIRED_LEVEL` or `FORBIDDEN`.
3. **Full matrix.** It holds the following:
   - No Level 3 action returns `ALLOW` without approval (FR-5).
   - Every `FORBIDDEN` action returns `DENY` even at `EXTERNAL_SIDE_EFFECTS` with approval.
   - When the required level exceeds `granted`, approval never yields `ALLOW` or
     `REQUIRE_APPROVAL`.
   - Verdicts are monotonic across levels, `missing_requirements` is exact, and `reason` is
     never empty.
   - Malformed inputs (non-bool approval, non-`Action` action, non-`AutonomyLevel` level)
     and internal errors return `DENY`, never an exception.
   - The 16 permitted levels and 10 forbidden actions match an independent golden table.
4. **Parity.** The Level 3 list and prohibitions in `SECURITY.md` match the catalog, and
   `.githooks/pre-push` and `evaluate()` agree on `main`.
5. **Lockfile.** `git diff uv.lock` shows only `0.1.0 -> 0.2.0` for the root package.
6. **Review.** PR #3 is open against `main` with `Quality gates` green and is merged only by a
   human.
