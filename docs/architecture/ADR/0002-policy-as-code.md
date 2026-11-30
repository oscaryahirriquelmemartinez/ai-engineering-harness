# ADR 0002: Policy as Code

- **Status:** Accepted (implemented in P3-01, plan [0001](../../plans/ACTIVE/0001-p3-01-policy-as-code.md))
- **Date:** 2026-11-26
- **Backlog item:** P3-01 ([`docs/audit/audit.md`](../../audit/audit.md) section 5.4)

## Context

Phase 1 encoded autonomy as an ordered `AutonomyLevel` plus `requires_human_approval()`. The
mapping from a concrete action, such as "push a branch" or "invoke an agent CLI", to a level
lived only in prose in `SECURITY.md`. The Phase 2 audit found fail-open defaults in most
harnesses it inspected (`docs/audit/audit.md`, key finding 4). The owner then closed two
decisions:

- **Decision 2:** a strict, fail-closed approval ceiling.
- **Decision 3:** agent CLI invocation is a Level 3 action, and bypass flags are forbidden.

The system objective is full agent autonomy with zero-code human supervision. That needs a
machine-decidable answer for every action, explained well enough that a human can approve
from the explanation alone.

## Decision

1. **Immutable catalog.** `harness.actions.Action` (a `StrEnum`) names every action.
   - `REQUIRED_LEVEL` (a `MappingProxyType`) gives the minimum level of each permitted action.
   - `FORBIDDEN` (a `frozenset`) lists actions no level or approval may unlock: pushing or
     deleting `main`, force pushes, `--no-verify`, rewriting published history, changing
     `git config` or remotes, approval/sandbox bypass flags, tampering with verification gates
     and committing secrets.
   - The two tables form an exhaustive, disjoint partition of `Action`.
   - `required_level()` returns `None` only for forbidden actions and raises `KeyError` for an
     unclassified one, so a catalog gap fails closed.
2. **Pure evaluation.** `harness.policy.evaluate(action, granted, *, human_approved=False)`
   applies four rules in this order and stops at the first match:

   | Order | Condition | Verdict | `missing_requirements` |
   |---|---|---|---|
   | 1 | `action in FORBIDDEN` | `DENY` | `()`, since nothing can satisfy it |
   | 2 | `required > granted` | `DENY` | `("autonomy_level:<REQUIRED>",)` |
   | 3 | Level 3 and `not human_approved` | `REQUIRE_APPROVAL` | `("human_approval",)` |
   | 4 | Otherwise | `ALLOW` | `()` |

   Rule 2 implements Decision 2: `human_approved` never raises `granted` and never overrides
   rule 1.
3. **Deterministic receipts.** Every call returns a frozen, slotted `Decision` with:
   - `action`, `granted`, `required` and `verdict`;
   - a non-empty `reason`, enforced in `__post_init__`;
   - `missing_requirements`, which names exactly what is absent.

   Identical inputs always produce equal receipts. The receipt shape follows the
   missing-evidence decision receipts of `openclaw/openclaw` (audit #18). Its decision
   vocabulary follows `loop-gate` (#1) and LangChain's human-in-the-loop literals (#12).
4. **No I/O.** `actions.py` and `policy.py` import only `enum`, `dataclasses`, `types`,
   `typing` and `collections.abc`. They never touch the filesystem, network, subprocesses,
   environment, clock or randomness. Callers supply every input.
5. **Intentional decoupling from the Bash hook.** `.githooks/pre-push` keeps its own Bash
   implementation of the `main` rules. Python stays off the push hot path, and the hook keeps
   working without a virtual environment. Drift is prevented by tests, not by a shared
   runtime:
   - `tests/unit/test_git_hooks.py` runs the hook and `evaluate()` on the same scenarios
     (push or delete `main`, delete a work branch) and requires the same outcome.
   - `tests/unit/test_actions.py` requires that every Level 3 action and every prohibition is
     stated in `SECURITY.md`.
6. **Reserved extension point: bounded plan-level capability leases.** The owner's preferred
   direction for P3-05 is approval scoped to an approved plan: budget, maximum invocations,
   allowed CLIs and an isolated sandbox. A future lease may only satisfy **rule 3**, as an
   alternative to per-action `human_approved`. It must never be consulted by rules 1 or 2,
   so a lease cannot unlock a forbidden action or exceed the granted level. Adding it is
   reserved for the P3-05 ADR. It would extend `evaluate` with an optional keyword argument
   and report unmet lease limits through `missing_requirements`. P3-01 deliberately does not
   implement it.

## Consequences

- Positive:
  - Every action has one machine decision with a human-readable explanation.
  - The FR-5 invariant (no Level 3 `ALLOW` without approval) and the Decision 2 ceiling are
    proven over the full `Action x AutonomyLevel x {False, True}` matrix.
  - `SECURITY.md` and the catalog cannot drift silently.
- Negative:
  - A new action needs a catalog entry, a `SECURITY.md` statement and the parity table in
    `tests/unit/test_actions.py`, all in the same change.
  - The Bash hook and Python policy remain two implementations, bound only by tests.
- Follow-up:
  - **P3-02** adds the path gate (denylist, size, allowlist) for protected gate files.
  - **P3-03 and P3-05** become the first runtime consumers of `evaluate()`.
  - **P3-05** decides the lease design described above.

## Alternatives considered

- **Allow-lists per caller:** rejected. They scatter policy, and an unlisted action would fail
  open.
- **Approval overrides the ceiling:** rejected by Decision 2.
- **Calling Python from `.githooks/pre-push`:** rejected. It is slower, couples the hook to
  the virtual environment, and adds no guarantee over the parity tests.
- **A policy DSL or external engine (OPA/Rego, YAML rules):** rejected. It adds a dependency
  and a second language for a 25-action catalog that typed Python covers with full static
  checking.
