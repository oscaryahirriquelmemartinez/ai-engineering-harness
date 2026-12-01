# ADR 0003: Verifier Integrity Guard

- **Status:** Accepted (implemented in P3-02, plan [0002](../../plans/ACTIVE/0002-p3-02-verifier-integrity-guard.md))
- **Date:** 2026-11-30
- **Backlog item:** P3-02 ([`docs/audit/audit.md`](../../audit/audit.md) section 5.4)
- **Depends on:** [ADR 0002 Policy as Code](0002-policy-as-code.md)

## Context

P3-01 models gate tampering only as the forbidden action `TAMPER_WITH_VERIFICATION_GATES`.
Nothing mechanical stopped a change from making `scripts/verify.sh` pass without doing the
work. A change could weaken `[tool.ruff]` or `[tool.mypy]`, drop in a `mypy.ini` or
`tests/.ruff.toml` that overrides `pyproject.toml`, skip, xfail or delete tests, or add a
symlink that aliases a gate file under an innocent path. The audit calls this "the agent
gaming the proxy". An autonomous loop is only trustworthy when a green gate still means the
work was done.

## Decision

1. **A stdlib-only guard module.** `src/harness/verifier_guard.py` uses only the standard
   library (`tomllib`, `xml.etree.ElementTree`, `unicodedata`, `os`, `posixpath`). It never
   starts a process, never uses regular expressions and imports nothing from `harness`, so
   CI can run `main`'s copy of it in isolation. All git calls stay in `scripts/verify.sh`,
   which writes a snapshot of `BASE` to a trap-cleaned `mktemp` directory outside the
   repository. Keeping git out of the module also keeps `src/` free of `noqa` (ruff `S603`
   flags every `subprocess` call).
2. **`BASE` resolves fail-closed.** `BASE` is `VERIFY_BASE_REF` when set; a set but empty
   value is an error. Otherwise it is `git merge-base HEAD origin/main`, then
   `git merge-base HEAD main`. `BASE` must be an ancestor of `HEAD`. Any failure exits 2
   with `[base_unresolved]`. CI sets `VERIFY_BASE_REF` through `env` and checks out the full
   history.
3. **Static stage, before lint** (`verifier_guard.py static`):
   - **Anti-weakening.** `[tool.ruff]`, `[tool.mypy]` and `[tool.pytest]` are flattened to
     key paths and compared with `BASE` through `tomllib`. Removing a key, adding or
     widening a silencer (`exclude`, `extend-exclude`, `ignore`, `per-file-ignores`,
     `disable_error_code`, `follow_imports`, `allow_*`, `overrides`, `extend`, ...),
     disabling a strict boolean, or dropping an entry from `select`, `addopts` or
     `filterwarnings` is `config_weakened`. Only listed tightenings pass: adding rules to
     `select`/`extend-select`, enabling `strict`/`warn_*`/`disallow_*`/`xfail_strict`,
     narrowing a silencer, or adding `--strict-markers`/`--strict-config`/`-ra`. Any other
     change is `config_unrecognized_change`: the guard fails closed on what it does not
     understand.
   - **Pinned tables.** `[build-system]` and every `[tool.*]` table other than the three
     above must equal `BASE`, so `[tool.uv.sources]`, `override-dependencies`, an index or
     an in-tree build backend cannot swap the toolchain. The one allowed change is
     `[tool.uv] exclude-newer`, which may only move to an RFC 3339 timestamp at least 7 days
     before the current UTC time; removing it or moving it closer is `config_weakened`.
     Anything else is `config_unrecognized_change`.
   - **Lockfile toolchain.** `uv.lock` at `BASE` is required. Every package must come from
     a registry `BASE` already uses, with every artifact URL on `https` and a host `BASE`
     already uses, or keep the exact non-registry source it had (the editable project).
     `ruff`, `mypy` and `pytest` must be locked exactly once and never at a lower version.
     Violations are `toolchain_changed`.
   - **Start-up hooks.** `sitecustomize` and `usercustomize` modules or packages, in any
     case or form (`.py`, `.pyc`, extension module, directory), are `startup_hook` at any
     depth. uv's editable install puts `src/` on `sys.path` through a `.pth` file, so such a
     module would run inside mypy and pytest.
   - **Shadow configuration.** `ruff.toml`, `.ruff.toml`, `mypy.ini`, `.mypy.ini`,
     `pytest.ini`, `.pytest.ini`, `pytest.toml`, `.pytest.toml`, `setup.cfg`, `tox.ini`,
     `.flake8`, `.coveragerc`, and any `pyproject.toml` outside the root, are rejected at any
     depth, tracked, untracked or ignored. This applies to files, directories and symlinks.
   - **Symlinks.** Every symlink in the working tree, and every mode `120000` entry in the
     index, must resolve inside the repository. It must not point at the repository root,
     at a protected or sensitive path (`pyproject.toml`, `uv.lock`, `.python-version`,
     `.git/`), or at an ancestor of one. A tracked symlink that is no longer a symlink, or
     one that cannot be resolved, is rejected.
   - **Floor.** `tests/TEST_FLOOR` holds ASCII digits only, at least 1, with no leading
     zero. It must not drop below its value at `BASE`.
4. **Test stage, after pytest** (`verifier_guard.py tests`). pytest writes a JUnit report
   with `-o junit_family=xunit2`. The guard requires exactly one `<testsuite>` with strictly
   numeric attributes that match a count of the `<testcase>` children. It then requires
   pytest exit 0, `failures == errors == skipped == 0` (an xfail counts as skipped), and
   `passed >= floor`. Reports with a `DOCTYPE` or `ENTITY` declaration are rejected.
5. **Canonical paths.** Paths and names are compared after NFC, `casefold()` and NFC again,
   and paths after `posixpath.normpath`. This defeats case-insensitive APFS, NFD names and
   `./`, `//` and `a/../` spellings.
6. **Path gate.** `harness.path_gate.evaluate_path_edit(path, granted, *, human_approved)`
   maps an edit of a protected path to `TAMPER_WITH_VERIFICATION_GATES`, which is
   `FORBIDDEN` and denied even with approval. So does an edit of an ancestor of one, or any
   input that is not exactly a valid relative `str`. Other paths map to `EDIT_FILES`. The
   protected paths are `scripts/verify.sh`, `scripts/install-hooks.sh`,
   `src/harness/verifier_guard.py`, `src/harness/path_gate.py`, `tests/TEST_FLOOR`,
   `.githooks/` and `.github/workflows/`. `POLICY_VERSION` is unchanged: no verdict of
   `evaluate()` changes.
7. **Trusted copy in CI.** GitHub runs the workflow of the pull request itself. A separate CI
   step therefore runs the guard as it exists on the target branch
   (`git show origin/main:src/harness/verifier_guard.py`, `python -I -S`) against the PR,
   both stages. On the bootstrap PR that introduces the guard, the step logs a notice and skips.
8. **Hardening of `verify.sh`.** `PYTEST_ADDOPTS` and `PYTEST_PLUGINS` are unset. ruff, mypy
   and pytest receive the root `pyproject.toml` explicitly. The guard runs by file path
   under `python -I -S`. `-I` keeps its directory, `PYTHON*` variables and the user site
   off `sys.path`. `-S` skips `site` entirely, because `-I` alone still processes the
   venv's `.pth` files (uv's editable install adds `src/`) and imports `sitecustomize`.
   Changed protected paths and dependency files are printed as a non-blocking notice for
   reviewers.

## Consequences

- Positive:
  - A green `verify.sh` now implies that the gate configuration is at least as strict as
    on `main`, no shadow configuration exists, no test was skipped and the suite did not
    shrink below the floor.
  - `tests/unit/test_verify_sabotage.py` runs the real `verify.sh` against each attack in
    a mirror repository and requires a specific failure code, plus a green control.
- Negative:
  - Relaxing a gate on purpose takes two reviewed pull requests: first change the guard
    rules, then the configuration. The trusted CI step enforces that order.
  - Adding tests means raising `tests/TEST_FLOOR` by hand (a protected path) in the same
    pull request, otherwise the floor stays lower than the count.
  - The sabotage suite starts many subprocesses and takes about a minute on macOS.
- Residual risks (documented in `SECURITY.md`):
  - A pull request can edit `ci.yml` and remove the trusted-copy step. GitHub Free offers no
    required workflows for private repositories. Human review, rule 8 and the changed-path
    notice are the controls.
  - A `conftest.py` hook can rewrite test outcomes; the cross-checked JUnit counts only
    narrow this. Inline `# noqa` and `# type: ignore` are not tracked by the guard.
  - mypy and pytest run with `site`, so `src/` is on their `sys.path`. A module there named
    like one of their optional imports would run inside them. The guard itself is immune
    (`-S`), and `sitecustomize`/`usercustomize` are rejected.
  - A new PyPI dependency can register a pytest plugin through entry points, like a
    `conftest.py`. The dependency-file notice flags it for review.
  - `policy.py` and `actions.py` are not hard-blocked, because P3-03 and P3-05 will extend
    them.
  - Locally, `VERIFY_BASE_REF` is chosen by whoever runs the script. It must still be an
    ancestor of `HEAD`.

## Alternatives considered

- **Comparing stdout with regular expressions:** rejected. It is fragile, and a test can
  print a fake summary line. JUnit XML is structured and is cross-checked.
- **A denylist of weakening patterns only:** rejected in favour of failing closed on any
  unrecognised change, because a denylist misses new silencers and tool options.
- **Failing `verify.sh` on any diff to a protected path:** rejected. Every legitimate gate
  change, including this one, would be impossible. Agents are stopped by the path gate;
  humans review gate PRs, aided by the notice.
- **Running git from Python:** rejected. It needs `subprocess` in `src/`, which ruff `S603`
  forbids without a suppression.
- **`pull_request_target` to run trusted code:** rejected. It runs with write tokens and
  secrets next to untrusted PR content.
