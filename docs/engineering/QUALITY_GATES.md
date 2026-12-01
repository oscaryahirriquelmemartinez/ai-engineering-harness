# Quality Gates

All gates run through `scripts/verify.sh`, locally and in CI. A change is mergeable only when
the script exits 0.

## Gates

| Order | Gate | Command | Fails when |
|---|---|---|---|
| 0 | Lockfile | `UV_LOCKED=1` | `uv.lock` is out of date with `pyproject.toml` |
| 0 | Interpreter | `uv run python --version` (`UV_PYTHON_PREFERENCE=only-managed`) | Version differs from `.python-version` (`3.12.16`) |
| 0 | Shell syntax | `bash -n` on `verify.sh`, `install-hooks.sh`, `.githooks/pre-push` | Any script has a syntax error |
| 0 | BASE | `VERIFY_BASE_REF`, else `git merge-base HEAD origin/main`, else `main` | `BASE` is empty, unknown, not an ancestor of `HEAD`, or lacks `pyproject.toml` or `uv.lock` (exit 2) |
| 1 | Verifier integrity (static) | `python -I -S verifier_guard.py static` | `[tool.ruff]`, `[tool.mypy]` or `[tool.pytest]` weakened or changed in an unrecognised way; `[build-system]` or any other `[tool.*]` changed (only `exclude-newer` may move, to at least 7 days ago); `uv.lock` takes a package from a non-`BASE` registry, host or source, or downgrades `ruff`, `mypy` or `pytest`; shadow config or `sitecustomize`/`usercustomize` anywhere; unsafe symlink; a `.py`, `.pyi` or `.ipynb` file gains a file-wide suppression (`# ruff:`, `# flake8:`, `# mypy:`, module-level PEP 484 ignore) absent from its `BASE` copy; `tests/TEST_FLOOR` invalid or lower than at `BASE` |
| 2 | Lint | `uv run ruff check --config pyproject.toml .` | Any enabled ruff rule is violated |
| 3 | Format | `uv run ruff format --check --config pyproject.toml .` | Any file is not ruff-formatted |
| 4 | Types | `uv run mypy --config-file pyproject.toml` | Any strict-mode type error in `src` or `tests` |
| 5 | Tests | `uv run pytest -v -c pyproject.toml --junitxml=<tmp>` | Collected by gate 6 |
| 6 | Verifier integrity (tests) | `python -I -S verifier_guard.py tests` | pytest exit code is not 0, or the JUnit report shows any failure, error, skip or xfail, or fewer passed tests than `tests/TEST_FLOOR` |

The script uses `set -euo pipefail`, so the first failing gate stops execution (pytest's
exit code is captured and judged by gate 6). The same script runs in CI and in
`.githooks/pre-push` before every work-branch push. Temporary files (the `BASE` snapshot and
the JUnit report) live in a `mktemp` directory that a `trap` removes on exit. On pull
requests CI also runs the guard copy from the target branch, in a separate job on its own
runner that executes no code from the pull request and reads its pytest report as data;
the required `Quality gates` check passes only when both `verify.sh` and that job pass
(ADR 0003).

## Verifier integrity guard

`src/harness/verifier_guard.py` is stdlib-only and fails closed
([ADR 0003](../architecture/ADR/0003-verifier-integrity-guard.md)). Exit 1 means a
violation and exit 2 unusable input. Every message has the form
`verifier-guard: FAIL [<code>] <path>: <detail>`. Changed protected paths and changed
dependency files (`pyproject.toml`, `uv.lock`, `.python-version`) are printed as `NOTICE`
lines for reviewers. The guard runs under `python -I -S`: without `site`, neither uv's
editable `.pth` (which puts `src/` on `sys.path`) nor a `sitecustomize` can run inside it.

### Test floor

`tests/TEST_FLOOR` holds the minimum number of passing tests. It may only rise. When a pull
request adds tests, raise the floor in the same pull request to the new count reported by
`uv run pytest -q`. Lowering it fails gate 1. Removing tests so that fewer than the floor
pass fails gate 6.

## Configuration

All configuration lives in `pyproject.toml`. Shadow files (`ruff.toml`, `mypy.ini`,
`pytest.ini`, `setup.cfg`, `tox.ini`, ...) are rejected by gate 1:

- **ruff:** line length 100, target `py312`, rules
  `E, W, F, I, B, UP, SIM, N, S, C4, PT, RUF, PL`; `S101` (assert) and `S603`
  (subprocess with fixed arguments, used by the hook tests) allowed in `tests/`.
- **mypy:** `strict = true`, `warn_unreachable = true`, `files = ["src", "tests"]`.
- **pytest:** `--strict-markers`, `--strict-config`, `--import-mode=importlib`,
  `filterwarnings = ["error"]`, `xfail_strict = true`.

## Fixing failures

- Lint: `uv run ruff check --fix .` then review the diff.
- Format: `uv run ruff format .`.
- Types: add precise annotations; do not add `# type: ignore` without a specific error
  code and a justification in the commit message.
- File-wide suppressions (`# ruff: noqa`, `# flake8: noqa`, `# mypy: ignore-errors` or any
  other `# mypy:` line, a `# type: ignore` before the first statement) fail gate 1 unless
  the same directive is already in the file at `BASE`. Fix the findings instead.
- Tests: fix the code or the test; never skip a failing test to make the gate pass (gate 6
  rejects skips and xfails).
- Verifier integrity: undo the weakening, delete the shadow config, start-up hook or unsafe
  symlink, restore the toolchain in `uv.lock`, or restore the floor. Do not edit the guard inside the change it verifies.

## Changing a gate

Changes to gates or their configuration require an ADR or an update to this document in the
same commit, and must keep `scripts/verify.sh` as the single entry point. Tightening
`[tool.ruff]`, `[tool.mypy]` or `[tool.pytest]` passes the guard. Relaxing them, or changing
`[build-system]` or another `[tool.*]` table, takes two reviewed pull requests: first change
the guard rules in `verifier_guard.py`, then change the configuration. Upgrading packages
from PyPI and moving `[tool.uv] exclude-newer` to a date at least 7 days in the past pass
the guard.
