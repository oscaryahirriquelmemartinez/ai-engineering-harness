# Quality Gates

All gates run through `scripts/verify.sh`, locally and in CI. A change is mergeable only when
the script exits 0.

## Gates

| Order | Gate | Command | Fails when |
|---|---|---|---|
| 0 | Lockfile | `UV_LOCKED=1` | `uv.lock` is out of date with `pyproject.toml` |
| 0 | Interpreter | `uv run python --version` (`UV_PYTHON_PREFERENCE=only-managed`) | Version differs from `.python-version` (`3.12.16`) |
| 0 | Shell syntax | `bash -n` on `verify.sh`, `install-hooks.sh`, `.githooks/pre-push` | Any script has a syntax error |
| 1 | Lint | `uv run ruff check .` | Any enabled ruff rule is violated |
| 2 | Format | `uv run ruff format --check .` | Any file is not ruff-formatted |
| 3 | Types | `uv run mypy` | Any strict-mode type error in `src` or `tests` |
| 4 | Tests | `uv run pytest -v` | Any test fails, errors, emits a warning or an xfail passes |

The script uses `set -euo pipefail`, so the first failing gate stops execution. The same
script runs in CI and in `.githooks/pre-push` before every work-branch push.

## Configuration

All configuration lives in `pyproject.toml`:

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
- Tests: fix the code or the test; never skip a failing test to make the gate pass.

## Changing a gate

Changes to gates or their configuration require an ADR or an update to this document in the
same commit, and must keep `scripts/verify.sh` as the single entry point.
