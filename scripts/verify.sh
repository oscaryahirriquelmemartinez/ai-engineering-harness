#!/usr/bin/env bash
# Single entry point for every quality gate, locally, in CI and in .githooks/pre-push.
# The verifier integrity guard (P3-02, ADR 0003) compares the change against BASE and
# fails closed. It runs under `python -I -S`: no site, so no .pth path or sitecustomize from
# the tree reaches it. See docs/engineering/QUALITY_GATES.md.
set -euo pipefail

cd "$(dirname "$0")/.."
# The gate tools must not inherit interpreter or uv settings from the caller: a PYTHONPATH
# sitecustomize, another virtual environment, interpreter or index. Drop every PYTHON*,
# VIRTUAL_ENV and UV_* variable, then set the ones this script relies on.
while IFS= read -r name; do
  case "$name" in
    PYTHON* | VIRTUAL_ENV | UV_*) unset "$name" ;;
  esac
done < <(compgen -e)
export UV_LOCKED=1
export UV_PYTHON_PREFERENCE=only-managed
unset PYTEST_ADDOPTS PYTEST_PLUGINS

expected_python="Python $(<.python-version)"
actual_python="$(uv run python --version)"
echo "Interpreter: ${actual_python}"
if [[ "$actual_python" != "$expected_python" ]]; then
  echo "verify: expected ${expected_python} (from .python-version), got ${actual_python}" >&2
  exit 1
fi

for script in scripts/verify.sh scripts/install-hooks.sh .githooks/pre-push; do
  bash -n "$script"
done

base_unresolved() {
  echo "verify: FAIL [base_unresolved] $1" >&2
  exit 2
}

# BASE: VERIFY_BASE_REF when set (empty is an error), else the merge base with origin/main,
# else with main. BASE must be an ancestor of HEAD.
if [[ -n "${VERIFY_BASE_REF+set}" ]]; then
  [[ -n "$VERIFY_BASE_REF" ]] || base_unresolved "VERIFY_BASE_REF is set but empty"
  base="$(git rev-parse --verify --quiet --end-of-options "${VERIFY_BASE_REF}^{commit}")" ||
    base_unresolved "VERIFY_BASE_REF=${VERIFY_BASE_REF} is not a commit"
elif base="$(git merge-base HEAD origin/main 2>/dev/null)"; then
  :
elif base="$(git merge-base HEAD main 2>/dev/null)"; then
  :
else
  base_unresolved "set VERIFY_BASE_REF or fetch origin/main"
fi
git merge-base --is-ancestor "$base" HEAD ||
  base_unresolved "BASE ${base} is not an ancestor of HEAD"
echo "Verifier BASE: ${base}"

tmp="$(mktemp -d "${TMPDIR:-/tmp}/verify.XXXXXX")"
trap 'rm -rf -- "$tmp"' EXIT INT TERM
# Bytecode lives outside the tree, so a planted __pycache__ file (an unchecked-hash .pyc
# compiled from other code) is never loaded in place of the reviewed source.
export PYTHONPYCACHEPREFIX="$tmp/pycache"
mkdir "$tmp/base"
git show "${base}:pyproject.toml" >"$tmp/base/pyproject.toml" ||
  base_unresolved "BASE ${base} has no pyproject.toml"
git show "${base}:uv.lock" >"$tmp/base/uv.lock" ||
  base_unresolved "BASE ${base} has no uv.lock"
if git cat-file -e "${base}:tests/TEST_FLOOR" 2>/dev/null; then
  git show "${base}:tests/TEST_FLOOR" >"$tmp/base/TEST_FLOOR"
fi
# BASE copy of every .py, .pyi and .ipynb blob: the baseline for file-wide suppressions.
mkdir "$tmp/base/tree"
git ls-tree -r -z "$base" >"$tmp/base-tree"
while IFS= read -r -d '' entry; do
  path="${entry#*$'\t'}"
  [[ "${entry%%$'\t'*}" == *" blob "* ]] || continue
  case "$path" in
    *.[pP][yY] | *.[pP][yY][iI] | *.[iI][pP][yY][nN][bB]) ;;
    *) continue ;;
  esac
  mkdir -p -- "$tmp/base/tree/$(dirname -- "$path")"
  git cat-file blob "${base}:${path}" >"$tmp/base/tree/${path}"
done <"$tmp/base-tree"
git ls-files -s -z >"$tmp/index"
# --no-renames lists both ends of a move, so moving a gate file away is still announced.
git diff --name-only --no-renames -z "$base" HEAD >"$tmp/changed"

uv run python -I -S src/harness/verifier_guard.py static --repo . --base-dir "$tmp/base" \
  --index "$tmp/index" --changed "$tmp/changed"

uv run ruff check --config pyproject.toml .
uv run ruff format --check --config pyproject.toml .
uv run mypy --config-file pyproject.toml

# The tests stage judges against the floor the static stage just checked, never a file the
# code under test could rewrite while pytest runs.
cat -- tests/TEST_FLOOR >"$tmp/TEST_FLOOR"

set +e
uv run pytest -v -c pyproject.toml -o junit_family=xunit2 --junitxml="$tmp/junit.xml"
pytest_exit=$?
set -e

uv run python -I -S src/harness/verifier_guard.py tests --repo . --junit "$tmp/junit.xml" \
  --pytest-exit "$pytest_exit" --floor "$tmp/TEST_FLOOR"
