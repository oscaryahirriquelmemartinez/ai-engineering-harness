#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
export UV_LOCKED=1
export UV_PYTHON_PREFERENCE=only-managed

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

uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest -v
