#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
export UV_LOCKED=1

uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest -v
