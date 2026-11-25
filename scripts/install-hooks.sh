#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

readonly hooks_dir=".githooks"
readonly pre_push="${hooks_dir}/pre-push"

if [[ ! -x "$pre_push" ]]; then
  echo "install-hooks: ${pre_push} is missing or not executable" >&2
  exit 1
fi

git config --local core.hooksPath "$hooks_dir"
echo "install-hooks: core.hooksPath=$(git config --local --get core.hooksPath)"
