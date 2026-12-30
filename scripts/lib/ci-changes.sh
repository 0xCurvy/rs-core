#!/usr/bin/env bash
# Says what a change touches, for ci.yml.
#
#   scripts/lib/ci-changes.sh <base-commit>
#
# Prints `code=` (false for a change to documentation only; the crate READMEs are
# rustdoc and doctests, so they count as code) and `core=` (true when the change
# can affect curvy-core). Both are true when the base commit is unknown.
set -euo pipefail

base="${1:-}"
if [[ -z "$base" || "$base" =~ ^0+$ ]] || ! git cat-file -e "$base^{commit}" 2>/dev/null; then
  printf 'code=true\ncore=true\n'
  exit
fi

# Without rename detection a moved file is listed under both names.
files="$(git -c core.quotePath=false diff --no-renames --name-only "$base" HEAD)"
code=false
core=false
if grep -v '\.md$' <<<"$files" | grep -q . ||
  grep -qE '^crates/(core|prover|wasm|witness)/README\.md$' <<<"$files"; then
  code=true
fi
if grep -qE '^(crates/core/|tools/leakage/|Cargo\.(toml|lock)$)' <<<"$files"; then
  core=true
fi
printf 'code=%s\ncore=%s\n' "$code" "$core"
