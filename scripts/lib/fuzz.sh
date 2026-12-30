#!/usr/bin/env bash
# Fuzzes each target for a time, on the pinned nightly, and fails at the end when
# any of them failed. libFuzzer leaves a failing input in fuzz/artifacts.
#
#   scripts/lib/fuzz.sh <seconds> [--no-default-features] [target...]
#
# Without targets, every target of fuzz/Cargo.toml runs.
set -euo pipefail

cd "$(dirname "$0")/../.."

seconds="${1:?usage: scripts/lib/fuzz.sh <seconds> [--no-default-features] [target...]}"
shift
features=()
if [[ "${1:-}" == --no-default-features ]]; then
  features=("$1")
  shift
fi
toolchain=nightly-2026-08-15
targets="$*"
[[ -n "$targets" ]] || targets="$(cargo +"$toolchain" fuzz list)"

failed=()
for target in $targets; do
  cargo +"$toolchain" fuzz run ${features[@]+"${features[@]}"} "$target" -- \
    -max_total_time="$seconds" -timeout=10 -rss_limit_mb=1024 -max_len=65536 ||
    failed+=("$target")
done
if ((${#failed[@]})); then
  echo "failed targets: ${failed[*]}" >&2
  exit 1
fi
