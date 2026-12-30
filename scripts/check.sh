#!/usr/bin/env bash
# Runs rs-core's checks. Without arguments it lists them.
#
#   scripts/check.sh <check> [options]
#
# Checks, with the build each one needs:
#   kernels        the generated SIMD kernels match their generator
#   js             unit tests of the SPARROW JS adapter, the npm packager and the
#                  proof-suite helpers
#   ffi            curvy.h is current (cbindgen 0.29.4), a C and a C++ program link
#                  with it and run, the C ABI covers the WASM API, BN254 and
#                  BLS12-381, and both agree on the golden vectors
#                  [wasm-nodejs --bls12-381]
#   wasm [--signet-v2] [--compact-zkey] [--sparrow] [--bls12-381]
#                  the Node.js modules match the golden vectors, prove Groth16
#                  proofs, and accept SIGNET v2 graphs exactly when built with
#                  --signet-v2 or --sparrow (say so with --signet-v2 or --sparrow),
#                  compact zkeys exactly when built with --compact-zkey, the
#                  streaming provers exactly when built with --sparrow and the
#                  BLS12-381 exports of both modules (the core module's
#                  `bls12381*` functions and `Bls12381*` classes, the prover
#                  classes) exactly when built with --bls12-381 (say so with the
#                  same option). Every proof is verified with snarkjs when
#                  tools/artifacts has it installed (CURVY_REQUIRE_SNARKJS=1
#                  makes that mandatory)  [wasm-nodejs]
#   simd-codegen [--expect msm,fft[,bls12-381]]
#                  the SIMD kernels compiled to extmul, not emulated i64x2.mul,
#                  and each field's multiply and square kernels present; add
#                  bls12-381 for a --bls12-381 build  [any build with --simd]
#   simd [options] SIMD differential self-tests, stress rounds and kernel
#                  benchmark; options go to scripts/lib/simd-selftest.mjs
#                  [wasm-nodejs --sparrow --simd --simd-selftest, or the web
#                  equivalent with --engine]
#   npm            pack @0xcurvy/rs-core-wasm, install it and prove with it,
#                  including from SIGNET v2 graphs, a compact zkey, the streaming
#                  provers and BLS12-381 (the core entries' exports and the
#                  prover classes)  [npm-web and npm-web-threads]
#   browser [threaded|portable] [--signet-v2] [--compact-zkey] [--sparrow] [--bls12-381]
#                  proofs in Chromium and Firefox (CURVY_BROWSER_ENGINES picks
#                  others, e.g. chromium,firefox,webkit), and the core module's
#                  bulk trees and scans; the options work as for
#                  wasm, and npm-web builds have all of them  [wasm-web and
#                  wasm-web-threads, or npm-web and npm-web-threads; npm ci
#                  --prefix tools/browser; npx playwright install]
#   graph          the witness-graph pipeline end to end (circom 2.2.3, node)
#   artifacts      the release bundle validator  [npm ci --prefix tools/artifacts]
#   all [options]  kernels, js, ffi, wasm, npm, graph and artifacts, skipping the
#                  ones whose build or tools are missing and saying which; the
#                  options go to wasm, which also gets --bls12-381 when the
#                  Node.js build has it (`scripts/build.sh wasm-nodejs
#                  --bls12-381` serves both ffi and wasm)
#
# A check whose build or tool is missing exits with status 77.
#
# CURVY_WASM_OUT_DIR names the package root the builds wrote to (default crates),
# as for scripts/build.sh; wasm and npm read it. CURVY_NPM_OUT_DIR, if set,
# receives the assembled package (package/) and its tarball in place of dist/npm
# and the repository root.
set -euo pipefail

cd "$(dirname "$0")/.."

usage() {
  sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
}

# A missing prerequisite: exit status 77, which no tool a check runs uses, so
# `all` can tell a skip from a failure.
needs() {
  echo "needs $*" >&2
  return 77
}

have_file() {
  [[ -e "$1" ]] || needs "$2"
}

have_tool() {
  command -v "$1" >/dev/null 2>&1 || needs "$2"
}

check() {
  local name="$1"
  shift
  case "$name" in
    kernels)
      have_tool python3 "python3" || return
      python3 crates/prover/scripts/gen_simd_u29.py --check
      ;;
    js)
      have_tool node "node" || return
      node --test crates/prover/js/*.test.mjs scripts/lib/*.test.mjs tools/browser/*.test.mjs
      ;;
    ffi)
      [[ "$(cbindgen --version 2>/dev/null || true)" == "cbindgen 0.29.4" ]] ||
        needs "cbindgen 0.29.4: cargo install --locked cbindgen --version 0.29.4" || return
      cbindgen -q --verify --config bindings/ffi/cbindgen.toml --lockfile Cargo.lock \
        --output bindings/ffi/include/curvy.h bindings/ffi
      echo "bindings/ffi/include/curvy.h is current"
      have_tool cc "a C and C++ compiler" || return
      cargo build --locked -p curvy-ffi
      local programs flags=(-Wall -Wextra -Werror -I bindings/ffi/include)
      local libraries=("${CARGO_TARGET_DIR:-target}/debug/libcurvy_ffi.a" -lpthread -ldl -lm)
      programs="$(mktemp -d)"
      cc -std=c11 -pedantic "${flags[@]}" scripts/lib/ffi-link.c "${libraries[@]}" -o "$programs/c"
      c++ -std=c++17 "${flags[@]}" -x c++ scripts/lib/ffi-link.c -x none "${libraries[@]}" -o "$programs/cpp"
      "$programs/c"
      "$programs/cpp"
      rm -r "$programs"
      have_tool node "node" || return
      local packages="${CURVY_WASM_OUT_DIR:-crates}"
      have_file "$packages/wasm/pkg-node/curvy_wasm.js" "scripts/build.sh wasm-nodejs --bls12-381" || return
      have_file "$packages/prover/pkg-node/curvy_prover.d.ts" "scripts/build.sh wasm-nodejs --bls12-381" || return
      grep -q 'bls12381Poseidon' "$packages/wasm/pkg-node/curvy_wasm.d.ts" ||
        needs "a --bls12-381 build: scripts/build.sh wasm-nodejs --bls12-381" || return
      node scripts/lib/ffi-surface.mjs
      node scripts/lib/ffi-vectors.mjs
      ;;
    wasm)
      local packages="${CURVY_WASM_OUT_DIR:-crates}"
      have_file "$packages/prover/pkg-node/curvy_prover.js" "scripts/build.sh wasm-nodejs" || return
      local signet_v2=(--expect-v2-disabled) proof_options=() smoke_options=()
      local option
      for option in "$@"; do
        case "$option" in
          --signet-v2) signet_v2=(); proof_options+=(--signet-v2) ;;
          --sparrow) signet_v2=(); proof_options+=(--sparrow) ;;
          --compact-zkey) proof_options+=(--compact-zkey) ;;
          --bls12-381) proof_options+=(--bls12-381); smoke_options+=(--bls12-381) ;;
          *) echo "unknown option for wasm: $option" >&2; return 2 ;;
        esac
      done
      node crates/wasm/smoke-test.cjs "$packages/wasm/pkg-node/curvy_wasm.js" \
        ${smoke_options[@]+"${smoke_options[@]}"}
      if [[ " $* " == *" --bls12-381 "* ]]; then
        node scripts/lib/wasm-secrets.cjs "$packages/wasm/pkg-node/curvy_wasm.js"
        node crates/wasm/examples/v4-payment.cjs "$packages/wasm/pkg-node/curvy_wasm.js"
      fi
      node tools/browser/node-proof-check.mjs "$packages/prover/pkg-node/curvy_prover.js" \
        ${proof_options[@]+"${proof_options[@]}"}
      node scripts/lib/signet-v2.cjs "$packages/prover/pkg-node/curvy_prover.js" \
        ${signet_v2[@]+"${signet_v2[@]}"}
      ;;
    simd-codegen)
      [[ -n "${WASM_TOOLS:-}" ]] || have_tool wasm-tools "wasm-tools on PATH, or WASM_TOOLS" || return
      node scripts/lib/simd-codegen.mjs "$@"
      ;;
    simd)
      node scripts/lib/simd-selftest.mjs "$@"
      ;;
    npm)
      local packages="${CURVY_WASM_OUT_DIR:-crates}"
      for dir in wasm/pkg-web prover/pkg-web wasm/pkg-web-threads prover/pkg-web-threads; do
        have_file "$packages/$dir" "scripts/build.sh npm-web and npm-web-threads" || return
      done
      local version install_dir status=0 package_dir=dist/npm pack_dir="$PWD"
      if [[ -n "${CURVY_NPM_OUT_DIR:-}" ]]; then
        mkdir -p "$CURVY_NPM_OUT_DIR"
        pack_dir="$(cd "$CURVY_NPM_OUT_DIR" && pwd)"
        package_dir="$pack_dir/package"
      fi
      node scripts/lib/build-npm.mjs --pack --out "$package_dir" --pack-dir "$pack_dir"
      version="$(node -p 'require(require("path").resolve(process.argv[1], "package.json")).version' "$package_dir")"
      install_dir="$(mktemp -d "${TMPDIR:-/tmp}/curvy-npm-smoke.XXXXXX")"
      (
        cd "$install_dir"
        npm init -y >/dev/null
        npm install --ignore-scripts --no-audit --no-fund "$pack_dir/0xcurvy-rs-core-wasm-$version.tgz" >/dev/null
      ) && node scripts/lib/smoke-npm.mjs "$install_dir" || status=$?
      rm -rf "$install_dir"
      return "$status"
      ;;
    browser)
      have_file tools/browser/node_modules/playwright "npm ci --prefix tools/browser and npx --prefix tools/browser playwright install" || return
      node tools/browser/check.mjs "$@"
      ;;
    graph)
      have_tool circom "circom 2.2.3" || return
      grep -qE '^rev=[0-9a-f]{40}$' crates/signet/scripts/ir-builder.pin || [[ -n "${SIGNET_IR_BUILDER:-}" ]] ||
        needs "rev in crates/signet/scripts/ir-builder.pin, or SIGNET_IR_BUILDER" || return
      crates/signet/scripts/smoke-graph.sh
      ;;
    artifacts)
      have_tool python3 "python3" || return
      have_file tools/artifacts/node_modules "npm ci --prefix tools/artifacts" || return
      # Both suites drive the validator example; the pipeline suite also drives
      # the compact zkey encoder.
      cargo build --locked -p curvy-prover --example artifact_manifest_check --features sage,signet-v2,bls12-381
      cargo build --locked -p curvy-prover --example compact_zkey --features compact-zkey,bls12-381
      python3 tools/artifacts/test_release.py
      python3 tools/artifacts/test_pipeline.py
      ;;
    all)
      local each passed=() skipped=() failed=() status options
      local declarations="${CURVY_WASM_OUT_DIR:-crates}/wasm/pkg-node/curvy_wasm.d.ts"
      local wasm_options=("$@")
      if [[ " $* " != *" --bls12-381 "* ]] && grep -q 'bls12381Poseidon' "$declarations" 2>/dev/null; then
        wasm_options+=(--bls12-381)
      fi
      for each in kernels js ffi wasm npm graph artifacts; do
        echo "==> $each"
        # A separate process, so `set -e` applies inside the check.
        status=0
        options=()
        if [[ "$each" == wasm ]]; then options=(${wasm_options[@]+"${wasm_options[@]}"}); fi
        scripts/check.sh "$each" ${options[@]+"${options[@]}"} || status=$?
        case "$status" in
          0) passed+=("$each") ;;
          77) skipped+=("$each") ;;
          *) failed+=("$each") ;;
        esac
      done
      echo "passed:  ${passed[*]:-none}"
      echo "skipped: ${skipped[*]:-none} (prerequisites missing; see above)"
      echo "failed:  ${failed[*]:-none}"
      [[ ${#failed[@]} -eq 0 ]]
      ;;
    help | --help | -h) usage ;;
    *)
      echo "unknown check: $name" >&2
      usage >&2
      return 2
      ;;
  esac
}

if [[ $# -eq 0 ]]; then
  usage
  exit
fi
check "$@"
