#!/usr/bin/env bash
# Builds curvy-wasm and curvy-prover for WebAssembly and generates their JS
# bindings. Run it through scripts/build.sh (wasm-nodejs, wasm-web, wasm-bundler,
# wasm-web-threads), which passes the options below through.
#
#   scripts/lib/build-wasm.sh <nodejs|web|bundler> [options]
#
# Options:
#   --threads        shared-memory build with Rayon workers (web only; needs
#                    the pinned nightly with rust-src, and a cross-origin-isolated
#                    page at runtime)
#   --signet-v2      the compact SIGNET witness body decoder
#   --sparrow        SPARROW streaming proving and its SAGE witness engine
#                    (implies --signet-v2)
#   --bench          development-only arithmetic kernels (implies --sparrow)
#   --compact-matrix the compact constraint representation
#   --compact-zkey   accept compact zkeys (`.czkey`) next to raw ones
#   --bls12-381      the BLS12-381 exports of both modules: the `bls12381*`
#                    functions and `Bls12381*` classes of curvy-wasm (cargo
#                    feature `curvy-wasm/bls12-381`, which adds the BLS12-381
#                    Poseidon tables to the core module), and the prover classes
#                    `WasmBls12381Prover`, `WasmBls12381ResidentProver`,
#                    `WasmBls12381WitnessGraph` and, with --sparrow,
#                    `WasmBls12381StreamingProver`
#   --simd-msm       SIMD batch-affine MSM (curvy-prover `wasm-simd-msm`)
#   --simd-fft       SIMD witness-map FFT (curvy-prover `wasm-simd-fft`)
#   --simd           both of the above
#   --simd-selftest  development-only SIMD self-tests and kernel benchmark
#                    (`wasm-simd-selftest`; needs a --simd* option)
#
# The BN254 exports (cargo features `curvy-wasm/bn254` and `curvy-prover/bn254`)
# are in every build.
#
# Every build needs WebAssembly SIMD and bulk memory at runtime.
#
# Environment:
#   CURVY_WASM_LTO               release LTO mode (default: fat)
#   CURVY_WASM_CODEGEN_UNITS     release codegen units (default: 1)
#   CURVY_WASM_THREADS_TOOLCHAIN nightly for --threads (default: nightly-2026-08-15)
#   CURVY_WASM_OPT               1 runs wasm-opt when the pinned binaryen
#                                release is on PATH, 0 skips it, required fails
#                                without it (default: 1)
#   CURVY_WASM_OUT_DIR           package root relative to the repository
#                                (default: crates); writes <root>/wasm/pkg-<suffix>
#                                and <root>/prover/pkg-<suffix>
set -euo pipefail

cd "$(dirname "$0")/../.."

# The modules name dependency and standard-library sources by these prefixes
# instead of this machine's paths, which include its home directory. Appends to
# rust_flags, one compiler argument per element. Pass a `+toolchain` for a
# toolchain other than rust-toolchain.toml's.
add_remap_flags() {
  local sysroot commit
  sysroot="$(rustc "$@" --print sysroot)"
  commit="$(rustc "$@" -vV | sed -n 's/^commit-hash: //p')"
  rust_flags+=(
    "--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo-home"
    "--remap-path-prefix=${sysroot}/lib/rustlib/src/rust=/rustc/${commit}"
  )
}

# rust_flags as CARGO_ENCODED_RUSTFLAGS takes them, so that a path with a space
# stays one argument.
encoded_rust_flags() {
  local IFS=$'\x1f'
  printf '%s' "${rust_flags[*]}"
}

# Only this binaryen release post-optimizes the modules. CI and the release
# workflow install the same release.
binaryen_version=133
wasm_opt_mode="${CURVY_WASM_OPT:-1}"
case "$wasm_opt_mode" in
  0 | 1 | required) ;;
  *)
    echo "CURVY_WASM_OPT must be 0, 1 or required, not $wasm_opt_mode" >&2
    exit 1
    ;;
esac
run_wasm_opt=0
if [ "$wasm_opt_mode" != "0" ]; then
  found_binaryen=""
  if command -v wasm-opt >/dev/null 2>&1; then
    found_binaryen="$(wasm-opt --version | sed -n 's/^wasm-opt version \([0-9][0-9]*\).*/\1/p')"
  fi
  if [ "$found_binaryen" = "$binaryen_version" ]; then
    run_wasm_opt=1
  elif [ "$wasm_opt_mode" = "required" ]; then
    echo "wasm-opt from binaryen $binaryen_version is required; found ${found_binaryen:-none}" >&2
    exit 1
  fi
fi

binding_target="${1:-nodejs}"
if [ "$#" -gt 0 ]; then
  shift
fi
thread_mode=""
signet_v2_mode=""
sparrow_mode=""
bench_mode=""
compact_matrix_mode=""
compact_zkey_mode=""
bls12_381_mode=""
simd_msm_mode=""
simd_fft_mode=""
simd_selftest_mode=""
for mode in "$@"; do
  case "$mode" in
    --threads)
      if [ -n "$thread_mode" ]; then
        echo "--threads may be supplied only once" >&2
        exit 1
      fi
      thread_mode="--threads"
      ;;
    --sparrow)
      if [ -n "$sparrow_mode" ]; then
        echo "--sparrow may be supplied only once" >&2
        exit 1
      fi
      sparrow_mode="--sparrow"
      ;;
    --signet-v2)
      if [ -n "$signet_v2_mode" ]; then
        echo "--signet-v2 may be supplied only once" >&2
        exit 1
      fi
      signet_v2_mode="--signet-v2"
      ;;
    --bench)
      if [ -n "$bench_mode" ]; then
        echo "--bench may be supplied only once" >&2
        exit 1
      fi
      bench_mode="--bench"
      ;;
    --compact-matrix)
      if [ -n "$compact_matrix_mode" ]; then
        echo "--compact-matrix may be supplied only once" >&2
        exit 1
      fi
      compact_matrix_mode="--compact-matrix"
      ;;
    --compact-zkey)
      if [ -n "$compact_zkey_mode" ]; then
        echo "--compact-zkey may be supplied only once" >&2
        exit 1
      fi
      compact_zkey_mode="--compact-zkey"
      ;;
    --bls12-381)
      if [ -n "$bls12_381_mode" ]; then
        echo "--bls12-381 may be supplied only once" >&2
        exit 1
      fi
      bls12_381_mode="--bls12-381"
      ;;
    --simd-msm)
      # Opt-in SIMD batch-affine MSM (curvy-prover `wasm-simd-msm`).
      simd_msm_mode="--simd-msm"
      ;;
    --simd-fft)
      # Opt-in SIMD witness-map FFT (curvy-prover `wasm-simd-fft`).
      simd_fft_mode="--simd-fft"
      ;;
    --simd)
      simd_msm_mode="--simd-msm"
      simd_fft_mode="--simd-fft"
      ;;
    --simd-selftest)
      # Development-only SIMD self-tests (curvy-prover `wasm-simd-selftest`).
      simd_selftest_mode="--simd-selftest"
      ;;
    *)
      echo "unknown option: $mode (see the header of scripts/lib/build-wasm.sh)" >&2
      exit 1
      ;;
  esac
done
wasm_release_lto="${CURVY_WASM_LTO:-fat}"
wasm_release_codegen_units="${CURVY_WASM_CODEGEN_UNITS:-1}"

case "$binding_target" in
  nodejs) portable_output_suffix="node" ;;
  web|bundler) portable_output_suffix="$binding_target" ;;
  *)
    echo "unknown target: $binding_target (use nodejs|web|bundler)" >&2
    exit 1
    ;;
esac

# Opt-in features shared by the portable and threaded builds. `bench` and
# `sparrow` are cumulative supersets (see crates/prover/Cargo.toml), so only the
# widest requested one is passed. BN254 is a default feature of both crates, so
# --no-default-features builds name it.
optional_features=",curvy-wasm/bn254,curvy-prover/bn254"
if [ "$bench_mode" = "--bench" ]; then
  optional_features+=",curvy-prover/bench"
elif [ "$sparrow_mode" = "--sparrow" ]; then
  optional_features+=",curvy-prover/sparrow"
elif [ "$signet_v2_mode" = "--signet-v2" ]; then
  optional_features+=",curvy-prover/signet-v2"
fi
if [ "$compact_matrix_mode" = "--compact-matrix" ]; then
  optional_features+=",curvy-prover/compact-matrix"
fi
if [ "$bls12_381_mode" = "--bls12-381" ]; then
  optional_features+=",curvy-wasm/bls12-381,curvy-prover/bls12-381"
fi
if [ "$compact_zkey_mode" = "--compact-zkey" ]; then
  optional_features+=",curvy-prover/compact-zkey"
fi
if [ "$simd_msm_mode" = "--simd-msm" ]; then
  optional_features+=",curvy-prover/wasm-simd-msm"
fi
if [ "$simd_fft_mode" = "--simd-fft" ]; then
  optional_features+=",curvy-prover/wasm-simd-fft"
fi
if [ "$simd_selftest_mode" = "--simd-selftest" ]; then
  if [ -z "$simd_msm_mode$simd_fft_mode" ]; then
    echo "--simd-selftest requires --simd-msm, --simd-fft, or --simd" >&2
    exit 1
  fi
  optional_features+=",curvy-prover/wasm-simd-selftest"
fi
if [ "$thread_mode" = "--threads" ]; then
  prover_features="curvy-wasm/wasm-threads,curvy-prover/std,curvy-prover/wasm-threads${optional_features}"
else
  prover_features="curvy-prover/std,curvy-prover/wasm${optional_features}"
fi

case "$thread_mode" in
  "")
    output_suffix="$portable_output_suffix"
    rust_flags=(-C target-feature=+simd128,+bulk-memory)
    add_remap_flags
    CARGO_PROFILE_RELEASE_LTO="$wasm_release_lto" \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS="$wasm_release_codegen_units" \
    CARGO_ENCODED_RUSTFLAGS="$(encoded_rust_flags)" \
    cargo build --locked --release --target wasm32-unknown-unknown \
      -p curvy-wasm -p curvy-prover --lib --no-default-features \
      --features "$prover_features"
    ;;
  --threads)
    if [ "$binding_target" != "web" ]; then
      echo "--threads requires the web target" >&2
      exit 1
    fi
    output_suffix="web-threads"
    thread_toolchain="${CURVY_WASM_THREADS_TOOLCHAIN:-nightly-2026-08-15}"
    rust_flags=(
      -C target-feature=+atomics,+bulk-memory,+mutable-globals,+simd128
      -C link-arg=--shared-memory -C link-arg=--import-memory
      -C link-arg=--max-memory=2147483648
      -C link-arg=--export=__heap_base -C link-arg=--export=__data_end
      -C link-arg=--export=__wasm_init_tls -C link-arg=--export=__tls_size
      -C link-arg=--export=__tls_align -C link-arg=--export=__tls_base
    )
    add_remap_flags +"$thread_toolchain"
    CARGO_PROFILE_RELEASE_LTO="$wasm_release_lto" \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS="$wasm_release_codegen_units" \
    CARGO_ENCODED_RUSTFLAGS="$(encoded_rust_flags)" cargo +"$thread_toolchain" build --locked --release \
      --target wasm32-unknown-unknown -Z build-std=panic_abort,std \
      -p curvy-wasm -p curvy-prover --lib --no-default-features \
      --features "$prover_features"
    ;;
  *)
    echo "unknown mode: $thread_mode (use --threads or omit it)" >&2
    exit 1
    ;;
esac

wasm_target_dir="${CARGO_TARGET_DIR:-target}/wasm32-unknown-unknown/release"
output_root="${CURVY_WASM_OUT_DIR:-crates}"
core_output="$output_root/wasm/pkg-${output_suffix}"
prover_output="$output_root/prover/pkg-${output_suffix}"

# Both directories hold generated files only, and the npm package takes all of them.
rm -rf "$core_output" "$prover_output"

wasm-bindgen --target "$binding_target" --out-dir "$core_output" \
  "$wasm_target_dir/curvy_wasm.wasm"
wasm-bindgen --target "$binding_target" --out-dir "$prover_output" \
  "$wasm_target_dir/curvy_prover.wasm"

if [ "$run_wasm_opt" = 1 ]; then
  optimization_dir="$(mktemp -d "${TMPDIR:-/tmp}/curvy-wasm-opt.XXXXXX")"
  cleanup_optimization_dir() {
    rm -f \
      "$optimization_dir/curvy_wasm_bg.wasm" \
      "$optimization_dir/curvy_prover_bg.wasm"
    rmdir "$optimization_dir" 2>/dev/null || true
  }
  trap cleanup_optimization_dir EXIT
  optimize_wasm() {
    wasm_file="$1"
    optimized_file="$optimization_dir/$(basename "$wasm_file")"
    optimization_flags=(
      -O4
      --enable-bulk-memory
      --enable-mutable-globals
      --enable-reference-types
      --enable-simd
    )
    if [ "$thread_mode" = "--threads" ]; then
      optimization_flags+=(--enable-threads)
    fi
    wasm-opt "${optimization_flags[@]}" "$wasm_file" -o "$optimized_file"
    mv "$optimized_file" "$wasm_file"
  }
  optimize_wasm "$core_output/curvy_wasm_bg.wasm"
  optimize_wasm "$prover_output/curvy_prover_bg.wasm"
  cleanup_optimization_dir
  trap - EXIT
else
  echo "wasm-opt from binaryen $binaryen_version unavailable or disabled; generated module was not post-optimized" >&2
fi

if [ "$binding_target" = "nodejs" ]; then
  printf '{\n  "name": "@curvy/core-wasm-node",\n  "type": "commonjs",\n  "main": "curvy_wasm.js",\n  "types": "curvy_wasm.d.ts"\n}\n' > "$core_output/package.json"
  printf '{\n  "name": "@curvy/prover-wasm-node",\n  "type": "commonjs",\n  "main": "curvy_prover.js",\n  "types": "curvy_prover.d.ts"\n}\n' > "$prover_output/package.json"
fi

# Report what the feature string actually enables, not which flags were typed:
# curvy-prover `bench` implies `sparrow`, which implies `signet-v2`, `sage`, and
# `zkey-manifest`.
has_feature() {
  case ",$prover_features," in
    *",$1,"*) return 0 ;;
    *) return 1 ;;
  esac
}
feature_status() {
  if "$@"; then echo enabled; else echo disabled; fi
}
has_bench() { has_feature curvy-prover/bench; }
has_sparrow() { has_bench || has_feature curvy-prover/sparrow; }
has_signet_v2() { has_sparrow || has_feature curvy-prover/signet-v2; }
bench_status="$(feature_status has_bench)"
sparrow_status="$(feature_status has_sparrow)"
sage_status="$sparrow_status"
signet_v2_status="$(feature_status has_signet_v2)"
compact_matrix_status="$(feature_status has_feature curvy-prover/compact-matrix)"
compact_zkey_status="$(feature_status has_feature curvy-prover/compact-zkey)"
bls12_381_status="$(feature_status has_feature curvy-wasm/bls12-381)"
threads_status="$(feature_status has_feature curvy-wasm/wasm-threads)"
simd_msm_status="$(feature_status has_feature curvy-prover/wasm-simd-msm)"
simd_fft_status="$(feature_status has_feature curvy-prover/wasm-simd-fft)"
simd_selftest_status="$(feature_status has_feature curvy-prover/wasm-simd-selftest)"
echo "built $core_output and $prover_output (LTO=$wasm_release_lto, codegen-units=$wasm_release_codegen_units, simd128, threads=$threads_status, SIGNET-v2=$signet_v2_status, SPARROW=$sparrow_status, SAGE=$sage_status, bench=$bench_status, compact-matrix=$compact_matrix_status, compact-zkey=$compact_zkey_status, bls12-381=$bls12_381_status, simd-msm=$simd_msm_status, simd-fft=$simd_fft_status, simd-selftest=$simd_selftest_status)"
echo "cargo features: $prover_features"
