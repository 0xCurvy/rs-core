# Browser proof checks

```sh
scripts/build.sh npm-web-threads    # the threaded release build
scripts/build.sh npm-web            # the portable release build
npm ci --prefix tools/browser --ignore-scripts
npm ci --prefix tools/artifacts --ignore-scripts   # snarkjs, which verifies the proofs
npx --prefix tools/browser playwright install chromium firefox webkit
scripts/check.sh browser --sparrow --compact-zkey --bls12-381            # both modes
scripts/check.sh browser threaded --sparrow --compact-zkey --bls12-381   # or one mode
scripts/check.sh browser portable --sparrow --compact-zkey --bls12-381
CURVY_BROWSER_ENGINES=chromium,firefox,webkit scripts/check.sh browser --sparrow --compact-zkey --bls12-381
```

`scripts/build.sh npm-web` and `npm-web-threads` build what `@0xcurvy/rs-core-wasm`
ships, with `--sparrow --compact-zkey --bls12-381`; the options of `check.sh
browser` say which of those the packages under test were built with, and
`scripts/build.sh wasm-web` and `wasm-web-threads` build the others:

| Option | The build | Checked |
|---|---|---|
| `--signet-v2` | accepts SIGNET version-2 graphs | they prove, raw and zstd-compressed; otherwise they are refused |
| `--compact-zkey` | accepts compact zkeys | they prove under their own pin, the large BLS12-381 circuit with `--bls12-381` among them; otherwise they are refused |
| `--sparrow` | exports the streaming provers (implies `--signet-v2`) | `WasmStreamingProver` proves; otherwise it is not exported |
| `--bls12-381` | exports the BLS12-381 classes | they prove; otherwise they are not exported |

`check.mjs` runs real Groth16 proofs in isolated Chromium and Firefox sessions
(and WebKit, with `CURVY_BROWSER_ENGINES` as above, as CI does for the release
builds). `threaded` loads `crates/prover/pkg-web-threads` and proves with two
Rayon workers; `portable` loads `crates/prover/pkg-web` on the main thread. Each
mode checks that it loaded the matching build. The localhost server sends
COOP/COEP headers and resolves wasm-bindgen-rayon's package-directory worker
import as a bundler would. Each page checks the BN254 resident prover (the
expected public signals, refused malformed inputs and an incorrect artifact pin)
and then runs the proof suite.

## The core module check

After the proofs of each mode, `check.mjs` opens `core-check.html`, which runs
`core-suite.mjs` in a module worker (`core-worker.mjs`) over the core module
`curvy_wasm`: `crates/wasm/pkg-web-threads` in `threaded` mode, where it starts the
module's own pool of two workers with `initThreadPool`, and `crates/wasm/pkg-web`
in `portable` mode. The suite checks:

| Check | Expected value |
|---|---|
| exports | `initThreadPool` exactly in a threaded build; a `bls12381*` name exactly with `--bls12-381` |
| bulk flat, ordered and sharded trees and the frontier, 513 leaves at depth 11, BN254 and with `--bls12-381` BLS12-381 | the root folded from scalar Poseidon calls, which take no bulk path; the proofs and witnesses verify |
| BLS12-381 trees of the committed vectors (`crates/core/testdata/bls12_381_protocol_vectors.json`) | their roots |
| `scan` and `viewerScan`, BN254 and with `--bls12-381` BLS12-381, over the committed announcements (`stealth_vectors.json`, `stealth_bls12_381_vectors.json`) repeated 24 times | the committed spending keys at each index |
| with `--bls12-381`, wrong-typed arguments (`bls12381OwnerHash(1, 2, 3)`, a string where an array belongs, `2 ** 32 + 8` as a depth, a detached `Uint8Array` as the leaves of a tree) | an ordinary `Error`, not a `RuntimeError`; then a successful call, and the tree is unchanged, usable and freed |

`core-check.mjs` owns the worker and terminates it, failing the check, when it
posts nothing for 60 s, or when the call after the first refusal does not finish
within 15 s. `core-check.test.mjs` runs those deadlines against a thread that never
returns, and `scripts/check.sh js` runs it.

## The proof suite

`proof-suite.mjs` runs unchanged in Node.js and in the browser pages. It proves
each curve's fixture through every class the build exports:

| | BN254 | BLS12-381 |
|---|---|---|
| Fixture | `multiplier.zkey`, `a=3, b=11` to public signal `33` | `bls12-381/fixture.zkey`, `x=3, y=11` to `["…","40","11"]` |
| Witness graph | `WasmWitnessGraph` | `WasmBls12381WitnessGraph` |
| Prover for a `.wtns` witness | `WasmProver` | `WasmBls12381Prover` |
| Resident prover | `WasmResidentProver` | `WasmBls12381ResidentProver` |
| Streaming prover | `WasmStreamingProver` | `WasmBls12381StreamingProver` |

The BLS12-381 graph is a SIGNET artifact of `fixture.circom`
(`crates/prover/testdata/README.md` has the commands that make it); the BN254
graph is the one in `fixture.mjs`.

With `--bls12-381` the suite also proves `bls12-381/large.circom`, a 4264-constraint
circuit with a QAP domain of 8192, whose A, B, C and H queries each exceed the 4096
points at which the batch-affine MSM and, in a `--simd` build, the SIMD MSM and FFT
kernels take effect (the fixture's nine constraints reach none of them). Only its
compact zkey is committed, so `WasmBls12381ResidentProver` proves it from
`large.czkey` and `large.graph.v1.bin` in a build with `--compact-zkey`, after
checking that the graph's witness is snarkjs's and the key's digest is the pinned
one; a build without `--compact-zkey` must refuse the compact zkey, and proves
nothing of the large circuit. The SIMD packages that check proofs are therefore
built with `--compact-zkey` too.

For each curve the suite checks:

- the witness graph's assignment (checked against `fixture.wtns` for BLS12-381),
  its packed form, SIGNET version-2 graphs and the batch profile;
- the `.wtns` prover on the witness built from that assignment, and its
  refusal of an unsatisfied, truncated or other-field witness;
- the resident prover from a raw zkey, a compact zkey and each SIGNET graph
  form, its verifying-key digest against one derived from the snarkjs
  verification key, and refusal of wrong pins, malformed input and a corrupted
  proving key;
- the streaming prover through chunked whole-file authentication (and its
  restart after a digest mismatch), proofs framed by hand and through the
  Cache API adapter (`crates/prover/js/sparrow-cache-api.mjs`), the one-shot
  release of the graph, manifest proofs pushed by hand and through the adapter
  (including a corrupted chunk), MSM tuning, the compiled SAGE program and its
  cold and warm loads from a `Cache`;
- the large BLS12-381 circuit as described above;
- that each curve's classes refuse the other curve's graphs, zkeys, witnesses
  and compact zkeys.

Every proof the suite makes is returned to `check.mjs` or `node-proof-check.mjs`,
and `verify-proofs.mjs` verifies each with snarkjs against the curve's
verification key (`multiplier.vk.json`, `bls12-381/fixture.vk.json`,
`bls12-381/large.vk.json`; a proof names its key, which defaults to its curve),
and checks that it fails for altered public signals. The committed snarkjs proof
of each BLS12-381 fixture is verified first. It finds snarkjs in the first
`tools/*/node_modules` that has it (`npm ci --prefix tools/artifacts`). Without
snarkjs the proofs rest on the prover's own verification; `CURVY_REQUIRE_SNARKJS=1`
makes a missing snarkjs an error, as CI does.

`node tools/browser/node-proof-check.mjs [curvy_prover.js] [--compact-zkey]
[--signet-v2] [--sparrow] [--bls12-381]` runs the same checks through a Node.js
prover build (default: `crates/prover/pkg-node`, from `scripts/build.sh
wasm-nodejs`; `scripts/check.sh wasm` runs it with the same options). It first
pins the BN254 fixture's digests, checks the prover's verifying-key digest
against one re-derived from `crates/prover/testdata/multiplier.vk.json`, proves
`a=3, b=11` to public signal `33`, and checks that wrong pins, malformed input
and a corrupted proving key are refused. `scripts/check.sh npm` runs the suite
against the portable prover entry of the packed npm tarball.

`scripts/check.sh js` runs `proof-suite.test.mjs`, which needs no build: it
checks each fixture file, the large circuit's among them, against its pin,
re-encodes the BLS12-381 witness, and rebuilds the committed chunk manifest.

## SIMD self-tests

The opt-in SIMD MSM and FFT (`scripts/build.sh wasm-* --simd`) have
development-only self-tests, randomized stress rounds and kernel benchmarks.
A build with `--bls12-381` runs every check for BLS12-381 as well as BN254.
They are compiled in only with `--simd-selftest` (curvy-prover
`wasm-simd-selftest`); release builds never export them.
`scripts/check.sh simd` runs them; the suite is in `simd-selftest-suite.mjs`
and the browser page in `simd-selftest.html`.

```sh
scripts/build.sh wasm-nodejs --sparrow --simd --simd-selftest
scripts/check.sh simd --stress 60                   # Node: fixed seeds, 60 s stress, speed gate
scripts/build.sh wasm-nodejs --sparrow --simd --simd-selftest --bls12-381
scripts/check.sh simd --expect msm,sparrow,fft,bls12-381   # BN254 and BLS12-381
scripts/build.sh wasm-web-threads --sparrow --simd --simd-selftest
scripts/check.sh simd --engine chromium --mode threaded
```

- The fixed suite compares the SIMD MSM (direct and through SPARROW's streamed
  buckets) and the SIMD witness-map FFT with arkworks for several seeds.
- `--stress SECONDS` runs randomized differential checks against arkworks for
  that time budget: field operations, MSMs, SPARROW queries with random
  chunking, single NTTs and witness maps. A failure prints a
  `--repro KIND:SEED:ARG` command.
- The MSM benchmark times the SIMD kernel and the arkworks batch-affine path on
  one input in one process and fails below `--min-speedup` (BN254, default
  1.4x) or `--min-speedup-bls` (BLS12-381). The FFT benchmark times the SIMD
  witness-map step against ark-poly's the same way and fails below
  `--min-fft-speedup` (default 0: reported only).
- `scripts/check.sh simd-codegen [--expect msm,fft[,bls12-381]]` (needs
  `wasm-tools`) checks that the 4-lane multiplies stay `i64x2.extmul`, not
  emulated `i64x2.mul`, and that every field has its multiply and square
  kernels.

Threaded builds need a browser. Playwright WebKit runs both modes
(`--engine webkit`, after `npx --prefix tools/browser playwright install
webkit`); its WebKit must include the fix for
[WebKit bug 303387](https://bugs.webkit.org/show_bug.cgi?id=303387), as
Playwright 1.64.1's does.

## Manual checks and measurements

Run `node tools/browser/serve.mjs` and open the printed URL; the page shows all
results. `?mode=portable` uses a `scripts/build.sh wasm-web` build. The core module
check is at `/tools/browser/core-check.html` with the same `mode` and `threads`, and
`bls12381=1` for a build with `--bls12-381`.
`?threads=4&samples=11` controls the threaded run. `signetV2`, `compactZkey`,
`sparrow` and `bls12381`, each `1` or `0`, say what the build has, as the
options of `check.sh browser` do, and run the proof suite for it.

The server takes an optional JSON file with an array of benchmark cases, each
with `notes`, `zkeyUrl`, `graphUrl`, `zkeyPath`, `graphPath`, `zkeySha256`,
`graphSha256`, `input`, and `expectedPublics`. Only the named external files are
served. Select a case by its `notes` value, for example `?scenario=2`. The
server binds only to loopback. Run measurements without concurrent builds or
benchmarks.

To check or measure a package built elsewhere, point the server at its prover
package directory: `CURVY_BROWSER_PKG_WEB` replaces `crates/prover/pkg-web` and
`CURVY_BROWSER_PKG_WEB_THREADS` replaces `crates/prover/pkg-web-threads`.
`CURVY_BROWSER_CORE_PKG_WEB` and `CURVY_BROWSER_CORE_PKG_WEB_THREADS` replace
`crates/wasm/pkg-web` and `crates/wasm/pkg-web-threads`, the core module's; where
they are unset and the prover directory is `DIR/prover/pkg-*`, the core module is
`DIR/wasm/pkg-*`. `check.mjs` passes all four through to the server it starts.
`CURVY_WASM_OUT_DIR=DIR scripts/build.sh wasm-...` writes the packages to
`DIR/wasm/pkg-*` and `DIR/prover/pkg-*` instead of `crates/`.

`node tools/browser/measure.mjs output.json 2,5,10` measures the in-tree
packages through an already running `node tools/browser/serve.mjs cases.json`.
It launches a fresh Chromium process tree per mode and circuit and takes one
warm-up and five measured proofs. It records aggregate process RSS sampled every 50 ms
(including browser overhead and shared pages), the WASM linear-memory size (the
prover heap's high-water mark), and load time split into WASM/worker
initialization, artifact fetch, and authenticated parse. It needs permission to
inspect its own process IDs. Set `CURVY_BROWSER_BUILD_PROFILE` to describe the
builds being measured.

To compare builds, name their prover package directories and the artifact case
file; the script starts its own servers and alternates the builds in ABBA order:

```sh
CURVY_BROWSER_ARTIFACTS=cases.json CURVY_BROWSER_ROUNDS=7 \
CURVY_BROWSER_BUILDS="nested=threaded:out-a/prover/pkg-web-threads,compact=threaded:out-b/prover/pkg-web-threads" \
  node tools/browser/measure.mjs output.json 2,5,10
```

`CURVY_BROWSER_SAMPLES` (default 5) and `CURVY_BROWSER_THREADS` (default 4) set
the measured proofs per run and the threaded worker count. The output records
each served prover's SHA-256 and a per-circuit summary with medians and changes
relative to the first build.

For packages built with `--bench`, each run also records named load and proof
phases; `node tools/browser/phase-summary.mjs output.json` prints their medians.

`node tools/browser/sparrow-window.mjs output.json 2,5,10` sweeps fixed SPARROW
MSM window widths in Chromium (`sparrow-window.html`):

- point `CURVY_BROWSER_PKG_WEB` and `CURVY_BROWSER_PKG_WEB_THREADS` at
  `scripts/build.sh wasm-web --sparrow` and `wasm-web-threads --sparrow` prover
  packages;
- give each case in `CURVY_BROWSER_ARTIFACTS` a 1 MiB-chunk manifest from the
  `zkey_chunk_manifest` example as `manifestUrl`, `manifestPath` and
  `manifestSha256`;
- `CURVY_SPARROW_WIDTHS` sets the widths (default `11,12,13,14`) and
  `CURVY_SPARROW_CHUNK` the MSM chunk (default 65,536 points, the browser
  default).

Each run is a fresh browser per mode and circuit with one warm-up and
`CURVY_BROWSER_SAMPLES` one-pass manifest proofs per width, rotated so every
width sees each position equally often.

## Benchmark pages

`bench/` holds two standalone pages, `sparrow.html` (SPARROW proofs) and
`phases.html` (phase timings of a `--bench` build). Both take `curve=bls12-381`
(default `bn254`) for a package built with `--bls12-381`. Serve the
repository with `node tools/browser/bench/serve.mjs [port]` from its root and open
the printed URL; `node tools/browser/bench/run.mjs <url> [desktop|mobile]
[cpu-throttle]` drives a page in Puppeteer (`CURVY_PUPPETEER_MODULE` names the
module). `node tools/benchmarks/sparrow-node.mjs` runs SPARROW proofs in Node.js against
a `wasm-nodejs --sparrow` build.

`node tools/browser/bench/mlkem-scan.mjs <pkg-web-dir> [chromium firefox webkit]`
times ML-KEM-1024 view key generation, payments and scans in both scan modes
against a `wasm-web` build of `curvy-wasm`, using the Playwright installation in
this directory. `cargo run --release -p curvy-benchmarks --bin
mlkem_delivery_scan [runs] [page]` gives the native figures.
