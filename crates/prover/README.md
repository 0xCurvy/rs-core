# curvy-prover

Authenticated Curvy witness evaluation and self-verified arkworks Groth16
proving for snarkjs artifacts.

- `ResidentProver` (HAWK profile) loads a deployment's `curvy-graph-v1`
  artifact and matching `.zkey` and keeps the authenticated parsed key for
  reuse.
- `StreamingProver` (SPARROW profile) reads the key sequentially with bounded
  memory.
- `Prover` is the lower-level API for an existing snarkjs `.wtns` assignment.
- `bls12_381::Prover` (feature `bls12-381`) proves snarkjs BLS12-381 zkeys; see
  [BLS12-381](#bls12-381).

The crate also provides the `curvy-native-prover` executable and the standalone
prover WASM module.

## Deprecated: BN254

The BN254 API is deprecated and is removed in a future release:

- `Prover`, `ResidentProver`, `StreamingProver`, `StreamingProofBuilder` and
  `sparrow::manifest::ManifestProofStream`;
- `sparrow::prove_reader`, `sparrow::prove_reader_owned` and
  `sparrow::manifest::prove_reader_with_manifest_owned`;
- `zkey::read_zkey`, `zkey::read_zkey_sequential`, `zkey::ZVerifyingKey`,
  `zkey::deserialize_field2`, `wtns::read_wtns` and `compact_zkey::MAGIC`;
- the `scratch` feature's `ProofWorkspace`, `Prover::prove_with_workspace` and
  `ResidentProver::prove_json_with_workspace`;
- the benchmark helpers `proof_bench`, the BN254 kernels of `sparrow::phase_bench`
  (`field_multiplication`, `fft`, `g1_msm`, `g2_msm`) and
  `sparrow::bench_query_msm_g1` and `_g2`;
- the `curvy-native-prover` executable, which prints
  `warning: BN254 is deprecated and is removed in a future release` to stderr;
- the WASM classes `WasmWitnessGraph`, `WasmResidentProver`, `WasmProver` and
  `WasmStreamingProver`.

Use the `bls12_381` counterparts listed under [BLS12-381](#bls12-381): `Prover`,
`ResidentProver`, `StreamingProver`, `StreamingProofBuilder`,
`ManifestProofStream`, `read_zkey`, `read_wtns`, `compact_zkey::BLS12_381_MAGIC`,
and `WasmBls12381WitnessGraph`, `WasmBls12381ResidentProver`,
`WasmBls12381Prover` and `WasmBls12381StreamingProver` for the WASM classes. The
remaining items have no BLS12-381 replacement.

## Install

```toml
[dependencies]
curvy-prover = "0.1.5"
```

## Prove from circuit input JSON

```rust,no_run
# #![allow(deprecated)]
# #[cfg(feature = "bn254")]
# fn main() -> Result<(), Box<dyn std::error::Error>> {
use std::{fs::File, io::BufReader};
use curvy_prover::ResidentProver;

let mut zkey = BufReader::new(File::open("circuit.zkey")?);
let graph = std::fs::read("circuit.graph.bin")?;
let prover = ResidentProver::from_artifacts_reader(
    &mut zkey,
    "0000000000000000000000000000000000000000000000000000000000000000",
    &graph,
    "0000000000000000000000000000000000000000000000000000000000000000",
)?;
let proof = prover.prove_json(r#"{"amount":"42"}"#)?;

println!("{}", proof.proof_json);
println!("{}", proof.public_signals_json);
# Ok(())
# }
# #[cfg(not(feature = "bn254"))]
# fn main() {}
```

Both artifact hashes are checked before their parsers run.

`prove_json`, `prove_assignment`, `prove_wtns` and the streaming provers verify
each proof before they return it. `Groth16Prover::prove` and the `scratch`
feature's `prove_with_workspace` return it unverified: pass it to `verify`.

The witness graph computes values only; it checks no `===` constraint and no
`assert`. Inputs that do not satisfy the circuit give a proof that fails
verification (`SelfVerificationFailed`).

File-backed native callers should use `from_artifacts_reader` or
`Prover::from_zkey_reader`. These hash the zkey in a first pass, then
re-authenticate each buffered chunk before parsing it, including after seeks,
so a file changed during loading cannot substitute key bytes. With
`zkey-single-pass`, `from_zkey_reader_single_pass` parses the same
authenticated chunk view in one forward walk and also checks that walk's digest
before returning the key; the Groth16 header must precede the query sections.

## Accepted zkeys

A zkey is a snarkjs Groth16 key of the prover's curve: version 1, the sections
1 to 10, each once, and nothing after the last one. Every loader applies the
same checks and reports a refused key as a `ZkeyError`. Readers that walk the
file forward also need section 2 before the sections it sizes; SPARROW further
needs section 4 before section 9, and limits the key to 65,536 public inputs
and a domain of 2^22. The contribution section is at most 16 MiB.

WASM and C callers that pass the zkey as bytes get point sections decoded in
bounded 8 MiB chunks. Use `StreamingProver` when the complete parsed proving key
is too large for the target.

Witness-only callers can use `WasmWitnessGraph.calculatePacked` (WASM) or
`curvy_witness_graph_calculate_packed` (C ABI). Both return concatenated
canonical 32-byte big-endian field elements.

## Arithmetic and artifact authentication

BN254 and BLS12-381 field and curve arithmetic and final proof verification use
arkworks. Proof assembly uses the `ark-groth16` 0.6 equations with batch-affine
G1 and G2 MSMs.

Bulk zkey points are parsed without a per-point subgroup check, so zkey bytes
must be authenticated before parsing:

- native whole-key loads authenticate the pinned zkey digest before parsing and
  recheck each reader chunk before exposing its bytes;
- `from_zkey_reader_single_pass` uses the same authenticated chunk view;
- manifest loads authenticate each complete chunk before parsing, against a
  manifest whose own pin is the trust root (see
  [Additional resident paths](#additional-resident-paths));
- callers of `StreamingProofBuilder` or the raw WASM framing methods
  (`beginZkey`, `beginZkeySection`, `pushZkeySectionChunk`, `endZkeySection`)
  must authenticate the bytes before supplying them; and
- every returned proof has `A`, `B` and `C` in the prime-order subgroups.

Proving time depends on the witness: zero and one values are cheaper than
others. Do not let an untrusted party time proofs over a secret witness.

A SAGE program digest (`fromCompiledSage`, `from_compiled_sage_bytes`) must come
from the release, like the other pins. A digest stored beside the cached program
authenticates nothing.

Take every expected digest of a WASM constructor from trusted deployment
metadata, never from the server that serves the artifact.

Take the zkey (or manifest) pin from a trusted source, the same kind of source
as the verifying key. `verifying_key_digest` covers no proving point and does
not replace that pin.

## Features and execution targets

| Feature | Purpose |
|---|---|
| `std` | Native standard-library support; enabled by default |
| `bn254` | Deprecated: the BN254 provers and classes; enabled by default. A build for BLS12-381 alone sets `default-features = false` and enables `bls12-381` and `std` |
| `bench` | Development-only native/WASM arithmetic benchmark kernels; implies `sparrow` |
| `bls12-381` | BLS12-381 provers for snarkjs zkeys, `.wtns` witnesses and BLS12-381 witness graphs (`curvy_prover::bls12_381`) |
| `compact-matrix` | Two-pass CSR zkey matrices and direct compact QAP evaluation |
| `compact-zkey` | Opt-in reader for compact zkeys: x-only points, a columnar coefficient section and a zstd frame |
| `parallel` | Opt-in QAP, FFT, and MSM work on one host-initialized Rayon pool |
| `signet-v2` | Opt-in compact SIGNET v2 witness-graph decoder, without SAGE or SPARROW |
| `zkey-manifest` | Shared authenticated chunk manifests for resident and streaming loads |
| `zkey-single-pass` | Adds `from_zkey_reader_single_pass` and `zkey::read_zkey_sequential` |
| `sage` | Opt-in SAGE for resident proving, including independently pinned compiled caches |
| `scratch` | Experimental caller-owned, zeroized witness/FFT/MSM-scalar buffers; implies compact matrices |
| `sparrow` | Opt-in SPARROW and SAGE bounded-memory sequential-zkey proving |
| `wasm` | Portable wasm-bindgen prover API |
| `wasm-simd-msm` | Opt-in SIMD batch-affine G1/G2 MSM for BN254 and, with `bls12-381`, BLS12-381; takes effect only on wasm32 with `simd128` |
| `wasm-simd-fft` | Opt-in SIMD witness-map FFT for BN254 and, with `bls12-381`, BLS12-381; takes effect only on wasm32 with `simd128` |
| `wasm-simd-selftest` | Development only, never shipped: in-WASM self-tests, stress rounds and kernel benchmarks for the SIMD features, for each curve built |
| `wasm-threads` | Shared-memory browser prover with `initThreadPool(n)` |

Without `parallel`, proving runs on one thread. With `parallel`, the
`curvy-native-prover` executable reads `CURVY_PROVER_NUM_THREADS` (1 to 64,
default 1); library consumers configure the global Rayon pool. Threaded WASM
hosts set the worker count by awaiting the generated module's
`initThreadPool(n)`. Proof calls never construct nested pools. Do not enable
`ark-ec/parallel` or `ark-groth16/parallel` in threaded WASM builds: their MSMs
create private Rayon pools that browser workers cannot spawn.

See the [workspace guide](https://github.com/0xCurvy/rs-core#readme) for complete
commands, output directories, and threaded-browser requirements.

## WebAssembly

The `wasm` feature exports these classes from the prover module. The BLS12-381
classes need `bls12-381` (`--bls12-381`) and the streaming classes `sparrow`
(`--sparrow`):

| Class | BN254 (deprecated) | BLS12-381 |
|---|---|---|
| Witness graph | `WasmWitnessGraph` | `WasmBls12381WitnessGraph` |
| Prover for a snarkjs `.wtns` witness | `WasmProver` | `WasmBls12381Prover` |
| Resident prover (HAWK) | `WasmResidentProver` | `WasmBls12381ResidentProver` |
| Streaming prover (SPARROW) | `WasmStreamingProver` | `WasmBls12381StreamingProver` |

A BLS12-381 class has the constructors, methods and getters of its BN254
counterpart, over snarkjs BLS12-381 zkeys and SIGNET graphs over BLS12-381
(`signet export --field bls12-381`); `WasmBls12381ResidentProver` also takes
compact BLS12-381 zkeys (with `compact-zkey`). Each class refuses the other
curve's artifacts. Proofs are snarkjs
JSON, with `"curve":"bls12381"` for BLS12-381.

Every class checks its parameters: digests are strings, artifacts, witnesses
and chunks are `Uint8Array`s that are not detached, `batch_profile` is a
boolean, and `window_bits` and `msm_chunk_points` are integers from 0 to
4294967295.

The circuit input is `string | Uint8Array`: the JSON text, or its UTF-8 bytes.
The input holds the spend key, and a JavaScript string cannot be erased: pass
bytes, and wipe the array after the call. The class copies them into memory it
wipes and leaves the array unchanged.

A streaming proof's JSON also holds `verifyingKeyDigest`, and the streaming
classes return the last one as the `verifyingKeyDigest` getter.

Errors are `Error`s with a `code` (TypeScript `ProverError`):

| `code` | Cause |
|---|---|
| `invalid-argument` | A parameter has the wrong type or value |
| `artifact-mismatch` | A zkey, graph, manifest, chunk or SAGE program does not have its expected digest |
| `invalid-key` | The zkey or its manifest cannot be used |
| `invalid-graph` | The witness graph or SAGE program cannot be used |
| `invalid-input` | The circuit input is refused |
| `missing-input` | An input value was not supplied; `signal` is the FNV-1a 64 hash of its name, as `0x` and 16 hexadecimal digits |
| `invalid-witness` | The witness does not fit the key |
| `invalid-proof` | The proof did not verify, or has a point outside the prime-order subgroup |
| `invalid-state` | A call out of order |
| `out-of-memory` | An allocation was refused |
| `internal` | Any other failure |

## Secrets in memory

The provers wipe the circuit input they copy, the assignment, and the values
derived from them when they free them, on native and WASM targets. Strings that
the caller passes or receives, and an assignment the caller holds, stay the
caller's to clear. `ResidentProver::calculate_witness_json` and the witness
graph classes return the assignment to the caller.

```js
import init, { WasmBls12381ResidentProver, WasmBls12381StreamingProver } from "@0xcurvy/rs-core-wasm/prover";

await init();
const resident = new WasmBls12381ResidentProver(zkey, zkeySha256, graph, graphSha256);
const input = new TextEncoder().encode(JSON.stringify({ x: "3", y: "11" }));
const { proof, publicSignals } = JSON.parse(resident.prove(input));
input.fill(0);
```

`WasmBls12381StreamingProver` takes the same calls as `WasmStreamingProver`
(`beginProof`, `beginOneShotProof`, `beginOneShotManifestProof`, the framing
methods, chunked authentication) and works with the Cache API adapter in
`js/sparrow-cache-api.mjs`; pass `curve: "bls12-381"` to
`loadOrCompileStreamingProver`. The adapter is not part of the published crate.

Other exports of the module:

| Export | Build | Curves |
|---|---|---|
| `initThreadPool(n)` | `wasm-threads` | Both |
| `sageCacheVersion()` | `sparrow` | Both: one version for SAGE caches of either curve |
| `takePhaseTimings()` | `bench` | Both: the phase spans of whichever prover ran |
| `benchSha256` | `bench` | Curve-independent |
| `benchFieldArithmetic`, `benchFft`, `benchG1Msm`, `benchG2Msm` | `bench` | BN254 kernels (deprecated) |
| `benchBls12381FieldArithmetic`, `benchBls12381Fft`, `benchBls12381G1Msm`, `benchBls12381G2Msm` | `bench` and `bls12-381` | The same kernels over BLS12-381 |
| `simd*SelfTest`, `simd*Stress`, `Simd*Bench` | `wasm-simd-selftest` | Both |

## WASM SIMD

`wasm-simd-msm` and `wasm-simd-fft` (`scripts/build.sh wasm-* --simd`) run the
batch-affine MSM and the witness-map transforms on simd128 kernels. They take
effect only in wasm32 builds compiled with `+simd128` (the build scripts set it)
and return the same values as the portable path bit for bit.

| Feature | Covers | Kernel |
|---|---|---|
| `wasm-simd-msm` | G1 and G2 MSMs of BN254 and, with `bls12-381`, BLS12-381; with `sparrow`, SPARROW's persistent query buckets | Base-field Montgomery arithmetic in 9 (BN254) or 14 (BLS12-381) unsaturated 29-bit limbs; four bucket additions per vector operation, one inversion per batch |
| `wasm-simd-fft` | The witness map's inverse transform, coset scaling and forward transform over BN254 Fr or, with `bls12-381`, BLS12-381 Fr on `SnarkjsDomain`'s roots of unity | Fr in nine 29-bit limbs; four butterflies per vector operation |

Window widths and batch sizes are the portable path's, including the
BLS12-381 schedule. Speed-ups over the portable path (arkworks field
arithmetic), single thread, medians of interleaved runs in Node 26 on an Apple
M4 Pro (`SimdMsmBench` and `SimdFftBench` in a `wasm-simd-selftest` build;
random bases and scalars):

| Operation | BN254 | BLS12-381 |
|---|--:|--:|
| G1 MSM, 2^12 points (10-bit windows) | 1.9x | 1.9x |
| G2 MSM, 2^12 points | 2.1x | 2.0x |
| G1 MSM, 2^16 points (13-bit windows) | 2.0x | 2.0x |
| G2 MSM, 2^16 points | 2.2x | 2.1x |
| Witness-map step (A, B, C: inverse, coset scaling, forward), 2^14 points | 2.8x | 2.9x |
| Witness-map step, 2^16 points | 2.8x | 2.9x |

`wasm-simd-selftest` builds export differential self-tests, randomized stress
rounds and these benchmarks (`scripts/check.sh simd`; with `--bls12-381` they
cover BLS12-381 as well as BN254). They are never part of a release build.

## BLS12-381

With the `bls12-381` feature, `curvy_prover::bls12_381::Prover` proves circuits
compiled with `circom --prime bls12381` and set up with snarkjs over BLS12-381.
It loads the zkey under its SHA-256 pin, proves a snarkjs `.wtns` witness or a
full assignment of `ark_bls12_381::Fr` values, verifies the proof, and returns
snarkjs JSON with `"curve":"bls12381"`, which `snarkjs groth16 verify` accepts.

```rust,ignore
use std::{fs::File, io::BufReader};
use curvy_prover::bls12_381::Prover;

let mut zkey = BufReader::new(File::open("circuit.zkey")?);
let prover = Prover::from_zkey_reader(&mut zkey, "<zkey-sha256>")?;
let proof = prover.prove_wtns(&std::fs::read("witness.wtns")?)?;

println!("{}", proof.proof_json);
println!("{}", proof.public_signals_json);
```

Each BN254 prover type has a BLS12-381 counterpart in `curvy_prover::bls12_381`,
the same generic type over the other curve, with the same loaders, assignment
checks, self-verification, batch-affine MSM, Circom QAP reduction and Rayon
scheduling:

| BN254 | BLS12-381 | Generic type |
|---|---|---|
| `Prover` | `bls12_381::Prover` | `Groth16Prover<E>` |
| `ResidentProver` | `bls12_381::ResidentProver` | `ResidentGroth16Prover<E>` |
| `StreamingProver` (`sparrow`) | `bls12_381::StreamingProver` | `sparrow::StreamingGroth16Prover<E>` |
| `StreamingProofBuilder` (`sparrow`) | `bls12_381::StreamingProofBuilder` | `sparrow::StreamingGroth16ProofBuilder<E>` |
| `sparrow::manifest::ManifestProofStream` | `bls12_381::ManifestProofStream` | `sparrow::manifest::ManifestGroth16ProofStream<E>` |

`bls12_381::ResidentProver` and `bls12_381::StreamingProver` take witness graphs
over BLS12-381 (`curvy_witness::bls12_381`), which SIGNET writes with
`signet export --field bls12-381`. Each curve's provers refuse the other
curve's zkeys, witnesses and graphs.

- The QAP runs on snarkjs's roots of unity, generated by the smallest quadratic
  non-residue (5). For BLS12-381 these differ from arkworks' (generated by 7), and
  `ark_groth16::Groth16` with a Circom reduction returns proofs for snarkjs
  BLS12-381 zkeys that do not verify.
- Every zkey loader takes BLS12-381 keys: `from_zkey_bytes`, `from_zkey_reader`
  (and `from_zkey_reader_single_pass`), `from_zkey_manifest_reader` and the
  compact-zkey loaders. `bls12_381::read_zkey` and `bls12_381::read_wtns` parse
  without authenticating; `zkey::validate_proving_key` and
  `zkey::validate_crs_consistency` take either curve's key.
- `verifying_key_digest` hashes a BLS12-381 key under the tag `CVYVK381`, with
  48-byte big-endian coordinates.
- A compact BLS12-381 zkey starts with `CVYZKB01` and stores points in
  `ark_bls12_381`'s compressed encoding (see [Compact zkeys](#compact-zkeys)).
- The prover WASM module has `WasmBls12381Prover`, `WasmBls12381ResidentProver`,
  `WasmBls12381WitnessGraph` and, with `sparrow`, `WasmBls12381StreamingProver`
  when built with `--bls12-381` (`scripts/build.sh wasm-nodejs --bls12-381`); see
  [WebAssembly](#webassembly). The published npm package includes them.
- The Node.js binding proves with `Bls12381ResidentProver`, and the C ABI with
  `curvy_bls12_381_prover_*` and `curvy_bls12_381_resident_prover_*`.
- The opt-in WASM SIMD kernels cover both curves (see [WASM SIMD](#wasm-simd)).

The `bls12_381_prove` example proves one witness:

```bash
cargo run --release -p curvy-prover --features bls12-381,parallel --example bls12_381_prove -- \
  circuit.zkey <zkey-sha256> witness.wtns proof.json public.json
```

Proof times against `ark-groth16` 0.6 with this crate's Circom reduction and
arkworks' parallel MSM, on the same Rayon pool, measured on an Apple M4 Pro
(medians). Each circuit fills a `2^k` QAP domain with two A terms and one or two
B terms per constraint; its witness is a quarter each zeros, ones, 64-bit values
and uniform scalars.

| Constraints | Curvy, 1 thread | arkworks, 1 thread | Curvy, 10 threads | arkworks, 10 threads |
|--:|--:|--:|--:|--:|
| 4,092 | 108 ms | 115 ms | 16 ms | 23 ms |
| 16,380 | 321 ms | 381 ms | 44 ms | 60 ms |
| 65,532 | 1,042 ms | 1,286 ms | 140 ms | 190 ms |
| 262,140 | 3,843 ms | 4,589 ms | 508 ms | 605 ms |

MSMs of 65,536 points against `VariableBaseMSM::msm_bigint`:

| | Curvy, 1 thread | arkworks, 1 thread | Curvy, 10 threads | arkworks, 10 threads |
|---|--:|--:|--:|--:|
| G1, uniform scalars | 291 ms | 364 ms | 33 ms | 48 ms |
| G1, witness scalars | 123 ms | 143 ms | 15 ms | 25 ms |
| G2, uniform scalars | 802 ms | 1,097 ms | 94 ms | 143 ms |
| G2, witness scalars | 320 ms | 428 ms | 37 ms | 60 ms |

```bash
cargo run --release -p curvy-benchmarks --features bls12-381 --bin bls12_381_vs_arkworks -- \
  proof 12,14,16,18 1,10
```

## Streaming prover (SPARROW)

SPARROW (Streaming Prover Architecture for Resource-Restricted One-pass
Workflows) is the opt-in bounded-memory Groth16 prover. It and its SAGE witness
engine are not in the default features or the default WASM builds.
`StreamingProver` never retains the zkey or a complete query section. Browser
builds export `WasmStreamingProver` and, with `bls12-381`,
`WasmBls12381StreamingProver`.

See [SPARROW.md](SPARROW.md) for artifact publication, native and browser flows,
the SAGE cache, tuning, and the security boundary.

## Published examples

- `artifact_manifest_check` validates the graph, zkey, WTNS fixture,
  verification key, and R1CS digest as one release bundle. It fully parses raw
  or zstd graphs and WTNS data. Ceremony and constraint semantics still require
  `snarkjs zkey verify` and `snarkjs wtns check`.
- `zkey_chunk_manifest` generates and fully verifies a one-pass SPARROW chunk
  manifest.
- `derive_sage_cache` derives a SAGE program for hosts that manage their own
  validated local cache.
- `compact_zkey` (feature `compact-zkey`) encodes, decodes, inspects and
  benchmarks compact zkeys.
- `bls12_381_prove` (feature `bls12-381`) proves a BLS12-381 `.wtns` witness
  and writes snarkjs proof and public-signal JSON.

## Compact zkeys

The `compact-zkey` feature adds [`compact_zkey`](src/compact_zkey.rs), a lossless
encoding of a snarkjs zkey for shipping. Each curve point is stored as `x` and a
sign bit in arkworks' compressed form, section 4 is split into columns, and the
result is one zstd frame behind a 48-byte header: the magic, `CVYZKC01` for
BN254 or `CVYZKB01` for BLS12-381 (with `bls12-381`), then the SHA-256 and length
of the zkey the file decodes to, readable without decompressing. Files use the
`.czkey` extension; they are not `.zst` files, and `zstd -d` does not open them.
The encoder takes the curve from the zkey's Groth16 header. A 6,001-constraint
BLS12-381 zkey (`testdata/bls12-381/fixture.circom` with 6,000 rounds) shrinks
from 4,198,343 to 1,560,797 bytes (−62.8%) at zstd -9.

| zkey | zkey bytes | compact, zstd -19 | compact, zstd -9 |
|---|--:|--:|--:|
| `verifyPixAggregationBound_2_9_30_final` | 39,980,468 | 9,621,660 (−75.9%) | 9,822,450 (−75.4%) |
| `verifySingleAggregationBound_2_3_30_final` | 20,467,024 | 5,460,364 (−73.3%) | 5,489,416 (−73.2%) |

`Prover::from_compact_zkey_bytes`, `Prover::from_compact_zkey_reader` and
`ResidentProver::from_compact_artifacts` take the compact file's pin and check it
before zstd or the decoder see any byte. The decoded zkey must then hash to the
original zkey's digest, which the compact header records, before the raw parser
runs. The key that loads is byte for byte the one the original file loads.

Decoding computes a square root per point. Measured on an Apple M4 Pro
(medians):

| | raw zkey load | compact load | proof, raw key | proof, compact key |
|---|--:|--:|--:|--:|
| 2_9_30 (215,091 G1 + 35,068 G2 points), serial | 30 ms | 990 ms | | |
| 2_9_30, `parallel`, 14 threads | 30 ms | 144 ms | | |
| 2_3_30, serial | 14 ms | 578 ms | 535 ms | 530 ms |
| 2_3_30, `parallel`, 14 threads | 16 ms | 84 ms | 81 ms | 79 ms |

The zstd level does not change load time. Level 19 is about 2% smaller than
level 9 and declares an 8 MiB window, half of `compact_zkey::MAX_WINDOW_BYTES`;
the example defaults to level 9.

A host that loads the same key repeatedly can decode it once: expand the
compact file with `compact_zkey::inflate` (or the example's `decode`), keep the
zkey, and load it with `Prover::from_zkey_reader` under the original zkey's
pin, which bytes 8 to 40 of the compact file hold.

The decoded zkey is held in memory while it is parsed, as `from_zkey_bytes`
holds the zkey it is given; `from_compact_zkey_reader` does not hold the
compact file. SPARROW, `zkey-manifest` and `zkey-single-pass` read a raw zkey
stream and do not accept compact zkeys.

In WebAssembly, `WasmResidentProver` and `WasmBls12381ResidentProver` take either
format under the pin of the file they are given when the module is built with
`--compact-zkey`, as
`scripts/build.sh npm` builds `@0xcurvy/rs-core-wasm`. The feature adds 81 KB to
the portable prover module (22 KB with brotli). Single-threaded under Node.js,
the 2_9_30 resident prover takes 2,881 ms to load from the compact key and
106 ms from the raw one, both including its witness graph. The Node.js and C
bindings take raw zkeys only.

Make one with the example, which refuses to write a file that does not decode
back to the zkey or loads as a different key:

```bash
cargo run --release -p curvy-prover --features compact-zkey,parallel --example compact_zkey -- \
  encode circuit.zkey <zkey-sha256> circuit.czkey
# -> compact_sha256=…  (the pin to ship)
```

`tools/artifacts/validate_release.py --compact-zkey` checks one against a release
bundle's zkey.

## Additional resident paths

`Prover::from_zkey_manifest_reader` (feature `zkey-manifest`) accepts any `Read`
source starting at byte zero and a `ZkeyChunkManifest` built from the manifest
pin and the zkey pin. Each complete chunk is authenticated against the manifest
before parsing; truncated or excess streams fail. The Groth16 header must
precede the query sections. The manifest pin is the sole trust root: the zkey
pin is only compared with the whole-file digest the manifest claims, and that
digest is not recomputed during loading. Run `ZkeyChunkManifest::verify_reader`,
which recomputes it, before publishing the manifest pin.

`ResidentProver::with_sage` and `from_compiled_sage` (feature `sage`) use SAGE
with a resident proving key. Compiled caches require both their own pin and the
expected source graph pin. All resident constructors validate assignment size.

The experimental `scratch` feature adds `ProofWorkspace` and
`prove_json_with_workspace`, alongside `curvy_witness::WitnessWorkspace`:

- each active proof needs its own exclusive mutable workspaces;
- construct them with explicit maximum retained byte counts; a zero limit
  retains nothing;
- the limits bound idle capacity, not active peak memory;
- owned buffers are zeroized on success, error, panic unwinding, and drop; and
- MSM buckets are not reused.

Default APIs retain no workspaces between proofs.

`prove_assignment`, `prove_json`, and `prove_wtns` verify the proof before
returning it. Low-level `Prover::prove` and `prove_with_workspace` do not; their
callers must verify the proof. Direct assignments must begin with the constant
one signal.

[Release validation tooling](../../tools/artifacts/README.md) stages and validates
the exact bundle against its independently pinned PTAU and reference witness.
