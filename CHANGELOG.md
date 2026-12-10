# Changelog

All notable changes to the `rs-core` crates, bindings and packages are recorded
here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Every crate, binding and package shares one workspace version. The 0.1.0 release
candidates could break APIs from one candidate to the next.

## [Unreleased]

### Added

- `crates/signet/scripts/build-graph.sh` reads `CIRCOM_PRIME` (`bn128`, the default, or `bls12381`)
  and prints `prime=`. A `bls12381` graph needs a `curvy-signet-ir-builder` with `--prime`
  (circom-witness-rs after 0.1.2), which `ir-builder.pin` does not name yet.
- `curvy-core` feature `poseidon-bls12-381`: `poseidon_bls12_381::poseidon`, circomlib's Poseidon over
  the BLS12-381 scalar field with the reference script's constants for that field, on the direct
  schedule in fixed-width arithmetic. It matches curvy-monorepo's BLS12-381 circuits and
  `testdata/poseidon_bls12_381_vectors.json` comes from its `zk-circuits` package.
- `curvy-prover` feature `bls12-381`: `bls12_381::Prover` proves snarkjs BLS12-381 zkeys from `.wtns`
  witnesses or assignments with the BN254 prover's batch-affine MSM and verifies each proof.
- `curvy_prover::bls12_381::read_zkey`, `bls12_381::read_wtns`, `wtns::read_wtns_for` and the
  `bls12_381_prove` example.
- `curvy_prover::Groth16Prover<E>` over the sealed `CircomCurve` trait, which `Bn254` and, with
  `bls12-381`, `Bls12_381` implement.
- `qap::SnarkjsDomain` (feature `bls12-381`): a radix-2 domain on snarkjs's roots of unity.
- `curvy_prover::bls12_381::{ResidentProver, StreamingProver, StreamingProofBuilder, ManifestProofStream}`
  over the generic `ResidentGroth16Prover<E>`, `sparrow::StreamingGroth16Prover<E>`,
  `sparrow::StreamingGroth16ProofBuilder<E>` and `sparrow::manifest::ManifestGroth16ProofStream<E>`.
- Compact BLS12-381 zkeys (`compact_zkey::BLS12_381_MAGIC`, `CVYZKB01`) and `CompactZkeyHeader::curve`.
- Prover WASM classes `WasmBls12381Prover`, `WasmBls12381ResidentProver` and `WasmBls12381WitnessGraph`,
  built with `scripts/build.sh wasm-* --bls12-381`.
- `curvy-witness` feature `bls12-381`: `bls12_381::{WitnessGraph, WitnessWorkspace, SageGraph}` for
  graphs with field identifier `wire::FIELD_BLS12_381_FR` (2), over the generic `FieldGraph<F>`,
  `sage::FieldSageGraph<F>` and `FieldWorkspace<F>` for the sealed `GraphField` trait. BLS12-381 SAGE
  programs use the magic `SAGEPB01`.
- `signet export --field bn254|bls12-381` and `curvy_signet::{Field, encode_for}`; `reseal`,
  `transcode`, `validate` and `inspect` read the field from the artifact.
- The `bls12_381_formats` fuzz target and the `bls12_381_vs_arkworks` benchmark; CI tests, lints and
  fuzzes `bls12-381`.
- `curvy-core` feature `jubjub`: `jubjub::JubjubPoint`, `JubjubScalar` and `JubjubSecretScalar` with
  subgroup checks, the ZIP 216 point encoding and constant-time secret scalar multiplication.
- The `jubjub_mul_secret` case of the `tools/leakage` timing and taint harnesses.

### Changed

- `curvy_prover::Prover` is a type alias for `Groth16Prover<Bn254>`.
- `zkey::validate_proving_key`, `zkey::validate_crs_consistency`, `proof_to_snarkjs_json` and
  `publics_to_json` take either curve's types.
- `WtnsError::WrongField` and `WtnsError::NonCanonicalField` messages no longer name BN254.
- `curvy_prover::{ResidentProver, StreamingProver, StreamingProofBuilder}`,
  `sparrow::manifest::ManifestProofStream`, `curvy_witness::{WitnessGraph, WitnessWorkspace}` and
  `curvy_witness::sage::SageGraph` are type aliases of the generic types over BN254.
- `assignment_to_packed_be` takes either curve's scalars.
- `WitnessError::NonCanonicalConstant` and `SignetError::NonCanonicalConstant` messages no longer name
  BN254.
- `curvy_signet::wtns::read` refuses a non-canonical reference witness instead of reducing it.

## [0.1.5] - 2026-11-05

Changes since `v0.1.4`; every crate and both npm packages are at 0.1.5.

### Security

- `Limits::evaluation_cost` refuses a witness graph whose per-node cost exceeds the budget before it is
  evaluated (`WitnessError::EvaluationCostLimit`): 32 million units for `Limits::client()`, 128 million
  for `Limits::batch_prover()`.

### Added

- `curvy-prover` feature `compact-zkey`: compact zkeys (`.czkey`), loaded by
  `Prover::from_compact_zkey_bytes`, `Prover::from_compact_zkey_reader` and
  `ResidentProver::from_compact_artifacts`, and written by the `compact_zkey` module and example.
- `@0xcurvy/rs-core-wasm`: `WasmResidentProver` takes a compact zkey under the compact file's pin.
- `@0xcurvy/rs-core-wasm`: both prover entries load SIGNET version-2 witness graphs.
- `signet transcode` converts an artifact between SIGNET body versions 1 and 2.
- `scripts/build.sh npm-web` and `npm-web-threads` build the modules `@0xcurvy/rs-core-wasm` ships.
- `scripts/build.sh` WASM targets and `scripts/check.sh wasm` take `--compact-zkey`;
  `scripts/check.sh browser` takes `--signet-v2` and `--compact-zkey`.
- `tools/artifacts/validate_release.py --compact-zkey` checks that a compact zkey decodes to the
  release's zkey.

### Fixed

- The `@0xcurvy/rs-core-wasm` modules and `@0xcurvy/rs-core-node` binaries no longer contain the build
  machine's paths.
- The macOS `@0xcurvy/rs-core-node` binary's install name is `@rpath/curvy_rs_core_node.node`.

### Changed

- `curvy-witness` refuses an input-mapping table with partially overlapping ranges
  (`WitnessError::InputMappingOverlap`); nested ranges still load.
- `signet export` refuses a constant at or above the BN254 modulus (`SignetError::NonCanonicalConstant`).
- `signet`: `--compressor zstd` refuses the ruzstd fallback; `export`, `reseal`, `transcode` and
  `inspect` print `client_limits=`; a failed write removes its partial output.
- `scripts/build.sh node-release` and `npm` stop if a binary contains the build machine's home directory
  or checkout path.
- CI tests the C library with `signet-v2`, fuzzes `signet_parity` and `signet_transcode`, and proves
  the release WASM builds in WebKit.

## [0.1.4] - 2026-10-28

Changes since `v0.1.3` (`305fa0a`, 19 October 2026). 0.1.3 was tagged but not published, so 0.1.4
follows 0.1.2 on crates.io and npm and includes the 0.1.3 changes. Every crate and both npm packages
are released at 0.1.4.

### Security

- `crypto-bigint` 0.7.10 (was 0.7.5); at least 0.7.9 is required. Versions 0.7.0 to 0.7.8 are yanked.
  0.7.6 removed secret-dependent branches from Montgomery multiplication and `borrowing_sub`, which the
  BabyJubjub signing arithmetic runs on secret keys and nonces. The WASM and Node packages and the C
  library are built with 0.7.10.

### Added

- Rust: `Imt::depth`.

### Changed

- WASM: `bindCalldata` takes only an array of strings, and `buildBoundPendingCommitment` on
  `MerkleTree` and `NotesFrontier` takes `batchSize` only as a number. Every field, packed-field and
  snapshot input of `MerkleTree`, `OrderedMerkleTree`, `NotesFrontier`, `ShardedNotesTree` and
  `verifyMerkleProof` takes only a `Uint8Array` (a Node `Buffer` is one). A string, another
  array-like, another typed array or a value of another type is refused instead of converted.
- Node: `bindCalldata` refuses more than 8,192 words, and `buildBoundPendingCommitment` and
  `buildPendingCommitment` more ids than the batch size, before parsing any of them.
- Rust: `build_pending_commitment` panics before it allocates or inserts anything when the batch size
  exceeds `MAX_PENDING_BATCH_SIZE`, `tree_depth` is not the tree's depth, or the ids do not fit in the
  tree.
- The WASM package is optimized with `wasm-opt` from binaryen 133, the release CI's browser proofs use.
- `scripts/publish.sh crates` builds every crate from its packaged sources before it publishes any, as
  CI does. CI runs for changes to the four crate READMEs, which are their docs, and runs the 160,000-case
  Poseidon comparison on every commit.

## [0.1.3] - 2026-10-19

Tagged, not published; its changes are part of 0.1.4.

Changes since `v0.1.2` (`256f9bf`, 16 October 2026).

Only the Rust crates change. `@0xcurvy/rs-core-wasm` and `@0xcurvy/rs-core-node` 0.1.3 are a sync-only
publish that keeps every package on one version: they are built from the same code as 0.1.2 and differ only
in the version they report. Upgrading them from 0.1.2 is optional.

### Changed

- Minimum Rust version 1.97 (was 1.99): 0.1.2 builds on 1.97.
- CI checks and tests `curvy-core`, `curvy-witness` and `curvy-prover` on the minimum Rust version.

## [0.1.2] - 2026-10-16

Changes since `v0.1.1` (`fa3ce61`, 8 October 2026).

### Added

- Rust: `calldata` module with `bind_calldata` and `bind_calldata_packed` (commitment, challenge `x`, evaluation `y`), at most `MAX_CALLDATA_WORDS` (8,192) words. `CalldataBinding::public_signals()` returns `[commitment, y, x]`.
- Rust: `build_bound_pending_commitment` and `build_bound_pending_commitment_packed` for the calldata-bound pending-notes circuit, on an `IndexedMerkleTree` or a `NotesFrontier`, with a batch size of at most `MAX_PENDING_BATCH_SIZE` (4,096). `PendingCommitmentError::is_caller_error()`.
- Rust: `next_leaf_frontier` on `Imt`, `IndexedMerkleTree` and `NotesFrontier`.
- Rust: `Imt::insert_many`, `field::fr_from_be_32_packed`, `field::fr_to_be_32_packed` and `PackedFieldsError`.
- Node: `bindCalldata` and `bindCalldataPacked`; `buildBoundPendingCommitment`, `buildBoundPendingCommitmentPacked` and `nextLeafFrontier` on `IndexedMerkleTree` and `NotesFrontier`.
- WASM: `bindCalldata` (`CalldataBinding`); `buildBoundPendingCommitment` (`BoundPendingCommitment`) and `nextLeafFrontier` on `MerkleTree` and `NotesFrontier`.
- C: `curvy_bind_calldata`, returning `[commitment, y, x]`; `curvy_merkle_build_bound_pending_commitment` and `curvy_frontier_build_bound_pending_commitment`, returning `[circuitInputJson, newNotesRoot, newNoteIndex, commitment, y, x]`; `curvy_merkle_next_leaf_frontier` and `curvy_frontier_next_leaf_frontier`.
- Test vectors for calldata bindings and bound pending commitments.
- `scripts/publish.sh` publishes the crates, the WASM npm package or the native Node packages; `RELEASING.md` lists the release steps.

### Changed

- Minimum Rust version 1.99 (was 1.94); toolchain 1.99.0 (was 1.94.0), including the Node release image.
- Threaded WASM build and fuzz targets use `nightly-2026-08-15` (was `nightly-2026-07-03`).
- New dependency: `sha3` 0.12.
- `IndexedMerkleTree::insert_many` and `OrderedMerkleTree::insert_many` are about 25 times faster for 256-leaf batches.
- Node and WASM: `batchSize` must be an integer from 1 to 4,096, also in Node `buildPendingCommitment` and `buildPendingCommitmentPacked`.
- Node: a JSON value that is not a canonical field element is `InvalidArg` (was `GenericFailure`).
- Packed-field decode errors have the same messages in every binding.
- `build_pending_commitment` and Node `buildPendingCommitment` name `build_bound_pending_commitment` as their successor.
- SIGNET: `build-graph.sh` builds graphs with `curvy-signet-ir-builder`, at the commit and lockfile digest in `crates/signet/scripts/ir-builder.pin`; `SIGNET_IR_BUILDER` overrides it, and `ir-builder.sh` runs it directly. Without `PROVING_KEY_R1CS`, `build-graph.sh` reports the digest of its own compilation's R1CS. Its `generator=` and `generator_checksum=` output lines are now `builder=`, `builder_version=`, `builder_sha256=` and `r1cs=`.
- SIGNET: `scripts/smoke-generator.sh` is now `scripts/smoke-graph.sh` and needs node; its CI job is `signet-graph`.
- `scripts/build.sh` builds every target (`native`, `wasm-*` with build options such as `--simd`, `npm`, `node-release`, `ffi-header`, `kernels`, `graph`) and `scripts/check.sh` runs every check. The other scripts moved to `scripts/lib/`; `build-native.sh`, `build-wasm.sh`, `build-npm.mjs`, `generate-ffi-header.sh` and the `check-*` scripts are no longer entry points.
- Development tools moved out of `crates/prover/js`: the mobile harness to `tools/mobile-harness`, the browser benchmarks to `tools/browser/bench`, the Node SPARROW benchmark to `tools/benchmarks`.
- CI builds the Linux x64 Node release image.

### Fixed

- SIGNET: `signet export` accepts graphs whose last inputs no node reads.

### Removed

- SIGNET: the C++ graph generator (`crates/signet/generator`) and `crates/signet/patches/circomlib-iszero-bbf.patch`.
- The `--poseidon-optimized` WASM build option, which had no effect.
- The `poc/` WASM field and FFT prototypes.

### Security

- `ruzstd` 0.9.1 (RUSTSEC-2026-0344).

## [0.1.1] - 2026-10-08

The first release after the 0.1.0 release candidates; there was no 0.1.0. The
library is the same as `0.1.0-rc.7`.

### Fixed

- Node release image: the pinned `cargo-xwin` is on `PATH`, so the Windows binary builds.

## [0.1.0-rc.7] - 2026-10-08

Changes since `v0.1.0-rc.6` (`49c62e7`, 2 September 2026), which was `v0.1.0-rc.5`
with the one change listed under it.

### Breaking

- C/WASM: `curvy_verify_merkle_proof` and `verifyMerkleProof` take the expected tree `depth` as a new first argument and reject proofs of any other length.
- C: every object `*_free` now returns `CurvyStatus` (was `void`); unknown, stale, wrong-type and repeated frees return `InvalidHandle`.
- C: malformed input (decimal, hex key, point, JSON string array, key length, packed field) returns `InvalidArgument` instead of `Error`; `Error` now means a well-formed value the core rejected.
- C: a rejected null output pointer replaces `curvy_last_error`, and each fallible call (including a successful one) invalidates the previous error pointer.
- Rust/Node/C: `CircuitProver` is renamed `ResidentProver` (`CircuitProverOptions` -> `ResidentProverOptions`, `curvy_circuit_prover_*` -> `curvy_resident_prover_*`), with no aliases.
- Stealth: point coordinates must be canonical unsigned decimals with no leading zeros; values at or above the modulus and negatives are rejected.
- Stealth: the identity point (`"0.0"`) is rejected as a key and by send/meta; scans skip such announcements.
- Stealth: `send_with_r` requires `r` as a canonical decimal in `[1, p)` of the BN254 scalar field.
- Stealth: spend and view private keys must be exactly 64 unprefixed hex characters; shorter keys must be left-padded explicitly.
- Node: `ResidentProver` metadata getters (`numConstraints`, `verifyingKeyDigest`, ...) keep returning load-time values after `close()`; only `prove()` rejects (`code: "Closing"`).
- Node: `buildPendingCommitment` and its packed variant accept `batchSize` 1–4096 only; zkeys must be regular files of at most 4 GiB.
- Witness input JSON is strict: duplicate or excess values, fractions, exponents, `+`, `_` and whitespace in decimals are rejected.
- `prove_reader` and `prove_reader_owned` require `Read + Seek`; use a pinned manifest for non-seekable sources.
- Warm compiled-SAGE reuse requires a trusted program pin (`expectedSageProgramSha256` in the browser adapter); without one each run recompiles.
- Manifest construction returns `curvy_prover::artifacts::manifest::ArtifactError`; the old streaming manifest path is a re-export.
- `version()` and `curvy_version` report the workspace version instead of the hard-coded `v1.0.2`.
- Rust `eddsa::ephemeral_pub_key` panics on scalars of 2^256 or more; WASM and C return errors.
- `scripts/build-npm.mjs` refuses to replace an existing output directory it did not create.

### Added

- Rust: `ResidentProver::from_artifacts_reader`, `from_artifacts_with_limits` and `Prover::from_zkey_reader` for authenticated seekable loading.
- Rust: `zkey-manifest` feature with `Prover::from_zkey_manifest_reader` and `ZkeyChunkManifest::verify_reader`.
- Rust: `sage` feature with `ResidentProver::with_sage` and `from_compiled_sage`.
- Rust: opt-in `compact-matrix`, `zkey-single-pass` and `scratch` (`ProofWorkspace`, `WitnessWorkspace`) prototypes.
- Rust: `ProverMode`, `verifying_key_digest()`, `witness_backend()` and `assignment_to_packed_be`.
- Rust: `imt::verify_proof_at_depth`.
- WASM: byte-input `SeedSigner` and `ScalarSigner` handles and `ephemeralPubKeyBytes`.
- WASM: `WasmWitnessGraph.calculatePacked` and SPARROW `abortProof` / `resetZkeyAuthentication`.
- C: byte-input signer handles (`curvy_seed_signer_*`, `curvy_scalar_signer_*`) and `curvy_ephemeral_pub_key_bytes`.
- C: `curvy_witness_graph_calculate_packed`, `curvy_resident_prover_new_sage` and `curvy_resident_prover_new_compiled_sage`.
- C: `curvy_resident_prover_mode`, `_profile` and `_verifying_key_digest`.
- Node: `ResidentProver.create()` loads on a native task instead of the event loop.
- Node: `close()` with `Symbol.dispose` / `Symbol.asyncDispose`, and the `closed` getter.
- Node: bounded FIFO proof queue (`maxPendingProofs`, default 8, 1–64) on each prover's private pool.
- Node: `zkeyManifestPath`/`zkeyManifestSha256`, `useSage` and `sageProgramPath`/`sageProgramSha256` options.
- Node: `mode`, `profile`, `witnessBackend` and `verifyingKeyDigest` getters; resident key reported to V8 as external memory.
- Node: packed tree methods `IndexedMerkleTree.fromPackedLeaves`, `rootPacked` and `buildPendingCommitmentPacked`.
- Node: `NotesFrontier`, the constant-space form of the notes tree (`production`, `fromSnapshot`, `snapshot`, `depth`, `append`, `buildPendingCommitment` and packed variants); it returns the same pending-commitment input as `IndexedMerkleTree`.
- Node: `batchProfile` option reads artifacts under the batch-prover budget (`Limits::batch_prover()`); the default stays the client budget.
- Rust: `NotesFrontier::append_with_siblings` returns the inclusion siblings of a leaf as it is appended.
- Tools: release bundle validator (`tools/artifacts`), timing test harness (`tools/leakage`), browser proof checks (`tools/browser`).
- Tools: parser fuzz workspace (`fuzz/`) reaching authenticated parsers, the SAGE compiler and compressed programs.
- Docs: `CHANGELOG.md`.

### Fixed

- Stealth point parsing no longer panics on the identity point.
- All-zero byte keys report `ZeroSecretScalar`.
- C: thread-local error state uses `try_with`, so frees from thread-local destructors cannot abort the process.
- Prover: `ZkeyHashMismatch`, `InvalidExpectedHash`, `Io` and manifest chunk mismatches stay typed instead of being flattened to strings.
- Prover: resident zkeys whose domain does not match the circuit's are rejected instead of yielding invalid proofs.
- Prover: noncanonical Montgomery field encodings are rejected before arkworks construction (fuzz-found).
- Prover: direct assignments must start with the constant one; malformed QAP dimensions return errors instead of panicking.
- Prover: proof and verification-key JSON use snarkjs's canonical identity encoding; the size-one H query is no longer empty.
- SPARROW: authentication is checked before a proof begins, a failed stream aborts, and a failed zkey digest can be retried.
- Browser cache adapter: artifact reads are size-capped; entries failing authentication are evicted and refetched.
- Native CLI keeps batch limits through graph decoding.
- SIGNET: system zstd pipe deadlock on large graphs; `decode_sha256` rejects non-hex input instead of panicking.
- Witness: JSON `-0` is accepted as zero; echoed names in `InputLength` errors are bounded to 128 bytes.
- Node: panics in the async initializer are caught.

### Changed

- `curvy-core`: `poseidon-optimized` is the default; `default-features = false` keeps the direct schedule.
- `curvy-core`: `imt::verify_proof` is deprecated in favor of `verify_proof_at_depth`.
- `curvy-core`: `ShardedNotesTree::rewind_live_to` returns unmarked owned ids in ascending leaf order.
- `curvy-prover`: serial MSM windows follow ln(points) + 2, capped at 16.
- `curvy-prover`: with `parallel`, SPARROW bucket window reduction runs on the Rayon pool.
- `curvy-prover`: the default serial build (no `parallel`/`compact-matrix`: default Rust, C FFI, portable and Node WASM) uses Curvy's proof assembly and batch-affine MSMs instead of stock `ark-groth16`; serial proofs 16–22% faster natively and 14–23% in portable browsers.
- `curvy-prover`: BN254 MSMs from 4,096 points (and every SPARROW query) accumulate batch-affine buckets with one shared inversion per batch; parallel and SPARROW adaptive windows widened. Resident G1 21–37% and G2 34–50% faster, SPARROW query MSM 37–53% faster; whole production proofs 18–32% faster.
- `curvy-prover`: shared artifact authentication lives in `artifacts`; WASM bindings moved to `wasm_api.rs`.
- Node: compact matrices are the default; tree operations remain serial.
- Node: the loader ignores `NAPI_RS_NATIVE_LIBRARY_PATH` and loads only the published platform packages.
- Prover: streaming domains above 2^22 are rejected.
- Error messages no longer include the rejected input.
- CI builds and proves the shipped threaded and portable WASM packages and runs browser proofs.
- CI lints and tests serial, parallel and default-only feature sets separately.
- CI runs Rust checks as parallel matrix jobs, tests the Node binding natively on Windows and macOS, fuzzes the nested-matrix zkey parser, runs the SIGNET generator smoke and lints workflows with actionlint.
- Release workflow (still disabled) derives the npm dist-tag, waits for CI, runs the 160k Poseidon gate and publishes the smoke-tested tarball.
- Node release staging pins `cargo-xwin` and flags the Windows binary as untested.
- Raw benchmark results are no longer tracked.

### Migrating from rc.5 or rc.6

Merkle verification takes the depth you expect (production notes trees use
depth 30, `NOTES_TREE_DEPTH`):

```c
int ok = 0;
/* rc.5: curvy_verify_merkle_proof(leaf, 32, index, siblings, siblings_len, root, 32, &ok); */
CurvyStatus status = curvy_verify_merkle_proof(30, leaf, 32, index,
                                               siblings, siblings_len, root, 32, &ok);
```

```js
// rc.5: verifyMerkleProof(leaf, index, packedSiblings, root)
const ok = verifyMerkleProof(30, leaf, index, packedSiblings, root);
```

```rust
// rc.5: imt::verify_proof(&proof)
let ok = curvy_core::imt::verify_proof_at_depth(&proof, curvy_core::imt::NOTES_TREE_DEPTH);
```

C status codes: check the return of every `*_free`, and treat
`InvalidArgument` as a caller input error where rc.5 returned `Error`:

```c
if (curvy_merkle_free(tree) == CurvyStatus_InvalidHandle) {
  /* stale, wrong-type or double free */
}

char *out = NULL;
switch (curvy_poseidon(inputs_json, &out)) {
  case CurvyStatus_Ok: /* use out, then */ curvy_string_free(out); break;
  case CurvyStatus_InvalidArgument: /* malformed input (rc.5: Error) */ break;
  case CurvyStatus_Error: /* well-formed but rejected, or internal failure */ break;
  default: /* InvalidHandle or Panic */ break;
}
/* copy curvy_last_error() before the next call: any fallible call invalidates it */
```

Rename `CircuitProver` to `ResidentProver` (Rust and Node) and
`curvy_circuit_prover_*` to `curvy_resident_prover_*` (C). In Node, prefer
`await ResidentProver.create(options)` and `await prover.close()` when replacing
a key.

## [0.1.0-rc.6] - 2026-09-02

### Changed

- Dependency requirements are caret ranges instead of exact pins, so the crates resolve next to a consumer that needs a newer patch of a shared dependency. `Cargo.lock` still fixes what this repository builds; `wasm-bindgen` and the napi crates stay exact.

[0.1.5]: https://github.com/0xCurvy/rs-core/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/0xCurvy/rs-core/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/0xCurvy/rs-core/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/0xCurvy/rs-core/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/0xCurvy/rs-core/compare/v0.1.0-rc.7...v0.1.1
[0.1.0-rc.7]: https://github.com/0xCurvy/rs-core/compare/v0.1.0-rc.6...v0.1.0-rc.7
[0.1.0-rc.6]: https://github.com/0xCurvy/rs-core/compare/v0.1.0-rc.5...v0.1.0-rc.6
