# Changelog

All notable changes to the `rs-core` crates, bindings and packages are recorded
here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Every crate, binding and package shares one workspace version. The 0.1.0 release
candidates could break APIs from one candidate to the next.

## [Unreleased]

The v4 pool over BLS12-381. BN254 is deprecated. [docs/v4-wallet.md](docs/v4-wallet.md)
describes how an application uses v4.

### Breaking

- `curvy-core`, `curvy-witness`, `curvy-prover`, `curvy-wasm`, `curvy-signet`: BN254 needs the feature
  `bn254`, which is on by default. A build with `default-features = false` names it.
- `curvy-core`: `imt::sharded_root` and `imt::sharded_witness` are removed; use `ShardedNotesTree`.
- `curvy-core`: `Bn254Fr::to_dec` and `to_le_32` take `&self`, and `Bn254Fr` prints as `CanonicalFr(..)`.
- `curvy-core`: the messages of `Bn254FrError::OutOfRange`, `PackedFieldsError::NonCanonical` and
  `TreeError::NonCanonicalField` read "field modulus" and "field element".
- `curvy-wasm`: `ScanMatch` and `ViewerMatch` have no public constructor in Rust, and `new_meta`,
  `get_meta` and `send` return a JavaScript array.
- `@0xcurvy/rs-core-wasm`: an argument of another type than declared, and a `Uint8Array` over a detached
  buffer, throw an `Error` that names the parameter.
- `curvy-wasm`: the feature `poseidon-optimized` is removed; the optimized schedule comes from `curvy-core`.
- `curvy-core`, `curvy-prover`: `getrandom/js` is on only in `curvy-wasm` and in the prover's `wasm` feature.
  Another crate built for `wasm32-unknown-unknown` turns it on itself.
- `curvy-prover`: the zkey readers, `validate_proving_key` and `ProverError::InvalidZkey` give `ZkeyError`
  in place of `SerializationError`.
- `curvy-prover`: `ProverError` and `StreamingError` have new variants, `ProofBundle` has
  `verifying_key_digest`, and `CompactZkeyHeader` has `curve`.
- `curvy-prover`: `publics_to_json` and `assignment_to_packed_be` are generic over the field; an empty slice
  needs its type.
- `curvy-prover`: a zkey must have sections 1 to 10 once each, the Groth16 protocol id and nothing after the
  last section.
- `curvy-prover`: `zkey-single-pass` adds `from_zkey_reader_single_pass` and leaves `from_zkey_reader`
  unchanged.
- `curvy-witness`: a missing input, a bus beside one of its fields, and a number with a fraction or an
  exponent are refused (`MissingInput`, `DuplicateInput`, `InvalidInputValue`).
- `curvy-witness`: `WitnessError::{InputHashCollision, InvalidFieldValue, InvalidShift, SlotOverflow}` are
  removed.

### Added

Accounts and note delivery (`curvy-core`; `AccountSecret`, `MlKem1024*` and `mlkem1024*` in JavaScript;
`curvy_account_secret_*` and `curvy_mlkem1024_*` in C):

- `account_secret::AccountSecret`: one 32-byte secret from a passkey, a generator, host randomness, a
  24-word phrase, a passkey blob or a device copy, with its phrase, blob, check id and view key seeds.
- `AccountSecret::from_passkey_prf` takes an expected account check id and refuses another account.
- `mlkem_delivery::MlKem1024ViewKey` and `MlKem1024ViewPublicKey`; `send_payment` and
  `send_portal_record` make records, and the view key scans for them one by one or in pages.
- `mlkem_delivery::ShortRecords`: 24-byte records of a spender's own notes, linked notes and sessions.
- `mlkem_delivery::account_challenge`, `MlKem1024ViewKey::answer_account_challenge` and
  `verify_account_answer`: a challenge that only a view key's holder can answer, bound to a
  `ChallengeContext`.
- Feature `mlkem-fast-scan`: `ScanMode::Fast` decapsulates only announcements whose scan tag matches.

The v4 pool (feature `bls12-381`; `bls12381*` and `Bls12381*` in JavaScript, `curvy_bls12_381_*` in C):

- `bls12_381::hash_ownership`: `SpendKey`, `NullifierKey`, `owner_hash`, `note_id`, `delivered_note` and
  the domain tags.
- `bls12_381::delivery`: `AddressRecord` with its comparison code, and `delivery_word`.
- `bls12_381::notes_mmr`: `NotesMmr`, the pool's notes tree, with roots and `NotePath`s at every note count.
- `bls12_381::spend`: `SpendBuilder` with `pay`, `keep` and `pay_fee`, `PreparedSpend`,
  `prepare_portal_recovery`, `SpendEffects::from_bytes`, `decode_records`, `bind_spend`, `proof_points` and
  `protocol_fee`.
- `bls12_381::received::ReceivedNotes`: checks a received note against the posted note id and counts it once.
- `bls12_381::field`, `bls12_381::calldata` and `poseidon_bls12_381`.
- `code()` on the error types: a stable name for the reason, given as `code` in JavaScript.
- `protocol`: the field, note, tree, calldata and witness code, generic over the BN254 and BLS12-381 scalar
  fields.

Proving over BLS12-381:

- `curvy-prover` feature `bls12-381`: `bls12_381::{Prover, ResidentProver, StreamingProver,
  StreamingProofBuilder, ManifestProofStream}`, `read_zkey`, `read_wtns` and compact zkeys (`CVYZKB01`).
- `curvy-witness` feature `bls12-381`: `bls12_381::{WitnessGraph, WitnessWorkspace, SageGraph}`.
- `Groth16Prover<E>`, `ResidentGroth16Prover<E>`, `sparrow::StreamingGroth16Prover<E>`,
  `FieldGraph<F>` and `sage::FieldSageGraph<F>`; the BN254 names are aliases of them.
- WASM `WasmBls12381WitnessGraph`, `WasmBls12381Prover`, `WasmBls12381ResidentProver` and
  `WasmBls12381StreamingProver`, in `@0xcurvy/rs-core-wasm` too.
- `@0xcurvy/rs-core-node`: `Bls12381ResidentProver`, `bls12381BindCalldata` and
  `bls12381BindCalldataPacked`.
- The WASM SIMD kernels cover BLS12-381.
- `loadOrCompileStreamingProver` takes `curve: "bn254" | "bls12-381"`.
- `signet export --field bn254|bls12-381`; `reseal`, `transcode`, `validate` and `inspect` read the field from
  the artifact. `build-graph.sh` reads `CIRCOM_PRIME`.
- The WASM prover and witness classes take the circuit input as a string or as UTF-8 bytes in a `Uint8Array`,
  and their errors have a `code`.
- A streaming proof has the verifying key digest.
- `@0xcurvy/rs-core-node`: `Bls12381ResidentProver.prove` takes the circuit input as a string or a `Buffer`.
- C: `CurvyErrorCode` and `curvy_last_error_code` give the reason of a failed call.

Packages and tools:

- `docs/v4-wallet.md`, `docs/architecture.md`, `docs/threat-model.md`, `SECURITY.md`, `CONTRIBUTING.md`, and the
  examples `v4_payment.rs` and `v4-payment.cjs`.
- npm packages carry the licence notices of their compiled dependencies.
- `artifact_manifest_check` validates BLS12-381 bundles and records `phase2Contributions`.
- `encoding::{from_hex_exact_into, try_dec_into_le_32, try_decimal_bytes_into_le_32}`.
- Fuzz targets for account secrets, delivery records, address records, the notes tree, proof JSON and
  BLS12-381 artifacts; leakage cases for the v4 operations.
- `scripts/check.sh wasm --bls12-381` searches WASM memory for secrets after each call.
- `scripts/check.sh` and `scripts/build.sh npm` read `CURVY_WASM_OUT_DIR` and `CURVY_NPM_OUT_DIR`.

### Changed

- BN254 is deprecated in every crate, package and binding: `#[deprecated]` in Rust, `@deprecated` in
  TypeScript, `CURVY_DEPRECATED` in C, and a warning on stderr from the command-line tools.
- `@0xcurvy/rs-core-wasm` is built with `--sparrow --compact-zkey --bls12-381`.
- Releases are published from GitHub Actions with trusted publishing and npm provenance.
  Prereleases go to the npm `rc` tag and can be tagged on `v4-develop`.
- `scripts/publish.sh` publishes only from the release workflow; `scripts/set-version.sh` replaces
  `publish.sh version`.
- `scripts/check.sh` exits 77 for a missing build or tool, and `check.sh all` passes its options to `wasm`.
- `v2_parity_matrix` profiles name their `field`.
- `curvy-witness`: field division and inversion by zero give zero, a negative shift count shifts the other way,
  and a count of the field's bit length or more gives zero, as in circom. These were errors.
- `sparrow-cache-api.mjs` refuses a response whose body is read or locked before a proof begins.
- C: every call clears its outputs first, and compilers warn when a status is ignored (`CURVY_MUST_USE`).

### Fixed

- `@0xcurvy/rs-core-wasm`: a refused argument leaves the module and the object usable.
- `@0xcurvy/rs-core-node`: `NotesFrontier.append` and the `IndexedMerkleTree` constructor count a JSON array
  against its limit while reading it.
- WASM and macOS Node.js builds work when a tool path contains a space.
- `curvy-prover`: a compact zkey with a short coefficient section is refused.
- `signet`: a reference witness with repeated, overrunning or trailing data, and bytes after a postcard graph,
  are refused.
- `@0xcurvy/rs-core-node`: a detached `Buffer` is refused.
- C: a decimal of more than 78 digits with leading zeros is reported as non-canonical.

### Security

- `curvy-core`, `curvy-wasm`: keys, note secrets, shared secrets and circuit inputs are erased from the
  library's memory before a call returns, on BN254 too.
- The artifact validator refuses a proving key without a phase-2 contribution.
- The Node.js release image compiles from the checked-out sources only.
- `curvy-prover`: a proof with a point outside the prime-order subgroup is never returned
  (`ProofNotInSubgroup`).
- `curvy-prover`, `curvy-witness`: assignments, blinding scalars and the buffers derived from them are erased.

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
