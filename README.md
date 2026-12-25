# Curvy Rust core

[![crates.io](https://img.shields.io/crates/v/curvy-core?logo=rust&logoColor=black&label=crates.io&labelColor=white&color=orange)](https://crates.io/crates/curvy-core)
[![wasm-bindings](https://img.shields.io/npm/v/@0xcurvy/rs-core-wasm?logo=npm&logoColor=black&label=wasm-bindings&labelColor=white&color=red)](https://www.npmjs.com/package/@0xcurvy/rs-core-wasm)
[![CI](https://img.shields.io/github/actions/workflow/status/0xCurvy/rs-core/ci.yml?branch=main&logo=github&logoColor=black&label=CI&labelColor=white)](https://github.com/0xCurvy/rs-core/actions/workflows/ci.yml)
[![docs.rs](https://img.shields.io/docsrs/curvy-core?logo=docsdotrs&logoColor=black&label=docs.rs&labelColor=white&color=blue)](https://docs.rs/curvy-core)

Rust cryptography, witness evaluation and Groth16 proving for the Curvy protocol.

## Crates

| Crate | Use it for | API documentation |
|---|---|---|
| `curvy-core` | Poseidon, signing, note commitments, stealth addressing, Merkle trees and circuit-input builders over BN254 and, with `bls12-381`, BLS12-381 (Jubjub) | [docs.rs/curvy-core](https://docs.rs/curvy-core) |
| `curvy-witness` | Authenticated `curvy-graph-v1` parsing and Circom witness evaluation | [docs.rs/curvy-witness](https://docs.rs/curvy-witness) |
| `curvy-prover` | Witness evaluation plus snarkjs `.zkey` parsing and self-verified Groth16 proofs over BN254, and over BLS12-381 with `bls12-381`; the native prover executable and the prover WASM module | [docs.rs/curvy-prover](https://docs.rs/curvy-prover) |
| `curvy-wasm` | JavaScript bindings for `curvy-core` | [docs.rs/curvy-wasm](https://docs.rs/curvy-wasm) |

The crates share one version and pin each other exactly; depend on the same
version of each.

## Deprecated: BN254

BN254 is deprecated and is removed in a future release.

| Deprecated | BLS12-381 counterpart |
|---|---|
| `curvy-core` BabyJubjub, BN254 Poseidon and the protocol modules built on them (`field`, `babyjubjub`, `poseidon`, `eddsa`, `note`, `cipher`, `calldata`, `imt`, `witness`, `stealth`) | `jubjub`, `poseidon_bls12_381` and `curvy_core::bls12_381` (feature `bls12-381`) |
| `curvy_witness::{WitnessGraph, WitnessWorkspace, sage::SageGraph}` | `curvy_witness::bls12_381` |
| `curvy_prover::{Prover, ResidentProver, StreamingProver, StreamingProofBuilder}` and the other BN254 prover functions | `curvy_prover::bls12_381` |
| `signet export --field bn254` (the default) | `signet export --field bls12-381` |
| WASM `WasmWitnessGraph`, `WasmProver`, `WasmResidentProver`, `WasmStreamingProver` | `WasmBls12381WitnessGraph`, `WasmBls12381Prover`, `WasmBls12381ResidentProver`, `WasmBls12381StreamingProver` |
| `curvy-wasm` `ownerHash`, `MerkleTree` and the other BN254 exports | `bls12381OwnerHash`, `Bls12381MerkleTree` and so on (feature `bls12-381`) |
| Node.js `ResidentProver`, `IndexedMerkleTree`, `NotesFrontier`, `bindCalldata` | `Bls12381ResidentProver`, `Bls12381IndexedMerkleTree`, `Bls12381NotesFrontier`, `bls12381BindCalldata` |
| C `curvy_owner_hash` and the other BN254 functions | `curvy_bls12_381_owner_hash` and so on |
| `ephemeralPubKey`, `curvy_ephemeral_pub_key` | For a note with no recipient, `bls12381PaddingAnnouncement` and `curvy_bls12_381_padding_announcement` |

Rust items carry `#[deprecated]`, the TypeScript declarations `@deprecated`,
`curvy.h` `CURVY_DEPRECATED`, and `signet`, `curvy-native-prover` and
`curvy-debug prove` print a warning to stderr when they handle BN254. The note of
a proving, witness, Poseidon, Merkle tree or calldata-binding item names the
BLS12-381 item to use, if there is one; the notes of the key, signature,
note-commitment, note-cipher and stealth items name none. The generic types over
BN254 (`Groth16Prover<Bn254>`, `FieldGraph<ark_bn254::Fr>` and the others) do not
warn and are removed with it.

| Document | Contents |
|---|---|
| [CHANGELOG.md](CHANGELOG.md) | Release notes and migration steps |
| [crates/prover/SPARROW.md](crates/prover/SPARROW.md) | Bounded-memory streaming proving |
| [bindings/ffi](bindings/ffi/README.md), [bindings/node](bindings/node/README.md), [bindings/wasm](bindings/wasm/README.md) | C ABI, native Node.js and npm WASM packages |
| [crates/signet/README.md](crates/signet/README.md) | Building and validating witness-graph artifacts |
| [tools/artifacts/README.md](tools/artifacts/README.md) | Release bundle validation |
| [RELEASING.md](RELEASING.md) | Releasing and publishing |

## Install

```toml
[dependencies]
curvy-core = "=0.1.5"
```

For witness evaluation or proving, add:

```toml
curvy-witness = "=0.1.5"
curvy-prover = "=0.1.5"
```

Requires Rust 1.97 or newer.

## Signing profiles

`curvy-core` signs EdDSA-Poseidon over BabyJubjub with either profile:

| Profile | Key | Rust entry points |
|---|---|---|
| Seed | Hex-encoded private seed bytes, derived to a scalar with BLAKE-512 and pruning | `pub_from_private_key_hex`, `sign_hex`, `SeedNoteSigner` |
| Direct scalar | A non-zero canonical BabyJubjub subgroup scalar; the public key is `scalar * Base8` | `ScalarSigningKey`, `BabyJubSecretScalar`, `BabyJubPoint` |

Use the profile the key was created with. The same bytes read through the other
profile are a different key; never convert between them.

```rust
use curvy_core::eddsa::{verify_scalar_compat, ScalarSigningKey};
use curvy_core::field::Bn254Fr;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = ScalarSigningKey::from_decimal("1")?;
    let message = Bn254Fr::try_from_dec("42")?;
    let signature = key.sign_curvy_v1(message)?;

    assert!(verify_scalar_compat(
        message,
        key.verifying_key(),
        &signature,
    ));
    Ok(())
}
```

Parse values from storage, RPC or users into the checked types:

- `Bn254Fr` rejects non-canonical BN254 field encodings.
- `BabyJubSecretScalar` rejects zero and values outside the subgroup scalar range.
- `BabyJubPoint` checks the curve, the prime-order subgroup and the identity.
- `ScalarSigningKey` keeps the scalar and its public key together.

`SeedNoteSigner` and `ScalarSigningKey` implement `NoteSigner`, which
`build_withdrawal_with_signer` and `build_aggregation_with_signer` take.
`build_withdrawal` and `build_aggregation` use the seed profile.

## Account secret

`curvy_core::account_secret::AccountSecret` holds an account's one 32-byte
secret. It is erased on drop (`free()` in JavaScript, `curvy_account_secret_free`
in C).

| Way in | Rust | JavaScript | C |
|---|---|---|---|
| Derive from the first passkey's WebAuthn `prf` output | `from_passkey_prf` | `AccountSecret.fromPasskeyPrf` | `curvy_account_secret_from_passkey_prf` |
| Generate with the system generator | `generate` | `AccountSecret.generate` | `curvy_account_secret_generate` |
| Use 32 random bytes from the host's generator | `from_host_random` | `AccountSecret.fromHostRandom` | `curvy_account_secret_from_host_random` |
| Restore from the 24-word recovery phrase | `from_phrase` | `AccountSecret.fromPhrase` | `curvy_account_secret_from_phrase` |
| Open a passkey blob | `unwrap_with_passkey` | `AccountSecret.unwrapWithPasskey` | `curvy_account_secret_unwrap_with_passkey` |
| Restore a device copy | `from_device_copy` | `AccountSecret.fromDeviceCopy` | `curvy_account_secret_from_device_copy` |

`generate` and `from_host_random` also return the secret's origin: the generator
label (`webcrypto.getRandomValues` in WebAssembly, `getrandom/<os>` natively) or
the label the host passed.

- The recovery phrase is the BIP-39 English encoding of the 32 secret bytes and
  nothing else: no BIP-39 seed, passphrase or BIP-32 derivation. Input is
  trimmed, lowercased and split on any whitespace; errors name the word count,
  the 1-based position of an unknown word, a checksum mismatch, or the all-zero
  secret.
- Passkeys evaluate the WebAuthn `prf` extension with `PRF_INPUT_DERIVE` (the
  passkey that derives the secret) or `PRF_INPUT_WRAP` (a passkey that wraps it).
  A wrapped secret is a 73-byte blob; a blob opens only with the
  passkey that wrapped it.
- `account_check_id` is a public 32-byte id that is equal for equal secrets.
- `mlkem1024_view_key_seed(key_version)` derives the 64-byte ML-KEM-1024 seed
  `d ‖ z` (FIPS 203) of the account's view key; the recovery phrase restores
  every version. The seed is secret.
- Every derivation is HKDF-SHA-256 with the salt `curvy/account/v1`.
- `export_for_device_copy` hands out the secret bytes. Store them only
  under the host's own protection and erase every copy after use.

## ML-KEM-1024 note delivery

`curvy_core::mlkem_delivery` sends notes and portal records to a recipient's
ML-KEM-1024 view key and finds them again with the view key.

| Step | Rust | JavaScript | C |
|---|---|---|---|
| Build the view key from a seed | `MlKem1024ViewKey::from_view_key_seed` | `MlKem1024ViewKey.fromViewKeySeed` | `curvy_mlkem1024_view_key_from_view_key_seed` |
| Build the view key from an account secret | `MlKem1024ViewKey::from_account_secret` | `MlKem1024ViewKey.fromAccountSecret` | `curvy_mlkem1024_view_key_from_account_secret` |
| Publish the view public key | `view_public_key` | `viewPublicKey` | `curvy_mlkem1024_view_key_view_public_key` |
| Pay a note to a view public key | `send_payment` | `mlkem1024SendPayment` | `curvy_mlkem1024_send_payment` |
| Create a portal record | `send_portal_record` | `mlkem1024SendPortalRecord` | `curvy_mlkem1024_send_portal_record` |
| Scan announcements | `scan_announcement`, `scan_announcements` | `scanAnnouncement`, `scanAnnouncements` | `curvy_mlkem1024_view_key_scan_announcement(s)` |
| Scan portal records | `scan_portal_record`, `scan_portal_records` | `scanPortalRecord`, `scanPortalRecords` | `curvy_mlkem1024_view_key_scan_portal_record(s)` |
| Choose the scan mode | `set_scan_mode` | `setScanMode` | `curvy_mlkem1024_view_key_set_scan_mode` |

- An announcement carries one note in 1592 bytes: `kem_ciphertext (1568) ‖
  scan_tag (8) ‖ output (16)`. The output is the encrypted amount (1 to
  2^96 - 1) and 4-byte token id. A portal record is the first 1576 bytes alone.
- A scan returns the output with its note secret and the payment secret, or the
  portal owner blinding. Note secrets and blindings are 32 big-endian bytes,
  254-bit values. A record of any other length is passed over without an error.
- A scan result is a candidate: recompute the note id from note secret, amount
  and token id and compare it with the note id on chain before using it.
- Scan on the user's own device. Let nothing observable outside the device
  depend on a single announcement before its note is confirmed on chain, and
  schedule the next network request by the clock, not by when a scan finished.
- `ScanMode::Conformant` decapsulates every announcement (FIPS 203).
  `ScanMode::Fast` (the `mlkem-fast-scan` feature, on in the WebAssembly and C
  builds) runs K-PKE.Decrypt and `G` first and decapsulates only when the scan
  tag matches. Both accept the same announcements; fast mode is not a FIPS 203
  algorithm.
- Every derivation is HKDF-SHA-256 with the salt `curvy/mlkem1024/delivery/v1`,
  except the payment secret, an SP 800-56C one-step SHA3-256 derivation. See the
  `mlkem_delivery` module docs for every construction.

### Short records

A note whose recipient already shares a key with the payer gets a 24-byte record,
`tag (8) ‖ output (16)`, for its note slot 0 to 3.

| Records of | Rust | JavaScript | C |
|---|---|---|---|
| the spender's own notes in a spend | `MlKem1024ViewKey::self_records` | `selfRecords` | `curvy_mlkem1024_view_key_self_records` |
| notes for whoever opens the announcement in slot 3 | `PaymentSecret::linked_records` | `MlKem1024ShortRecords.linked` | `curvy_mlkem1024_short_records_linked` |
| a session, from cycle 2 | `SessionKey::records` | `MlKem1024ShortRecords.session` | `curvy_mlkem1024_short_records_session` |

- To make one: take the slot's `note_secret`, compute the note id, then `seal`.
- To find the account's own: compare the start of each 24-byte record with
  `self_record_tags` of the spend's chain id, pool and first nullifier, then
  `open`. An opened output is a candidate: confirm its note id.
- `PaymentSecret::session_key` gives a session's key, for storage.

### Notes tree

`bls12_381::notes_mmr::NotesMmr` (`Bls12381NotesMmr`, `curvy_bls12_381_notes_mmr_*`)
is the v4 pool's append-only notes tree, as a wallet or a monitor keeps it.

- It holds the root of every full block of 64 notes, and the note ids of the blocks
  its paths need: the note's own block and the block the root's note count ends in.
  `drop_block` and `add_block` choose which.
- `root_at(count)` and `path(leaf, count)` answer for every note count it has had.
- Restore it with `from_blocks`, and compare its root with one the pool holds.
- A path crosses as bytes; `NotePath::root` (`bls12381NotePathRoot`,
  `curvy_bls12_381_note_path_root`) gives the root it climbs to.

### Address records

`bls12_381::delivery::AddressRecord` is what an account publishes to be paid, 1606
bytes: `0x01 ‖ features (1) ‖ key version (4) ‖ pkHash (32) ‖ view public key`.

| Step | Rust | JavaScript | C |
|---|---|---|---|
| Build | `AddressRecord::new`, `to_bytes` | `bls12381EncodeAddressRecord` | `curvy_bls12_381_encode_address_record` |
| Read and check | `AddressRecord::from_bytes` | `bls12381DecodeAddressRecord` | `curvy_bls12_381_decode_address_record` |
| The code two people compare | `code` | `code` of the read record | last entry of the read record |
| The word a proof binds a record with | `delivery_word` | `bls12381DeliveryWord` | `curvy_bls12_381_delivery_word` |

Another version or length, a `pkHash` that is 0 or not canonical, and an invalid
view public key are refused. A payer ignores features it does not know.

## Hash note ownership

`curvy_core::bls12_381::hash_ownership` (feature `poseidon-bls12-381`) owns notes
by a Poseidon hash of the account's spend key, over the BLS12-381 scalar field.
The WASM calls need the feature `bls12-381`. The Node.js binding has none.

| Value | Rust | JavaScript | C |
|---|---|---|---|
| `spendKey = Poseidon(SPEND, sk)` | `SpendKey` | `Bls12381SpendKey` | `curvy_bls12_381_spend_key_*` |
| `pkHash = Poseidon(OWNER_KEY, spendKey)` | `SpendKey::pk_hash` | `pkHash` | `curvy_bls12_381_spend_key_pk_hash` |
| `nk = Poseidon(NK, spendKey)` | `NullifierKey` | `Bls12381NullifierKey` | `curvy_bls12_381_nullifier_key_*` |
| `ownerHash = Poseidon(OWNER, pkHash, sharedSecret)` | `owner_hash` | `bls12381HashOwnershipOwnerHash` | `curvy_bls12_381_hash_ownership_owner_hash` |
| `noteId = Poseidon(NOTE_ID, ownerHash, amount, token)` | `note_id` | `bls12381HashOwnershipNoteId` | `curvy_bls12_381_hash_ownership_note_id` |
| `nullifier = Poseidon(NULLIFIER, nk, noteId)` | `NullifierKey::nullifier` | `nullifier` | `curvy_bls12_381_nullifier_key_nullifier` |
| a delivered output's `ownerHash`, `noteId` | `delivered_note` | `bls12381HashOwnershipDeliveredNote` | `curvy_bls12_381_hash_ownership_delivered_note` |

- The recovery phrase restores every key. Only a prepared spend's or recovery's circuit input
  holds `spendKey`; no call returns `sk` or `nk`. Each is erased on drop.
- `sk` is `HKDF(account_secret, "spend-secret")` with the top two bits cleared and
  the salt `curvy/account/v1`.
- `sharedSecret` is the 32-byte note secret of the note's delivery record, or a
  portal record's owner blinding: a big-endian value below 2^254.
- An amount is a decimal from 1 to 2^96 - 1, a token id a 32-bit integer. Other
  inputs are refused.
- Domain tags are `SHA-256(label) mod r` of `curvy.owner.spend.v1`,
  `curvy.owner.pk.v1`, `curvy.owner.nk.v1`, `curvy.note.owner.v1`,
  `curvy.note.id.v1`, `curvy.note.nullifier.v1` and `curvy.note.padding.v1`.
- `nk` recognizes the account's spent notes and cannot spend.
- A received output is a note only when its `noteId` equals the note id on chain.

## Spends

`bls12_381::spend` (`Bls12381SpendBuilder`, `curvy_bls12_381_spend_builder_*`) builds
the v4 pool's spends from the account's notes, and gives the circuit input and the
arguments of the pool call.

1. Start a builder with the pool, the circuit version and size (2, 5 or 10 inputs), the
   token and a notes root.
2. Add each note with its secret, amount and path. The first one goes into slot 0, and
   its nullifier keys the account's own records.
3. For a withdrawal, finish with `withdrawal`.
4. For an aggregation, set up to three outputs and their records, and the fee note when
   `protocol_fee` is not 0, then finish with `aggregation`.
5. Prove `circuit_input`, and send `nullifiers`, `effects` and `proof_bytes`.

- Every rule of the circuit is checked before a proof is attempted. The slots left over
  are padding, which looks like any other slot on chain.
- The builder cannot tell whether a note will be found. Make each record for its note's
  owner, secret, amount and token (a short record also for its note id), and self records
  with this pool, chain and first nullifier. Take a payee's `pkHash` and view key from
  one address record, and the fee rate, fee owner and fee view key from the pool.
- Set a record after its note: replacing a note drops its record.
- When a payment is proved again, add the first attempt's first note first, until a
  final block holds its nullifier. Two attempts can then never both land.
- `circuit_input` holds the spend key and the notes' secrets: keep it on the device, and
  never store it.
- The proof does not cover how the notes root is named, so one proof can be sent again
  under another name of the same root.
- `prepare_portal_recovery` (`Bls12381PortalRecovery`,
  `curvy_bls12_381_portal_recovery_*`) does the same for moving all of one token out of
  a portal of the account.

## Witness evaluation and proving

`curvy-witness` evaluates a deployment's `curvy-graph-v1` artifact. `curvy-prover`
combines it with the matching snarkjs `.zkey` and returns a self-verified Groth16
proof in snarkjs JSON:

- `ResidentProver` (HAWK) authenticates and loads the key once and reuses it.
- `StreamingProver` (SPARROW) authenticates the key in chunks and proves with
  bounded memory; see [SPARROW.md](crates/prover/SPARROW.md).

```rust
use curvy_prover::ResidentProver;

fn prove(
    zkey: &[u8],
    zkey_sha256: &str,
    graph: &[u8],
    graph_sha256: &str,
    inputs: &str,
) -> Result<(String, String), Box<dyn std::error::Error>> {
    let prover = ResidentProver::from_artifacts(
        zkey,
        zkey_sha256,
        graph,
        graph_sha256,
    )?;
    let proof = prover.prove_json(inputs)?;

    Ok((proof.proof_json, proof.public_signals_json))
}
```

- Both artifact digests are required, and both artifacts are authenticated before
  they are parsed.
- The graph and `.zkey` come from the Curvy deployment you prove for; the crates
  do not bundle them.
- Native callers reading files should use `ResidentProver::from_artifacts_reader`,
  which does not keep the whole zkey in memory beside the parsed key.

### Native prover executable

```bash
cargo install --locked curvy-prover --version 0.1.5 --bin curvy-native-prover
```

Add `--features parallel` for the multithreaded build that `scripts/build.sh native`
produces. The executable is installed to `$CARGO_HOME/bin` (normally
`~/.cargo/bin`):

```text
curvy-native-prover <zkey> <zkey-sha256> <graph.bin> <graph-sha256> \
  <input.json> <proof.json> <public.json>
```

It runs `ResidentProver` and writes snarkjs-compatible proof and public-signal
JSON; its timing JSON reports `proverMode` and `profile`. With `parallel`,
`CURVY_PROVER_NUM_THREADS` sets the thread count (1 to 64, default 1); a serial
build refuses values above 1.

### Parallelism

`curvy-core` and `curvy-prover` run on one thread unless built with their
`parallel` feature, which uses the host's Rayon global pool:

```toml
curvy-core = { version = "=0.1.5", features = ["parallel"] }
curvy-prover = { version = "=0.1.5", features = ["parallel"] }
```

Configure the pool with `RAYON_NUM_THREADS`, or with
`rayon::ThreadPoolBuilder::num_threads(...).build_global()` before the first
parallel call. Witness evaluation is always single-threaded.

## Building

[rustup](https://rustup.rs/) is the only prerequisite for native builds:
`rust-toolchain.toml` installs Rust 1.99.0 and the WASM target on first use. WASM
builds also need the pinned wasm-bindgen CLI, and the threaded build a pinned
nightly:

```bash
cargo install wasm-bindgen-cli --version 0.2.126 --locked
rustup toolchain install nightly-2026-08-15 --profile minimal \
  --component rust-src --target wasm32-unknown-unknown    # wasm-web-threads only
```

`scripts/build.sh` builds every target; run it without arguments for a menu.

| Command | Output |
|---|---|
| `scripts/build.sh native` | Native libraries with `parallel`, and `target/release/curvy-native-prover` |
| `scripts/build.sh wasm-nodejs` | `crates/wasm/pkg-node`, `crates/prover/pkg-node` (CommonJS) |
| `scripts/build.sh wasm-web` | `crates/{wasm,prover}/pkg-web` (ES modules, single thread) |
| `scripts/build.sh wasm-bundler` | `crates/{wasm,prover}/pkg-bundler` (Vite, webpack, Rollup) |
| `scripts/build.sh wasm-web-threads` | `crates/{wasm,prover}/pkg-web-threads` (ES modules with Rayon workers) |
| `scripts/build.sh all-portable` | `native`, `wasm-nodejs`, `wasm-web` and `wasm-bundler` |
| `scripts/build.sh npm --pack` | `@0xcurvy/rs-core-wasm` in `dist/npm` and its tarball |
| `scripts/build.sh ffi-header` | `bindings/ffi/include/curvy.h` |

Each WASM target writes two independent modules: `curvy-wasm` (core cryptography
and trees) and `curvy-prover` (witness evaluation and proving). Ship only the one
you use. The `wasm-*` targets take build options, for example
`scripts/build.sh wasm-web --sparrow` or `scripts/build.sh wasm-web-threads --simd`;
`scripts/lib/build-wasm.sh` lists them. Published packages are built without
options.

Every WASM build needs WebAssembly SIMD and bulk memory at runtime.

### Threaded browser build

The page must be cross-origin isolated:

```text
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Embedder-Policy: require-corp
```

Initialize each threaded module you load, then give it a worker count. The two
modules have separate pools:

```javascript
import initCore, {
  initThreadPool as initCoreThreadPool,
} from "./crates/wasm/pkg-web-threads/curvy_wasm.js";
import initProver, {
  initThreadPool as initProverThreadPool,
} from "./crates/prover/pkg-web-threads/curvy_prover.js";

await Promise.all([initCore(), initProver()]);

const available = navigator.hardwareConcurrency || 1;
const totalWorkers = Math.max(2, Math.min(available, 8));
const coreThreads = Math.floor(totalWorkers / 2);
const proverThreads = totalWorkers - coreThreads;

await Promise.all([
  initCoreThreadPool(coreThreads),
  initProverThreadPool(proverThreads),
]);
```

Use a portable build when the page cannot be cross-origin isolated or one worker
is enough. `CURVY_WASM_THREADS_TOOLCHAIN` selects another nightly.

### npm package

JavaScript projects depend on `@0xcurvy/rs-core-wasm` instead of building this
repository. It has one entry per browser build (`core`, `core-threads`, `prover`,
`prover-threads`) plus each `.wasm`, with the wasm-bindgen output unmodified; see
[bindings/wasm](bindings/wasm/README.md).

## Features

| Feature | Effect |
|---|---|
| `curvy-core/parallel` | Rayon for stealth scans and bulk Merkle construction |
| `curvy-prover/parallel` | Proving on the Rayon global pool |
| `curvy-core/jubjub` | Jubjub points and scalars, with constant-time secret scalar multiplication (`curvy_core::jubjub`) |
| `curvy-witness/bls12-381` | Witness graphs over BLS12-381's scalar field (`curvy_witness::bls12_381`) |
| `curvy-prover/bls12-381` | BLS12-381 provers: zkeys, `.wtns` witnesses, witness graphs, SPARROW, compact zkeys, the WASM classes and the WASM SIMD kernels (`curvy_prover::bls12_381`) |
| `curvy-core/poseidon-bls12-381` | Poseidon over BLS12-381's scalar field (`curvy_core::poseidon_bls12_381`) |
| `curvy-core/bls12-381` | The protocol over BLS12-381: fields, notes, trees, calldata binding, EdDSA over Jubjub, stealth, cipher and witness builders (`curvy_core::bls12_381`) |
| `curvy-prover` `signet-v2`, `sparrow`, `wasm`, `wasm-threads`, `bench` | Opt-in; `sparrow` and `bench` enable SAGE (see the [crate README](crates/prover/README.md)) |
| `curvy-wasm/bls12-381` | The BLS12-381 exports (`bls12381*`, `Bls12381*`); `scripts/build.sh wasm-* --bls12-381` enables it, and the npm package includes it |
| `curvy-wasm/wasm-threads` | Rayon browser workers; needs a cross-origin-isolated page |

## Development

`scripts/check.sh` runs the repository's checks; without arguments it lists them
with the build each needs. `scripts/check.sh all` runs every check whose build and
tools are present.

- Plain `cargo test` covers only `curvy-core` and `curvy-witness`. Run
  `cargo test --workspace --all-targets --locked`, and the per-feature runs in
  `.github/workflows/ci.yml`.
- The golden vectors in `crates/*/testdata` are protocol test oracles; change
  one only together with the reference it comes from.
- crates.io gets `curvy-core`, `curvy-witness`, `curvy-prover` and `curvy-wasm`.
  The SIGNET tooling, bindings, benchmarks and debug CLI are not published.

## License

[MIT](LICENSE) © Curvy Protocol d.o.o.

Portions are ported from permissively licensed third-party projects; see
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
