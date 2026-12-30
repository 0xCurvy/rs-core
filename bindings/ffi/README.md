# Curvy C ABI

`curvy-ffi` exposes the same synchronous crypto, note, stealth, and stateful
Merkle-tree boundary as `curvy-wasm`, plus the witness and prover handles native
hosts need. It is the binding for mobile and embedded hosts. The API is declared
in `include/curvy.h` (C11 and C++11 or later).

Every BN254 function `curvy_*` except `curvy_ephemeral_pub_key` and
`curvy_ephemeral_pub_key_bytes` has a BLS12-381 counterpart `curvy_bls12_381_*`.
The BN254 functions are deprecated.

## Build and link

The crate builds a static and a shared library named `curvy_ffi`. Run from the
workspace root; the libraries are written to `target/<target>/release/`
(`target/release/` without `--target`).

| Host | Command | Files |
|---|---|---|
| macOS | `cargo build --release -p curvy-ffi` | `libcurvy_ffi.a`, `libcurvy_ffi.dylib` |
| Linux | `cargo build --release -p curvy-ffi` | `libcurvy_ffi.a`, `libcurvy_ffi.so` |
| iOS | `cargo build --release -p curvy-ffi --target aarch64-apple-ios` (simulator: `aarch64-apple-ios-sim`, `x86_64-apple-ios`) | `libcurvy_ffi.a` |
| Android | `cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -t x86 -o jniLibs build --release -p curvy-ffi` | `jniLibs/<abi>/libcurvy_ffi.so` |

A target is installed with `rustup target add <target>`. Android needs the NDK
and [`cargo-ndk`](https://github.com/bbqsrc/cargo-ndk); set `ANDROID_NDK_HOME`
to the NDK directory. `--no-default-features` leaves the BN254 functions out of
the library.

Link a C program and run it (macOS; on Linux set `LD_LIBRARY_PATH` instead):

```sh
cargo build --release -p curvy-ffi
cc -std=c11 -Ibindings/ffi/include bindings/ffi/examples/v4_payment.c \
  -Ltarget/release -lcurvy_ffi -o v4_payment
DYLD_LIBRARY_PATH=target/release ./v4_payment
```

Naming the archive (`target/release/libcurvy_ffi.a`) in place of
`-Ltarget/release -lcurvy_ffi` links it statically. `cargo rustc --release -p curvy-ffi
--lib -- --print native-static-libs` lists the system libraries a static link
needs on a platform.

For Swift, put `curvy.h` and this `module.modulemap` in one directory:

```
module CurvyFFI {
  header "curvy.h"
  export *
}
```

Then package the device and simulator archives:

```sh
lipo -create target/aarch64-apple-ios-sim/release/libcurvy_ffi.a \
  target/x86_64-apple-ios/release/libcurvy_ffi.a -output libcurvy_ffi-sim.a
xcodebuild -create-xcframework \
  -library target/aarch64-apple-ios/release/libcurvy_ffi.a -headers headers \
  -library libcurvy_ffi-sim.a -headers headers -output CurvyFFI.xcframework
```

[`examples/v4_payment.c`](examples/v4_payment.c) is a whole v4 payment: two
accounts, an address record, a notes tree, a spend with change, what is posted,
the payee's scan and one-time receipt. It needs no proving key.

## BLS12-381

`curvy_bls12_381_<name>` takes the arguments and returns the values of the BN254
function `curvy_<name>`: the same argument order, JSON array order, packed
32-byte big-endian field buffers, handle behaviour and status codes. It runs on
the BLS12-381 scalar field `r`, Poseidon over BLS12-381, EdDSA on the Jubjub
curve and a G1 ephemeral key. Its inputs are strict:

| Input | Accepted |
|---|---|
| Field element (decimal string) | Canonical unsigned decimal below `r`: no sign, no leading zero, no whitespace, at most 77 digits. A value is never reduced |
| Packed field element (32 bytes) | Canonical big-endian value below `r` |
| Ephemeral key `R`, announcement | `"X.Y"` or two decimals of a G1 point that is on the curve, in the prime-order subgroup and not the identity |
| Jubjub public key, `R8` | Two decimals of a point on the curve, in the prime-order subgroup and not the identity |
| Scalar signer key (32 bytes, little endian) | Canonical, non-zero and below the Jubjub order |
| Seed signer seed | Exactly 32 bytes |
| Private key string (`pub_from_private_key`, `sign`, `get_meta`, `scan`) | 64 hex digits, unprefixed. A stealth key is also canonical, non-zero and below its group order |
| Signature `S` | Canonical decimal below the Jubjub order |
| Signed message | A field element: canonical decimal below `r` |
| Persisted snapshot, witness graph, zkey | Must be of BLS12-381; an artifact of BN254 is an `Error` |

A malformed or non-canonical value is `InvalidArgument`; error messages do not
contain it. A handle of one curve is `InvalidHandle` for the functions of the
other. Secrets are erased from Rust-owned memory when the call returns or the
signer is freed.

The BLS12-381 functions with no BN254 counterpart or a different name:

| Function | Result |
|---|---|
| `curvy_bls12_381_verify_signature` | `1` for a valid `[R8.x, R8.y, S]` signature of the message under the public key, else `0`. Verifies the output of both signer kinds; replaces `curvy_verify_scalar_signature` |
| `curvy_bls12_381_is_valid_g1_point` | `1` for `"X.Y"` that is a G1 point on the curve and in the prime-order subgroup; replaces `curvy_is_valid_bn254_point` |
| `curvy_bls12_381_padding_announcement` | `[R, viewTag]` of a note with no recipient: a random G1 point `"X.Y"` and a two-character view tag, in the form `curvy_bls12_381_send` returns them. Takes no input; every call is fresh |
| `curvy_bls12_381_shared_secret` | The note's shared secret, as a decimal, from the one-time spending public key `"X.Y"` that `send` and the scans return |
| `curvy_bls12_381_encode_ephemeral_key` | `[hi, lo]` decimals, the two witness slots of a G1 ephemeral key `(x, y)` |
| `curvy_bls12_381_decode_ephemeral_key` | `[x, y]` decimals of the ephemeral key in the witness slots `(hi, lo)` |
| `curvy_bls12_381_prover_verifying_key_digest` | The SHA-256 of the loaded key's verifying key, 64 lowercase hex characters |

An ephemeral key is the G1 point `R` that `curvy_bls12_381_send` returns. A note
with no recipient (padding) takes both `R` and the view tag from
`curvy_bls12_381_padding_announcement`. `curvy_bls12_381_encode_ephemeral_key`
turns `R` into the two witness slots.

The witness-graph and prover handles (`curvy_bls12_381_witness_graph_*`,
`curvy_bls12_381_prover_*`, `curvy_bls12_381_resident_prover_*`) load BLS12-381
artifacts: `.zkey`, `.wtns` and witness graphs of that curve.

## Deprecated: BN254

The BN254 API is deprecated and is removed in a future release: every `curvy_*`
function except the shared ones below. `curvy.h` marks each one with
`CURVY_DEPRECATED("...")`, which expands to the C++14 `[[deprecated]]`
attribute, `__attribute__((deprecated))` on GCC and Clang, or
`__declspec(deprecated)` on MSVC, so a call compiles with a deprecation warning.
The warning of a witness-graph, prover, Poseidon, Merkle tree, frontier,
sharded-tree, calldata-binding or hash note ownership function names the
BLS12-381 function to use.
The warnings of the key, signature, signer, note-commitment, note-cipher and
stealth functions name none.

The BLS12-381 counterpart of `curvy_<name>` is `curvy_bls12_381_<name>`, except:

| BN254 | BLS12-381 |
|---|---|
| `curvy_verify_scalar_signature` | `curvy_bls12_381_verify_signature` |
| `curvy_is_valid_bn254_point` | `curvy_bls12_381_is_valid_g1_point` |
| `curvy_ephemeral_pub_key`, `curvy_ephemeral_pub_key_bytes` | None. For a note with no recipient, `curvy_bls12_381_padding_announcement` returns a random `R` and the view tag; no function derives a point from a given scalar |

Shared by both curves, and not deprecated: `curvy_version`, `curvy_init`,
`curvy_sha256_bigint`, `curvy_is_valid_secp256k1_point`,
`curvy_notes_tree_depth`, `curvy_notes_tree_version`,
`curvy_notes_shard_height`, `curvy_notes_shard_size`, `curvy_last_error`,
`curvy_last_error_code`, `curvy_last_error_value`, `curvy_string_free` and `curvy_bytes_free`, and the `curvy_account_secret_*` and
`curvy_mlkem1024_*` functions, which hold no field element.

Moving to BLS12-381 changes the values, not only the names: hashes, notes,
signatures, ephemeral keys, trees and proofs are those of the other curve, field
inputs are strict instead of reduced, and the persisted snapshots, zkeys and
witness graphs are of BLS12-381.

Regenerate the checked-in header, and check it, the C surface against the WASM
API and both against the golden vectors:

```sh
scripts/build.sh ffi-header
scripts/build.sh wasm-nodejs --bls12-381 && scripts/check.sh ffi
```

## Values and memory

- Scalar values use decimal strings. Bulk tree values use concatenated canonical
  32-byte big-endian field elements. `curvy_bls12_381_field_to_bytes` and
  `curvy_bls12_381_field_from_bytes` convert a note id, nullifier, owner hash or
  `pkHash` between the two forms.
- Release strings and byte buffers with `curvy_string_free` and
  `curvy_bytes_free`, each once. Both clear the memory they free. Input buffers
  remain the caller's.
- Every call that returns `CurvyStatus` first writes `NULL`, `{NULL, 0}` or 0 to
  each non-null output, so the outputs of a failed call may be passed to the free
  functions. An empty byte output has `ptr == NULL`. A null output pointer is
  `InvalidArgument`.
- Outputs may be unaligned. They must not overlap each other or the inputs.
  Input lengths above `isize::MAX` or whose address range wraps are refused. C
  string termination and the extent of every buffer are the host's obligations.
- `curvy_witness_graph_calculate_packed` returns the complete assignment in the
  packed field format, without decimal formatting or JSON. The WASM
  `WasmWitnessGraph.calculatePacked` method uses the identical layout. An
  assignment is private.
- BN254 field strings are limited to 4096 characters; raw integers must fit 256
  bits and 78 decimal digits. BLS12-381 decimals are canonical and below `r`.
  Calldata words JSON is limited to 1 MiB.
- `curvy_bls12_381_new_meta`, `curvy_bls12_381_get_meta` (`[k, v, K, V]`) and
  `curvy_bls12_381_scan` return private keys, as do the BN254 `curvy_new_meta`,
  `curvy_get_meta` and `curvy_scan`. Do not log these outputs.
- `curvy_version` returns the compiled workspace version.

## Proofs

`curvy_bls12_381_prover_prove` and `curvy_bls12_381_resident_prover_prove` (and
their BN254 forms) return `{"proof":{…},"publicSignals":[…]}`.
`curvy_bls12_381_proof_points` and `curvy_bls12_381_spend_proof_bytes` take the
object under `proof`, serialized on its own.

## Errors

Every fallible call returns `CurvyStatus`, which `curvy.h` marks
`CURVY_MUST_USE`. Panics are caught before they cross the ABI.

| Status | Meaning |
|---|---|
| `InvalidArgument` | A null or non-UTF-8 pointer, a null output pointer, or a malformed value: decimal, hex key, point, JSON string array, length, note secret of more than 254 bits, amount out of range, or packed field encoding |
| `InvalidHandle` | An unknown, already freed, or wrong-type handle, including from `*_free` |
| `Error` | A well-formed argument that breaks a rule (spend rule, notes tree, unknown blob version, failed unwrap, artifact, snapshot or witness input) or an internal failure such as unavailable randomness |
| `Panic` | A caught Rust panic; the message holds only its source location |

`curvy_last_error()` returns the message, `curvy_last_error_code()` the reason
and `curvy_last_error_value()` its number, all of the calling thread. Branch on
the code, not on the message.

| `CurvyErrorCode_` | Meaning (value) |
|---|---|
| `None` | the last call succeeded |
| `InvalidArgument`, `UnknownHandle`, `Other` | any other refusal of that kind |
| `WordCount` / `UnknownWord` / `Checksum` | recovery phrase (word count / 1-based word position) |
| `ZeroSecret` | all-zero secret or PRF output |
| `OtherAccount` | the passkey opens another account than the expected one |
| `UnknownVersion` | a passkey blob or address record of a newer format (version) |
| `UnwrapFailed` | the passkey does not open the blob, or the blob is damaged |
| `Randomness` | the system generator failed |
| `InvalidViewPublicKey`, `InvalidPkHash`, `InvalidLength` | address record or view public key (length for `InvalidLength`) |
| `NoInputs`, `TooManyInputs`, `RepeatedInput`, `NoteNotUnderRoot`, `FeeSlot`, `RepeatedOwnerHash`, `NoOwner`, `Unbalanced`, `FeeNoteMismatch`, `WithdrawalHasOutputs`, `OutOfRange` | spend rule |
| `RecordMismatch` | a slot has no record of its note (slot) |
| `MissingBlock` / `WrongBlock` | notes tree block not held / not the block of this tree (block) |
| `UnknownCount`, `UnknownLeaf`, `ZeroNoteId`, `UnfinishedBlock`, `Full` | notes tree |
| `NotPosted`, `RepeatedNote` | received note |

- Error messages do not repeat input contents.
- The next call that returns `CurvyStatus`, successful or not, replaces the
  message and the code; copy them first.
- The first guarded call installs a panic hook that records only the source
  location for panics inside C API calls and passes other panics to the previous
  hook. A host that later replaces the process hook must keep that redaction.
- Calls, including `*_free`, are safe from thread-local destructors (C++
  `thread_local` objects, Swift or Kotlin teardown). Once the library's
  per-thread error slot is destroyed, statuses are still returned but no message
  is recorded: `curvy_last_error()` returns null and the code is `None`.

## Handles

- Stateful objects use `u64` handles that are unique across object types and
  never reused.
- Operations are serialized per handle, not globally: independent prover,
  witness, and tree handles run concurrently, and operations on the same handle
  are serialized.
- Object `*_free` functions return `CurvyStatus`, including `InvalidHandle` for
  a stale or wrong-type handle. Freeing waits for an active operation on that
  handle and does not block other handles.

## Merkle proofs

`curvy_verify_merkle_proof` and `curvy_bls12_381_verify_merkle_proof` take the
verifier's expected tree `depth` and write `1` only for a proof with exactly `depth` siblings that reaches the root.
Proofs for another depth, including truncated proofs whose leaf is an internal
node and zero-sibling proofs with `leaf == root`, write `0`.

## Resident prover

The full-key prover API is `curvy_bls12_381_resident_prover_*` (BN254:
`curvy_resident_prover_*`); `curvy_bls12_381_resident_prover_profile` reports
`HAWK`. SPARROW streaming proving is not
exposed through the C ABI.

`curvy_bls12_381_resident_prover_new_sage` compiles an authenticated graph into
SAGE during initialization. `curvy_bls12_381_resident_prover_new_compiled_sage` loads a
compiled program using three trusted digests: zkey, compiled program, and
original source graph; it does not need the source graph bytes. Both apply client
limits and return handles usable by the resident prove and free functions. Build
with `--features signet-v2` to load version-2 source graphs.

## Byte-based signer handles

`curvy_bls12_381_seed_signer_new` imports a 32-byte seed;
`curvy_bls12_381_scalar_signer_new` imports a canonical nonzero 32-byte
little-endian Jubjub scalar below the Jubjub order. Each copies the key and
returns a handle. The caller keeps ownership of the input buffer and may wipe it
after the constructor returns. The BN254 `curvy_seed_signer_new` and
`curvy_scalar_signer_new` take a seed and a BabyJubjub scalar.

- `curvy_bls12_381_{seed,scalar}_signer_public_key` returns `[x, y]` and
  `curvy_bls12_381_{seed,scalar}_signer_sign` returns `[R8.x, R8.y, S]`, as JSON
  arrays of decimal strings freed with `curvy_string_free`.
- Messages are canonical field elements below `r`. The BN254 seed signer accepts
  unsigned decimal integers below `2^256`; the BN254 scalar signer takes
  canonical BN254 field elements.
- `curvy_bls12_381_{seed,scalar}_signer_free` erases the owned key after any
  active operation completes. Wrong-type or repeated frees return
  `InvalidHandle`.
- `curvy_bls12_381_pub_from_private_key`, `curvy_bls12_381_pub_from_scalar`,
  `curvy_bls12_381_sign` and `curvy_bls12_381_sign_with_scalar` are the string
  forms; the scalar is a canonical decimal below the Jubjub order.
- The BN254 `curvy_ephemeral_pub_key_bytes` accepts a raw 32-byte little-endian
  scalar, including zero.

See the [application migration guide](../SIGNER_MIGRATION.md) for profile mapping,
caller-buffer ownership and handle cleanup.

## Account secret handles

`curvy_account_secret_*` mirrors the WASM `AccountSecret`. Constructors copy their
inputs and write a handle; `curvy_account_secret_free` erases the secret.

| Constructor | Input |
|---|---|
| `curvy_account_secret_from_passkey_prf` | 32-byte WebAuthn `prf` output for `curvy_account_secret_prf_input_derive`, and an optional 32-byte expected check id (`NULL` and 0 for none) |
| `curvy_account_secret_generate` | none; also writes the generator label (`getrandom/<os>`) |
| `curvy_account_secret_from_host_random` | 32 bytes from the host's generator and a label naming it |
| `curvy_account_secret_from_phrase` | 24-word recovery phrase |
| `curvy_account_secret_unwrap_with_passkey` | 32-byte `prf` output for `curvy_account_secret_prf_input_wrap` and a blob of any length; the version is checked before the length |
| `curvy_account_secret_from_device_copy` | 32 bytes from `curvy_account_secret_export_for_device_copy` |

- Every passkey opens some account. Store
  `curvy_account_secret_account_check_id` when the account is created and pass it
  to `_from_passkey_prf` at each sign-in; another passkey is then `Error` with
  `OtherAccount`. The `prf` output comes from
  `navigator.credentials.get({publicKey: {..., extensions: {prf: {eval: {first: input}}}}})`
  or the platform's equivalent. Losing the passkey loses the account unless the
  user has the phrase or a wrapped blob of another passkey.
- `curvy_account_secret_phrase` returns the phrase (free with `curvy_string_free`).
  `curvy_account_secret_wrap_for_passkey`, `curvy_account_secret_account_check_id`
  and `curvy_account_secret_export_for_device_copy` return `CurvyBytes`.
- `curvy_account_secret_export_for_device_copy` returns the secret bytes;
  erase every copy after use.
- `curvy_account_secret_mlkem1024_view_key_seed` returns the 64-byte ML-KEM-1024
  seed `d ‖ z` (FIPS 203) of the view key for a `uint32_t` key version. It is
  secret.
- `curvy_account_secret_english_wordlist` and
  `curvy_account_secret_english_words_by_prefix` return JSON string arrays.

## Opened outputs

A scan or an opened short record writes an opened output of 52 bytes:

| Bytes | Field |
|---|---|
| 0..16 | amount, big-endian |
| 16..20 | token id, big-endian |
| 20..52 | note secret |

`curvy_mlkem1024_decode_opened_output` returns the amount as a decimal string and
the token id. An opened output is a candidate: it is a note only when its note id
is the one posted on chain.

## ML-KEM-1024 view key handles

`curvy_mlkem1024_view_key_*` mirrors the WASM `MlKem1024ViewKey`.
`curvy_mlkem1024_view_key_from_view_key_seed` (64-byte seed) and
`curvy_mlkem1024_view_key_from_account_secret` (account secret handle and a
`uint32_t` key version) write a handle; `curvy_mlkem1024_view_key_free` erases
the key.

| Function | Output (`CurvyBytes` unless stated) |
|---|---|
| `curvy_mlkem1024_view_key_view_public_key` / `_view_public_key_hash` | 1568-byte key / 32-byte SHA3-256 |
| `curvy_mlkem1024_view_key_scan_announcement` | payment secret (32) ‖ opened output (52), empty when not addressed |
| `curvy_mlkem1024_view_key_scan_announcements` | one 88-byte row per match: index (4, big-endian) ‖ payment secret ‖ opened output |
| `curvy_mlkem1024_view_key_scan_portal_record` | 32-byte portal owner blinding, or empty |
| `curvy_mlkem1024_view_key_scan_portal_records` | one 36-byte row per match: index (4, big-endian) ‖ blinding |
| `curvy_mlkem1024_view_key_answer_account_challenge` | 32-byte answer to a 1568-byte account challenge and a context |
| `curvy_mlkem1024_view_key_set_scan_mode` / `_scan_mode` | sets / writes the scan mode, a `uint32_t`: 0 conformant, 1 fast |
| `curvy_mlkem1024_view_key_self_records` | short records handle of the account's own notes in a spend |
| `curvy_mlkem1024_view_key_self_record_tags` | the tags of the self records of many spends, 32 bytes for each 32-byte nullifier |
| `curvy_mlkem1024_send_payment` | 1592-byte announcement, 32-byte note secret and 32-byte payment secret |
| `curvy_mlkem1024_send_portal_record` | 1576-byte portal record and 32-byte portal owner blinding |
| `curvy_mlkem1024_view_public_key_hash` | SHA3-256 of a checked view public key |
| `curvy_mlkem1024_account_challenge` | 1568-byte account challenge and its 32-byte expected answer |
| `curvy_mlkem1024_verify_account_answer` | `int`: `1` when the answer is the expected one, compared in constant time |

- The page scans take the records laid end to end, their total length, and an
  array of record lengths with its count. A record of another length is passed
  over.
- An amount is from 1 to 2^96 - 1.
- Mode 1, fast, decapsulates only announcements whose scan tag matches after
  K-PKE.Decrypt and `G`; mode 0, conformant and the starting mode, decapsulates
  every one (FIPS 203). Fast mode is not a FIPS 203 algorithm.
- Scan on the user's own device.

### Account challenges

An answer proves possession of the view key, not of the spend key. Both calls
take the context as `service`, `action`, `id` (non-empty strings), `expires_at`
(Unix seconds) and the action's parameters, laid end to end with their lengths.

- Answering side: build the context from what the user approves. Name the service
  yourself and take only `id` and `expires_at` from the verifier; a context taken
  whole from the sender lets it log in as this account somewhere else.
- Verifying side: keep the expected answer secret, accept each challenge once and
  before it expires, and compare with `curvy_mlkem1024_verify_account_answer`.

## ML-KEM-1024 short record handles

`curvy_mlkem1024_short_records_*` mirrors the WASM `MlKem1024ShortRecords`: the
24-byte records of one spend for a recipient that already shares a key with the
payer. `curvy_mlkem1024_short_records_free` erases the key.

| Function | Output (`CurvyBytes` unless stated) |
|---|---|
| `curvy_mlkem1024_short_records_linked` | handle for notes to whoever opens the announcement in slot 3, from its payment secret |
| `curvy_mlkem1024_short_records_session` | handle for a session's cycle, from 2; the payer uses each cycle once |
| `curvy_mlkem1024_session_key` | the 32-byte session key of a payment secret, for storage |
| `curvy_mlkem1024_short_records_note_secret` | the 32-byte note secret of a slot, 0 to 3 |
| `curvy_mlkem1024_short_records_seal` | the 24-byte record of a slot |
| `curvy_mlkem1024_short_records_open` | the 52-byte opened output, empty when the tag is not that slot's |
| `curvy_mlkem1024_short_records_tags` | the four 8-byte tags, concatenated |

- To make a record: take the slot's note secret, compute the note id, then seal.
- The pool is a 20-byte address; nullifiers and note ids are 32 big-endian bytes.

## Notes tree

`curvy_bls12_381_notes_mmr_*` mirrors the WASM `Bls12381NotesMmr`, the v4 pool's
append-only notes tree. Note ids and roots are 32 big-endian bytes, several of them
concatenated; `curvy_bls12_381_notes_mmr_free` frees a handle.

| Function | Output |
|---|---|
| `curvy_bls12_381_notes_mmr_new` / `_from_blocks` | handle of an empty tree / of the tree with these full blocks and the at most 63 notes after them |
| `curvy_bls12_381_notes_mmr_append` | `uint32_t` leaf index of the first note; skip the 0 of an empty note slot |
| `curvy_bls12_381_notes_mmr_note_count` | `uint32_t` number of notes |
| `curvy_bls12_381_notes_mmr_root_at` | `CurvyBytes`: the root when the tree had that many notes |
| `curvy_bls12_381_notes_mmr_path` | `CurvyBytes`: the path of a note to that root, for a spend proof |
| `curvy_bls12_381_notes_mmr_block_roots` | `CurvyBytes`: the root of every full block, for storage |
| `curvy_bls12_381_notes_mmr_note_ids` / `_add_block` / `_held_blocks` | reads / adds / lists the blocks whose note ids are held |
| `curvy_bls12_381_notes_mmr_drop_block` | `int`: `1` when the tree held the block it dropped |
| `curvy_bls12_381_note_path_root` | `CurvyBytes`: the root a path climbs to |

- A path needs the note ids of the note's own block and of the block the note count
  ends in. A block that fills stays held until it is dropped. A missing block is
  `MissingBlock` with its number: load it with `_add_block` and repeat the call.
- `_note_ids` of a block that is not held is `Error` with `MissingBlock`; a held
  block without notes is empty.
- After `_from_blocks`, compare the root with one the pool holds. Trust a path only
  when it climbs to one.
- A malformed input returns `InvalidArgument`; an operation the tree refuses returns
  `Error` and changes nothing.

## Address records

| Function | Output |
|---|---|
| `curvy_bls12_381_account_address_record` | `CurvyBytes`: the 1606-byte record of an account at a key version |
| `curvy_bls12_381_encode_address_record` | `CurvyBytes`: the record of a `pkHash` and view public key |
| `curvy_bls12_381_decode_address_record` | JSON `[features, keyVersion, pkHash, viewPublicKeyHex, code]`; `code` is what two people compare |
| `curvy_bls12_381_delivery_word` | decimal `keccak256(record) mod r`, `0` for an empty record |

Another version or length, a `pkHash` that is 0 or not canonical, and an invalid
view public key are refused, each with its code. A payer ignores features it does
not know.

## Received notes

`curvy_bls12_381_received_notes_*` holds the note ids an account has counted, so
that a note is received once.

| Function | Output |
|---|---|
| `curvy_bls12_381_received_notes_new` | handle for a decimal `pkHash` and the stored note ids, packed; `NULL` and 0 for none |
| `curvy_bls12_381_received_notes_receive` | `CurvyBytes`: the owner hash of the note of an opened output, given the note id posted for its slot |
| `curvy_bls12_381_received_notes_forget` | `int`: `1` when the id was counted and is removed |
| `curvy_bls12_381_received_notes_note_ids` | `CurvyBytes`: the counted ids, to store |
| `curvy_bls12_381_received_notes_free` | frees the handle |

`_receive` returns `Error` with `NotPosted` when the output does not make the
posted id and `RepeatedNote` when that id was counted already. Take the posted id
from `curvy_bls12_381_decode_effects` or the pool's events.

## Hash note ownership

| Function | Output |
|---|---|
| `curvy_bls12_381_spend_key_from_account_secret` | spend key handle; `curvy_bls12_381_spend_key_free` erases it |
| `curvy_bls12_381_spend_key_pk_hash` | decimal `pkHash = Poseidon(OWNER_KEY, spendKey)` |
| `curvy_bls12_381_spend_key_nullifier_key` | nullifier key handle for `nk = Poseidon(NK, spendKey)`; `curvy_bls12_381_nullifier_key_free` erases it |
| `curvy_bls12_381_nullifier_key_nullifier` | decimal `Poseidon(NULLIFIER, nk, noteId)` |
| `curvy_bls12_381_hash_ownership_owner_hash` | decimal `Poseidon(OWNER, pkHash, sharedSecret)` |
| `curvy_bls12_381_hash_ownership_note_id` | decimal `Poseidon(NOTE_ID, ownerHash, amount, token)` |
| `curvy_bls12_381_hash_ownership_delivered_note` | JSON `[ownerHash, noteId]` of a delivered output |
| `curvy_bls12_381_hash_ownership_domain_tags` | JSON `[spend, ownerKey, nullifierKey, owner, noteId, nullifier, padding]` |

- Field elements are canonical decimal strings below the BLS12-381 scalar modulus;
  the shared secret and note secret are 32 bytes. Other values return
  `InvalidArgument`.
- The recovery phrase restores every key. Only the circuit input of a spend or a recovery
  holds `spendKey`; no call returns `sk` or `nk`. Each is erased on drop.
- `sk` is `HKDF(account_secret, "spend-secret")` with the top two bits cleared and
  the salt `curvy/account/v1`.
- `sharedSecret` is the 32-byte note secret of the note's delivery record, or a
  portal record's owner blinding: a big-endian value below 2^254.
- An amount is a decimal from 1 to 2^96 - 1, a token id a 32-bit integer.
- Domain tags are `SHA-256(label) mod r` of `curvy.owner.spend.v1`,
  `curvy.owner.pk.v1`, `curvy.owner.nk.v1`, `curvy.note.owner.v1`,
  `curvy.note.id.v1`, `curvy.note.nullifier.v1` and `curvy.note.padding.v1`.
- `nk` recognizes the account's spent notes and cannot spend.

## Spends

`curvy_bls12_381_spend_builder_*`, `curvy_bls12_381_spend_*` and
`curvy_bls12_381_portal_recovery_*` mirror the WASM `Bls12381SpendBuilder`,
`Bls12381Spend` and `Bls12381PortalRecovery`. Each `_free` function erases its object.

| Function | Output |
|---|---|
| `curvy_bls12_381_spend_builder_new` | handle of a builder for a chain id from 1, a circuit version from 1 to 65535 and 2, 5 or 10 input slots |
| `curvy_bls12_381_spend_builder_add_input` | adds a note; the first goes into slot 0 |
| `curvy_bls12_381_spend_builder_first_nullifier` / `_total` | `CurvyBytes`: slot 0's nullifier / the sum of the inputs, decimal |
| `curvy_bls12_381_spend_builder_pay` | pays an amount to an address record in slot 0, 1 or 2: the note id and the payment secret |
| `curvy_bls12_381_spend_builder_keep` | keeps change in slot 0, 1 or 2 for the account's view key: the note id |
| `curvy_bls12_381_spend_builder_pay_fee` | the fee note of slot 3 at a fee rate, for the pool's fee address record: the fee, decimal |
| `curvy_bls12_381_spend_builder_clear_output` / `_clear_fee_note` | empties a slot |
| `curvy_bls12_381_spend_builder_set_output` | low level: the note id of a note from a `pkHash` and a note secret |
| `curvy_bls12_381_spend_builder_set_record` | low level: a slot's record, a 1592-byte announcement, or in slots 0 to 2 a 24-byte short record. Set it after the note: replacing a note drops its record |
| `curvy_bls12_381_spend_builder_protocol_fee` / `_set_fee_note` | low level: the fee on the outputs set so far / the fee note, whose amount must equal the fee |
| `curvy_bls12_381_spend_builder_aggregation` / `_withdrawal` | handle of the spend |
| `curvy_bls12_381_spend_circuit_input` | the circuit's input as JSON, for `curvy_bls12_381_resident_prover_*` |
| `curvy_bls12_381_spend_nullifiers` / `_effects` / `_proof_bytes` | `CurvyBytes`: the arguments of the pool call |
| `curvy_bls12_381_spend_id` / `_public_signals` | `CurvyBytes`: the spend id / `[commitment, y, x]` |
| `curvy_bls12_381_decode_effects` | JSON object of the effects bytes |
| `curvy_bls12_381_decode_records` | `CurvyBytes` of the four records laid end to end and their four lengths, 0 for an empty slot. Takes the proof bytes after the first 549 |
| `curvy_bls12_381_portal_recovery_new` | handle of the recovery of all of one token from a portal |
| `curvy_bls12_381_portal_recovery_circuit_input` / `_owner_hash` / `_public_signals` | as for a spend; the portal's owner hash, decimal |
| `curvy_bls12_381_proof_points` | `CurvyBytes`: a proof's points for the EIP-2537 precompiles |

- A malformed input returns `InvalidArgument`. A call that breaks a rule of the circuit
  returns `Error` with the rule's code and changes nothing.
- `_pay`, `_keep` and `_pay_fee` make the note and its record together. With
  `_set_output` and `_set_record` the builder cannot tell whether a note will be
  found: make each record for its note's owner, secret, amount and token (a short
  record also for its note id), and self records with this pool, chain and first
  nullifier. Take a payee's `pkHash` and view key from one address record, and the
  fee rate and fee address record from the pool.
- The circuit input holds the spend key and the notes' secrets: keep it on the device,
  and never store it. `curvy_string_free` erases it.
