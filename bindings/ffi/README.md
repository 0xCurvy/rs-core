# Curvy C ABI

`curvy-ffi` exposes the same synchronous crypto, note, stealth, and stateful
Merkle-tree boundary as `curvy-wasm`, plus the witness and prover handles native
hosts need. It is the binding for mobile and embedded hosts.

Every BN254 function `curvy_*` except `curvy_ephemeral_pub_key` and
`curvy_ephemeral_pub_key_bytes` has a BLS12-381 counterpart `curvy_bls12_381_*`.
The BN254 functions are deprecated.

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
`curvy_string_free` and `curvy_bytes_free`, and the `curvy_account_secret_*` and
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
  32-byte big-endian field elements.
- Release Rust-owned strings and byte buffers with `curvy_string_free` and
  `curvy_bytes_free`. Both clear the memory they free. Caller-owned input
  buffers remain the caller's responsibility.
- `curvy_witness_graph_calculate_packed` returns the complete assignment in the
  same packed field format, without decimal formatting or JSON. The WASM
  `WasmWitnessGraph.calculatePacked` method uses the identical layout.
- BN254 field strings are limited to 4096 characters; raw integers must fit 256
  bits and 78 decimal digits. BLS12-381 decimals are canonical and below `r`.
- Output pointers may refer to unaligned storage, but must describe valid
  writable memory of the declared size. Input byte lengths above `isize::MAX` or
  whose address range wraps are rejected. C string termination, allocation
  extent, and output allocation lifetime remain host obligations.
- `curvy_bls12_381_new_meta`, `curvy_bls12_381_get_meta` (`[k, v, K, V]`) and
  `curvy_bls12_381_scan` return private keys, as do the BN254 `curvy_new_meta`,
  `curvy_get_meta` and `curvy_scan`. Do not log these outputs.
- `curvy_version` returns the compiled workspace version.

## Errors

Every fallible call returns `CurvyStatus`; `curvy_last_error()` holds the calling
thread's latest message. Panics are caught before they cross the ABI.

| Status | Meaning |
|---|---|
| `InvalidArgument` | A null or non-UTF-8 pointer, a null output pointer, or a malformed value: decimal, hex key, point, JSON string array, key length, or packed field encoding |
| `InvalidHandle` | An unknown, already freed, or wrong-type handle, including from `*_free` |
| `Error` | A well-formed argument the core rejected (full tree, unknown leaf, artifact, snapshot, or witness-input validation) or an internal failure such as unavailable randomness |
| `Panic` | A caught Rust panic; the message holds only its source location |

- Malformed scalar crypto inputs return `InvalidArgument` before reaching
  arithmetic or the panic hook. Error messages do not repeat input contents.
- Each fallible call invalidates the previous `curvy_last_error` pointer; copy
  an error before the next call. Successful calls clear it, and rejected calls
  replace it, including a null output pointer rejected before any work.
- The first guarded call installs a panic hook that records only the source
  location for panics inside C API calls and passes other panics to the previous
  hook. A host that later replaces the process hook must keep that redaction.
- Calls, including `*_free`, are safe from thread-local destructors (C++
  `thread_local` objects, Swift or Kotlin teardown). Once the library's
  per-thread error slot is destroyed, statuses are still returned but no message
  is recorded and `curvy_last_error()` returns null on that thread.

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
| `curvy_account_secret_from_passkey_prf` | 32-byte WebAuthn `prf` output for `curvy_account_secret_prf_input_derive` |
| `curvy_account_secret_generate` | none; also writes the generator label (`getrandom/<os>`) |
| `curvy_account_secret_from_host_random` | 32 bytes from the host's generator and a label naming it |
| `curvy_account_secret_from_phrase` | 24-word recovery phrase; an optional `CurvyPhraseError` receives the reason for a rejection |
| `curvy_account_secret_unwrap_with_passkey` | 32-byte `prf` output for `curvy_account_secret_prf_input_wrap` and a 40-byte blob; `Error` when the blob does not open |
| `curvy_account_secret_from_device_copy` | 32 bytes from `curvy_account_secret_export_for_device_copy` |

- `curvy_account_secret_phrase` returns the phrase (free with `curvy_string_free`).
  `curvy_account_secret_wrap_for_passkey`, `curvy_account_secret_account_check_id`
  and `curvy_account_secret_export_for_device_copy` return `CurvyBytes` (free with
  `curvy_bytes_free`); both frees erase the output.
- `CurvyPhraseError.value` is the word count for `WordCount` and the 1-based
  word position for `UnknownWord`.
- `curvy_account_secret_export_for_device_copy` returns the secret bytes;
  erase every copy after use.
- `curvy_account_secret_mlkem1024_view_key_seed` returns the 64-byte ML-KEM-1024
  seed `d ‖ z` (FIPS 203) of the view key for a `uint32_t` key version. It is
  secret; `curvy_bytes_free` erases it.
- `curvy_account_secret_spend_secret` returns the account's 32-byte spend secret
  (big-endian, the first two bytes zero). It spends every note the account owns;
  `curvy_bytes_free` erases it.
- `curvy_account_secret_english_wordlist` and
  `curvy_account_secret_english_words_by_prefix` return JSON string arrays.

## ML-KEM-1024 view key handles

`curvy_mlkem1024_view_key_*` mirrors the WASM `MlKem1024ViewKey`.
`curvy_mlkem1024_view_key_from_view_key_seed` (64-byte seed) and
`curvy_mlkem1024_view_key_from_account_secret` (account secret handle and a
`uint32_t` key version) write a handle; `curvy_mlkem1024_view_key_free` erases
the key.

| Function | Output |
|---|---|
| `curvy_mlkem1024_view_key_view_public_key` / `_view_public_key_hash` | `CurvyBytes`: 1568-byte key / 32-byte SHA3-256 |
| `curvy_mlkem1024_view_key_scan_announcement` | JSON `[channelKeyHex, amount, tokenId, noteSecretHex, …]`, `[]` when not addressed |
| `curvy_mlkem1024_view_key_scan_announcements` | JSON `[index, channelKeyHex, outputCount, amount, tokenId, noteSecretHex, …]` per match |
| `curvy_mlkem1024_view_key_scan_portal_record` | `CurvyBytes`: 32-byte portal owner blinding, or empty |
| `curvy_mlkem1024_view_key_scan_portal_records` | JSON `[index, portalOwnerBlindingHex, …]` per match |
| `curvy_mlkem1024_view_key_set_scan_mode` / `_scan_mode` | sets / writes `CurvyMlKem1024ScanMode` |
| `curvy_mlkem1024_view_key_self_channel_key` | `CurvyBytes`: 32-byte self channel key |
| `curvy_mlkem1024_send_payment` | `CurvyBytes`: announcement, 32-byte note secrets concatenated, and the 32-byte channel key |
| `curvy_mlkem1024_send_portal_record` | `CurvyBytes`: 1576-byte portal record and 32-byte portal owner blinding |
| `curvy_mlkem1024_view_public_key_hash` | `CurvyBytes`: SHA3-256 of a checked view public key |

- JSON outputs are flat string arrays (free with `curvy_string_free`); amounts
  are decimal strings. `curvy_bytes_free` erases `CurvyBytes`.
- `curvy_mlkem1024_view_key_scan_announcements` takes the page's announcements
  laid end to end and their lengths; `curvy_mlkem1024_send_payment` takes the
  amounts as a JSON array of decimal strings and one `uint32_t` token id per
  amount.
- A scan result is a candidate: recompute the note id and compare it with the
  note id on chain. Scan on the user's own device.
- `CurvyMlKem1024ScanMode_Fast` decapsulates only announcements whose scan tag
  matches after K-PKE.Decrypt and `G`; `Conformant`, the starting mode,
  decapsulates every one (FIPS 203). Fast mode is not a FIPS 203 algorithm.

## ML-KEM-1024 channel key handles

`curvy_mlkem1024_channel_key_*` mirrors the WASM `MlKem1024ChannelKey`.
`curvy_mlkem1024_channel_key_from_bytes` takes a 32-byte channel key from a
payment, a scan, a re-key or `curvy_mlkem1024_view_key_self_channel_key` and
writes a handle; `curvy_mlkem1024_channel_key_free` erases the key.

| Function | Output |
|---|---|
| `curvy_mlkem1024_channel_key_to_bytes` | `CurvyBytes`: the 32 key bytes |
| `curvy_mlkem1024_channel_key_lookup_tag` | `CurvyBytes`: 8-byte lookup tag of a `uint32_t` payment index |
| `curvy_mlkem1024_channel_key_lookup_tags` | `CurvyBytes`: up to `count` (at most 65536) lookup tags from `first_index`, concatenated |
| `curvy_mlkem1024_channel_key_send_tagged_output` | `CurvyBytes`: 24-byte tagged output and its 32-byte note secret |
| `curvy_mlkem1024_channel_key_open_tagged_output` | JSON `[amount, tokenId, noteSecretHex]`, `[]` when the tag is not that index's |
| `curvy_mlkem1024_channel_key_send_rekey` | `CurvyBytes`: re-key, 32-byte note secrets concatenated, and the new channel key |
| `curvy_mlkem1024_channel_key_open_rekey` | JSON `[channelKeyHex, amount, tokenId, noteSecretHex, …]`, `[]` when not addressed |

- Each tagged output takes one payment index, counted from 0; the payer uses
  each index once. A re-key replaces the channel key on both sides, and the next
  tagged output uses index 0 of the new key.
- `curvy_mlkem1024_channel_key_open_rekey` takes the recipient's view key handle
  and returns `InvalidArgument` when the re-key is not `1584 + 16·n` bytes.
- Opened outputs are candidates: recompute the note id and compare it with the
  note id on chain.

## Hash note ownership

| Function | Output |
|---|---|
| `curvy_spend_secret_from_account_secret` / `_from_bytes` | spend secret handle; `curvy_spend_secret_free` erases it |
| `curvy_spend_secret_to_bytes` | `CurvyBytes`: `sk`, 32 bytes big-endian |
| `curvy_spend_secret_pk_hash` | decimal `pkHash = Poseidon(SK_DOMAIN, sk)` |
| `curvy_spend_secret_nullifier_key` | nullifier key handle for `nk = Poseidon(NK_DOMAIN, sk)` |
| `curvy_nullifier_key_from_bytes` / `_to_bytes` | imports / exports `nk`; `curvy_nullifier_key_free` erases it |
| `curvy_nullifier_key_nullifier` | decimal `Poseidon(NULLIFIER_DOMAIN, nk, noteId)` |
| `curvy_hash_ownership_owner_hash` | decimal `Poseidon(OWNER_DOMAIN, pkHash, sharedSecret)` |
| `curvy_hash_ownership_note_id` | decimal `Poseidon(NOTE_ID_DOMAIN, ownerHash, amount, token)` |
| `curvy_hash_ownership_delivered_note` | JSON `[sharedSecret, ownerHash, noteId]` of a delivered output |
| `curvy_hash_ownership_domain_tags` | JSON `[spendSecret, nullifierKey, owner, noteId, nullifier]` domain tags |

- Each function has a BLS12-381 counterpart, `curvy_bls12_381_spend_secret_*`,
  `curvy_bls12_381_nullifier_key_*` and `curvy_bls12_381_hash_ownership_*`, with
  its own handles; the BN254 functions are deprecated. The spend secret bytes of
  an account are the same for both curves; `pkHash`, `nk` and every hash are not.
- Field elements are canonical decimal strings below the BN254 order, or the
  BLS12-381 scalar modulus for the `curvy_bls12_381_*` functions; key bytes are
  canonical 32-byte big-endian field elements. Other values return
  `InvalidArgument`.
- `curvy_hash_ownership_delivered_note` takes a delivery's 32-byte note secret
  (the first two bytes zero), a decimal amount below 2^128 and the token's field
  element. A received output is a note only when its `noteId` equals the note
  id on chain.
- `nk` recognizes the account's spent notes and cannot spend; `sk` spends.
