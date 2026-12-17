# Curvy C ABI

`curvy-ffi` exposes the same synchronous crypto, note, stealth, and stateful
Merkle-tree boundary as `curvy-wasm`, plus the witness and prover handles native
hosts need. It is the binding for mobile and embedded hosts.

Regenerate the checked-in header, and check it, the C surface against the WASM
API and both against the golden vectors:

```sh
scripts/build.sh ffi-header
scripts/build.sh wasm-nodejs && scripts/check.sh ffi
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
- Field strings are limited to 4096 characters; raw integers must fit 256 bits
  and 78 decimal digits.
- Output pointers may refer to unaligned storage, but must describe valid
  writable memory of the declared size. Input byte lengths above `isize::MAX` or
  whose address range wraps are rejected. C string termination, allocation
  extent, and output allocation lifetime remain host obligations.
- `curvy_new_meta`, `curvy_get_meta` (`[k, v, K, V]`) and `curvy_scan` return
  private keys. Do not log these outputs.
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

`curvy_verify_merkle_proof` takes the verifier's expected tree `depth` and
writes `1` only for a proof with exactly `depth` siblings that reaches the root.
Proofs for another depth, including truncated proofs whose leaf is an internal
node and zero-sibling proofs with `leaf == root`, write `0`.

## Resident prover

The full-key prover API is `curvy_resident_prover_*`;
`curvy_resident_prover_profile` reports `HAWK`. SPARROW streaming proving is not
exposed through the C ABI.

`curvy_resident_prover_new_sage` compiles an authenticated graph into SAGE
during initialization. `curvy_resident_prover_new_compiled_sage` loads a
compiled program using three trusted digests: zkey, compiled program, and
original source graph; it does not need the source graph bytes. Both apply client
limits and return handles usable by the resident prove and free functions. Build
with `--features signet-v2` to load version-2 source graphs.

## Byte-based signer handles

`curvy_seed_signer_new` imports a 32-byte seed; `curvy_scalar_signer_new` imports
a canonical nonzero 32-byte little-endian BabyJubjub scalar. Each copies the key
and returns a handle. The caller keeps ownership of the input buffer and may
wipe it after the constructor returns.

- `curvy_{seed,scalar}_signer_public_key` returns `[x, y]` and
  `curvy_{seed,scalar}_signer_sign` returns `[R8.x, R8.y, S]`, as JSON arrays of
  decimal strings freed with `curvy_string_free`.
- Seed messages are unsigned decimal integers below `2^256`; scalar-profile
  messages are canonical BN254 field elements.
- `curvy_{seed,scalar}_signer_free` erases the owned key after any active
  operation completes. Wrong-type or repeated frees return `InvalidHandle`.
- `curvy_ephemeral_pub_key_bytes` accepts a raw 32-byte little-endian scalar,
  including zero. String-based entry points are also available.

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

- Field elements are canonical decimal strings below the BN254 order; key bytes
  are canonical 32-byte big-endian field elements. Other values return
  `InvalidArgument`.
- `curvy_hash_ownership_delivered_note` takes a delivery's 32-byte note secret
  (the first two bytes zero), a decimal amount below 2^128 and the token's field
  element. A received output is a note only when its `noteId` equals the note
  id on chain.
- `nk` recognizes the account's spent notes and cannot spend; `sk` spends.
