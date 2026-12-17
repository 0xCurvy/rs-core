# curvy-wasm

wasm-bindgen exports for `curvy-core`: Poseidon, seed-backed and direct-scalar
BabyJubjub signing, note encryption and commitments, Merkle trees, witness-input
builders, and stealth addressing.

Groth16 proving is a separate WASM module built from `curvy-prover`.

## Build

Use the workspace scripts rather than invoking wasm-bindgen manually:

```bash
scripts/build.sh wasm-nodejs
scripts/build.sh wasm-web
scripts/build.sh wasm-bundler
scripts/build.sh wasm-web-threads
```

Portable builds are single-threaded. The threaded browser build exports
`initThreadPool(n)`, requires cross-origin isolation, and uses `n` as this
module's worker-pool size.

See the [workspace guide](https://github.com/0xCurvy/rs-core#readme) for output
directories, per-target requirements, and worker-budget configuration.

## API

The generated TypeScript declarations are the JavaScript API reference for each
output package. [docs.rs/curvy-wasm](https://docs.rs/curvy-wasm) documents the
underlying exports and their input validation.

| JavaScript API | Profile |
|---|---|
| `pubFromPrivateKey`, `sign` | Seed-backed BLAKE-512/prune derivation |
| `pubFromScalar`, `signWithScalar`, `verifyScalarSignature` | Checked direct-scalar derivation |

- Decimal crypto exports throw ordinary JavaScript errors for malformed input,
  including `poseidon`, commitments, signing, ephemeral keys, cipher inputs, and
  SHA-256 integers. Errors do not repeat the input.
- Poseidon requires 1–16 inputs. Reducing field strings are limited to 4096
  characters; raw integers must fit 256 bits and use at most 78 decimal digits.
- Field, packed-field and snapshot inputs of the trees and `verifyMerkleProof`
  must be `Uint8Array`s (a Node `Buffer` is one); any other value throws.
- `version()` reports the compiled workspace version.
- `get_meta` returns both private keys. Treat it, `new_meta`, `scan`, and
  full-witness exports as secret data.
- After an unexpected `WebAssembly.RuntimeError`, discard the instance. Checked
  input errors are ordinary `Error` values and leave the instance usable.
- `verifyMerkleProof(depth, leaf, index, packedSiblings, root)` takes the
  verifier's expected tree depth first. It returns `true` only for a proof with
  exactly `depth` siblings that reaches `root`, so a truncated proof whose leaf
  is an internal node, or a zero-sibling proof with `leaf == root`, returns
  `false`. Four-argument calls without `depth` throw.

## Byte-based signing keys

`SeedSigner` imports a 32-byte seed. `ScalarSigner` imports a canonical nonzero
32-byte little-endian BabyJubjub scalar. Both constructors require a `Uint8Array`
and copy its contents into owned key storage.

```js
function importScalar(keyBytes) {
  try {
    return new ScalarSigner(keyBytes);
  } finally {
    keyBytes.fill(0);
  }
}

const signer = importScalar(keyBytes);
try {
  const publicKey = signer.publicKey(); // [x, y] decimal strings
  const signature = signer.sign("42"); // [R8.x, R8.y, S] decimal strings
} finally {
  signer.free();
}
```

- `SeedSigner.sign` accepts unsigned decimal messages below `2^256`.
  `ScalarSigner.sign` requires a canonical BN254 field message.
- `free()` erases the owned key; later method calls throw.
- Callers must erase their own input buffers and avoid converting keys to
  JavaScript strings.
- `ephemeralPubKeyBytes` accepts a 32-byte little-endian scalar, including zero,
  and returns `[x, y]`.
- String-based APIs are also available.

See the [application migration guide](../../bindings/SIGNER_MIGRATION.md) for
profile mapping, storage and worker ownership, cleanup and integration checks.

## Account secret

`AccountSecret` holds an account's 32-byte secret; `free()` erases it.

| Static method | Returns |
|---|---|
| `fromPasskeyPrf(prf)` | the secret derived from a 32-byte WebAuthn `prf` output for `prfInputDerive()` |
| `generate()` | `{ secret, origin }`; `origin` is `{ kind: "generated", source: "webcrypto.getRandomValues" }` |
| `fromHostRandom(bytes, source)` | `{ secret, origin }` for 32 host random bytes; `origin` is `{ kind: "host-supplied", source }` |
| `fromPhrase(phrase)` | the secret of a 24-word recovery phrase |
| `unwrapWithPasskey(prf, blob)` | the secret in a 40-byte passkey blob, given the `prf` output for `prfInputWrap()` |
| `fromDeviceCopy(bytes)` | the secret from 32 bytes `exportForDeviceCopy()` returned |

Instances have `phrase()`, `wrapForPasskey(prf)` (40-byte blob),
`accountCheckId()` (public, 32 bytes), `mlkem1024ViewKeySeed(keyVersion)`,
`spendSecret()` and `exportForDeviceCopy()`.

- The phrase is the BIP-39 English encoding of the secret bytes only. Input is
  trimmed, lowercased and split on any whitespace.
- `fromPhrase` throws an `Error` whose `code` is `"word-count"` (with
  `wordCount`), `"unknown-word"` (with the 1-based `position`) or `"checksum"`.
  `unwrapWithPasskey` throws one with `code` `"unwrap-failed"` when the blob
  belongs to another passkey or was altered.
- `exportForDeviceCopy()` returns the secret bytes. Erase the array
  (`fill(0)`) once it is stored. `phrase()` returns a JavaScript string, which
  cannot be erased.
- `mlkem1024ViewKeySeed(keyVersion)` returns the 64-byte ML-KEM-1024 seed
  `d ‖ z` (FIPS 203) of the view key, for an integer `keyVersion` from 0 to
  `2 ** 32 - 1`; other values throw. Import it with WebCrypto
  `importKey("raw-seed", seed, "ML-KEM-1024", …)` or any FIPS 203 library that
  takes the 64-byte seed, then erase it.
- `spendSecret()` returns the account's 32-byte spend secret (big-endian, the
  first two bytes zero). It spends every note the account owns; erase it after
  use, or keep it in WebAssembly memory with `SpendSecret.fromAccountSecret`.
- `englishWordlist()` and `englishWordsByPrefix(prefix)` serve phrase entry.

## ML-KEM-1024 note delivery

`MlKem1024ViewKey` holds a recipient's ML-KEM-1024 view key; `free()` erases it.

| Call | Returns |
|---|---|
| `MlKem1024ViewKey.fromViewKeySeed(seed)` | the view key of a 64-byte seed `d ‖ z` |
| `MlKem1024ViewKey.fromAccountSecret(secret, keyVersion)` | the view key of an `AccountSecret` for a key version |
| `viewPublicKey()` / `viewPublicKeyHash()` | the 1568-byte key payers send to / its SHA3-256 |
| `scanAnnouncement(announcement)` | `{ outputs, channelKey }` when addressed to this key, else `undefined` |
| `scanAnnouncements(page)` | `[{ index, outputs, channelKey }]` for the matches in an array of announcements |
| `scanPortalRecord(record)` | the 32-byte portal owner blinding, else `undefined` |
| `scanPortalRecords(page)` | `[{ index, portalOwnerBlinding }]` |
| `setScanMode("conformant" \| "fast")` / `scanMode()` | sets / reads the scan mode |
| `selfChannelKey()` | the 32-byte key of this view key's self channel |
| `mlkem1024SendPayment(viewPublicKey, outputs)` | `{ announcement, noteSecrets, channelKey }` |
| `mlkem1024SendPortalRecord(viewPublicKey)` | `{ portalRecord, portalOwnerBlinding }` |
| `mlkem1024ViewPublicKeyHash(viewPublicKey)` | SHA3-256 of a checked view public key |

- `outputs` are `{ amount, tokenId }`: `amount` a decimal string below `2 ** 96`,
  `tokenId` an integer from 0 to `2 ** 32 - 1`. Scans return
  `{ amount, tokenId, noteSecret }`.
- Note secrets and portal owner blindings are 32 bytes whose first two bytes
  are zero. Erase them (`fill(0)`) after use.
- A scan result is a candidate: recompute the note id from `noteSecret`,
  `amount` and `tokenId` and compare it with the note id on chain.
- Scan on the user's own device. Let nothing observable outside the device
  depend on a single announcement before its note is confirmed on chain, and
  schedule the next network request by the clock.
- `"conformant"`, the starting mode, decapsulates every announcement (FIPS 203).
  `"fast"` decapsulates only announcements whose scan tag matches after
  K-PKE.Decrypt and `G`; both modes accept the same announcements. Fast mode is
  not a FIPS 203 algorithm.
- Errors carry a `code`: `"invalid-view-public-key"`, `"announcement-length"`
  or `"rekey-length"` (with `length`), `"no-outputs"`, `"amount-too-large"`,
  `"invalid-amount"` and `"invalid-token-id"` (each with `outputIndex`),
  `"invalid-payment-index"`, `"invalid-count"`, or `"randomness"`.

## ML-KEM-1024 channels

An announcement opens a channel: `mlkem1024SendPayment` and the scans return
its 32-byte `channelKey`. `MlKem1024ChannelKey.fromBytes(channelKey)` holds a
channel key; `free()` erases it.

| Call | Returns |
|---|---|
| `toBytes()` | the 32 key bytes, for storage |
| `lookupTag(paymentIndex)` | the 8-byte lookup tag of a payment index |
| `lookupTags(firstIndex, count)` | the tags of up to `count` indexes from `firstIndex`, in index order |
| `sendTaggedOutput(paymentIndex, output)` | `{ taggedOutput, noteSecret }`: 24 bytes, lookup tag then encrypted output |
| `openTaggedOutput(paymentIndex, taggedOutput)` | `{ amount, tokenId, noteSecret }`, or `undefined` when the tag is not that index's tag |
| `sendRekey(paymentIndex, viewPublicKey, outputs)` | `{ rekey, noteSecrets, channelKey }`: the index's lookup tag, then an announcement |
| `openRekey(viewKey, paymentIndex, rekey)` | `{ outputs, channelKey }`, or `undefined` |

- Each tagged output takes one payment index, counted from 0; the payer uses
  each index once. The recipient keeps a table of each channel's next lookup
  tags and opens the tagged output whose tag it finds at that index.
- A re-key at a payment index replaces the channel key with the returned
  `channelKey` on both sides; the next tagged output uses index 0 of the new
  key. The caller decides when to re-key. A re-key is `1584 + 16·n` bytes for
  `n` outputs.
- `MlKem1024ViewKey.selfChannelKey()` is a channel for the account's own
  outputs, such as change, derived from the view key seed of that key version.
- Payment indexes are integers from 0 to `2 ** 32 - 1`; `lookupTags` returns
  at most 65536 tags. Channel keys are secret: erase the arrays (`fill(0)`)
  once stored.
- Opened outputs are candidates, like scan results: check the note id on chain.

## Hash note ownership

A note's owner is `pkHash`, a Poseidon hash of the account's spend secret.

| Call | Returns |
|---|---|
| `SpendSecret.fromAccountSecret(secret)` / `SpendSecret.fromBytes(bytes)` | the spend secret `sk`; `free()` erases it |
| `spendSecret.toBytes()` | `sk` as 32 big-endian bytes, the private witness of a spend proof |
| `spendSecret.pkHash()` | `pkHash = Poseidon(SK_DOMAIN, sk)` |
| `spendSecret.nullifierKey()` | the `NullifierKey` `nk = Poseidon(NK_DOMAIN, sk)` |
| `NullifierKey.fromBytes(bytes)` / `toBytes()` | imports / exports `nk`; `free()` erases it |
| `nullifierKey.nullifier(noteId)` | `Poseidon(NULLIFIER_DOMAIN, nk, noteId)` |
| `hashOwnershipOwnerHash(pkHash, sharedSecret)` | `Poseidon(OWNER_DOMAIN, pkHash, sharedSecret)` |
| `hashOwnershipNoteId(ownerHash, amount, token)` | `Poseidon(NOTE_ID_DOMAIN, ownerHash, amount, token)` |
| `hashOwnershipDeliveredNote(pkHash, noteSecret, amount, token)` | `{ sharedSecret, ownerHash, noteId }` of a delivered output |
| `hashOwnershipDomainTags()` | `{ spendSecret, nullifierKey, owner, noteId, nullifier }` |

- Field elements are canonical decimal strings below the BN254 order; key bytes
  are canonical 32-byte big-endian field elements. Domain tags are
  `SHA-256(label) mod r` of `curvy.owner.sk.v1`, `curvy.owner.nk.v1`,
  `curvy.note.owner.v1`, `curvy.note.id.v1` and `curvy.note.nullifier.v1`.
- `hashOwnershipDeliveredNote` reads `sharedSecret` from a delivery's 32-byte
  note secret (the first two bytes zero) and takes `amount` as a decimal below
  `2 ** 128` and `token` as the token's field element. A received output is a
  note only when its `noteId` equals the note id on chain.
- `nk` is viewing-key material: it recognizes the account's spent notes and
  cannot spend. `sk` spends; keep it to the prover.
- Errors carry a `code`: `"invalid-field-element"` (with `argument`),
  `"invalid-note-secret"` or `"invalid-amount"`.
