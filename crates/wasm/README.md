# curvy-wasm

wasm-bindgen exports for `curvy-core`: Poseidon, seed-backed and direct-scalar
EdDSA signing, note encryption and commitments, Merkle trees, witness-input
builders, and stealth addressing, over BLS12-381 (Jubjub) and, deprecated, BN254
(BabyJubjub).

Groth16 proving is a separate WASM module built from `curvy-prover`.

## BLS12-381

The `bls12-381` cargo feature adds a BLS12-381 export for each BN254 export, with
the same shapes: argument order, result order, packed buffer layouts. A function
is the BN254 name with a `bls12381` prefix (`ownerHash` becomes
`bls12381OwnerHash`) and a class the BN254 name with a `Bls12381` prefix
(`MerkleTree` becomes `Bls12381MerkleTree`). The feature is off by default: it
adds the BLS12-381 Poseidon tables to the module. Without it the module exports
no BLS12-381 name.

| Build | BLS12-381 exports |
|---|---|
| `scripts/build.sh wasm-nodejs`, `wasm-web`, `wasm-bundler`, `wasm-web-threads` | none |
| the same with `--bls12-381` | all of them, and the BLS12-381 prover classes of `curvy-prover` |
| `cargo build -p curvy-wasm --features bls12-381` | all of them |

In the threaded build (`wasm-threads`) `bls12381Scan`, `bls12381ViewerScan` and
the bulk tree constructors use the worker pool, as the BN254 ones do.

### Boundary

BLS12-381 inputs are canonical. A rejected value is an ordinary `Error` that does
not repeat the input; nothing is reduced.

| Value | Accepted |
|---|---|
| field element | an unsigned decimal below `r = 52435875175126190479447740508185965837690552500527637822603658699938581184513`, ASCII digits, no sign, no leading zero |
| G1 point (ephemeral key, announcement) | canonical decimal coordinates below the 381-bit base-field modulus, on the curve, in the prime-order subgroup, not the identity; `"X.Y"` in the stealth calls |
| Jubjub public key | canonical decimal coordinates of a point in the prime-order subgroup, not the identity |
| Jubjub secret scalar | a canonical decimal, or 32 little-endian bytes, in `[1, l)` with `l` the subgroup order |
| signature | `[R8.x, R8.y, S]` with `R8` a non-identity subgroup point and `S` in `[0, l)` |
| stealth private keys | exactly 64 hex characters, below the group order, non-zero |
| tree fields and snapshots | packed canonical 32-byte big-endian fields in a `Uint8Array`; a field at or above `r` is rejected; a BN254 snapshot is rejected by the `Bls12381*` classes and a BLS12-381 snapshot by the BN254 ones |

`bls12381OwnerHash` and `bls12381Nullifier` hash the coordinates of a public key
and take field elements. A Jubjub public key is checked where it is verified:
`bls12381VerifySignature`.

### Argument types

A BLS12-381 parameter takes only the type its TypeScript declaration names. Any
other value throws an ordinary `Error` that names the parameter and does not repeat
the value; nothing changes, and the module and the object stay usable.

| Declaration | Accepted | Refused |
|---|---|---|
| `string` | a primitive string | a number, boolean, bigint, `null`, `undefined`, symbol, object, array, or a `String` object |
| `string[]` | an `Array` of primitive strings | a string, `Set`, array-like or iterable, and an array with a hole or an element of another type |
| `number` (a depth, index or count) | an integer from 0 to 4294967295; `batch_size` from 1 to 4096 | a string, boolean, bigint, `null`, `undefined`, `NaN`, a fraction, a negative, and a number above the range such as `2 ** 32 + 4`, which would wrap |
| `Uint8Array` | a `Uint8Array` (a Node `Buffer` is one) over a buffer that is not detached; a shared or resizable buffer is read as it is | any other value, and a `Uint8Array` whose buffer is detached or that lies outside its resizable buffer |

The deprecated BN254 exports do not check the type of a `string`, `string[]` or
`number` argument, except `bindCalldata` and `batch_size`: pass the types their
declarations name.

### Exports

| JavaScript API | Use |
|---|---|
| `bls12381Poseidon`, `bls12381OwnerHash`, `bls12381NoteId`, `bls12381Nullifier` | Poseidon and the note hashes |
| `bls12381PubFromPrivateKey`, `bls12381Sign` | seed-backed EdDSA over Jubjub (BLAKE2b-512 key and nonce derivation) |
| `bls12381PubFromScalar`, `bls12381SignWithScalar` | direct-scalar EdDSA over Jubjub |
| `bls12381VerifySignature(message, publicX, publicY, r8X, r8Y, s)` | verifies the output of both profiles; `false` for a well-formed signature that does not verify |
| `Bls12381SeedSigner`, `Bls12381ScalarSigner` | byte-key signers |
| `bls12381EncryptAmountToken`, `bls12381DecryptAmountToken` | the note cipher under the note's shared secret and the ephemeral key `R = (x, y)` |
| `bls12381SharedSecret(spendingPubKey)` | the note's shared secret as a decimal: `x mod r` for the secp256k1 `x` of the one-time spending public key that `bls12381Send`, `bls12381Scan` and `bls12381ViewerScan` return |
| `bls12381EncodeEphemeralKey(x, y)`, `bls12381DecodeEphemeralKey(hi, lo)` | the ephemeral key `R` and its two witness slots `[hi, lo]`: the 48-byte compressed encoding as two 24-byte big-endian limbs, each below `2^192` |
| `Bls12381MerkleTree`, `Bls12381OrderedMerkleTree`, `bls12381VerifyMerkleProof` | Merkle trees and inclusion proofs |
| `Bls12381NotesFrontier`, `Bls12381ShardedNotesTree` | the notes trees; `buildBoundPendingCommitment` and `nextLeafFrontier` on `Bls12381MerkleTree` and `Bls12381NotesFrontier` |
| `bls12381BindCalldata` | the calldata binding; `[commitment, y, x]` |
| `bls12381NewMeta`, `bls12381GetMeta`, `bls12381Send`, `bls12381Scan`, `bls12381ViewerScan`, `bls12381IsValidG1Point` | stealth addressing: secp256k1 spending keys, BLS12-381 G1 viewing and ephemeral keys |
| `bls12381PaddingAnnouncement` | `[R, viewTag]` for a note that has no recipient, distributed as `bls12381Send`'s for a random recipient |
| `Bls12381SpendKey`, `Bls12381NullifierKey`, `bls12381HashOwnershipOwnerHash`, `bls12381HashOwnershipNoteId`, `bls12381HashOwnershipDeliveredNote`, `bls12381HashOwnershipDomainTags` | hash note ownership |
| `Bls12381NotesMmr`, `bls12381NotePathRoot` | the v4 pool's notes tree |
| `Bls12381SpendBuilder`, `Bls12381Spend`, `Bls12381PortalRecovery`, `bls12381ProofPoints` | the v4 pool's spends and portal recoveries |
| `bls12381EncodeAddressRecord`, `bls12381DecodeAddressRecord`, `bls12381DeliveryWord` | address records and the delivery word of a record |

The result classes `Bls12381NotesFrontierAppend`, `Bls12381NotesFrontierCompletedShard`,
`Bls12381ShardedInclusionProof`, `Bls12381ShardedOwnedNoteWitness`,
`Bls12381CalldataBinding` and `Bls12381BoundPendingCommitment` hold BLS12-381 values;
`ScanMatch` and `ViewerMatch` hold strings and are shared by both curves, as are
`AccountSecret`, `MlKem1024ViewKey`, `MlKem1024ShortRecords` and the other account
secret and ML-KEM-1024 exports, which hold no field element.

```js
const [k, v, bigK, bigV] = bls12381NewMeta();
const [r, bigR, viewTag, spendingPubKey] = bls12381Send(bigK, bigV);
const [match] = bls12381Scan(k, v, [bigR], [viewTag]);
const sharedSecret = bls12381SharedSecret(match.spendingPubKey);
const [x, y] = bigR.split(".");
const [encryptedAmount, encryptedToken] = bls12381EncryptAmountToken("1000", "7", sharedSecret, x, y);
const [hi, lo] = bls12381EncodeEphemeralKey(x, y); // the witness slots of R
```

## Deprecated: BN254

The BN254 API is deprecated and is removed in a future release. The generated
TypeScript declarations carry `@deprecated`. The notes of `poseidon`, the Merkle
tree, frontier and sharded-tree exports, the calldata binding and the hash note
ownership exports name the BLS12-381 export to use; the others name none.

| BN254 | BLS12-381 |
|---|---|
| `poseidon`, `ownerHash`, `noteId`, `nullifier` | `bls12381Poseidon`, `bls12381OwnerHash`, `bls12381NoteId`, `bls12381Nullifier` |
| `pubFromPrivateKey`, `sign` | `bls12381PubFromPrivateKey`, `bls12381Sign` |
| `pubFromScalar`, `signWithScalar` | `bls12381PubFromScalar`, `bls12381SignWithScalar` |
| `verifyScalarSignature` | `bls12381VerifySignature` |
| `SeedSigner`, `ScalarSigner` | `Bls12381SeedSigner`, `Bls12381ScalarSigner` |
| `encryptAmountToken`, `decryptAmountToken` | `bls12381EncryptAmountToken`, `bls12381DecryptAmountToken` |
| `MerkleTree`, `OrderedMerkleTree`, `verifyMerkleProof` | `Bls12381MerkleTree`, `Bls12381OrderedMerkleTree`, `bls12381VerifyMerkleProof` |
| `NotesFrontier`, `NotesFrontierAppend`, `NotesFrontierCompletedShard` | `Bls12381NotesFrontier`, `Bls12381NotesFrontierAppend`, `Bls12381NotesFrontierCompletedShard` |
| `ShardedNotesTree`, `ShardedInclusionProof`, `ShardedOwnedNoteWitness` | `Bls12381ShardedNotesTree`, `Bls12381ShardedInclusionProof`, `Bls12381ShardedOwnedNoteWitness` |
| `bindCalldata`, `CalldataBinding`, `BoundPendingCommitment` | `bls12381BindCalldata`, `Bls12381CalldataBinding`, `Bls12381BoundPendingCommitment` |
| `new_meta`, `get_meta`, `send` | `bls12381NewMeta`, `bls12381GetMeta`, `bls12381Send` |
| `scan`, `viewerScan` | `bls12381Scan`, `bls12381ViewerScan` |
| `dbg_isValidBN254Point` | `bls12381IsValidG1Point` |
| `ephemeralPubKey`, `ephemeralPubKeyBytes` | none: a note with no recipient, such as padding, takes both `R` and the view tag from `bls12381PaddingAnnouncement`; `bls12381EncodeEphemeralKey` turns `R` into the witness slots |

`sha256BigInt`, `version`, `initThreadPool`, `dbg_isValidSECP256k1Point`,
`notesTreeDepth`, `notesShardHeight`, `notesShardSize`, `notesTreeVersion`,
`ScanMatch` and `ViewerMatch` serve both curves and are not deprecated. The
BLS12-381 exports need the `bls12-381` feature (`--bls12-381`).

## Build

Use the workspace scripts rather than invoking wasm-bindgen manually:

```bash
scripts/build.sh wasm-nodejs
scripts/build.sh wasm-web
scripts/build.sh wasm-bundler
scripts/build.sh wasm-web-threads
```

| Option | Adds |
|---|---|
| `--bls12-381` | the BLS12-381 exports of this module (cargo feature `bls12-381`) and the BLS12-381 prover classes |

The other options of `scripts/lib/build-wasm.sh` configure the prover module.
`scripts/check.sh wasm [--bls12-381]` runs `smoke-test.cjs` against the Node.js
build: with `--bls12-381` it exercises every BLS12-381 export on the committed
vectors, and without it it asserts that none is exported.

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
| `bls12381PubFromPrivateKey`, `bls12381Sign` | Seed-backed BLAKE2b-512 derivation over Jubjub |
| `bls12381PubFromScalar`, `bls12381SignWithScalar`, `bls12381VerifySignature` | Checked direct-scalar derivation over Jubjub; the verifier accepts both profiles |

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
32-byte little-endian BabyJubjub scalar. `Bls12381SeedSigner` and
`Bls12381ScalarSigner` take the same inputs for Jubjub, the scalar below the
subgroup order. All four constructors require a `Uint8Array` and copy its
contents into owned key storage.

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
  `ScalarSigner.sign` requires a canonical BN254 field message. Both BLS12-381
  signers require a canonical BLS12-381 field message.
- `free()` erases the owned key; later method calls throw.
- Callers must erase their own input buffers and avoid converting keys to
  JavaScript strings.
- `ephemeralPubKeyBytes` (BN254) accepts a 32-byte little-endian scalar,
  including zero, and returns `[x, y]`.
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
| `unwrapWithPasskey(prf, blob)` | the secret in a 73-byte passkey blob, given the `prf` output for `prfInputWrap()` |
| `fromDeviceCopy(bytes)` | the secret from 32 bytes `exportForDeviceCopy()` returned |

Instances have `phrase()`, `wrapForPasskey(prf)` (73-byte blob),
`accountCheckId()` (public, 32 bytes), `mlkem1024ViewKeySeed(keyVersion)` and
`exportForDeviceCopy()`.

- The phrase is the BIP-39 English encoding of the secret bytes only. Input is
  trimmed, lowercased and split on any whitespace.
- `fromPhrase` throws an `Error` whose `code` is `"word-count"` (with
  `wordCount`), `"unknown-word"` (with the 1-based `position`), `"checksum"`,
  or `"zero-secret"`. `unwrapWithPasskey` throws one with `code`
  `"unknown-version"` when a newer format made the blob, or `"unwrap-failed"` when
  it belongs to another passkey or was altered.
- `exportForDeviceCopy()` returns the secret bytes. Erase the array
  (`fill(0)`) once it is stored. `phrase()` returns a JavaScript string, which
  cannot be erased.
- `mlkem1024ViewKeySeed(keyVersion)` returns the 64-byte ML-KEM-1024 seed
  `d ‖ z` (FIPS 203) of the view key, for an integer `keyVersion` from 0 to
  `2 ** 32 - 1`; other values throw. Import it with WebCrypto
  `importKey("raw-seed", seed, "ML-KEM-1024", …)` or any FIPS 203 library that
  takes the 64-byte seed, then erase it.
- `englishWordlist()` and `englishWordsByPrefix(prefix)` serve phrase entry.

## ML-KEM-1024 note delivery

`MlKem1024ViewKey` holds a recipient's ML-KEM-1024 view key; `free()` erases it.

| Call | Returns |
|---|---|
| `MlKem1024ViewKey.fromViewKeySeed(seed)` | the view key of a 64-byte seed `d ‖ z` |
| `MlKem1024ViewKey.fromAccountSecret(secret, keyVersion)` | the view key of an `AccountSecret` for a key version |
| `viewPublicKey()` / `viewPublicKeyHash()` | the 1568-byte key payers send to / its SHA3-256 |
| `scanAnnouncement(announcement)` | `{ output, paymentSecret }` when addressed to this key, else `undefined` |
| `scanAnnouncements(page)` | `[{ index, output, paymentSecret }]` for the matches in an array of announcements |
| `scanPortalRecord(record)` | the 32-byte portal owner blinding, else `undefined` |
| `scanPortalRecords(page)` | `[{ index, portalOwnerBlinding }]` |
| `setScanMode("conformant" \| "fast")` / `scanMode()` | sets / reads the scan mode |
| `selfRecords(chainId, pool, firstNullifier)` | the `MlKem1024ShortRecords` of the account's own notes in a spend |
| `selfRecordTags(chainId, pool, firstNullifiers)` | the tags of the self records of many spends: 32 bytes for each 32-byte nullifier |
| `mlkem1024SendPayment(viewPublicKey, output)` | `{ announcement, noteSecret, paymentSecret }` |
| `mlkem1024SendPortalRecord(viewPublicKey)` | `{ portalRecord, portalOwnerBlinding }` |
| `mlkem1024ViewPublicKeyHash(viewPublicKey)` | SHA3-256 of a checked view public key |
| `mlkem1024AccountChallenge(viewPublicKey, context)` | `{ challenge, answer }`: a 1568-byte challenge only the view key holder can answer, and its 32-byte answer |
| `answerAccountChallenge(challenge, context)` | the answer of this view key |

- `output` is `{ amount, tokenId }`: `amount` a decimal string from 1 to
  `2 ** 96 - 1`, `tokenId` an integer from 0 to `2 ** 32 - 1`. Scans return
  `{ amount, tokenId, noteSecret }`.
- Note secrets and portal owner blindings are 32 big-endian bytes, 254-bit
  values. Erase them and payment secrets (`fill(0)`) after use.
- A scan passes over a record of another length without an error.
- An account challenge proves possession of the view key, not of the spend key.
  Put the service, the action, its parameters and the challenge's id and expiry
  in `context`. Accept each challenge once and compare answers in constant time.
- A scan result is a candidate: recompute the note id from `noteSecret`,
  `amount` and `tokenId` and compare it with the note id on chain.
- Scan on the user's own device. Let nothing observable outside the device
  depend on a single announcement before its note is confirmed on chain, and
  schedule the next network request by the clock.
- `"conformant"`, the starting mode, decapsulates every announcement (FIPS 203).
  `"fast"` decapsulates only announcements whose scan tag matches after
  K-PKE.Decrypt and `G`; both modes accept the same announcements. Fast mode is
  not a FIPS 203 algorithm.
- Errors carry a `code`: `"invalid-view-public-key"`, `"invalid-amount"`,
  `"invalid-token-id"`, `"invalid-slot"`, `"invalid-cycle"`,
  `"invalid-chain-id"` or `"randomness"`.

### Short records

`MlKem1024ShortRecords` makes and opens the 24-byte records of one spend for a
recipient that already shares a key with the payer. `free()` erases its key.

| Call | Returns |
|---|---|
| `viewKey.selfRecords(chainId, pool, firstNullifier)` | the records of the spender's own notes |
| `MlKem1024ShortRecords.linked(paymentSecret)` | the records of notes for whoever opens the announcement in slot 3 |
| `MlKem1024ShortRecords.session(sessionKey, cycle)` | the records of a session's cycle, from 2; the payer uses each cycle once |
| `mlkem1024SessionKey(paymentSecret)` | the 32-byte session key, for storage |
| `noteSecret(slot)` | the 32-byte note secret of the note in slot 0 to 3 |
| `seal(slot, output, noteId)` | the 24-byte record |
| `open(slot, record, noteId)` | `{ amount, tokenId, noteSecret }`, or `undefined` when the tag is not that slot's |
| `tags()` | the four 8-byte tags, concatenated |

- To make a record: take `noteSecret(slot)`, compute the note id, then `seal`.
- `pool` is the pool's 20-byte address; `firstNullifier` and `noteId` are 32
  big-endian bytes; `chainId` is a number.
- Opened outputs are candidates, like scan results: check the note id on chain.

### Notes tree

With the feature `bls12-381`, `Bls12381NotesMmr` is the v4 pool's append-only notes
tree. Note ids and roots are 32 big-endian bytes, several of them concatenated.

| Call | Returns |
|---|---|
| `new Bls12381NotesMmr()` / `Bls12381NotesMmr.fromBlocks(blockRoots, unfinishedNoteIds)` | an empty tree / the tree with these full blocks and the at most 63 notes after them |
| `append(noteIds)` | the leaf index of the first note; skip the 0 of an empty note slot |
| `noteCount` | the number of notes |
| `rootAt(noteCount)` | the root when the tree had that many notes |
| `path(leaf, noteCount)` | the path of a note to that root, for a spend proof |
| `blockRoots()` | the root of every full block, for storage |
| `noteIds(block)` / `addBlock(block, noteIds)` / `dropBlock(block)` / `heldBlocks()` | reads / adds / drops / lists the blocks whose note ids are held |
| `bls12381NotePathRoot(path, noteId)` | the root a path climbs to |

- A path needs the note ids of the note's own block and of the block the note count
  ends in. A block that fills stays held until `dropBlock`.
- After `fromBlocks`, compare `rootAt` with a root the pool holds. Trust a path only
  when it climbs to one.

### Address records

With the feature `bls12-381`:

| Call | Returns |
|---|---|
| `bls12381EncodeAddressRecord(keyVersion, pkHash, viewPublicKey)` | the 1606-byte record an account publishes to be paid |
| `bls12381DecodeAddressRecord(record)` | `{ features, keyVersion, pkHash, viewPublicKey, code }`; `code` is what two people compare |
| `bls12381DeliveryWord(record)` | the word a proof binds a delivery record with, decimal; `"0"` for an empty record |

Address record errors carry a `code`: `"unknown-version"` (with `version`),
`"invalid-length"` (with `length`), `"invalid-pk-hash"` or
`"invalid-view-public-key"`. A payer ignores features it does not know.

## Hash note ownership

A note's owner is `pkHash`, a Poseidon hash of the account's spend key over the
BLS12-381 scalar field. These calls need the feature `bls12-381`.

| Call | Returns |
|---|---|
| `Bls12381SpendKey.fromAccountSecret(secret)` | the spend key; `free()` erases it |
| `spendKey.pkHash()` | `pkHash = Poseidon(OWNER_KEY, spendKey)` |
| `spendKey.nullifierKey()` | the `Bls12381NullifierKey` `nk = Poseidon(NK, spendKey)`; `free()` erases it |
| `nullifierKey.nullifier(noteId)` | `Poseidon(NULLIFIER, nk, noteId)` |
| `bls12381HashOwnershipOwnerHash(pkHash, sharedSecret)` | `Poseidon(OWNER, pkHash, sharedSecret)` |
| `bls12381HashOwnershipNoteId(ownerHash, amount, tokenId)` | `Poseidon(NOTE_ID, ownerHash, amount, token)` |
| `bls12381HashOwnershipDeliveredNote(pkHash, noteSecret, amount, tokenId)` | `{ ownerHash, noteId }` of a delivered output |
| `bls12381HashOwnershipDomainTags()` | `{ spend, ownerKey, nullifierKey, owner, noteId, nullifier, padding }` |

- Field elements are canonical decimal strings below the BLS12-381 scalar modulus;
  `sharedSecret` and `noteSecret` are 32-byte `Uint8Array`s, `tokenId` a number.
- Errors carry a `code`: `"invalid-field-element"` (with `argument`),
  `"invalid-note-secret"` or `"invalid-amount"`. A parameter of another type
  throws an `Error` that names it.
- The recovery phrase restores every key. Only `circuitInput()`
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

`Bls12381SpendBuilder` builds the v4 pool's spends from the account's notes. These calls
need the feature `bls12-381`.

```js
const root = tree.rootAt(tree.noteCount);
const builder = new Bls12381SpendBuilder(spendKey, chainId, pool, 1, 2, tokenId, root);
for (const { secret, amount, leaf } of notes) builder.addInput(secret, amount, tree.path(leaf, tree.noteCount));

const paid = mlkem1024SendPayment(payeeViewKey, { amount: "300000", tokenId });
builder.setOutput(0, payeePkHash, paid.noteSecret, "300000");
builder.setRecord(0, paid.announcement);
const fee = builder.protocolFee(feeRate);
const change = (BigInt(builder.total) - 300000n - BigInt(fee)).toString();
const own = viewKey.selfRecords(chainId, pool, builder.firstNullifier);
const noteId = builder.setOutput(1, spendKey.pkHash(), own.noteSecret(1), change);
builder.setRecord(1, own.seal(1, { amount: change, tokenId }, noteId));
if (fee !== "0") {
  const feeNote = mlkem1024SendPayment(feeViewKey, { amount: fee, tokenId });
  builder.setFeeNote(feeNote.noteSecret, fee);
  builder.setRecord(3, feeNote.announcement);
}
const spend = builder.aggregation(feeRate, feePkHash);
const { proof } = JSON.parse(prover.prove(spend.circuitInput()));
const args = [spend.nullifiers(), spend.effects(), spend.proofBytes(JSON.stringify(proof), 0, 0)];
```

| Call | Returns |
|---|---|
| `new Bls12381SpendBuilder(spendKey, chainId, pool, version, size, tokenId, notesRoot)` | a builder for a circuit with `size` input slots: 2, 5 or 10 |
| `addInput(noteSecret, amount, path)` | adds a note; the first goes into slot 0 |
| `firstNullifier`, `total` | slot 0's nullifier, for `selfRecords`; the sum of the inputs |
| `setOutput(slot, pkHash, noteSecret, amount)` | the note id of the note in slot 0, 1 or 2 |
| `protocolFee(feeRate)` | the fee on the outputs set so far; those to the spender pay none |
| `setFeeNote(noteSecret, amount)` | sets the fee note of slot 3, needed exactly when the fee is not 0; `amount` is what its record was made for and must equal the fee |
| `setRecord(slot, record)` | sets a slot's record: a 1592-byte announcement, or in slots 0 to 2 a 24-byte short record. Set it after the note: replacing a note drops its record |
| `aggregation(feeRate, feePkHash)`, `withdrawal(destination, networkFee, payoutGas)` | the `Bls12381Spend` |
| `spend.circuitInput()` | the circuit's input as JSON, for a prover |
| `spend.nullifiers()`, `spend.effects()`, `spend.proofBytes(proofJson, rootKind, rootIndex)` | the arguments of the pool call |
| `spend.spendId()`, `spend.publicSignals()` | the spend id; `[commitment, y, x]` |
| `new Bls12381PortalRecovery(spendKey, blinding, chainId, portal, token, to)` | a recovery of all of `token` from a portal, with `circuitInput()`, `ownerHash()` and `publicSignals()` |
| `bls12381ProofPoints(proofJson)` | the 512 bytes of a proof's points for the EIP-2537 precompiles |

- Every rule of the circuit is checked before a proof is attempted. A broken one throws
  an error whose `code` names it and changes nothing.
- The builder cannot tell whether a note will be found. Make each record for its note's
  owner, secret, amount and token (a short record also for its note id), and self records
  with this pool, chain and `firstNullifier`. Take a payee's `pkHash` and view key from
  one address record, and the fee rate, fee owner and fee view key from the pool.
- `rootKind` 0 names the current root (`rootIndex` 0), 1 the root of a ring period and 2
  a kept root. The proof does not cover the name.
- When a payment is proved again, add the first attempt's first note first, until a
  final block holds its nullifier. Two attempts can then never both land.
- `circuitInput()` holds the spend key and the notes' secrets: keep it on the device, and
  never store it. `free()` erases a builder, a spend and a recovery.
