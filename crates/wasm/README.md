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

The result classes `Bls12381NotesFrontierAppend`, `Bls12381NotesFrontierCompletedShard`,
`Bls12381ShardedInclusionProof`, `Bls12381ShardedOwnedNoteWitness`,
`Bls12381CalldataBinding` and `Bls12381BoundPendingCommitment` hold BLS12-381 values;
`ScanMatch` and `ViewerMatch` hold strings and are shared by both curves.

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
tree, frontier and sharded-tree exports and the calldata binding name the
BLS12-381 export to use; the others name none.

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
