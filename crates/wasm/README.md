# curvy-wasm

The WebAssembly exports of `curvy-core`: accounts, note delivery, the notes tree and the
spends of the v4 pool, and the deprecated BN254 exports. Groth16 proving is a separate
module, built from `curvy-prover`.

JavaScript projects should install
[`@0xcurvy/rs-core-wasm`](https://www.npmjs.com/package/@0xcurvy/rs-core-wasm), which
carries both modules prebuilt.

- The [wallet guide](https://github.com/0xCurvy/rs-core/blob/main/docs/v4-wallet.md)
  explains how the calls fit together.
- [`examples/v4-payment.cjs`](https://github.com/0xCurvy/rs-core/blob/main/crates/wasm/examples/v4-payment.cjs)
  is a whole payment, from the payee's address record to the received note.
- The generated TypeScript declarations are the reference of each call.

## Build

```bash
scripts/build.sh wasm-nodejs --bls12-381      # crates/wasm/pkg-node, CommonJS
scripts/build.sh wasm-web --bls12-381         # pkg-web, ES modules
scripts/build.sh wasm-bundler --bls12-381     # pkg-bundler
scripts/build.sh wasm-web-threads --bls12-381 # pkg-web-threads, with Rayon workers
```

| Feature | Exports |
|---|---|
| none | accounts and note delivery (`AccountSecret`, `MlKem1024*`, `mlkem1024*`) |
| `bls12-381` (`--bls12-381`) | also the v4 pool: `Bls12381*` and `bls12381*` |
| `bn254` (default; in every script build) | the deprecated exports |
| `wasm-threads` | `initThreadPool`; scans and bulk trees run on its workers |

`scripts/check.sh wasm --bls12-381` runs `smoke-test.cjs`, a search of the module's memory
for secrets after each call, and the example, against the Node.js build.

## Exports of the v4 pool

| Step | Exports |
|---|---|
| account | `AccountSecret`, `prfInputDerive`, `prfInputWrap`, `englishWordlist`, `englishWordsByPrefix` |
| keys | `Bls12381SpendKey`, `Bls12381NullifierKey`, `MlKem1024ViewKey` |
| address record | `bls12381AccountAddressRecord`, `bls12381EncodeAddressRecord`, `bls12381DecodeAddressRecord` |
| notes tree | `Bls12381NotesMmr`, `bls12381NotePathRoot` |
| spend | `Bls12381SpendBuilder`, `Bls12381Spend`, `Bls12381PortalRecovery` |
| receive | `bls12381DecodeEffects`, `bls12381DecodeRecords`, `MlKem1024ViewKey`, `Bls12381ReceivedNotes` |
| short records | `MlKem1024ShortRecords`, `mlkem1024SessionKey` |
| portal records | `mlkem1024SendPortalRecord` |
| account challenge | `mlkem1024AccountChallenge`, `mlkem1024VerifyAccountAnswer` |
| single steps | `mlkem1024SendPayment`, `mlkem1024ViewPublicKeyHash`, `bls12381HashOwnershipOwnerHash`, `bls12381HashOwnershipNoteId`, `bls12381HashOwnershipDeliveredNote`, `bls12381HashOwnershipDomainTags`, `bls12381DeliveryWord`, `bls12381BindCalldata`, `bls12381ProofPoints`, `bls12381Poseidon`, `bls12381FieldToBytes`, `bls12381FieldFromBytes` |

## Values

| Value | Form |
|---|---|
| amount | decimal string, 1 to `2 ** 96 - 1` |
| token id, key version, slot, fee rate | integer `number` |
| chain id | integer `number` below `2 ** 53` |
| note id, notes root, nullifier | 32 big-endian bytes; several are concatenated |
| `pkHash`, and the owner hash and note id of a `HashOwnershipDeliveredNote` | canonical decimal string |
| address, pool, portal | 20 bytes |
| note secret, portal owner blinding, payment secret, session key | 32 bytes |

`bls12381FieldToBytes` and `bls12381FieldFromBytes` convert a field element between its two
forms. Nothing is reduced: a value at or above the modulus is refused.

## Errors

- A refused input throws an `Error` that does not repeat it, and the module and the
  object stay usable. An argument of another type than declared throws an `Error` that
  names the parameter.
- An error with a cause that an application may handle carries a `code`, listed in the
  declarations (`SpendError`, `NotesMmrError`, `ReceivedNoteError`, `AccountSecretError`,
  `MlKem1024DeliveryError` and the others). Compare the code, not the message.
- After a `WebAssembly.RuntimeError`, discard the instance.

## Secrets

- `free()` erases what an object holds; later calls on it throw. The objects also support
  `using`.
- The module's own copies of keys, note secrets and circuit inputs are erased before a call
  returns, and the declarations name the returned arrays that hold secrets. Erase those
  with `fill(0)`. JavaScript strings, such as a recovery phrase, cannot be erased.
- `circuitInput()` holds the spend key: give it to a prover on the same device, and never
  store it.
- Every call blocks its thread. Run the module in a worker when the page has to stay
  responsive, and keep the keys in that worker.

## Deprecated: BN254

The exports of the v2 and v3 protocol are removed in a future release, and their
declarations carry `@deprecated`: Poseidon, BabyJubjub signing, stealth addresses, the note
cipher, Merkle trees and the calldata binding. The v4 pool has other notes, keys and trees,
so no v4 export replaces one of them call for call. `sha256BigInt`, `version` and
`initThreadPool` stay.

- `pubFromPrivateKey` and `sign` take a seed; `pubFromScalar`, `signWithScalar` and
  `verifyScalarSignature` a canonical scalar. The same bytes give different keys in the two.
- `SeedSigner` and `ScalarSigner` hold a 32-byte key and erase it with `free()`; see
  [signing with byte keys](https://github.com/0xCurvy/rs-core/blob/main/bindings/SIGNER_MIGRATION.md).
- `poseidon` takes 1 to 16 inputs. Its decimal strings are reduced, and limited to 4096
  characters.
- `verifyMerkleProof(depth, leaf, index, packedSiblings, root)` is true only for a proof
  with exactly `depth` siblings.
- Trees and snapshots take `Uint8Array`s; other BN254 arguments are not checked for their
  type, except those of `bindCalldata` and `batch_size`.
- `get_meta`, `new_meta` and `scan` return private keys.
