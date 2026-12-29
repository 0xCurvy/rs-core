# @0xcurvy/rs-core-wasm

Browser WebAssembly builds of the [Curvy Rust core](https://github.com/0xCurvy/rs-core) - stealth-address
crypto (Poseidon, BabyJubjub/EdDSA, the note cipher, Merkle state, scanning) and the Groth16 prover.

Generated with `wasm-bindgen --target web` from a tagged `rs-core` release and published unmodified.
The Rust crates are on [crates.io](https://crates.io) (`curvy-core`, `curvy-witness`, `curvy-prover`,
`curvy-wasm`).

Most applications should use [`@0xcurvy/curvy-sdk`](https://www.npmjs.com/package/@0xcurvy/curvy-sdk)
instead of consuming these bindings directly.

## Deprecated: BN254

The BN254 API is deprecated and is removed in a future release: every `core`
export except those that serve both curves (below), and the `prover` classes
`WasmWitnessGraph`, `WasmResidentProver`, `WasmProver` and `WasmStreamingProver`.
The TypeScript declarations carry `@deprecated`. The notes of `poseidon`, the
Merkle tree, frontier and sharded-tree exports, the calldata binding and the
`prover` classes name the BLS12-381 export to use; the others name none.

- The `core` counterparts are listed in [BLS12-381 core](#bls12-381-core). Not
  deprecated: `sha256BigInt`, `version`, `initThreadPool`,
  `dbg_isValidSECP256k1Point`, `notesTreeDepth`, `notesShardHeight`,
  `notesShardSize`, `notesTreeVersion`, `ScanMatch` and `ViewerMatch`.
- `ephemeralPubKey` and `ephemeralPubKeyBytes` have no counterpart. A note with no
  recipient, such as padding, takes both `R` and the view tag from
  `bls12381PaddingAnnouncement`; `bls12381EncodeEphemeralKey` turns `R` into the
  witness slots.
- The BLS12-381 counterparts of the prover classes are `WasmBls12381WitnessGraph`,
  `WasmBls12381ResidentProver`, `WasmBls12381Prover` and
  `WasmBls12381StreamingProver`; see [BLS12-381 prover](#bls12-381-prover).

## Entry points

| Subpath | Build | Notes |
| --- | --- | --- |
| `@0xcurvy/rs-core-wasm/core` | single-threaded | crypto core; works everywhere |
| `@0xcurvy/rs-core-wasm/core-threads` | Rayon | requires cross-origin isolation |
| `@0xcurvy/rs-core-wasm/prover` | single-threaded | witness + Groth16 |
| `@0xcurvy/rs-core-wasm/prover-threads` | Rayon | requires cross-origin isolation |

Each entry also exports its raw binary (`@0xcurvy/rs-core-wasm/core/curvy_wasm_bg.wasm`) for
`?url`-style imports and for Node.

```js
import init, { poseidon } from "@0xcurvy/rs-core-wasm/core";

await init(); // resolves curvy_wasm_bg.wasm relative to this module
```

Both prover entries load a proving key from a snarkjs `.zkey` or a compact `.czkey`
([curvy-prover's compact zkeys](https://github.com/0xCurvy/rs-core/blob/main/crates/prover/README.md#compact-zkeys)).
`new WasmResidentProver(zkey, zkeySha256, graph, graphSha256)` tells them apart by their first bytes;
`zkeySha256` is the SHA-256 of the file passed, whichever it is. A compact key is about a quarter of
the size and costs about 3 s more to load single-threaded for a 40 MB key.

The witness graph is a SIGNET artifact (`SIGNET01` or `CVYWIT01`) at body version 1 or 2, raw or
zstd-compressed; `graphSha256` is the SHA-256 of the bytes passed. Version 2
([`signet transcode`](https://github.com/0xCurvy/rs-core/blob/main/crates/signet/README.md#re-encoding-the-body-version-with-no-postcard-source))
computes the same witness as version 1 in a smaller file. Version 2 needs 0.1.5 or later; earlier
releases refuse it with "unsupported witness graph format version 2".

## BLS12-381 core

Both `core` entries export a BLS12-381 counterpart of each BN254 export, with the
same shapes: argument order, result order and packed buffer layouts. A function
is the BN254 name with a `bls12381` prefix and a class the BN254 name with a
`Bls12381` prefix; the TypeScript declarations carry each signature.

| BN254 | BLS12-381 |
| --- | --- |
| `poseidon`, `ownerHash`, `noteId`, `nullifier` | `bls12381Poseidon`, `bls12381OwnerHash`, `bls12381NoteId`, `bls12381Nullifier` |
| `pubFromPrivateKey`, `sign` | `bls12381PubFromPrivateKey`, `bls12381Sign` (seed-backed EdDSA over Jubjub) |
| `pubFromScalar`, `signWithScalar` | `bls12381PubFromScalar`, `bls12381SignWithScalar` (direct-scalar) |
| `verifyScalarSignature` | `bls12381VerifySignature` (verifies the output of both profiles) |
| `SeedSigner`, `ScalarSigner` | `Bls12381SeedSigner`, `Bls12381ScalarSigner` |
| `encryptAmountToken`, `decryptAmountToken` | `bls12381EncryptAmountToken`, `bls12381DecryptAmountToken` |
| `MerkleTree`, `OrderedMerkleTree`, `verifyMerkleProof` | `Bls12381MerkleTree`, `Bls12381OrderedMerkleTree`, `bls12381VerifyMerkleProof` |
| `NotesFrontier`, `ShardedNotesTree` and their result classes | `Bls12381NotesFrontier`, `Bls12381ShardedNotesTree` and `Bls12381NotesFrontierAppend`, `Bls12381NotesFrontierCompletedShard`, `Bls12381ShardedInclusionProof`, `Bls12381ShardedOwnedNoteWitness` |
| `bindCalldata`, `CalldataBinding`, `BoundPendingCommitment` | `bls12381BindCalldata`, `Bls12381CalldataBinding`, `Bls12381BoundPendingCommitment` |
| `new_meta`, `get_meta`, `send`, `scan`, `viewerScan` | `bls12381NewMeta`, `bls12381GetMeta`, `bls12381Send`, `bls12381Scan`, `bls12381ViewerScan` |
| `dbg_isValidBN254Point` | `bls12381IsValidG1Point` |
| none | `bls12381SharedSecret`, `bls12381EncodeEphemeralKey`, `bls12381DecodeEphemeralKey`, `bls12381PaddingAnnouncement` |

`bls12381Scan` and `bls12381ViewerScan` return the `ScanMatch` and `ViewerMatch` of
the BN254 calls. The `core-threads` entry runs scans and bulk tree construction of
both curves on the Rayon pool.

A BLS12-381 input is canonical and nothing is reduced; a rejected value throws an
`Error` that does not repeat it:

| Value | Accepted |
| --- | --- |
| field element | an unsigned decimal below `r = 52435875175126190479447740508185965837690552500527637822603658699938581184513`: no sign, no leading zero |
| G1 point (ephemeral key, announcement) | canonical decimal coordinates below the 381-bit base-field modulus, on the curve, in the prime-order subgroup, not the identity |
| Jubjub public key, `R8` | a point in the prime-order subgroup, not the identity |
| Jubjub secret scalar | canonical, non-zero and below the subgroup order |
| tree fields and snapshots | packed canonical 32-byte big-endian fields in a `Uint8Array`; a BN254 snapshot is rejected by the `Bls12381*` classes and the reverse |

Each parameter takes only the type its declaration names: a `string` takes a
primitive string (not a `String` object), a `string[]` an `Array` of primitive
strings (not a string or another array-like), a `number` that is a depth, index or
count an integer from 0 to 4294967295 (`batch_size`: 1 to 4096; not a string,
boolean, bigint, `NaN`, a fraction or `2 ** 32 + 4`), and a `Uint8Array` one whose
buffer is not detached. Any other value throws an ordinary `Error` that names the
parameter and does not repeat the value, and the module and the object stay usable.
The deprecated BN254 exports do not check the type of a `string`, `string[]` or
`number` argument, except `bindCalldata` and `batch_size`.

A note's ephemeral key is the announcement `R`, a G1 point. `bls12381EncodeEphemeralKey`
turns it into the witness slots `[hi, lo]` (its 48-byte compressed encoding as two
24-byte big-endian limbs) and `bls12381DecodeEphemeralKey` turns the slots back.
`bls12381SharedSecret` returns a note's shared secret from the one-time spending
public key that `bls12381Send`, `bls12381Scan` and `bls12381ViewerScan` return.

```js
import init, { bls12381NewMeta, bls12381Send, bls12381Scan, bls12381SharedSecret } from "@0xcurvy/rs-core-wasm/core";

await init();
const [k, v, bigK, bigV] = bls12381NewMeta();
const [r, bigR, viewTag] = bls12381Send(bigK, bigV);
const [match] = bls12381Scan(k, v, [bigR], [viewTag]);
const sharedSecret = bls12381SharedSecret(match.spendingPubKey);
```

## BLS12-381 prover

Both prover entries export a BLS12-381 class for each BN254 prover class, with
the same constructors and methods, the same getters, and for
`WasmBls12381Prover` the getter `verifyingKeyDigest`; the TypeScript declarations
carry each signature:

| BLS12-381 | Replaces | Use |
| --- | --- | --- |
| `WasmBls12381WitnessGraph` | `WasmWitnessGraph` | evaluate a witness graph |
| `WasmBls12381Prover` | `WasmProver` | prove a snarkjs `.wtns` witness |
| `WasmBls12381ResidentProver` | `WasmResidentProver` | load a key and a graph once, prove from circuit input JSON |
| `WasmBls12381StreamingProver` | `WasmStreamingProver` | prove with bounded memory from a zkey read once |

They take a zkey for a circuit compiled with `circom --prime bls12381` and set up
with snarkjs over BLS12-381, and a SIGNET graph over BLS12-381
(`signet export --field bls12-381`); `WasmBls12381ResidentProver` also takes a
compact zkey. Each BN254 or
BLS12-381 class refuses the other curve's artifacts. A proof is snarkjs JSON with
`"curve":"bls12381"`, which `snarkjs groth16 verify` accepts, and every proof is
verified by the prover before it is returned. `verifyingKeyDigest` hashes a
BLS12-381 key under the tag `CVYVK381`.

```js
import init, { WasmBls12381ResidentProver } from "@0xcurvy/rs-core-wasm/prover";

await init();
const prover = new WasmBls12381ResidentProver(zkey, zkeySha256, graph, graphSha256);
const { proof, publicSignals } = JSON.parse(prover.prove(JSON.stringify({ x: "3", y: "11" })));
```

A string parameter of a BLS12-381 prover class (a digest, the circuit input JSON)
takes a primitive string, and a `number` parameter (the streaming prover's
`window_bits` and `msm_chunk_points`) an integer from 0 to 4294967295. Any other value,
such as the input object where the JSON string belongs, throws an ordinary `Error`
that names the parameter and does not repeat the value, and the object stays usable.
`WasmStreamingProver` checks the same.

`WasmBls12381StreamingProver` authenticates a zkey in chunks
(`authenticateZkeyChunk`, `finishZkeyAuthentication`) and then takes it framed
into sections (`beginProof` or `beginOneShotProof`, then `beginZkey`,
`beginZkeySection`, `pushZkeySectionChunk`, `endZkeySection` and `finishProof`),
or in one pass against a pinned chunk manifest (`beginOneShotManifestProof`,
`pushManifestZkeyChunk`, `finishManifestProof`). `compiledSageProgram()` returns
the SAGE program derived from the graph, `fromCompiledSage` loads it again, and
`sageCacheVersion()` versions a cache of programs for either curve.

## Bundler setup

The generated glue locates its binary with `new URL('curvy_wasm_bg.wasm', import.meta.url)`, and the
threaded builds spawn their Rayon workers with `new Worker(new URL('./workerHelpers.js', import.meta.url),
{ type: 'module' })`. Both require the files to stay where they are in the package.

**Vite** - exclude this package from dependency pre-bundling, which moves the code to
`node_modules/.vite/deps/` and breaks those relative URLs:

```js
export default defineConfig({
  optimizeDeps: { exclude: ["@0xcurvy/rs-core-wasm"] },
});
```

**webpack 5** resolves both patterns; no configuration is needed.

For other bundlers, pass the binary in yourself - `init({ module_or_path: url })` accepts a URL, a
`Response`, bytes, or a compiled `WebAssembly.Module`.

## Threads

The `*-threads` entries are built with atomics and shared memory. They need a
[cross-origin-isolated](https://developer.mozilla.org/docs/Web/API/Window/crossOriginIsolated) page:

```
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Embedder-Policy: require-corp
```

or, where third-party embeds must keep working, `Document-Isolation-Policy: isolate-and-credentialless`.
Call `initThreadPool(n)` after `init()`. Feature-detect with `crossOriginIsolated` and fall back to the
single-threaded entry - the two expose the same API.

The threaded entries do not run on Safari releases with
[WebKit bug 303387](https://bugs.webkit.org/show_bug.cgi?id=303387), such as Safari 26.2, or in any iOS
browser built on such a release: `initThreadPool` rejects, or a later threaded call throws,
`RuntimeError: Out of bounds memory access`. Safari 26.5 and 27.0.1 run them. When that error occurs,
use the single-threaded entry.

## Node

`fetch` cannot read `file:` URLs, so pass the bytes explicitly:

```js
import { readFile } from "node:fs/promises";
import init from "@0xcurvy/rs-core-wasm/core";

const wasm = await readFile(
  new URL(import.meta.resolve("@0xcurvy/rs-core-wasm/core/curvy_wasm_bg.wasm")),
);
await init({ module_or_path: wasm });
```

## Versioning

`@0xcurvy/rs-core-wasm@x.y.z` is built from tag `vx.y.z` of `rs-core`, and all four entries come from
that single commit.

Licensed MIT. See `THIRD-PARTY-NOTICES.md` for the dependencies compiled into the binaries.
