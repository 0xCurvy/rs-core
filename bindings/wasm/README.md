# @0xcurvy/rs-core-wasm

WebAssembly builds of the [Curvy Rust core](https://github.com/0xCurvy/rs-core) for browsers
and Node.js: the accounts, notes and spends of the Curvy pool, and its Groth16 prover.

Most applications should use
[`@0xcurvy/curvy-sdk`](https://www.npmjs.com/package/@0xcurvy/curvy-sdk) instead.

```bash
npm install @0xcurvy/rs-core-wasm
```

## Entry points

| Subpath | Module | Size (Brotli) | Notes |
|---|---|---|---|
| `@0xcurvy/rs-core-wasm/core` | accounts, notes, trees, spends | 1.83 MB | works everywhere |
| `@0xcurvy/rs-core-wasm/core-threads` | the same, with Rayon workers | 1.85 MB | needs a cross-origin-isolated page |
| `@0xcurvy/rs-core-wasm/prover` | witness evaluation and proving | 0.32 MB | works everywhere |
| `@0xcurvy/rs-core-wasm/prover-threads` | the same, with Rayon workers | 0.36 MB | needs a cross-origin-isolated page |

Each entry also exports its binary, for example
`@0xcurvy/rs-core-wasm/core/curvy_wasm_bg.wasm`. The TypeScript declarations document every
call. WebAssembly SIMD and bulk memory are required.

```js
import init, { AccountSecret, Bls12381SpendKey } from "@0xcurvy/rs-core-wasm/core";

await init();
const { secret } = AccountSecret.generate();
const spendKey = Bls12381SpendKey.fromAccountSecret(secret);
console.log(spendKey.pkHash());
```

## Pay and receive

The [wallet guide](https://github.com/0xCurvy/rs-core/blob/main/docs/v4-wallet.md) explains
accounts, address records, the notes tree, payments, receiving, withdrawals and account
challenges. A
[runnable example](https://github.com/0xCurvy/rs-core/blob/main/crates/wasm/examples/v4-payment.cjs)
does a whole payment. In short:

```js
// The payer: one payment, change and the pool's fee.
const builder = new Bls12381SpendBuilder(spendKey, chainId, pool, 1, 2, tokenId, tree.rootAt(count));
for (const { secret, amount, leaf } of notes) builder.addInput(secret, amount, tree.path(leaf, count));
builder.pay(0, payeeAddressRecord, "300000");
const fee = (300000n * BigInt(feeRate)) / 1000n; // on what leaves the payer, not on change
const change = BigInt(builder.total) - 300000n - fee;
if (change > 0n) builder.keep(1, viewKey, change.toString());
builder.payFee(feeRate, feeOwnerAddressRecord);
const spend = builder.aggregation(feeRate, feeOwnerPkHash);

// The payee: every posted announcement, and each note counted once.
for (const { index, output } of viewKey.scanAnnouncements(bls12381DecodeRecords(records))) {
  received.receive(output.noteSecret, output.amount, output.tokenId, noteIds[index]);
}
```

`received` is a `Bls12381ReceivedNotes`. It refuses a note that the pool did not post
(`not-posted`) and one that was counted before (`repeated-note`).

## Prove

```js
import init, { WasmBls12381ResidentProver } from "@0xcurvy/rs-core-wasm/prover";

await init();
const prover = new WasmBls12381ResidentProver(zkey, zkeySha256, graph, graphSha256);
const input = spend.circuitInput();
const { proof } = JSON.parse(prover.prove(input));
input.fill(0); // it holds the spend key

const rootIndex = Math.floor(rootTimestamp / ringPeriod); // the period in which the root was stored
await submit(spend.nullifiers(), spend.effects(), spend.proofBytes(JSON.stringify(proof), 1, rootIndex));
```

| Class | Use |
|---|---|
| `WasmBls12381ResidentProver` | load a key and a graph once, prove many times |
| `WasmBls12381StreamingProver` | prove in bounded memory, reading the key for each proof |
| `WasmBls12381Prover` | prove a snarkjs `.wtns` witness |
| `WasmBls12381WitnessGraph` | evaluate a witness graph only |

- `zkeySha256` and `graphSha256` are the SHA-256 of the bytes passed, in hexadecimal. Take
  them from a source you trust as much as the verifying contract, and never from the host
  that serves the files: a substituted key can leak the witness of a proof.
- A key is a snarkjs `.zkey` or a compact `.czkey`
  ([compact zkeys](https://github.com/0xCurvy/rs-core/blob/main/crates/prover/README.md#compact-zkeys)),
  about a quarter of the size and slower to load.
- A graph is a `SIGNET01` or `CVYWIT01` artifact of version 1 or 2, raw or compressed with
  zstd.
- Every proof is verified before it is returned, as snarkjs JSON.

## Workers

Every call blocks the thread it runs on. Measured in Node.js 24 on an Apple M4 Pro, on one
thread:

| Call | Time |
|---|---|
| `scanAnnouncements`, 2,000 announcements of others | 45 ms; 11 ms in the fast mode |
| `Bls12381NotesMmr.append`, 10,000 notes | 510 ms |
| `Bls12381NotesMmr.fromBlocks`, the same tree | 5 ms |

Run the modules in a worker, and keep the keys there:

```js
// worker.js
import init, { AccountSecret, MlKem1024ViewKey } from "@0xcurvy/rs-core-wasm/core";

const ready = init();
let viewKey;
onmessage = async ({ data }) => {
  await ready;
  if (data.phrase) {
    const secret = AccountSecret.fromPhrase(data.phrase);
    viewKey = MlKem1024ViewKey.fromAccountSecret(secret, 0);
    viewKey.setScanMode("fast");
    secret.free();
  }
  if (data.page) postMessage(viewKey.scanAnnouncements(data.page));
};
```

## Bundlers

The glue finds its binary with `new URL('curvy_wasm_bg.wasm', import.meta.url)`, and the
threaded builds start their workers with `new URL('./workerHelpers.js', import.meta.url)`, so
the files have to stay where they are in the package. The worker helper also imports the
entry's directory: without a bundler, answer that URL with the entry's JavaScript.

**Vite**: exclude the package from dependency pre-bundling.

```js
export default defineConfig({
  optimizeDeps: { exclude: ["@0xcurvy/rs-core-wasm"] },
});
```

**webpack 5** needs no configuration. With another bundler, pass the binary yourself:
`init({ module_or_path: url })` takes a URL, a `Response`, bytes or a `WebAssembly.Module`.

**Node.js**: `fetch` does not read `file:` URLs, so pass the bytes:

```js
import { readFile } from "node:fs/promises";
import init from "@0xcurvy/rs-core-wasm/core";

const wasm = await readFile(new URL(import.meta.resolve("@0xcurvy/rs-core-wasm/core/curvy_wasm_bg.wasm")));
await init({ module_or_path: wasm });
```

## Threads

The `*-threads` entries need a
[cross-origin-isolated](https://developer.mozilla.org/docs/Web/API/Window/crossOriginIsolated)
page:

```text
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Embedder-Policy: require-corp
```

or, with third-party embeds, `Document-Isolation-Policy: isolate-and-credentialless`. Call
`initThreadPool(n)` after `init()`. Check `crossOriginIsolated`, and use the single-threaded
entry, which has the same API, when it is false.

Safari releases with [WebKit bug 303387](https://bugs.webkit.org/show_bug.cgi?id=303387),
such as Safari 26.2, and iOS browsers built on them do not run the threaded entries:
`initThreadPool` or a later call fails with
`RuntimeError: Out of bounds memory access`. Use the single-threaded entry then. Safari 26.5
and 27.0.1 run them.

## Errors and secrets

- A refused input throws an `Error` that does not repeat it, and the object stays usable.
  Errors that an application may handle carry a `code`; the declarations list them.
- `free()` erases what an object holds. Returned arrays with secrets are yours to erase with
  `fill(0)`.
- After a `WebAssembly.RuntimeError`, discard the instance.

## Deprecated: BN254

The exports of the earlier pools are removed in a future release, and their declarations
carry `@deprecated`: in `core`, Poseidon, BabyJubjub signing, stealth addresses, the note
cipher, Merkle trees and the calldata binding; in `prover`, `WasmWitnessGraph`,
`WasmResidentProver`, `WasmProver` and `WasmStreamingProver`. The prover classes have the same
methods as their `WasmBls12381` counterparts. The v4 pool has other notes, keys and trees, so
no `core` export replaces a BN254 one call for call.

## Versions

`x.y.z` is built by GitHub Actions from the tag `vx.y.z` of `rs-core`, with a provenance
statement: `npm audit signatures` checks it.

Licensed MIT. `THIRD-PARTY-NOTICES.md` names the dependencies compiled into the binaries.
