# Curvy Rust core

[![crates.io](https://img.shields.io/crates/v/curvy-core?logo=rust&logoColor=black&label=crates.io&labelColor=white&color=orange)](https://crates.io/crates/curvy-core)
[![wasm-bindings](https://img.shields.io/npm/v/@0xcurvy/rs-core-wasm?logo=npm&logoColor=black&label=wasm-bindings&labelColor=white&color=red)](https://www.npmjs.com/package/@0xcurvy/rs-core-wasm)
[![CI](https://img.shields.io/github/actions/workflow/status/0xCurvy/rs-core/ci.yml?branch=main&logo=github&logoColor=black&label=CI&labelColor=white)](https://github.com/0xCurvy/rs-core/actions/workflows/ci.yml)
[![docs.rs](https://img.shields.io/docsrs/curvy-core?logo=docsdotrs&logoColor=black&label=docs.rs&labelColor=white&color=blue)](https://docs.rs/curvy-core)

The cryptography, witness evaluation and Groth16 proving of the Curvy protocol, in Rust,
with JavaScript and C bindings.

| Protocol | Curve | Status |
|---|---|---|
| v4 | BLS12-381, with ML-KEM-1024 note delivery and hash-owned notes | the one to build on; cargo feature `bls12-381` |
| v2 and v3 | BN254, with BabyJubjub and secp256k1 keys | deprecated; removed in a future release |

## Packages

| Package | Use it for | Reference |
|---|---|---|
| `curvy-core` | accounts, note delivery, the notes tree and the inputs of spends | [README](crates/core/README.md), [docs.rs](https://docs.rs/curvy-core) |
| `curvy-witness` | evaluating a Circom circuit's witness from its graph | [README](crates/witness/README.md), [docs.rs](https://docs.rs/curvy-witness) |
| `curvy-prover` | Groth16 proofs from snarkjs proving keys, natively and in WebAssembly | [README](crates/prover/README.md), [docs.rs](https://docs.rs/curvy-prover) |
| `curvy-wasm` | the WebAssembly exports of `curvy-core` | [README](crates/wasm/README.md), [docs.rs](https://docs.rs/curvy-wasm) |
| `@0xcurvy/rs-core-wasm` | both WebAssembly modules on npm, for browsers and Node.js | [README](bindings/wasm/README.md) |
| `@0xcurvy/rs-core-node` | native proving, trees and calldata binding in Node.js | [README](bindings/node/README.md) |
| `libcurvy_ffi`, `curvy.h` | the C interface; built from source | [README](bindings/ffi/README.md) |

All of them share one version, and the crates pin each other exactly. Applications that
only pay and receive should use
[`@0xcurvy/curvy-sdk`](https://www.npmjs.com/package/@0xcurvy/curvy-sdk).

## Start here

| Document | Contents |
|---|---|
| [docs/v4-wallet.md](docs/v4-wallet.md) | how an account is created, paid, found and spent, with each call in Rust, JavaScript and C |
| [docs/architecture.md](docs/architecture.md) | the crates, the two protocols and the data flow |
| [docs/threat-model.md](docs/threat-model.md) | what the library checks, and what the caller has to |
| [CHANGELOG.md](CHANGELOG.md) | release notes and breaking changes |
| [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [RELEASING.md](RELEASING.md) | working on this repository |

## Install

```toml
[dependencies]
curvy-core = { version = "0.1.5", default-features = false, features = ["bls12-381", "poseidon-optimized"] }
curvy-prover = { version = "0.1.5", features = ["bls12-381"] }
```

```bash
npm install @0xcurvy/rs-core-wasm
```

Rust 1.97 or newer. Use the same version of every crate.

## Prove

`curvy-prover` takes the circuit's proving key (`.zkey`) and witness graph with the
SHA-256 of each, and the circuit input as JSON:

```rust
use curvy_prover::bls12_381::ResidentProver;

fn prove(
    zkey: &[u8],
    zkey_sha256: &str,
    graph: &[u8],
    graph_sha256: &str,
    input: &str,
) -> Result<(String, String), Box<dyn std::error::Error>> {
    let prover = ResidentProver::from_artifacts(zkey, zkey_sha256, graph, graph_sha256)?;
    let proof = prover.prove_json(input)?;
    Ok((proof.proof_json, proof.public_signals_json))
}
```

- Take both digests from a source you trust as much as the verifying contract, and never
  from the host that serves the files: a substituted key can leak the witness of a proof.
- Both files are authenticated before they are parsed, and every proof is verified before
  it is returned.
- `ResidentProver` loads a key once and reuses it. `StreamingProver` reads it for each
  proof in bounded memory; see [SPARROW.md](crates/prover/SPARROW.md).

## Features

| Feature | Effect |
|---|---|
| `bls12-381` of every crate | the v4 pool: `curvy_core::bls12_381`, `curvy_witness::bls12_381`, `curvy_prover::bls12_381`, and the WebAssembly exports `bls12381*` and `Bls12381*` |
| `bn254` of `curvy-core`, `curvy-wasm` and `curvy-ffi` (default) | the deprecated BN254 items |
| `parallel` of `curvy-core` and `curvy-prover` | Rayon, on the host's global pool. Set its size with `RAYON_NUM_THREADS` or `rayon::ThreadPoolBuilder` before the first call |
| `curvy-core/mlkem-fast-scan` | the fast scan mode; on in the WebAssembly and C builds |
| `curvy-prover/sparrow`, `compact-zkey` and others | streaming proving, compact proving keys; see the [prover README](crates/prover/README.md) |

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
`scripts/lib/build-wasm.sh` lists them. The npm package is built with
`--sparrow --compact-zkey --bls12-381`.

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

The worker helper of each module imports the module's directory (`../../..`). A bundler
resolves it. A plain file server has to answer that directory's URL, for example
`/crates/wasm/pkg-web-threads/`, with the module's JavaScript, as
[`tools/browser/serve.mjs`](tools/browser/serve.mjs) does.

Use a portable build when the page cannot be cross-origin isolated or one worker
is enough. `CURVY_WASM_THREADS_TOOLCHAIN` selects another nightly.

## Development

`scripts/check.sh` runs the repository's checks; without arguments it lists them with the
build that each needs. `scripts/check.sh all` runs every check whose build and tools are
present. [CONTRIBUTING.md](CONTRIBUTING.md) names what a pull request has to pass.

## Deprecated: BN254

The BN254 items work as before. Rust marks them `#[deprecated]`, the TypeScript
declarations `@deprecated` and `curvy.h` `CURVY_DEPRECATED`.

- `curvy-prover`, `curvy-witness`, `signet` and the Node.js binding have the same types
  and functions for BLS12-381, under `bls12_381` or with the prefix `Bls12381`.
- The BN254 notes, keys, trees and stealth addresses of `curvy-core` belong to the v2 and
  v3 pools. The v4 pool has its own, so no v4 call replaces one of them with the same
  arguments: move an application with the [wallet guide](docs/v4-wallet.md).
- [Signing with byte keys](bindings/SIGNER_MIGRATION.md) replaces key strings with signer
  objects for BN254 accounts.
- `curvy-native-prover` proves BN254 circuits only.

## License

[MIT](LICENSE) © Curvy Protocol d.o.o.

Portions are ported from permissively licensed third-party projects; see
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
