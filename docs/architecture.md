# Architecture

`rs-core` is the cryptography, witness evaluation and Groth16 proving of the Curvy
protocol, written in Rust and shipped to Rust, JavaScript and C callers.

## Crates

| Crate | Holds | Depends on |
|---|---|---|
| `curvy-core` | account secret, note delivery, spend keys, notes tree, circuit inputs, calldata encoding | - |
| `curvy-witness` | witness-graph parsing and Circom witness evaluation | - |
| `curvy-prover` | snarkjs `.zkey` and `.wtns` parsing, Groth16 proving, proof self-verification | `curvy-witness` |
| `curvy-wasm` | JavaScript bindings of `curvy-core` | `curvy-core` |

| Binding | Package | Built from |
|---|---|---|
| `crates/wasm`, `curvy-prover` feature `wasm` | `@0xcurvy/rs-core-wasm` | `scripts/build.sh npm` |
| `bindings/node` | `@0xcurvy/rs-core-node` | `scripts/lib/node-release.mjs` |
| `bindings/ffi` | `libcurvy_ffi` and `curvy.h` | `cargo build -p curvy-ffi` |

`crates/signet` is the unpublished tool that builds witness-graph artifacts.
`tools/` holds release-artifact validation, leakage measurement, benchmarks and
browser checks. `fuzz/` is a separate workspace of libFuzzer targets.

## The two protocols

| | v4 pool | v2 and v3 (deprecated) |
|---|---|---|
| Curve | BLS12-381 | BN254 and BabyJubjub |
| Feature | `bls12-381` | `bn254` (default) |
| Note ownership | Poseidon hash of a spend key | signature |
| Delivery | ML-KEM-1024 | elliptic-curve stealth addresses |

## v4 data flow

1. An account has one 32-byte `AccountSecret`, from a passkey, a generator or a
   24-word phrase. The view keys and the spend key derive from it.
2. It publishes an address record: its `pkHash` and its ML-KEM-1024 view public key.
3. A payer encapsulates to the view key and posts an announcement, a portal record
   or a short record beside the note.
4. The recipient scans records with its view key and checks each result against
   the note on chain.
5. To spend, `bls12_381::spend` builds the circuit input from the notes and their
   paths in the notes tree.
6. `curvy-witness` evaluates the circuit's graph and `curvy-prover` proves it,
   each under the artifact's pinned SHA-256.
7. `bls12_381::spend` encodes the proof for the pool contract.

## Artifacts

| Artifact | Authenticated by | Made by |
|---|---|---|
| witness graph | SHA-256 pin | `crates/signet` |
| proving key (`.zkey`, compact zkey) | SHA-256 pin, or a pinned chunk manifest | the circuit's ceremony |

`tools/artifacts/validate_release.py` checks a key, graph, witness and
verification key against the circuit and the ceremony before their digests are
pinned.
