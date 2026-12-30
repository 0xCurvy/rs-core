# Parser fuzzing

A separate Cargo workspace of libFuzzer targets for the artifact and input parsers. The targets recompute artifact digests, so mutated inputs reach the parsers instead of failing the SHA-256 check.

```sh
cargo install cargo-fuzz --version 0.13.2 --locked
cargo +nightly-2026-08-15 fetch --manifest-path fuzz/Cargo.toml --locked
CARGO_NET_OFFLINE=true cargo +nightly-2026-08-15 fuzz build
CARGO_NET_OFFLINE=true cargo +nightly-2026-08-15 fuzz run graph -- -max_total_time=120 -timeout=10 -rss_limit_mb=1024 -max_len=65536
CARGO_NET_OFFLINE=true cargo +nightly-2026-08-15 fuzz run sage -- -max_total_time=120 -timeout=10 -rss_limit_mb=1024 -max_len=65536
CARGO_NET_OFFLINE=true cargo +nightly-2026-08-15 fuzz run prover_formats -- -max_total_time=180 -timeout=10 -rss_limit_mb=1024 -max_len=65536
CARGO_NET_OFFLINE=true cargo +nightly-2026-08-15 fuzz run input_json -- -max_total_time=120 -timeout=10 -rss_limit_mb=1024 -max_len=65536
CARGO_NET_OFFLINE=true cargo +nightly-2026-08-15 fuzz run compact_zkey -- -max_total_time=120 -timeout=10 -rss_limit_mb=1024 -max_len=65536
CARGO_NET_OFFLINE=true cargo +nightly-2026-08-15 fuzz run signet_parity -- -max_total_time=120 -timeout=10 -rss_limit_mb=1024 -max_len=65536
CARGO_NET_OFFLINE=true cargo +nightly-2026-08-15 fuzz run signet_transcode -- -max_total_time=120 -timeout=10 -rss_limit_mb=1024 -max_len=65536
# The BLS12-381 targets:
for target in bls12_381_formats bls12_381_compact_zkey bls12_381_sage bls12_381_input_json bls12_381_signet_parity bls12_381_signet_transcode; do
  CARGO_NET_OFFLINE=true cargo +nightly-2026-08-15 fuzz run "$target" -- -max_total_time=120 -timeout=10 -rss_limit_mb=1024 -max_len=65536
done
# The curvy-core targets:
for target in core_account core_delivery core_notes core_records core_proof_json; do
  CARGO_NET_OFFLINE=true cargo +nightly-2026-08-15 fuzz run "$target" -- -max_total_time=120 -timeout=10 -rss_limit_mb=1024 -max_len=65536
done
# The nested zkey matrix parser that Rust, C and WASM ship by default:
CARGO_NET_OFFLINE=true cargo +nightly-2026-08-15 fuzz build --no-default-features
CARGO_NET_OFFLINE=true cargo +nightly-2026-08-15 fuzz run --no-default-features prover_formats -- -max_total_time=180 -timeout=10 -rss_limit_mb=1024 -max_len=65536
CARGO_NET_OFFLINE=true cargo +nightly-2026-08-15 fuzz run --no-default-features bls12_381_formats -- -max_total_time=120 -timeout=10 -rss_limit_mb=1024 -max_len=65536
CARGO_NET_OFFLINE=true cargo +nightly-2026-08-15 fuzz run --no-default-features bls12_381_compact_zkey -- -max_total_time=120 -timeout=10 -rss_limit_mb=1024 -max_len=65536
```

Targets:

- `graph` builds both evaluators from every input and asserts that they accept the same artifacts and produce the same assignment, directly and through a `WitnessWorkspace` reused across runs, and that the compiled SAGE program round-trips. Seeds are the multiplier graph and a graph using all 23 operations, as SIGNET versions 1 and 2, raw and zstd-compressed.
- `signet_parity` builds a graph from the input (every operation, inputs, canonical and non-canonical constants, inverses, outputs in any order) and encodes it as SIGNET versions 1 and 2. The two must transcode into each other byte for byte, be accepted or refused together with the same error, and evaluate alike in both evaluators, raw and, for half the inputs, zstd-compressed.
- `signet_transcode` runs `curvy_signet::transcode` on mutated artifacts against the evaluator's decoder. It must not refuse a raw artifact the decoder accepts, must transcode what it accepts back to the same bytes, and its output must be accepted exactly when the source is and evaluate like it.
- `sage` reads raw and zstd-compressed programs and asserts that accepted programs re-encode canonically. A compressed program's source pin is recovered from the decompressed header.
- `prover_formats` selects a parser with its first byte modulo 5: WTNS, zkey, a mutated manifest over the fixture key, the one-pass resident parsers (`read_zkey_sequential`, `Prover::from_zkey_reader` with `zkey-single-pass`, and a manifest generated from the mutated key), or SPARROW streaming proofs over the mutated key (seekable and manifest-fed). Seeds include valid inputs for each branch and the noncanonical-G2 reproducer.
- `bls12_381_formats` selects with its first byte modulo 8:

  | Byte | Input | Reaches |
  |---|---|---|
  | 0 | a `.wtns` witness | `bls12_381::read_wtns` |
  | 1 | a zkey | `bls12_381::read_zkey` |
  | 2 | a zkey, under its own pin | `Prover::from_zkey_bytes` and `from_zkey_reader` (the one-pass walk with `zkey-single-pass`), each loaded key proving the fixture's witness |
  | 3 | a witness graph | both evaluators, which must accept and evaluate alike, and the compiled SAGE program's round trip |
  | 4 | a zkey chunk manifest | `ZkeyChunkManifest::from_bytes`; a manifest that parses authenticates the fixture's zkey through `Prover::from_zkey_manifest_reader` and a `ManifestProofStream` |
  | 5 | a zkey | a manifest generated from it, then `Prover::from_zkey_manifest_reader` and a `ManifestProofStream` fed in pieces |
  | 6 | a zkey | `StreamingProver::prove_json` over the key, and `prove_json_with_manifest` under a manifest generated from it |
  | 7 | a piece size, then a zkey | the zkey framed by hand into a `StreamingProofBuilder`: file header, section headers and section chunks of that size |

  The streaming selectors use the BLS12-381 Groth header size (964 bytes) the builder checks. Seeds are the fixture's zkey, witness, witness graph and manifest, one per selector.
- `bls12_381_compact_zkey` selects with its first byte modulo 3, as `compact_zkey` does, for `CVYZKB01` files: the header and a body wrapped in a stored zstd frame; a whole compact file; or a zkey for the encoder. The magic is always BLS12-381's, and the header's zkey digest is replaced by the one the first decoding computed, so a mutated body that decodes is accepted. An accepted file must describe as BLS12-381 with the decoded zkey's length and digest and re-encode to a file that decodes to the same zkey; a zkey the encoder accepts must decode back byte for byte. Seeds are the fixture's header and body, its compact file, its zkey and a section table claiming too many sections.
- `bls12_381_sage` reads raw and zstd-compressed `SAGEPB01` programs and asserts that accepted programs re-encode canonically, reload and evaluate alike, and that the BN254 loader refuses them. A compressed program's source pin is recovered from the decompressed header. Seeds are the fixture graph's program, raw and compressed.
- `bls12_381_input_json` fuzzes the streaming JSON and decimal boundary against the fixture's BLS12-381 graph (`x`, `y`) and a built-in BLS12-381 graph with scalar, one- and two-dimensional array inputs. Both evaluators must give the same assignment or the same error; errors never repeat an object input or a planted `PRIVATE` sentinel outside an echoed signal name, and echoed names stay within 128 bytes.
- `bls12_381_signet_parity` builds a graph from the input as `signet_parity` does, with constants below, at and above each field's modulus, and encodes it as SIGNET versions 1 and 2 for BLS12-381. The encoder must take a constant exactly when it is below the field's modulus, and the BLS12-381 and BN254 artifacts of a graph both fields take must differ in the header's field identifier alone. The two versions must transcode into each other byte for byte, be accepted or refused together, and evaluate alike in both BLS12-381 evaluators, raw and, for half the inputs, zstd-compressed; the BN254 evaluators refuse them.
- `bls12_381_signet_transcode` runs `curvy_signet::transcode` on mutated BLS12-381 artifacts against the BLS12-381 decoder, with the invariants of `signet_transcode`. Seeds are the fixture's graph in both body versions and a graph over BLS12-381 that uses all 23 operations.
- `compact_zkey` selects with its first byte modulo 3: a file header and a body, which it wraps in a stored zstd frame so mutations reach the body parser; a whole compact file; or a zkey for the encoder. Files the decoder accepts must re-encode to a file that decodes to the same zkey; zkeys the encoder accepts must decode back byte for byte. Seeds are the multiplier fixture in all three forms.
- `input_json` fuzzes the streaming JSON/decimal boundary against the authenticated multiplier graph and a built-in graph with scalar, one- and two-dimensional array inputs. It asserts that errors never repeat an object input or a planted `PRIVATE` sentinel outside an echoed signal name, and that echoed names stay within 128 bytes.
- `core_account` restores an account; its first byte picks a passkey blob or a recovery phrase. An accepted blob must wrap back to the same bytes, and an accepted phrase must print back to the same account.
- `core_delivery` reads what a chain event or a service can post to a recipient; its first byte picks announcements, portal records or an account challenge.
- `core_notes` reads notes tree data from a service or a cache; its first byte picks a v4 note path, a v4 tree built from block roots, or a BN254 tree snapshot.
- `core_records` reads posted records; its first byte picks a short record or an address record.
- `core_proof_json` reads proof JSON on its way into calldata. Every accepted coordinate is 48 bytes, left-padded to 64.

Graph and SAGE targets cap nodes, signals, input mappings, buffers, compressed bytes, and decompression windows. The proving-format targets cap bytes.

## Seeds

The BN254 seeds are committed files. The seeds of the BLS12-381 targets, except the four `bls12_381_formats` files that predate the generator (`wtns`, `zkey`, `prove`, `graph`), are written by

```sh
cargo run --manifest-path fuzz/Cargo.toml --example bls12_381_seeds
```

from `crates/prover/testdata/bls12-381` and the `signet_parity` seeds. The seeds of the `core_*` targets are written by `--example core_seeds`. Each rewrites the same bytes, and CI fails when it changes or adds a file under `fuzz/corpus`. The seeds of `bls12_381_formats` and `bls12_381_compact_zkey` are a selector byte and a fixture; the others are the target's input.

The zkey matrix backend is a compile-time choice in curvy-prover, exposed here as the `compact-matrix` feature. It is on by default, so a plain build fuzzes the compact CSR parser that the Node binding ships; `--no-default-features` builds the nested `parse_matrices` path that Rust, C and WASM ship by default. `prover_formats`, `bls12_381_formats` and `bls12_381_compact_zkey` reach the matrix parsers, so run them in both configurations. Every target must build in both.

Default cargo-fuzz builds enable AddressSanitizer, overflow checks, and debug assertions. These short runs are regression coverage, not exhaustive evidence of parser correctness.

The opt-in WASM SIMD kernels (curvy-prover `wasm-simd-msm`, `wasm-simd-fft`) are not fuzzed here: they compile only for wasm32 with simd128, and cargo-fuzz builds native binaries. `scripts/check.sh simd --stress SECONDS` checks them against arkworks inside the WASM module with randomized inputs instead (see [tools/browser/README.md](../tools/browser/README.md)).
