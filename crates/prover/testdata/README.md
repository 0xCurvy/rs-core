# Prover test fixture

`multiplier.zkey` is the unmodified `test-vectors/test.zkey` fixture from
`ark-circom` 0.6.0. It describes the four-variable Circom circuit
`c <== a * b` and is used only for testing.

- SHA-256: `320819c1761ecd5edc2d0f6978889457ea402e28d984c42b29153d0f7e81b21f`
- Upstream: <https://github.com/arkworks-rs/circom-compat>
- Upstream license: MIT OR Apache-2.0

`multiplier.vk.json` is the snarkjs verification-key export of that fixture.
`multiplier.czkey` is that zkey as a compact zkey, written by
`compact_zkey encode ... --level 19` with the system `zstd`; it decodes back to
`multiplier.zkey`.

- SHA-256: `d3589b5b0ce19a00e99354f8bbc73524263fa110246fe1ae966d8ebcd5e98bc2`

`noncanonical-g2.zkey` is a malformed zkey that must be rejected before any
unchecked field arithmetic. The fuzz corpus stores the same input with the
`prover_formats` target's one-byte format selector.

## BLS12-381 fixture

`bls12-381/` holds snarkjs 0.7.6 artifacts for `fixture.circom`, a nine-constraint
circuit with public input `y` and outputs `out` and `sum`, compiled by circom 2.2.3
with `--prime bls12381`. They are used only for testing.

| File | Contents | SHA-256 |
|---|---|---|
| `fixture.zkey` | Groth16 key over a 2^6 BLS12-381 powers of tau, one contribution each phase | `d68b16b09429c080600b98c00227476021b6fc1f6fa33d0c16baa1709dd51503` |
| `fixture.wtns` | Witness for `{"x":"3","y":"11"}` | `97a51003c1232b60901789aa62d2ce4901c22bb26b6d04a727314300f6b67a43` |
| `fixture.vk.json` | `snarkjs zkey export verificationkey` | |
| `snarkjs-proof.json`, `snarkjs-public.json` | `snarkjs groth16 prove` output | |

The files below are derived from `fixture.circom`, `fixture.zkey` and
`fixture.wtns`. Every one is deterministic, so regenerating gives the same bytes
(the zstd frames with zstd 1.5.7).

| File | Contents | SHA-256 |
|---|---|---|
| `fixture.graph.v1.bin` | SIGNET witness graph over BLS12-381 (`SIGNET01`, body version 1, raw) | `64b3aa3ffdfd48b8010418bdf151ad73d2a26313aa7f4526e03d03642210f6c5` |
| `fixture.graph.v2.bin` | the same graph, body version 2, raw | `03e1172abc10244307673b7c26fcd42c61f29f620a7c448529d46c24ab5fa531` |
| `fixture.graph.v2.zst` | the same graph, body version 2, zstd level 19 | `184036a2422466a2b37405cb5dc58e36318c921a0619fab0a7103365cf0ee899` |
| `fixture.czkey` | `fixture.zkey` as a compact zkey, zstd level 19 | `f7fbfe2435c6a05055d87c36937cec384fc0597d86167abc4c530728d1affadd` |
| `fixture.manifest` | chunk manifest of `fixture.zkey`, 64 KiB chunks | `ad93ae8d6f3c3f465cc2f9a5c0331295e25f9f34519058989c7f02ecfd904b05` |

The graph comes from `curvy-signet-ir-builder` run with `--prime bls12381`
(the builder pinned by `crates/signet/scripts/ir-builder.pin` compiles for bn128
only) and `signet export --field bls12-381`. The builder compiles the circuit
in-process and refuses to write the graph unless its R1CS equals circom's (SHA-256
`91af21129c779c69d32db9145862fd33fee0523763e9ad49d766940a85e6c91a`);
`signet validate` then compares the graph's witness for `{"x":"3","y":"11"}` with
`fixture.wtns` signal by signal (`parity=exact`). From this directory, with
`signet` built by `cargo build --release -p curvy-signet`:

```bash
mkdir -p build
circom fixture.circom --prime bls12381 --r1cs -o build
curvy-signet-ir-builder fixture.circom -o build/fixture.postcard.bin \
  --expect-r1cs build/fixture.r1cs --prime bls12381
R1CS=$(shasum -a 256 build/fixture.r1cs | cut -d' ' -f1)
echo '{"x":"3","y":"11"}' > build/input.json

signet export build/fixture.postcard.bin fixture.graph.v1.bin "$R1CS" \
  --field bls12-381 --envelope signet --version 1 --compress none
V1=$(shasum -a 256 fixture.graph.v1.bin | cut -d' ' -f1)
signet validate fixture.graph.v1.bin "$V1" build/input.json fixture.wtns   # parity=exact
signet transcode fixture.graph.v1.bin "$V1" fixture.graph.v2.bin \
  --version 2 --envelope signet --compress none \
  --input build/input.json --reference fixture.wtns
signet transcode fixture.graph.v1.bin "$V1" fixture.graph.v2.zst \
  --version 2 --envelope signet --compress zstd --level 19 --compressor zstd \
  --input build/input.json --reference fixture.wtns

ZKEY=$(shasum -a 256 fixture.zkey | cut -d' ' -f1)
cargo run --release -p curvy-prover --features bls12-381,compact-zkey --example compact_zkey -- \
  encode fixture.zkey "$ZKEY" fixture.czkey --level 19
cargo run --release -p curvy-prover --features zkey-manifest --example zkey_chunk_manifest -- \
  fixture.zkey fixture.manifest 65536
```

`snarkjs zkey verify` accepts the zkey and `snarkjs groth16 verify` the proof.
Contributions draw fresh randomness, so regenerating the key gives a different
key, and with it different `fixture.czkey` and `fixture.manifest` files:

```bash
circom fixture.circom --prime bls12381 --r1cs --wasm
snarkjs powersoftau new bls12381 6 pot_0000.ptau
snarkjs powersoftau contribute pot_0000.ptau pot_0001.ptau --name=fixture -e=fixture
snarkjs powersoftau prepare phase2 pot_0001.ptau pot_final.ptau
snarkjs groth16 setup fixture.r1cs pot_final.ptau fixture_0000.zkey
snarkjs zkey contribute fixture_0000.zkey fixture.zkey --name=fixture -e=fixture
snarkjs zkey export verificationkey fixture.zkey fixture.vk.json
echo '{"x":"3","y":"11"}' > input.json
snarkjs wtns calculate fixture_js/fixture.wasm input.json fixture.wtns
snarkjs groth16 prove fixture.zkey fixture.wtns snarkjs-proof.json snarkjs-public.json
```


## Large BLS12-381 fixture

`bls12-381/large.circom` is a 4264-constraint circuit: a 64-bit range check of the
private input `x` and 1400 rounds of a keyed `t -> (t + k + c)^5` permutation of `x`
under the public input `k`, with output `out`. Its witness has 4266 signals, its QAP
domain is 8192, and the A, B (G1 and G2), C and H queries of its key each hold more
than 4096 points, the size at which the batch-affine MSM and the WASM SIMD kernels
take effect (the nine-constraint fixture above reaches neither). It is compiled by
circom 2.2.3 with `--prime bls12381 --O2`, and set up with snarkjs 0.7.6 over a 2^13
BLS12-381 powers of tau, one contribution each phase. The files are used only for
testing, by `tests/bls12_381_large.rs` and `tools/browser/proof-suite.mjs`.

The raw zkey is not committed: `large.czkey` is its compact zkey (`CVYZKB01`), and
`compact_zkey decode` restores the zkey byte for byte.

| File | Contents | Bytes | SHA-256 |
|---|---|---:|---|
| `large.circom` | the circuit | 1272 | `2674eee66f7416df47810c453019aa4d31ceb886962422b7afe58c888410e81e` |
| `large.czkey` | the Groth16 key as a compact zkey, zstd level 19 | 1396773 | `5f640f025c1803d9cbde98595e8543f676e06250ef5fb2f370bdc9cb35919724` |
| `large.graph.v1.bin` | SIGNET witness graph over BLS12-381 (`SIGNET01`, body version 1, raw), 8591 nodes | 136686 | `0e8cd912a3419a0cb62c35b00977ec5a684105d3ac4cc5e2eb943884a2d4895a` |
| `large.input.json` | `{"x":"123456789","k":"11"}` | 27 | `39e9db25035bed4a587052c317b8b22eca0c2c9a573b50aad2a87b51002913f5` |
| `large.wtns` | witness for that input | 136588 | `d733236874e08e08cf9e19904fca7bfd2480384c1a2273e3665db7388c508246` |
| `large.vk.json` | `snarkjs zkey export verificationkey` | 4335 | `efc84743df06ed3a7eb263911766aa56be887682017132f4e38953ca00ee3138` |
| `large.snarkjs-proof.json`, `large.snarkjs-public.json` | `snarkjs groth16 prove` output | 1111, 90 | `4eab3f594e0b5602a920c10397d15552e1d034cddb0bd0b15fb7816e3f8b67dd`, `08f6f9a53f048aea887b17ffa81ad1f986517672db84e7ca241c4f045749ca66` |
| `large.zkey` (not committed) | the snarkjs zkey `large.czkey` decodes to | 3589167 | `628a4b5792704171ede4d7ff255a351b1101f2764ed5cc00ffc8509d5f4353ea` |

The R1CS (`circom large.circom --prime bls12381 --O2 --r1cs`) has SHA-256
`3e80d78b3b7ac2aed70c4f8b23e4caa73747a5c0489b3d348c19515080e9eb28` and the final
powers of tau `3122508f17e803e2c4c73cedc7313c25b37df330f286406215d0596a9bb1e0d1`.

The snarkjs setup draws fresh randomness: running it again gives a different
`large.vk.json`, `large.czkey` and proof, and the SHA-256 values above are not
reproducible byte for byte. `large.circom`, `large.input.json`, `large.wtns`,
`large.snarkjs-public.json` and `large.graph.v1.bin` are deterministic, and
`large.czkey` follows from the zkey. From this directory, with `signet` built by
`cargo build --release -p curvy-signet` and `curvy-signet-ir-builder` as for the
small fixture:

```bash
mkdir -p build
circom large.circom --prime bls12381 --O2 --r1cs --wasm -o build
snarkjs powersoftau new bls12381 13 pot_0000.ptau
snarkjs powersoftau contribute pot_0000.ptau pot_0001.ptau --name=large -e=large
snarkjs powersoftau prepare phase2 pot_0001.ptau pot_final.ptau
snarkjs groth16 setup build/large.r1cs pot_final.ptau large_0000.zkey
snarkjs zkey contribute large_0000.zkey large.zkey --name=large -e=large
snarkjs zkey export verificationkey large.zkey large.vk.json
snarkjs zkey verify build/large.r1cs pot_final.ptau large.zkey
echo '{"x":"123456789","k":"11"}' > large.input.json
snarkjs wtns calculate build/large_js/large.wasm large.input.json large.wtns
snarkjs groth16 prove large.zkey large.wtns large.snarkjs-proof.json large.snarkjs-public.json
snarkjs groth16 verify large.vk.json large.snarkjs-public.json large.snarkjs-proof.json

# The graph and the compact zkey. The builder compiles as `circom --O2` does and
# writes the graph only if its R1CS equals circom's.
curvy-signet-ir-builder large.circom -o build/large.postcard.bin \
  --expect-r1cs build/large.r1cs --prime bls12381
R1CS=$(shasum -a 256 build/large.r1cs | cut -d' ' -f1)
signet export build/large.postcard.bin large.graph.v1.bin "$R1CS" \
  --field bls12-381 --envelope signet --version 1 --compress none
V1=$(shasum -a 256 large.graph.v1.bin | cut -d' ' -f1)
signet validate large.graph.v1.bin "$V1" large.input.json large.wtns   # parity=exact
ZKEY=$(shasum -a 256 large.zkey | cut -d' ' -f1)
cargo run --release -p curvy-prover --features bls12-381,compact-zkey --example compact_zkey -- \
  encode large.zkey "$ZKEY" large.czkey --level 19
```

`compact_zkey decode large.czkey <SHA-256 of large.czkey> large.zkey` restores the
zkey `snarkjs zkey verify` and `snarkjs groth16 prove` take. The statement proved
is `out = MiMC5(x, k)` with public signals `[out, k]`; after regenerating the
setup, update the pins in `tools/browser/fixture-bls12-381.mjs` and
`tests/bls12_381_large.rs`.
