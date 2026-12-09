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

`snarkjs zkey verify` accepts the zkey and `snarkjs groth16 verify` the proof.
Contributions draw fresh randomness, so regenerating gives a different key:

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

