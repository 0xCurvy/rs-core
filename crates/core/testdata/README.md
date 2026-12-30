# Test values

The tests of every crate and binding read these files. Change a file only together with
its source.

| File | Source | Check or write it with |
|---|---|---|
| `v4_account.json`, `v4_delivery.json` | the v4 specification; `reader` in `v4_delivery.json` was added here | `node scripts/lib/check-v4-vectors.mjs` |
| `v4_notes_mmr.json`, `v4_ownership.json`, `v4_spend_encoding.json` | the v4 specification; the circuits and contracts are tested with the same bytes | `node scripts/lib/check-v4-vectors.mjs` |
| `account_secret_vectors.json` | WebCrypto, and the official BIP-39 and RFC 3394 values | `scripts/lib/account-secret-vectors.mjs` writes it |
| `mlkem1024_delivery_vectors.json` | WebCrypto; its encapsulations are random | `scripts/lib/mlkem1024-delivery-vectors.mjs` writes a new set |
| `bls12_381_calldata_vectors.json` | the definitions, in Python | `bls12_381_calldata_vectors.py` writes it |
| `poseidon_bls12_381_constants.json` | hadeshash `generate_parameters_grain.sage`, with the arguments in `source` | |
| `poseidon_bls12_381_vectors.json` | the TypeScript Poseidon of the circuits, over those constants | `node scripts/lib/check-v4-vectors.mjs` |
| `poseidon_*_constants_optimized.bin` | the constants beside them, folded for the optimized schedule | the Poseidon tests, which run both schedules |
| `poseidon_constants.json`, `poseidon_vectors.json` | `poseidon-lite` 0.2.1 | |
| `babyjubjub_vectors.json` | `@zk-kit/baby-jubjub` 1.0.3 and `@zk-kit/eddsa-poseidon` 1.1.0 | the `babyjubjub_vectors` example compares it |
| `imt_vectors.json`, `sharded_vectors.json` | `@zk-kit/imt` | |
| `calldata_binding_vectors.json` | proofs of the bound circuits, and `poseidon-lite` with `@noble/hashes` | |
| `phase2_vectors.json`, `stealth_vectors.json`, `scalar_signature_vectors.json`, `witness_vectors.json` | the reference implementations of the v2 and v3 protocol | |
