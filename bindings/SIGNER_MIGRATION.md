# Using byte-input signers in applications

The WASM and C APIs copy a signing key into an owned signer. Applications can
erase the import buffer immediately and release the signer when it is no longer
needed. A signer gives the public key and signatures of the string function of
the same curve and key profile.

The BN254 signers and string functions are deprecated and are removed in a
future release. Their BLS12-381 counterparts:

| BN254 (deprecated) | BLS12-381 WASM | BLS12-381 C |
| --- | --- | --- |
| `sign` | `bls12381Sign` | `curvy_bls12_381_sign` |
| `pubFromPrivateKey` | `bls12381PubFromPrivateKey` | `curvy_bls12_381_pub_from_private_key` |
| `signWithScalar` | `bls12381SignWithScalar` | `curvy_bls12_381_sign_with_scalar` |
| `pubFromScalar` | `bls12381PubFromScalar` | `curvy_bls12_381_pub_from_scalar` |
| `SeedSigner` | `Bls12381SeedSigner` | `curvy_bls12_381_seed_signer_*` |
| `ScalarSigner` | `Bls12381ScalarSigner` | `curvy_bls12_381_scalar_signer_*` |
| `verifyScalarSignature` | `bls12381VerifySignature` | `curvy_bls12_381_verify_signature` |

## Match the existing key profile

| String call | Signer | Key encoding |
| --- | --- | --- |
| `bls12381Sign(message, seedHex)` | `Bls12381SeedSigner.sign(message)` | The same 32 seed bytes, in their original order |
| `bls12381PubFromPrivateKey(seedHex)` | `Bls12381SeedSigner.publicKey()` | Same seed signer |
| `bls12381SignWithScalar(message, scalarDecimal)` | `Bls12381ScalarSigner.sign(message)` | Exactly 32 bytes, little-endian, a canonical nonzero Jubjub scalar below the subgroup order |
| `bls12381PubFromScalar(scalarDecimal)` | `Bls12381ScalarSigner.publicKey()` | Same scalar signer |

The BN254 `sign`, `pubFromPrivateKey`, `signWithScalar`, `pubFromScalar`,
`SeedSigner` and `ScalarSigner` take the same key encodings; its scalar is a
BabyJubjub scalar.

A seed and a scalar are different key profiles even though both occupy 32 bytes.
Keep the profile the account already uses. Stealth spend and view keys use their
own APIs.

## The two curves

A key gives a different public key and different signatures on each curve.
Moving an account to BLS12-381 changes its public key; BN254 vectors do not
verify under BLS12-381.

| | BN254 (deprecated) | BLS12-381 |
| --- | --- | --- |
| Seed | Any 32 bytes | 32 bytes whose derived secret scalar is nonzero |
| Scalar key | Canonical, in `[1, l)` with `l = 2736030358979909402780800718157159386076813972158567259200215660948447373041` (BabyJubjub) | Canonical, in `[1, l)` with `l = 6554484396890773809930967563523245729705921265872317281365359162392183254199` (Jubjub) |
| Message, seed signer | Unsigned decimal below `2^256` | Canonical decimal below `r = 52435875175126190479447740508185965837690552500527637822603658699938581184513` |
| Message, scalar signer | Canonical decimal below the BN254 scalar modulus | Canonical decimal below `r` |
| Public key | `[x, y]` as decimals | `[x, y]` as decimals |
| Signature | `[R8.x, R8.y, S]` as decimals | `[R8.x, R8.y, S]` as decimals |

A canonical decimal has no sign, no leading zero and no whitespace.

`ephemeralPubKey` and `ephemeralPubKeyBytes` (BN254) have no BLS12-381
counterpart, and no function derives a point from a given scalar. For a note with
no recipient, `bls12381PaddingAnnouncement` (C:
`curvy_bls12_381_padding_announcement`) returns a random ephemeral key `R` and
the view tag.

## WASM ownership

Decrypt or load a key into a mutable `Uint8Array`, then import it once:

```js
function importScalar(keyBytes) {
  try {
    return new Bls12381ScalarSigner(keyBytes);
  } finally {
    keyBytes.fill(0);
  }
}

const signer = importScalar(keyBytes);
try {
  const publicKey = signer.publicKey();
  const signature = signer.sign(message);
  // Use the public key and signature here.
} finally {
  signer.free();
}
```

- Use `Bls12381SeedSigner` the same way for seed-backed accounts.
- For a signer kept for an unlocked session, call `free()` on account lock,
  logout, account replacement and worker shutdown.
- The worker that owns the WASM instance also owns its signer. Keep only the
  opaque signer in application state.
- Decimal or hex key strings can still be imported, but JavaScript cannot wipe
  them. Store encrypted key bytes and decrypt directly into mutable bytes.
- When migrating key storage, verify that the derived public key is unchanged.

## C ownership

- Call `curvy_bls12_381_seed_signer_new` or `curvy_bls12_381_scalar_signer_new`
  with the 32-byte buffer. Clear the buffer with the host's secure clearing
  routine after the constructor returns, including on error.
- Check `CurvyStatus` before using the returned handle.
- Wrap the handle in one owning application object. Route signing
  (`curvy_bls12_381_{seed,scalar}_signer_sign`) and public-key
  (`curvy_bls12_381_{seed,scalar}_signer_public_key`) calls through it and
  release output JSON with `curvy_string_free`.
- Call the matching `curvy_bls12_381_{seed,scalar}_signer_free` on the cleanup
  path of every successful construction, then mark the wrapper closed. Freeing
  waits for an active operation and clears the key before returning.

## Integration checks

- Compare public keys and signatures with existing account vectors of the same
  curve before switching callers. Include a scalar whose leading bytes differ so
  endian mistakes cannot pass unnoticed.
- Verify that clearing the import buffer does not break later signing.
- Exercise constructor and signing failures, lock, logout and account switching;
  every owned signer must be released exactly once.
- Remove plaintext key strings from application state, logs, errors and messages
  between workers. Keep key loading and signing in the owning worker where
  possible.

## Scope

- Signer handles are available in `curvy-wasm` and the C ABI, not in the Node
  binding.
- In Rust, `build_withdrawal_with_signer` and `build_aggregation_with_signer`
  take a signer instead of a key string.
- Shared-secret hash and cipher APIs still take secret strings.
- Moving to signers does not erase existing JavaScript strings, runtime copies or
  private witness JSON.
