# curvy-core

Curvy cryptography and circuit-input construction in Rust: Poseidon, EdDSA
signatures, note encryption and commitments, Merkle trees, witness builders, and
stealth addressing, over BLS12-381 (Jubjub) and, deprecated, BN254 (BabyJubjub).
It does not evaluate compiled Circom graphs or generate Groth16 proofs.

## Deprecated: BN254

The BN254 API is deprecated and is removed in a future release. It is every
module built on BabyJubjub or Poseidon over the BN254 scalar field, with their
crate-root re-exports (`Fr`, `poseidon`, `NOTES_TREE_DEPTH`,
`NOTES_SHARD_HEIGHT`, `NOTES_SHARD_SIZE`, `NOTES_TREE_VERSION`). Each has a
BLS12-381 counterpart:

| BN254 module | BLS12-381 counterpart | Feature |
|---|---|---|
| `babyjubjub` | `jubjub` | `jubjub` |
| `poseidon` | `poseidon_bls12_381` | `poseidon-bls12-381` |
| `field` | `bls12_381::field` | `poseidon-bls12-381` |
| `note` | `bls12_381::note` | `poseidon-bls12-381` |
| `calldata` | `bls12_381::calldata` | `poseidon-bls12-381` |
| `imt` | `bls12_381::imt` | `poseidon-bls12-381` |
| `cipher` | `bls12_381::cipher` | `poseidon-bls12-381` |
| `stealth` | `bls12_381::stealth` | `poseidon-bls12-381` |
| `eddsa`, and `NoteSigner`, `SeedNoteSigner` of `witness` | `bls12_381::eddsa` | `bls12-381` |
| `witness`: pending-commitment builders | `bls12_381::witness` | `poseidon-bls12-381` |
| `witness`: `build_withdrawal`, `build_aggregation`, `KnownOwner` | `bls12_381::witness` | `bls12-381` |

`encoding`, `blake512`, `hash_utils`, `protocol`, `jubjub`,
`poseidon_bls12_381` and `bls12_381` are not deprecated.

## Install

```toml
[dependencies]
curvy-core = "=0.1.5"
```

Rust 1.97 or newer is required.

## Signing profiles

Two signing profiles are supported, over Jubjub
([`bls12_381::eddsa`](#eddsa-over-jubjub)) and over BabyJubjub (deprecated). Use
the one that matches the account's stored key material.

| Profile | Key derivation | Primary API (BabyJubjub) | Primary API (Jubjub) |
|---|---|---|---|
| Seed-backed | BLAKE-512/prune from the hex seed (BabyJubjub); tagged BLAKE2b-512 of the seed (Jubjub) | `SeedNoteSigner`, `sign_hex`, `pub_from_private_key_hex` | `SeedNoteSigner`, `sign`, `derive_public_key` |
| Direct-scalar | A canonical non-zero subgroup scalar directly derives `scalar * Base8` (BabyJubjub) or `scalar * G` (Jubjub) | `ScalarSigningKey`, `BabyJubSecretScalar`, `BabyJubPoint` | `ScalarSigningKey`, `JubjubSecretScalar`, `JubjubPoint` |

Both signer types of a curve implement its `NoteSigner` and can be passed to
`build_withdrawal_with_signer` or `build_aggregation_with_signer`. The
BabyJubjub signers:

```rust
# #![allow(deprecated)]
use curvy_core::eddsa::ScalarSigningKey;
use curvy_core::witness::{NoteSigner, SeedNoteSigner};

let seed_signer = SeedNoteSigner::new(
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
)?;
let scalar_signer = ScalarSigningKey::from_decimal("1")?;

let _seed_public_key = seed_signer.public_key();
let _scalar_public_key = scalar_signer.public_key();
# Ok::<(), Box<dyn std::error::Error>>(())
```

Do not reinterpret key material from one profile as the other: the derivations
produce different account keys.

## Features

The optional `parallel` feature uses Rayon for stealth scans and bulk
Merkle-tree construction:

```toml
[dependencies]
curvy-core = { version = "=0.1.5", features = ["parallel"] }
```

Native applications can set the global Rayon pool size with
`RAYON_NUM_THREADS` or configure `rayon::ThreadPoolBuilder` before the first
parallel call. Use the bulk tree methods to get parallel Merkle construction.

| Feature | Adds |
|---|---|
| `jubjub` | `jubjub`, the Jubjub curve |
| `poseidon-bls12-381` | `poseidon_bls12_381` and `bls12_381`: `field`, `note`, `imt`, `calldata`, `witness` (pending-notes builders, ephemeral-key encoding), `stealth`, `cipher` |
| `bls12-381` | `jubjub` and `poseidon-bls12-381`, and with them `bls12_381::eddsa` and the withdrawal and aggregation builders of `bls12_381::witness` |
| `parallel` | Rayon for stealth scans and bulk Merkle-tree construction |
| `poseidon-optimized` (default) | folded Poseidon constants |

The default `poseidon-optimized` feature uses generated folded constants and
sparse partial-round matrices; outputs and API are identical. Its tables are authenticated and
decoded per arity on first use, which takes tens of microseconds. Set
`default-features = false` to use the reference schedule and a smaller
browser artifact.

See the [workspace guide](https://github.com/0xCurvy/rs-core#readme) for native
and WASM build targets.

## Jubjub

The optional `jubjub` feature adds `curvy_core::jubjub`: Jubjub, the twisted
Edwards curve `-x² + y² = 1 + d·x²·y²` with `d = -(10240/10241)` over the
BLS12-381 scalar field of modulus
`r = 52435875175126190479447740508185965837690552500527637822603658699938581184513`,
which is Jubjub's base field. Its prime-order subgroup has order
`l = 6554484396890773809930967563523245729705921265872317281365359162392183254199`
and cofactor 8.

```toml
[dependencies]
curvy-core = { version = "=0.1.5", features = ["jubjub"] }
```

| Type | Holds | Refuses |
|---|---|---|
| `JubjubPoint` | an affine point of the order-`l` subgroup | points off the curve or outside the subgroup, coordinates at or above `r`, non-canonical decimals; the identity in `try_from_xy_non_identity`, `try_from_dec` and `try_from_le_bytes` |
| `JubjubScalar` | a public scalar in `[0, l)` | values at or above `l`, non-canonical decimals |
| `JubjubSecretScalar` | a secret scalar in `[1, l)`, cleared on drop, without `Debug` | zero, values at or above `l`, non-canonical decimals |

`JubjubPoint::generator()` is the `ark_ed_on_bls12_381` prime-order generator.
`JubjubPoint` has `add`, `neg` and `mul` by a `JubjubScalar`;
`JubjubSecretScalar::public_key` and `JubjubPoint::mul_secret` multiply by a
secret scalar:

```rust
# #[cfg(feature = "jubjub")] {
use curvy_core::jubjub::{JubjubPoint, JubjubSecretScalar};

let secret = JubjubSecretScalar::try_from_dec("42")?;
let public_key = secret.public_key();
let peer = JubjubPoint::try_from_dec(
    "8076246640662884909881801758704306714034609987455869804520522091855516602923",
    "13262374693698910701929044844600465831413122818447359594527400194675274060458",
)?;
let _shared = peer.mul_secret(&secret);

let encoded: [u8; 32] = public_key.to_bytes();
assert_eq!(JubjubPoint::from_bytes(encoded)?, public_key);
# }
# Ok::<(), Box<dyn std::error::Error>>(())
```

`to_bytes` and `from_bytes` use the 32-byte Zcash encoding with the ZIP 216
rule: `y` little-endian, with the low bit of `x` in bit 255. `from_bytes`
refuses `y ≥ r`, a `y` with no curve point, `x = 0` with bit 255 set, and
points outside the subgroup; it accepts the identity.

`public_key` and `mul_secret` use constant-time fixed-width field arithmetic,
the complete addition law and a schedule that does not depend on the scalar.
Parsing, encoding, `add`, `neg`, `mul` and the subgroup checks are
variable-time; use them on public values. A `JubjubPoint` returned by
`mul_secret` is not cleared on drop. The module has no signature scheme and no
hash to the curve.

## BLS12-381

The optional `poseidon-bls12-381` feature adds `curvy_core::poseidon_bls12_381`,
Poseidon over the BLS12-381 scalar field
`r = 52435875175126190479447740508185965837690552500527637822603658699938581184513`,
and `curvy_core::bls12_381`, the protocol Curvy's BLS12-381 circuits compute with
it. The protocol is the one the BN254 modules implement; every hash is that
field's Poseidon. The `bls12-381` feature enables `poseidon-bls12-381` and
`jubjub` and adds EdDSA and the withdrawal and aggregation builders.

```toml
[dependencies]
curvy-core = { version = "=0.1.5", features = ["bls12-381"] }
```

| `bls12_381` module | Contents |
|---|---|
| `field` | `Fr`, the canonical boundary type `Bls12381Fr`, decimal and 32-byte codecs |
| `note` | `owner_hash`, `note_id`, `nullifier` |
| `imt` | `Imt`, `IndexedMerkleTree`, `OrderedMerkleTree`, `NotesFrontier`, `ShardedNotesTree`, `InclusionProof`, `sharded_root`, `sharded_witness`, `verify_proof_at_depth`, `zero_roots`, the `NOTES_*` constants |
| `calldata` | `bind_calldata`, `bind_calldata_packed`, `calldata_commitment`, `calldata_challenge`, `calldata_evaluation` |
| `witness` | `build_pending_commitment` (SHA-256 input hash), `build_bound_pending_commitment` and its packed form (calldata-bound), `Note`, `Proof`, `encode_ephemeral_key`, `decode_ephemeral_key`; with `bls12-381`: `build_withdrawal`, `build_withdrawal_with_signer`, `build_aggregation`, `build_aggregation_with_signer`, `WithdrawalWitness`, `AggregationWitness`, `KnownOwner`, `WitnessError`, the `MAX_*` and `MIN_*` note counts |
| `stealth` | `get_meta`, `new_meta`, `send`, `send_with_r`, `scan`, `viewer_scan`, `shared_secret`, `is_valid_bls12_381_g1_point`, `is_valid_secp256k1_point`, `StealthError`, `SendOutput`, `ScanMatch`, `ViewerMatch` |
| `cipher` | `encrypt_amount_token`, `decrypt_amount_token`, `EncryptedAmountToken` |
| `eddsa` (`bls12-381`) | `sign`, `verify`, `derive_public_key`, `Signature`, `NoteSigner`, `SeedNoteSigner`, `ScalarSigningKey`, `EddsaJubjubError` |

The BN254 modules `note`, `imt`, `calldata` and `witness` are the same
implementations at the BN254 field. Both are instances of the field-generic
items in `curvy_core::protocol`, which take a `ProtocolField`: a sealed trait
implemented for the BN254 and BLS12-381 scalar fields.

| Boundary | Function | Input at or above `r` |
|---|---|---|
| decimal, trusted | `fr_from_dec`, `try_fr_from_dec` | reduced modulo `r`; a leading `-` negates |
| decimal, untrusted | `Bls12381Fr::try_from_dec` | rejected, as are leading zeros and signs |
| 32-byte big-endian | `fr_from_be_32_checked`, `fr_from_be_32_packed` | rejected |
| big-endian bytes, any length | `fr_from_be_bytes_mod` | reduced modulo `r` |

Trees and the pending-notes builders behave as their BN254 counterparts: the
empty leaf is zero, `NOTES_TREE_DEPTH` is 30 and `NOTES_SHARD_HEIGHT` is 14. The
calldata binding keeps the BN254 domain constant, `SHA-256("curvy.calldata.commitment.v1")`
read as an integer, which is below both moduli. A persisted `NotesFrontier` or
`ShardedNotesTree` snapshot carries the field's marker byte: a reader of one field
refuses a snapshot of the other.

```rust
# #[cfg(feature = "poseidon-bls12-381")] {
use curvy_core::bls12_381::field::{Fr, fr_to_dec};
use curvy_core::bls12_381::imt::NotesFrontier;
use curvy_core::bls12_381::witness::build_bound_pending_commitment;

let mut tree = NotesFrontier::production();
let note_ids = [Fr::from(21u64), Fr::from(22u64)];
let commitment = build_bound_pending_commitment(&mut tree, 256, &note_ids)?;
assert_eq!(commitment.new_note_index, 2);

// The prover's input and the proof's public signals `[commitment, y, x]`.
let _input_json = commitment.circuit_input_json();
let [_commitment, _y, x] = commitment.binding.public_signals();
assert_eq!(fr_to_dec(&x), commitment.circuit_input().x);
# }
# Ok::<(), Box<dyn std::error::Error>>(())
```

### EdDSA over Jubjub

`bls12_381::eddsa` (feature `bls12-381`) is EdDSA-Poseidon over Jubjub. With
`r` the BLS12-381 scalar-field modulus (Jubjub's base field), `l` the order of
the prime-order subgroup, `G` the generator `JubjubPoint::generator()` and `M` a
field element below `r`:

```text
H(tag, data) = BLAKE2b-512(len(tag) as one byte ‖ tag ‖ data)

s      = LE(H("curvy.eddsa.jubjub.v1.scalar", seed)) mod l    refused if 0
prefix = H("curvy.eddsa.jubjub.v1.prefix", seed)
A      = s·G                                                  public key
n      = LE(BLAKE2b-512(prefix ‖ LE32(M))) mod l              nonce
R8     = n·G
h      = Poseidon(R8.x, R8.y, A.x, A.y, M)                    BLS12-381 Poseidon
c      = 8·h mod l
S      = (n + c·s) mod l                                      signature (R8, S)
```

`LE32(M)` is the 32-byte little-endian encoding of `M`. Verification requires
`S < l`, `A` and `R8` in the prime-order subgroup and not the identity, and
`S·G = R8 + c·A`.

| Encoding | Form |
|---|---|
| point | 32 bytes, Zcash ZIP 216 |
| `Signature::to_bytes` | 64 bytes: the encoding of `R8`, then `S` as 32 little-endian bytes |
| `Signature::to_dec` | `[R8.x, R8.y, S]` as canonical decimals |
| `Signature::to_witness_dec` | `[S, R8.x, R8.y]`, the witness order |

`SeedNoteSigner` signs with a 32-byte seed as above. `ScalarSigningKey` holds a
canonical secret scalar `s` in `[1, l)` and draws the nonce
`n = LE(HMAC-SHA512(key = LE32(s), "CURVY_JUBJUB_SCALAR_NONCE_V1" ‖ LE32(A.x) ‖
LE32(A.y) ‖ LE32(M) ‖ BE4(counter))) mod l`, with `BE4` a 4-byte big-endian
counter counting up from 0, taking the first digest below the largest multiple
of `l` that fits in 512 bits whose reduction is non-zero. Both signers verify
the signature before returning it.

```rust
# #[cfg(feature = "bls12-381")] {
use curvy_core::bls12_381::eddsa::{NoteSigner, ScalarSigningKey, SeedNoteSigner, verify};
use curvy_core::bls12_381::field::Fr;

let seed_signer = SeedNoteSigner::new(
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
)?;
let scalar_signer = ScalarSigningKey::from_decimal("1")?;

let message = Fr::from(42u64);
for signer in [&seed_signer as &dyn NoteSigner, &scalar_signer] {
    let signature = signer.sign(message)?;
    assert!(verify(message, &signature, &signer.public_key()));
    assert_eq!(signature.to_bytes().len(), 64);
}
# }
# Ok::<(), Box<dyn std::error::Error>>(())
```

### Stealth addressing

`bls12_381::stealth` is stealth addressing with secp256k1 spending keys and
BLS12-381 G1 viewing and ephemeral keys. With `G` the secp256k1 generator, `G1`
and `G2` the standard BLS12-381 generators, `n` the secp256k1 group order and
`e = Bls12_381::pairing` of arkworks:

| Quantity | Definition |
|---|---|
| meta keys | `K = k·G`, `V = v·G1` |
| ephemeral key | `R = r·G1` |
| secret | `e(r·V, G2)`, which equals `e(v·R, G2)` |
| scalar | `b = secret.c0.c0.c0 mod n` |
| spending public key | `b·K` |
| spending private key | `k·b mod n` |
| view tag | the first two characters of the lowercase hexadecimal of `(r·V).x`, without leading zeros |

`Bls12_381::pairing` is the cube of the reduced pairing; zkcrypto `bls12_381`
and `blst` return the same element. Every G1 point is checked to be on the
curve, in the prime-order subgroup and not the identity: `send` refuses one, and
`scan` and `viewer_scan` skip an announcement that carries one.

There are 240 view tags and the first digit is skewed, so a foreign announcement
carries a recipient's tag about once in 55 times, not once in 256; a tag match is
a candidate that the note commitment confirms. The announcements `R` and `−R`
have the same view tag and the same spending public and private keys.

`padding_announcement` returns an `R` and a view tag for a note that has no
recipient, such as the padding of an aggregation's unused outputs. They are
distributed as `send`'s for a random recipient. Put both in the note: an
ephemeral key that is not a G1 point, or a constant view tag, marks it as padding.

The shared secret of a note is `x mod r`, where `x` is the secp256k1 x
coordinate of the one-time spending public key and `r` the BLS12-381
scalar-field modulus. `shared_secret` computes it from the `"X.Y"` spending
public key that `send`, `scan` and `viewer_scan` return. The sender and the
recipient obtain the same value, and the owner hash, the nullifier and the note
cipher all take it.

```rust
# #[cfg(feature = "poseidon-bls12-381")] {
use curvy_core::bls12_381::stealth::{get_meta, scan, send_with_r, shared_secret};

let k = "11".repeat(32);
let v = "22".repeat(32);
let (big_k, big_v) = get_meta(&k, &v)?;
let announcement = send_with_r("123456789", &big_k, &big_v)?;

let matches = scan(
    &k,
    &v,
    &[announcement.big_r.clone()],
    &[announcement.view_tag.clone()],
)?;
assert_eq!(matches[0].spending_pub_key, announcement.spending_pub_key);
assert_eq!(
    shared_secret(&matches[0].spending_pub_key)?,
    shared_secret(&announcement.spending_pub_key)?,
);
# }
# Ok::<(), Box<dyn std::error::Error>>(())
```

### Note cipher

`bls12_381::cipher` encrypts a note's amount and token under the note's shared
secret and the announcement `R`: an AES-256-CTR keystream added into each value
in the field, `enc = value + keystream mod r`. The key is
`HKDF-SHA256(BE32(sharedSecret), salt "curvy/agg-note/v1", info
"curvy/agg-note/v1:amount+token")`; the counter block is
`SHA-256(BE48(R.x) ‖ BE48(R.y))[0..16]`. `sharedSecret` is the note's shared
secret, the `Bls12381Fr` of `bls12_381::stealth::shared_secret`, packed as its
canonical value in 32 big-endian bytes, and `R` is a `G1Affine` whose
coordinates pack as 48 big-endian bytes each. The functions are infallible and
do not check that `R` is in the prime-order subgroup: pass a validated point,
such as the one `decode_ephemeral_key` returns. The pad is a 256-bit integer
reduced modulo `r`, so it is not uniform: about 20.8% of residues have three
preimages and the rest two. The cipher is malleable: the recomputed note id
authenticates the decrypted values.

```rust
# #[cfg(feature = "poseidon-bls12-381")] {
use ark_bls12_381::G1Affine;
use ark_ec::AffineRepr;
use curvy_core::bls12_381::cipher::{decrypt_amount_token, encrypt_amount_token};
use curvy_core::bls12_381::field::Fr;
use curvy_core::bls12_381::stealth::{get_meta, send_with_r, shared_secret};

let (big_k, big_v) = get_meta(&"11".repeat(32), &"22".repeat(32))?;
let announcement = send_with_r("1001", &big_k, &big_v)?;

// The x of this spending public key is at or above `r`, so it is reduced.
let secret = shared_secret(&announcement.spending_pub_key)?;
let x = announcement.spending_pub_key.split_once('.').unwrap().0;
assert_ne!(secret.to_dec(), x);

// The generator stands in for the announcement's `R`.
let ephemeral_key = G1Affine::generator();
let encrypted = encrypt_amount_token(
    Fr::from(1_000u64),
    Fr::from(5u64),
    &secret,
    &ephemeral_key,
);
let (amount, token) = decrypt_amount_token(
    encrypted.encrypted_amount,
    encrypted.encrypted_token,
    &secret,
    &ephemeral_key,
);
assert_eq!((amount, token), (Fr::from(1_000u64), Fr::from(5u64)));
# }
# Ok::<(), Box<dyn std::error::Error>>(())
```

### Withdrawal and aggregation witnesses

`bls12_381::witness` (feature `bls12-381`) builds the withdrawal and aggregation
circuit inputs. A `Note` is the generic `Note<Fr>`; `KnownOwner` builds one from
a checked `JubjubPoint` owner and the note's shared secret, and its `Debug`
redacts the secret. The builders take a
`NoteSigner` of `bls12_381::eddsa` (`build_withdrawal` and `build_aggregation`
take a seed as hex and the stored public key, and refuse a mismatch).
`build_aggregation` refuses a note whose ephemeral key is not a valid encoding,
see below; `build_withdrawal` does not read the ephemeral keys.

| Builder | Signing message | Limit |
|---|---|---|
| `build_withdrawal` | `Poseidon([nullifier_i…, destinationAddress, total, tokenId])`, `total` the sum of the amounts | at most `MAX_WITHDRAWAL_INPUT_NOTES` = 13 input notes |
| `build_aggregation` | `Poseidon([Poseidon(output note ids), Poseidon(flat encrypted amount and token)])` over the output notes then the fee note | `MIN_AGGREGATION_OUTPUT_NOTES` = 1 to `MAX_AGGREGATION_OUTPUT_NOTES` = 7 output notes |

The outputs, `WithdrawalWitness` and `AggregationWitness`, are the types of the
BN254 builders: the same JSON field names and array shapes, with every value a
canonical decimal string. `publicKey` is `[A.x, A.y]`, `signature` is
`[S, R8.x, R8.y]`, and each `encryptedNoteData` row is
`[encryptedAmount, encryptedToken, eph.hi, eph.lo, viewTag]`. A count outside
the limit, a mismatched seed key and an invalid ephemeral key are `WitnessError`s.

```rust
# #[cfg(feature = "bls12-381")] {
use ark_bls12_381::G1Affine;
use ark_ec::AffineRepr;
use curvy_core::bls12_381::eddsa::ScalarSigningKey;
use curvy_core::bls12_381::field::{Bls12381Fr, Fr};
use curvy_core::bls12_381::witness::{
    KnownOwner, build_withdrawal_with_signer, encode_ephemeral_key,
};

let signer = ScalarSigningKey::from_decimal("42")?;
let owner = KnownOwner::new(*signer.verifying_key(), Bls12381Fr::try_from_dec("777")?);
let ephemeral_key = encode_ephemeral_key(&G1Affine::generator())?;
let note = owner.note(Fr::from(5u64), Fr::from(1u64), ephemeral_key, Fr::from(0u64));

let witness = build_withdrawal_with_signer(
    &[note],
    &signer,
    &[],
    Fr::from(0u64),
    Fr::from(42u64),
    Fr::from(1u64),
)?;
assert_eq!(witness.signature.len(), 3);
# }
# Ok::<(), Box<dyn std::error::Error>>(())
```

#### The ephemeral key

The BN254 witness carries a note's ephemeral key as two field elements,
`eph.x` and `eph.y`. On BLS12-381 the ephemeral key is the stealth announcement
`R`, a G1 point whose coordinates are 381-bit integers and do not fit a
scalar-field element. The witness keeps two slots, `(hi, lo)`, and
`encode_ephemeral_key` fills them with the 48-byte compressed encoding of `R`
(arkworks and Zcash format):

```text
bytes = BE48(R.x) | 0x80 | (0x20 if R.y > q - R.y)        q the base field modulus
hi    = BE(bytes[0..24])        lo = BE(bytes[24..48])    each below 2^192
```

`decode_ephemeral_key` is the inverse and refuses a limb at or above `2^192`, a
clear compression flag (`0x80`), the infinity flag (`0x40`), an `x` at or above
`q`, an `x` that is not on `y² = x³ + 4`, and a point outside the prime-order
subgroup. `encode_ephemeral_key` refuses the same points. The note cipher takes
the decoded point.


## Inputs and verification

- Stealth spend and view private keys are exactly 64 unprefixed hex characters.
  Left-pad shorter keys to 64 characters before import. Generated meta keys use
  64 hex characters and spending keys use `0x` plus 64.
- Stealth point coordinates are canonical unsigned field decimals with no leading
  zeroes. The point at infinity (`"0.0"`) is rejected as a key and skipped as a
  scan announcement.
- `send_with_r` takes `r` as a canonical decimal in `[1, p)` of the BN254 scalar
  field. Use a fresh ephemeral key for every payment.
- `ephemeral_pub_key` accepts values from zero through `2^256 - 1`. Larger values
  panic in Rust and return errors through WASM `ephemeralPubKey` and C
  `curvy_ephemeral_pub_key`.
- Canonical subgroup keys reject zero, leading zeroes and values at or above the
  subgroup order.
- Recompute `noteId` for each received note and compare it with the announced
  one.
- Verify Merkle proofs against a known tree depth with
  `imt::verify_proof_at_depth`; `imt::verify_proof` is deprecated.
- `build_withdrawal` and `build_aggregation` reject a public key that does not
  match the seed.
- BLS12-381 stealth keys `k` and `v` are exactly 64 unprefixed hex characters,
  non-zero and below their group order. `bls12_381::stealth::send_with_r` takes
  `r` as a canonical decimal in `[1, ℓ)`, `ℓ` the order of G1.
- BLS12-381 witness builders take Jubjub keys as `JubjubPoint`s, which are
  subgroup-checked when parsed, and ephemeral keys as the limbs of
  `encode_ephemeral_key`.
