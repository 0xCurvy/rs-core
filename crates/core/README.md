# curvy-core

The cryptography of the Curvy protocol in Rust: account keys, ML-KEM-1024 note delivery,
note commitments, the pool's notes tree, and the inputs of its spend circuits. It does
not evaluate circuits or make proofs: `curvy-witness` and `curvy-prover` do.

| Protocol | Curve | Feature | Status |
|---|---|---|---|
| v4 | BLS12-381 | `bls12-381` | the one to build on |
| v2 and v3 | BN254, BabyJubjub, secp256k1 | `bn254`, on by default | deprecated; removed in a future release |

## Install

```toml
[dependencies]
curvy-core = { version = "0.1.5", default-features = false, features = ["bls12-381", "poseidon-optimized"] }
```

Rust 1.97 or newer. Use the same version of every `curvy-*` crate: they pin each other exactly.

## A payment

The [wallet guide](https://github.com/0xCurvy/rs-core/blob/main/docs/v4-wallet.md)
explains each step, and
[`examples/v4_payment.rs`](https://github.com/0xCurvy/rs-core/blob/main/crates/core/examples/v4_payment.rs)
is the whole of it.

```rust
# #[cfg(feature = "bls12-381")] {
use std::num::{NonZeroU16, NonZeroU64};

use curvy_core::account_secret::AccountSecret;
use curvy_core::bls12_381::delivery::AddressRecord;
use curvy_core::bls12_381::field::fr_to_be_32;
use curvy_core::bls12_381::hash_ownership::{SpendKey, delivered_note};
use curvy_core::bls12_381::notes_mmr::NotesMmr;
use curvy_core::bls12_381::received::ReceivedNotes;
use curvy_core::bls12_381::spend::{
    SpendBuilder, SpendEffects, SpendSize, SpendTarget, SpendTerms, decode_records,
};
use curvy_core::mlkem_delivery::{MlKem1024ViewKey, NoteSlot};

// Two accounts. A payer needs only the payee's address record.
let (payer, _origin) = AccountSecret::generate()?;
let (payee, _origin) = AccountSecret::generate()?;
let payee_address = AddressRecord::of_account(&payee, 0);

// The payer owns a note of 1000 of token 1 in the pool's tree.
let spend_key = SpendKey::from_account_secret(&payer);
let note_secret = [7; 32];
let note = delivered_note(spend_key.pk_hash(), &note_secret, 1000, 1)?;
let mut tree = NotesMmr::new();
tree.append(&[note.note_id])?;

// Pay 900 and keep 100. This pool charges no fee.
let mut builder = SpendBuilder::new(&spend_key, SpendTerms {
    target: SpendTarget { chain_id: NonZeroU64::new(1).unwrap(), pool: [0x44; 20] },
    version: NonZeroU16::new(1).unwrap(),
    size: SpendSize::new(2).unwrap(),
    token: 1,
    notes_root: tree.root_at(1)?,
});
builder.add_input(&note_secret, 1000, tree.path(0, 1)?)?;
builder.pay(NoteSlot::ALL[0], &payee_address, 900)?;
builder.keep(NoteSlot::ALL[1], &MlKem1024ViewKey::from_account_secret(&payer, 0), 100)?;
let spend = builder.aggregation(0, payee_address.pk_hash())?;
// Prove `spend.circuit_input()`, then send `spend.bound().effects` and
// `spend.proof_bytes(..)` to the pool, which posts them.

// The payee scans what the pool posted and counts the note once.
let (_, effects) = SpendEffects::from_bytes(&spend.bound().effects)?;
let SpendEffects::Aggregation(effects) = effects else { unreachable!() };
let records = decode_records(spend.records()).expect("four records");
let view_key = MlKem1024ViewKey::from_account_secret(&payee, 0);
let received = view_key.scan_announcement(records[0]).expect("addressed to the payee");
let mut notes = ReceivedNotes::new(payee_address.pk_hash());
notes.receive(&received.output, &fr_to_be_32(&effects.note_ids[0]))?;
assert_eq!(received.output.amount, 900);
# }
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Modules

| Module | Contents |
|---|---|
| `account_secret` | the account secret: passkeys, recovery phrase, blobs, key derivation |
| `mlkem_delivery` | view keys, announcements, portal records, short records, account challenges |
| `bls12_381::hash_ownership` | spend and nullifier keys, note commitments and nullifiers |
| `bls12_381::delivery` | address records and the delivery word of a record |
| `bls12_381::notes_mmr` | the notes tree and its paths |
| `bls12_381::spend` | spends and portal recoveries: checks, encodings, circuit inputs |
| `bls12_381::received` | the notes that an account has counted |
| `bls12_381::field`, `bls12_381::calldata`, `poseidon_bls12_381` | the scalar field, the calldata binding, Poseidon |
| `encoding`, `protocol` | decimal, hexadecimal and byte conversions; the items that serve both fields |

The module docs give every construction, wire format and range, and say what a caller
must check.

- Parsers of keys, records, paths and field elements from outside return errors, and
  nothing is reduced: a value at or above the modulus is refused.
- Every error enum has a `code()`, a stable name for the reason.
- Secret values are erased on drop. `Debug` prints none of them.
- Conversions named `fr_from_dec` are for trusted text: they reduce, and panic on text
  that is not decimal. Use `Bls12381Fr::try_from_dec` for input.

## Features

| Feature | Effect |
|---|---|
| `bls12-381` | the v4 modules |
| `bn254` (default) | the deprecated modules |
| `poseidon-optimized` (default) | folded Poseidon constants: the same hashes, faster, with larger tables |
| `parallel` | Rayon for scans and bulk tree construction, on the global pool |
| `mlkem-fast-scan` | `ScanMode::Fast`: full decapsulation only when the scan tag matches. Not a FIPS 203 algorithm |

## Deprecated: BN254

`babyjubjub`, `blake512`, `calldata`, `cipher`, `eddsa`, `field`, `hash_utils`, `imt`,
`note`, `poseidon`, `stealth`, `witness` and the crate-root re-exports `Fr`, `poseidon`
and `NOTES_*` implement the v2 and v3 protocol. They work as before and carry
`#[deprecated]`. The v4 pool has other notes, keys and trees, so no v4 item replaces one
of them call for call: move an application to v4 with the wallet guide.

- A note's owner is a BabyJubjub key. Two signing profiles exist, and a key works only
  with the one it was made for: `sign_hex` and `SeedNoteSigner` take a seed, which is
  hashed to a scalar; `ScalarSigningKey` takes a canonical scalar.
- Stealth private keys are exactly 64 hexadecimal characters without a prefix. Stealth
  arithmetic runs in variable time.
- `cipher` adds a keystream in the field and authenticates nothing: recompute the note id
  of every received note and compare it with the one posted.
- One shared secret gives one nullifier. A payer who repeats it makes notes of which only
  one can be spent: count each nullifier once.
- Verify Merkle proofs against a known depth with `imt::verify_proof_at_depth`.
