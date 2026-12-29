//! The Curvy protocol over BLS12-381.
//!
//! Curvy's BLS12-381 circuits run the same protocol as the BN254 circuits with
//! Poseidon over the BLS12-381 scalar field `r`
//! (`52435875175126190479447740508185965837690552500527637822603658699938581184513`):
//! note commitments, Merkle trees, the calldata binding, the pending-notes
//! commitment, and the withdrawal and aggregation circuit inputs signed with
//! EdDSA-Poseidon over Jubjub. Keys for stealth addressing and note encryption
//! are on BLS12-381 G1 and secp256k1. This module is that protocol with
//! BLS12-381 names. Each protocol item is the generic item of
//! [`crate::protocol`] at [`Fr`]; the BN254 modules ([`crate::note`],
//! [`crate::imt`], [`crate::calldata`], [`crate::witness`]) are the same items
//! at the BN254 field.
//!
//! | Module | Contents | Feature |
//! |---|---|---|
//! | [`field`] | [`Fr`], the canonical boundary type [`Bls12381Fr`], decimal and byte codecs | `poseidon-bls12-381` |
//! | [`note`] | `owner_hash`, `note_id`, `nullifier` | `poseidon-bls12-381` |
//! | [`hash_ownership`] | spend key, `pkHash`, nullifier key, owner hash, note id and nullifier of hash-owned notes | `poseidon-bls12-381` |
//! | [`delivery`] | the delivery word of a record, the address record and its code | `poseidon-bls12-381` |
//! | [`notes_mmr`] | the v4 pool's notes tree: roots and paths at any note count | `poseidon-bls12-381` |
//! | [`spend`] | the v4 pool's spends and portal recoveries: encoding, and the circuits' inputs | `poseidon-bls12-381` |
//! | [`imt`] | [`imt::Imt`], [`imt::IndexedMerkleTree`], [`imt::OrderedMerkleTree`], [`imt::NotesFrontier`], [`imt::ShardedNotesTree`], inclusion proofs, `sharded_root`, `sharded_witness`, the `NOTES_*` constants | `poseidon-bls12-381` |
//! | [`calldata`] | the calldata binding: commitment, challenge, evaluation, packed form | `poseidon-bls12-381` |
//! | [`witness`] | the pending-notes commitment builders; the ephemeral-key encoding; with `bls12-381`, the withdrawal and aggregation builders | `poseidon-bls12-381` |
//! | [`stealth`] | stealth addressing: meta keys, `send`, `scan`, `viewer_scan`, the note's `shared_secret` | `poseidon-bls12-381` |
//! | [`cipher`] | the note-data cipher | `poseidon-bls12-381` |
//! | `eddsa` | EdDSA-Poseidon over Jubjub: the scheme, `Signature`, `NoteSigner`, `SeedNoteSigner`, `ScalarSigningKey` | `bls12-381` |
//!
//! `bls12-381` enables `poseidon-bls12-381` and `jubjub` and with them the whole
//! module.
//!
//! Poseidon is [`poseidon`], the function of
//! [`crate::poseidon_bls12_381`]. Every value crossing a boundary is a canonical
//! field element: decimal strings and 32-byte big-endian packings are parsed by
//! [`Bls12381Fr`] and [`field::fr_from_be_32_checked`], which reject values at or
//! above `r`.
//!
//! # Notation
//!
//! | Symbol | Meaning |
//! |---|---|
//! | `r` | the BLS12-381 scalar-field modulus, also the modulus of the base field of Jubjub |
//! | `q` | the BLS12-381 base-field modulus: the coordinates of G1 points |
//! | `l` | the order of the prime-order subgroup of Jubjub |
//!
//! The order of the G1 subgroup equals `r`; [`stealth`] writes it `ℓ`, since it
//! calls the ephemeral scalar `r`.

pub mod calldata;
pub mod cipher;
pub mod delivery;
#[cfg(feature = "bls12-381")]
pub mod eddsa;
pub mod field;
pub mod hash_ownership;
pub mod imt;
pub mod note;
pub mod notes_mmr;
pub mod spend;
pub mod stealth;
pub mod witness;

pub use crate::poseidon_bls12_381::{poseidon, poseidon_tagged};
pub use field::{Bls12381Fr, Bls12381FrError, FIELD_MODULUS_DEC, Fr};
pub use imt::{NOTES_SHARD_HEIGHT, NOTES_SHARD_SIZE, NOTES_TREE_DEPTH, NOTES_TREE_VERSION};
