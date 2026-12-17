//! The protocol layer, generic over a [`ProtocolField`].
//!
//! Note commitments, Merkle trees, the calldata binding and the pending-notes
//! builders are the same computation over every scalar field a Curvy circuit is
//! compiled for: Poseidon over the field, 32-byte big-endian encodings of its
//! elements. They are written once here, for the BN254 scalar field and, with the
//! `poseidon-bls12-381` feature, the BLS12-381 scalar field.
//!
//! | Module | Contents |
//! |---|---|
//! | [`field`] | [`ProtocolField`], the canonical boundary type [`field::CanonicalFr`], decimal and byte codecs |
//! | [`note`] | `owner_hash`, `note_id`, `nullifier` |
//! | [`hash_ownership`] | spend secret, `pkHash`, nullifier key, owner hash, note id and nullifier of hash-owned notes |
//! | [`tree`] | `Imt`, `IndexedMerkleTree`, `OrderedMerkleTree`, `NotesFrontier`, `ShardedNotesTree`, inclusion proofs, snapshots |
//! | [`calldata`] | the calldata binding of the aggregator's bound circuits |
//! | [`witness`] | `Note`, `Proof` and the SHA-256 pending-notes commitment |
//! | [`bound_pending`] | the calldata-bound pending-notes commitment |
//!
//! `curvy_core::bls12_381` (feature `poseidon-bls12-381`) names these items at
//! the BLS12-381 field, with BLS12-381 documentation. The BN254 modules `field`,
//! `note`, `calldata`, `imt` and `witness` name them at the BN254 field.

pub mod bound_pending;
pub mod calldata;
pub mod field;
pub mod hash_ownership;
pub mod note;
pub mod tree;
pub mod witness;

pub use field::ProtocolField;
