//! The v4 pool's exports (feature `bls12-381`).
//!
//! A field element is a canonical decimal: ASCII digits, no sign, no leading
//! zero, below the BLS12-381 scalar-field modulus. Anything else is an error;
//! nothing is reduced. `bls12381FieldToBytes` and `bls12381FieldFromBytes` convert
//! between it and the 32 big-endian bytes that a contract, the notes tree and records use.
#![deny(deprecated)]

mod delivery;
mod hash;
mod hash_ownership;
mod notes_mmr;
mod params;
mod received;
mod spend;

pub use delivery::{
    bls12_381_account_address_record, bls12_381_decode_address_record, bls12_381_delivery_word,
    bls12_381_encode_address_record,
};
pub use hash::{
    Bls12381CalldataBinding, bind_calldata, field_from_bytes, field_to_bytes, poseidon,
};
pub use hash_ownership::{
    Bls12381NullifierKey, Bls12381SpendKey, hash_ownership_delivered_note,
    hash_ownership_domain_tags, hash_ownership_note_id, hash_ownership_owner_hash,
};
pub use notes_mmr::{Bls12381NotesMmr, bls12_381_note_path_root};
pub use received::Bls12381ReceivedNotes;
pub use spend::{
    Bls12381PortalRecovery, Bls12381Spend, Bls12381SpendBuilder, bls12_381_decode_effects,
    bls12_381_decode_records, bls12_381_proof_points,
};
