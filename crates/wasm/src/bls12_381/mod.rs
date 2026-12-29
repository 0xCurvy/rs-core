//! The BLS12-381 exports (feature `bls12-381`): Poseidon and note hashes, EdDSA
//! over Jubjub, the note cipher, the ephemeral-key encoding, the notes trees,
//! the calldata binding and stealth addressing, each the counterpart of a BN254
//! export of this crate.
//!
//! The JavaScript names are `bls12381` followed by the BN254 name for functions
//! (`bls12381OwnerHash`) and `Bls12381` for classes (`Bls12381MerkleTree`).
//! Shapes, argument order and result order are the BN254 exports'.
//!
//! Boundary rules:
//!
//! - A field element is a canonical decimal: ASCII digits, no sign, no leading
//!   zero, below the BLS12-381 scalar-field modulus. Anything else is an error;
//!   nothing is reduced.
//! - An ephemeral key or announcement is a G1 point with canonical decimal
//!   coordinates below the base-field modulus, on the curve, in the prime-order
//!   subgroup and not the identity.
//! - A public key is a Jubjub point in the prime-order subgroup, not the
//!   identity. `bls12381OwnerHash` and `bls12381Nullifier` only hash the
//!   coordinates and take field elements.
//! - A secret scalar is canonical, non-zero and below the Jubjub subgroup order.
//! - Bulk tree values are packed canonical 32-byte big-endian fields; a
//!   snapshot of a BN254 tree is refused, and a BLS12-381 snapshot by the BN254
//!   classes.
#![deny(deprecated)]

use curvy_core::bls12_381::field::{Bls12381Fr, Fr};
use wasm_bindgen::prelude::*;

mod bound;
mod cipher;
mod delivery;
mod eddsa;
mod ephemeral;
mod hash_ownership;
mod notes;
mod notes_mmr;
mod params;
mod spend;
mod stealth;
mod trees;

pub use bound::{Bls12381BoundPendingCommitment, Bls12381CalldataBinding, bind_calldata};
pub use cipher::{decrypt_amount_token, encrypt_amount_token};
pub use delivery::{
    bls12_381_decode_address_record, bls12_381_delivery_word, bls12_381_encode_address_record,
};
pub use eddsa::{
    Bls12381ScalarSigner, Bls12381SeedSigner, pub_from_private_key, pub_from_scalar, sign,
    sign_with_scalar, verify_signature,
};
pub use ephemeral::{decode_ephemeral_key, encode_ephemeral_key};
pub use hash_ownership::{
    Bls12381NullifierKey, Bls12381SpendKey, hash_ownership_delivered_note,
    hash_ownership_domain_tags, hash_ownership_note_id, hash_ownership_owner_hash,
};
pub use notes::{note_id, nullifier, owner_hash, poseidon};
pub use notes_mmr::{Bls12381NotesMmr, bls12_381_note_path_root};
pub use spend::{
    Bls12381PortalRecovery, Bls12381Spend, Bls12381SpendBuilder, bls12_381_proof_points,
};
pub use stealth::{
    get_meta, is_valid_g1_point, new_meta, padding_announcement, scan, send, shared_secret,
    viewer_scan,
};
pub use trees::{
    Bls12381MerkleTree, Bls12381NotesFrontier, Bls12381NotesFrontierAppend,
    Bls12381NotesFrontierCompletedShard, Bls12381OrderedMerkleTree, Bls12381ShardedInclusionProof,
    Bls12381ShardedNotesTree, Bls12381ShardedOwnedNoteWitness, verify_merkle_proof,
};

/// A canonical decimal field element: no sign, no leading zero, below the
/// modulus. The error never contains the input.
fn field_input(s: &str) -> Result<Fr, JsError> {
    Bls12381Fr::try_from_dec(s)
        .map(Bls12381Fr::into_inner)
        .map_err(|e| JsError::new(&e.to_string()))
}

/// A canonical decimal field element in the type the note cipher takes for the
/// shared secret.
fn canonical_input(s: &str) -> Result<Bls12381Fr, JsError> {
    Bls12381Fr::try_from_dec(s).map_err(|e| JsError::new(&e.to_string()))
}
