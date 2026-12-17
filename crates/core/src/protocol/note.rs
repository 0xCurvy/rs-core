//! Note commitments: the Poseidon derivations of a note's owner hash, id and
//! nullifier.
//!
//! `ownerHash` and `nullifier` hash the same three values in a different order.

use super::field::ProtocolField;

/// `ownerHash = Poseidon([pub.x, pub.y, sharedSecret])`.
pub fn owner_hash<F: ProtocolField>(public_key: (F, F), shared_secret: F) -> F {
    F::poseidon(&[public_key.0, public_key.1, shared_secret])
}

/// `id = Poseidon([ownerHash, amount, token])`.
pub fn note_id<F: ProtocolField>(owner_hash: F, amount: F, token: F) -> F {
    F::poseidon(&[owner_hash, amount, token])
}

/// `nullifier = Poseidon([sharedSecret, pub.x, pub.y])`.
pub fn nullifier<F: ProtocolField>(shared_secret: F, public_key: (F, F)) -> F {
    F::poseidon(&[shared_secret, public_key.0, public_key.1])
}
