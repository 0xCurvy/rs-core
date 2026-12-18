//! Note commitments over the BLS12-381 scalar field: the Poseidon derivations
//! of a note's owner hash, id and nullifier, from [`crate::protocol::note`].
//!
//! `owner_hash` and `nullifier` hash the same three values in a different order.

use super::field::Fr;
use crate::protocol::note as generic;

/// `ownerHash = Poseidon([pub.x, pub.y, sharedSecret])`.
pub fn owner_hash(public_key: (Fr, Fr), shared_secret: Fr) -> Fr {
    generic::owner_hash(public_key, shared_secret)
}

/// `id = Poseidon([ownerHash, amount, token])`.
pub fn note_id(owner_hash: Fr, amount: Fr, token: Fr) -> Fr {
    generic::note_id(owner_hash, amount, token)
}

/// `nullifier = Poseidon([sharedSecret, pub.x, pub.y])`.
pub fn nullifier(shared_secret: Fr, public_key: (Fr, Fr)) -> Fr {
    generic::nullifier(shared_secret, public_key)
}
