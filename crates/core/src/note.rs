//! BN254 note commitments, from [`crate::protocol::note`].
//!
//! `ownerHash` and `nullifier` hash the same three values in a different order.
//! For BLS12-381 see `crate::bls12_381::note` (feature `poseidon-bls12-381`).

use crate::field::Fr;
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
