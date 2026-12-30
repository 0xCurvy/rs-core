//! Note commitments - a faithful port of `note.ts`'s Poseidon derivations.
//!
//! Note the deliberate input ordering: `ownerHash` and `nullifier` hash the *same
//! three values* in a *different order*.
//!
//! The nullifier depends only on the shared secret and the owner's key. Two notes made
//! with one ephemeral key have one nullifier whatever their amounts, tokens and note
//! ids, so only one of them can be spent: a recipient counts each nullifier once. The
//! payer knows both inputs, and so sees when its payment is spent.

use crate::field::Fr;
use crate::poseidon::poseidon;

/// `ownerHash = Poseidon([pub.x, pub.y, sharedSecret])`.
pub fn owner_hash(public_key: (Fr, Fr), shared_secret: Fr) -> Fr {
    poseidon(&[public_key.0, public_key.1, shared_secret])
}

/// `id = Poseidon([ownerHash, amount, token])`.
pub fn note_id(owner_hash: Fr, amount: Fr, token: Fr) -> Fr {
    poseidon(&[owner_hash, amount, token])
}

/// `nullifier = Poseidon([sharedSecret, pub.x, pub.y])`.
pub fn nullifier(shared_secret: Fr, public_key: (Fr, Fr)) -> Fr {
    poseidon(&[shared_secret, public_key.0, public_key.1])
}
