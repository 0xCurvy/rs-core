//! Hash note ownership over the BLS12-381 scalar field, from
//! [`crate::protocol::hash_ownership`].
//!
//! The constructions, domain tags and contracts are those of the generic
//! module, at the BLS12-381 scalar field. The BN254 instance is
//! `crate::hash_ownership`.

use super::field::Fr;
use crate::protocol::hash_ownership as generic;

pub use generic::{
    InvalidFieldElement, InvalidNoteSecret, NOTE_ID_DOMAIN_LABEL, NULLIFIER_DOMAIN_LABEL,
    NULLIFIER_KEY_DOMAIN_LABEL, OWNER_DOMAIN_LABEL, SPEND_SECRET_DOMAIN_LABEL, domain_tag,
};

/// The five BLS12-381 domain tags, in table order.
pub type DomainTags = generic::DomainTags<Fr>;
/// The spend secret `sk`.
pub type SpendSecret = generic::SpendSecret<Fr>;
/// The nullifier key `nk`.
pub type NullifierKey = generic::NullifierKey<Fr>;
/// A delivered note's `sharedSecret`, `ownerHash` and `noteId`.
pub type DeliveredNote = generic::DeliveredNote<Fr>;

/// The BLS12-381 domain tags.
pub fn domain_tags() -> &'static DomainTags {
    generic::domain_tags::<Fr>()
}

/// `ownerHash = Poseidon(OWNER_DOMAIN, pkHash, sharedSecret)`.
pub fn owner_hash(pk_hash: Fr, shared_secret: Fr) -> Fr {
    generic::owner_hash(pk_hash, shared_secret)
}

/// `noteId = Poseidon(NOTE_ID_DOMAIN, ownerHash, amount, token)`.
pub fn note_id(owner_hash: Fr, amount: Fr, token: Fr) -> Fr {
    generic::note_id(owner_hash, amount, token)
}

/// The `sharedSecret` of a delivered note: its 240-bit note secret read as a
/// big-endian integer.
pub fn shared_secret_from_note_secret(note_secret: &[u8; 32]) -> Result<Fr, InvalidNoteSecret> {
    generic::shared_secret_from_note_secret(note_secret)
}

/// The owner hash and note id of an output delivered to the holder of
/// `pk_hash`, from its note secret, amount and token.
pub fn delivered_note(
    pk_hash: Fr,
    note_secret: &[u8; 32],
    amount: u128,
    token: Fr,
) -> Result<DeliveredNote, InvalidNoteSecret> {
    generic::delivered_note(pk_hash, note_secret, amount, token)
}
