//! Hash note ownership: a note's owner is a Poseidon hash of a spend secret,
//! generic over a [`ProtocolField`].
//!
//! An account's spend secret `sk` ([`SpendSecret`]) is its only spend
//! credential. Its `pkHash` is public address material and the owner field of
//! every note the account receives. Its nullifier key `nk` ([`NullifierKey`])
//! is viewing-key material: it computes the nullifier of each of the account's
//! notes and cannot spend. Each note's `sharedSecret` is set by note delivery;
//! [`delivered_note`] reads it from the 240-bit note secret an ML-KEM-1024
//! delivery opens ([`crate::mlkem_delivery`]).
//!
//! ## Constructions
//!
//! `Poseidon` is circomlib's Poseidon over the scalar field `F`
//! ([`ProtocolField::poseidon`]). Each domain tag is `SHA-256(label) mod r`: the ASCII
//! label hashed, the digest read as a big-endian integer and reduced modulo
//! the field order `r` ([`domain_tag`]).
//!
//! | Value | Construction |
//! |---|---|
//! | `pkHash` | `Poseidon(SK_DOMAIN, sk)` |
//! | `nk` | `Poseidon(NK_DOMAIN, sk)` |
//! | `ownerHash` | `Poseidon(OWNER_DOMAIN, pkHash, sharedSecret)` |
//! | `noteId` | `Poseidon(NOTE_ID_DOMAIN, ownerHash, amount, token)` |
//! | `nullifier` | `Poseidon(NULLIFIER_DOMAIN, nk, noteId)` |
//!
//! | Domain tag | Label |
//! |---|---|
//! | `SK_DOMAIN` | [`SPEND_SECRET_DOMAIN_LABEL`] (`curvy.owner.sk.v1`) |
//! | `NK_DOMAIN` | [`NULLIFIER_KEY_DOMAIN_LABEL`] (`curvy.owner.nk.v1`) |
//! | `OWNER_DOMAIN` | [`OWNER_DOMAIN_LABEL`] (`curvy.note.owner.v1`) |
//! | `NOTE_ID_DOMAIN` | [`NOTE_ID_DOMAIN_LABEL`] (`curvy.note.id.v1`) |
//! | `NULLIFIER_DOMAIN` | [`NULLIFIER_DOMAIN_LABEL`] (`curvy.note.nullifier.v1`) |
//!
//! The labels do not depend on the field: [`domain_tag`] gives each label's tag
//! in any prime field.
//!
//! Field elements cross this module's boundary as canonical 32-byte big-endian
//! integers below `r`. The note secret of a delivery is 32 bytes whose first
//! two bytes are zero; read as a big-endian integer it is `sharedSecret`, with
//! no reduction. The `sharedSecret` of a shielded portal deposit is the portal's
//! owner blinding, a 254-bit value: [`delivered_note`] refuses it, [`owner_hash`]
//! and [`note_id`] take it.
//!
//! ## Contracts
//!
//! - `sk` and `nk` are erased on drop, their types are not `Clone`, and
//!   `Debug` prints no key material. `sk`, `nk`, `sharedSecret`, the amount
//!   and the token pass only through fixed-schedule field arithmetic and
//!   constant-time conversions; the only data-dependent branches are whether
//!   bytes are a canonical field element and whether a note secret is a
//!   240-bit value.
//! - `pkHash`, `ownerHash`, `noteId` and `nullifier` are public values.
//! - The curve-point owner hash, note id and nullifier of [`super::note`] are
//!   separate constructions and give different values.
//!
//! `curvy_core::bls12_381::hash_ownership` (feature `poseidon-bls12-381`) and the
//! BN254 `curvy_core::hash_ownership` name these items at their field.

use core::fmt;

use ark_ff::PrimeField;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::field::{ProtocolField, from_be_32_checked, to_be_32};
use crate::account_secret::AccountSecret;

/// Label of `SK_DOMAIN`, the domain tag of `pkHash`.
pub const SPEND_SECRET_DOMAIN_LABEL: &str = "curvy.owner.sk.v1";
/// Label of `NK_DOMAIN`, the domain tag of `nk`.
pub const NULLIFIER_KEY_DOMAIN_LABEL: &str = "curvy.owner.nk.v1";
/// Label of `OWNER_DOMAIN`, the domain tag of `ownerHash`.
pub const OWNER_DOMAIN_LABEL: &str = "curvy.note.owner.v1";
/// Label of `NOTE_ID_DOMAIN`, the domain tag of `noteId`.
pub const NOTE_ID_DOMAIN_LABEL: &str = "curvy.note.id.v1";
/// Label of `NULLIFIER_DOMAIN`, the domain tag of `nullifier`.
pub const NULLIFIER_DOMAIN_LABEL: &str = "curvy.note.nullifier.v1";

/// The domain tag of `label` in the prime field `F`: `SHA-256(label)` read as a
/// big-endian integer, reduced modulo the field order.
pub fn domain_tag<F: PrimeField>(label: &str) -> F {
    F::from_be_bytes_mod_order(&Sha256::digest(label.as_bytes()))
}

/// The five domain tags in the field `F`, in table order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainTags<F> {
    /// `SK_DOMAIN`.
    pub spend_secret: F,
    /// `NK_DOMAIN`.
    pub nullifier_key: F,
    /// `OWNER_DOMAIN`.
    pub owner: F,
    /// `NOTE_ID_DOMAIN`.
    pub note_id: F,
    /// `NULLIFIER_DOMAIN`.
    pub nullifier: F,
}

impl<F: ProtocolField> DomainTags<F> {
    /// Computes the five tags of the field `F`.
    pub(super) fn compute() -> Self {
        Self {
            spend_secret: domain_tag(SPEND_SECRET_DOMAIN_LABEL),
            nullifier_key: domain_tag(NULLIFIER_KEY_DOMAIN_LABEL),
            owner: domain_tag(OWNER_DOMAIN_LABEL),
            note_id: domain_tag(NOTE_ID_DOMAIN_LABEL),
            nullifier: domain_tag(NULLIFIER_DOMAIN_LABEL),
        }
    }
}

/// The domain tags of the field `F`.
pub fn domain_tags<F: ProtocolField>() -> &'static DomainTags<F> {
    F::hash_ownership_tags()
}

/// Bytes that are not a canonical 32-byte big-endian field element: the
/// integer is not below `r`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidFieldElement;

impl fmt::Display for InvalidFieldElement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bytes are not a canonical big-endian field element")
    }
}

impl std::error::Error for InvalidFieldElement {}

/// A note secret whose first two bytes are not zero: not a 240-bit value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidNoteSecret;

impl fmt::Display for InvalidNoteSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("note secret is not a 240-bit value: its first two bytes are not zero")
    }
}

impl std::error::Error for InvalidNoteSecret {}

/// Decodes a canonical 32-byte big-endian field element in constant time;
/// whether it is canonical is the only observable outcome.
fn field_from_bytes<F: ProtocolField>(bytes: &[u8; 32]) -> Result<F, InvalidFieldElement> {
    from_be_32_checked(bytes).ok_or(InvalidFieldElement)
}

/// The field element of an integer below 2^128, converted in constant time.
fn field_from_u128<F: ProtocolField>(value: u128) -> F {
    let mut bytes = Zeroizing::new([0_u8; 32]);
    bytes[16..].copy_from_slice(&value.to_be_bytes());
    from_be_32_checked(&bytes[..]).expect("an integer below 2^128 is below r")
}

/// The spend secret `sk`: a field element, the only credential that spends the
/// account's notes.
///
/// It is erased on drop, the type is not `Clone`, and `Debug` prints no key
/// material.
pub struct SpendSecret<F: ProtocolField>(Box<F>);

impl<F: ProtocolField> SpendSecret<F> {
    /// The account's spend secret ([`AccountSecret::spend_secret`]), a 254-bit
    /// value: below the BLS12-381 modulus, and reduced modulo BN254's, which is
    /// smaller.
    pub fn from_account_secret(account_secret: &AccountSecret) -> Self {
        let bytes = account_secret.spend_secret();
        Self(Box::new(F::from_be_32_reduced(&bytes)))
    }

    /// Imports a spend secret from a canonical 32-byte big-endian field
    /// element. The caller owns `bytes` and should erase them after this call.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, InvalidFieldElement> {
        field_from_bytes(bytes).map(|value| Self(Box::new(value)))
    }

    /// The spend secret as 32 big-endian bytes, the private witness of a spend
    /// proof. The caller must erase every copy after use.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(to_be_32(&*self.0))
    }

    /// `pkHash = Poseidon(SK_DOMAIN, sk)`, the public owner field of the
    /// account's notes.
    pub fn pk_hash(&self) -> F {
        let inputs = Zeroizing::new([domain_tags::<F>().spend_secret, *self.0]);
        F::poseidon(&inputs[..])
    }

    /// The nullifier key `nk = Poseidon(NK_DOMAIN, sk)`.
    pub fn nullifier_key(&self) -> NullifierKey<F> {
        let inputs = Zeroizing::new([domain_tags::<F>().nullifier_key, *self.0]);
        NullifierKey(Box::new(F::poseidon(&inputs[..])))
    }
}

impl<F: ProtocolField> Zeroize for SpendSecret<F> {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<F: ProtocolField> Drop for SpendSecret<F> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<F: ProtocolField> ZeroizeOnDrop for SpendSecret<F> {}

impl<F: ProtocolField> fmt::Debug for SpendSecret<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SpendSecret(..)")
    }
}

/// The nullifier key `nk`: viewing-key material that computes the nullifiers
/// of the account's notes. It cannot spend.
///
/// It is erased on drop, the type is not `Clone`, and `Debug` prints no key
/// material.
pub struct NullifierKey<F: ProtocolField>(Box<F>);

impl<F: ProtocolField> NullifierKey<F> {
    /// Imports a nullifier key from a canonical 32-byte big-endian field
    /// element. The caller owns `bytes` and should erase them after this call.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, InvalidFieldElement> {
        field_from_bytes(bytes).map(|value| Self(Box::new(value)))
    }

    /// The nullifier key as 32 big-endian bytes, for a viewing-key export. The
    /// caller must erase every copy after use.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(to_be_32(&*self.0))
    }

    /// `nullifier = Poseidon(NULLIFIER_DOMAIN, nk, noteId)`.
    pub fn nullifier(&self, note_id: F) -> F {
        let inputs = Zeroizing::new([domain_tags::<F>().nullifier, *self.0, note_id]);
        F::poseidon(&inputs[..])
    }
}

impl<F: ProtocolField> Zeroize for NullifierKey<F> {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<F: ProtocolField> Drop for NullifierKey<F> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<F: ProtocolField> ZeroizeOnDrop for NullifierKey<F> {}

impl<F: ProtocolField> fmt::Debug for NullifierKey<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NullifierKey(..)")
    }
}

/// `ownerHash = Poseidon(OWNER_DOMAIN, pkHash, sharedSecret)`.
pub fn owner_hash<F: ProtocolField>(pk_hash: F, shared_secret: F) -> F {
    let inputs = Zeroizing::new([domain_tags::<F>().owner, pk_hash, shared_secret]);
    F::poseidon(&inputs[..])
}

/// `noteId = Poseidon(NOTE_ID_DOMAIN, ownerHash, amount, token)`.
pub fn note_id<F: ProtocolField>(owner_hash: F, amount: F, token: F) -> F {
    let inputs = Zeroizing::new([domain_tags::<F>().note_id, owner_hash, amount, token]);
    F::poseidon(&inputs[..])
}

/// The `sharedSecret` of a delivered note: its 240-bit note secret (32 bytes,
/// the first two zero) read as a big-endian integer.
pub fn shared_secret_from_note_secret<F: ProtocolField>(
    note_secret: &[u8; 32],
) -> Result<F, InvalidNoteSecret> {
    let high = note_secret[0] | note_secret[1];
    let is_240_bits = high == 0;
    #[cfg(feature = "leakage")]
    let is_240_bits = crate::leakage::public_flag(is_240_bits);
    if !is_240_bits {
        return Err(InvalidNoteSecret);
    }
    Ok(from_be_32_checked(note_secret).expect("a 240-bit value is below r"))
}

/// A delivered note's `sharedSecret`, `ownerHash` and `noteId`. The shared
/// secret is erased on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct DeliveredNote<F: ProtocolField> {
    /// `sharedSecret`, from the note secret.
    pub shared_secret: F,
    /// `ownerHash = Poseidon(OWNER_DOMAIN, pkHash, sharedSecret)`.
    pub owner_hash: F,
    /// `noteId = Poseidon(NOTE_ID_DOMAIN, ownerHash, amount, token)`.
    pub note_id: F,
}

impl<F: ProtocolField> Drop for DeliveredNote<F> {
    fn drop(&mut self) {
        self.shared_secret.zeroize();
    }
}

impl<F: ProtocolField> fmt::Debug for DeliveredNote<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeliveredNote")
            .field("owner_hash", &self.owner_hash)
            .field("note_id", &self.note_id)
            .finish_non_exhaustive()
    }
}

/// The owner hash and note id of an output delivered to the holder of
/// `pk_hash`, from its note secret, amount and token.
///
/// The payer calls it with the recipient's `pkHash` and the note secrets
/// [`crate::mlkem_delivery::send_payment`] returned, to build the output notes.
/// The recipient calls it with its own `pkHash` and an opened output, and
/// treats the output as a note only when `note_id` equals the note id on chain.
/// `token` is the token's field element as the note id commits to it.
pub fn delivered_note<F: ProtocolField>(
    pk_hash: F,
    note_secret: &[u8; 32],
    amount: u128,
    token: F,
) -> Result<DeliveredNote<F>, InvalidNoteSecret> {
    let shared_secret = shared_secret_from_note_secret::<F>(note_secret)?;
    let owner_hash = owner_hash(pk_hash, shared_secret);
    let amount = Zeroizing::new(field_from_u128::<F>(amount));
    Ok(DeliveredNote {
        shared_secret,
        owner_hash,
        note_id: note_id(owner_hash, *amount, token),
    })
}

#[cfg(test)]
mod tests {
    use ark_ff::BigInteger;
    use num_bigint::BigUint;

    use super::*;
    use crate::protocol::field::to_biguint;

    fn tags_are_the_label_digests_reduced<F: ProtocolField>() {
        let tags = domain_tags::<F>();
        for (tag, label) in [
            (tags.spend_secret, SPEND_SECRET_DOMAIN_LABEL),
            (tags.nullifier_key, NULLIFIER_KEY_DOMAIN_LABEL),
            (tags.owner, OWNER_DOMAIN_LABEL),
            (tags.note_id, NOTE_ID_DOMAIN_LABEL),
            (tags.nullifier, NULLIFIER_DOMAIN_LABEL),
        ] {
            let digest = BigUint::from_bytes_be(&Sha256::digest(label));
            let modulus = BigUint::from_bytes_be(&F::MODULUS.to_bytes_be());
            assert_eq!(to_biguint(&tag), digest % modulus, "{label}");
        }
    }

    fn field_from_u128_matches_arkworks<F: ProtocolField>() {
        for value in [0, 1, u128::from(u64::MAX), (1 << 96) - 1, u128::MAX] {
            assert_eq!(field_from_u128::<F>(value), F::from(value));
        }
    }

    #[test]
    fn bn254_domain_tags_are_the_label_digests_reduced() {
        tags_are_the_label_digests_reduced::<ark_bn254::Fr>();
    }

    #[test]
    fn bn254_field_from_u128_matches_arkworks() {
        field_from_u128_matches_arkworks::<ark_bn254::Fr>();
    }

    #[cfg(feature = "poseidon-bls12-381")]
    #[test]
    fn bls12_381_domain_tags_are_the_label_digests_reduced() {
        tags_are_the_label_digests_reduced::<ark_ed_on_bls12_381::Fq>();
    }

    #[cfg(feature = "poseidon-bls12-381")]
    #[test]
    fn bls12_381_field_from_u128_matches_arkworks() {
        field_from_u128_matches_arkworks::<ark_ed_on_bls12_381::Fq>();
    }
}
