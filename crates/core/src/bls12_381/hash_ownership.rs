//! Hash note ownership: a note's owner is a Poseidon hash of a spend key.
//!
//! An account's [`SpendKey`] is its only spend credential, and every value here
//! follows from it. Its `pkHash` is public address material and the owner field
//! of every note the account receives. Its nullifier key `nk`
//! ([`NullifierKey`]) computes the nullifier of each of the account's notes and
//! cannot spend. Each note's `noteSecret` is the one that the note's delivery record
//! gives, and for a deposit the portal owner blinding ([`crate::mlkem_delivery`]). The v4
//! specification and its test values call it `sharedSecret`.
//!
//! ## Constructions
//!
//! `Poseidon` is circomlib's Poseidon over the BLS12-381 scalar field. Each
//! domain tag is `SHA-256(label) mod r`: the ASCII label hashed, the digest read
//! as a big-endian integer and reduced modulo the field order `r`.
//!
//! | Value | Construction |
//! |---|---|
//! | `sk` | the account's 254-bit spend secret |
//! | `spendKey` | `Poseidon(SPEND, sk)` |
//! | `pkHash` | `Poseidon(OWNER_KEY, spendKey)` |
//! | `nk` | `Poseidon(NK, spendKey)` |
//! | `ownerHash` | `Poseidon(OWNER, pkHash, noteSecret)` |
//! | `noteId` | `Poseidon(NOTE_ID, ownerHash, amount, token)` |
//! | `nullifier` | `Poseidon(NULLIFIER, nk, noteId)` |
//! | nullifier of padding slot `i`, 1 to 9 | `Poseidon(PADDING, nk, nullifier of slot 0, i)` |
//!
//! | Domain tag | Label |
//! |---|---|
//! | `SPEND` | [`SPEND_DOMAIN_LABEL`] (`curvy.owner.spend.v1`) |
//! | `OWNER_KEY` | [`OWNER_KEY_DOMAIN_LABEL`] (`curvy.owner.pk.v1`) |
//! | `NK` | [`NULLIFIER_KEY_DOMAIN_LABEL`] (`curvy.owner.nk.v1`) |
//! | `OWNER` | [`OWNER_DOMAIN_LABEL`] (`curvy.note.owner.v1`) |
//! | `NOTE_ID` | [`NOTE_ID_DOMAIN_LABEL`] (`curvy.note.id.v1`) |
//! | `NULLIFIER` | [`NULLIFIER_DOMAIN_LABEL`] (`curvy.note.nullifier.v1`) |
//! | `PADDING` | [`PADDING_DOMAIN_LABEL`] (`curvy.note.padding.v1`) |
//!
//! ## Inputs
//!
//! | Input | Range |
//! |---|---|
//! | `noteSecret` | 32 big-endian bytes, the two highest bits 0 |
//! | amount | 1 to 2^96 - 1 |
//! | token | the vault's token id, 32 bits |
//!
//! Anything else is refused with [`InvalidNote`] before it is hashed.
//!
//! ## Contracts
//!
//! - No public call returns `sk` or `nk`, and only the circuit input of a spend or a
//!   recovery holds `spendKey`. Both key types are erased on drop and are not
//!   `Clone`, and `Debug` prints no key material.
//! - A device needs the account secret to tell which notes are spent. A view key alone
//!   finds the notes and not their nullifiers.
//! - `sk`, `spendKey`, `nk`, `noteSecret`, the amount and the token pass only
//!   through fixed-schedule field arithmetic and constant-time conversions; the
//!   only data-dependent branch is whether an input is in range.
//! - `pkHash`, `ownerHash`, `noteId` and `nullifier` are public values.
//! - A nullifier depends on the note id and not on the note's position in the pool. Two
//!   notes with one note id have one nullifier, so only one of them can be spent. A
//!   payer can make such a pair: count each note id once
//!   ([`super::received::ReceivedNotes`]).

use core::fmt;
use std::sync::LazyLock;

use ark_ff::PrimeField;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::field::Fr;
use crate::account_secret::AccountSecret;
use crate::mlkem_delivery::{InvalidAmount, check_amount};
use crate::protocol::field::{ProtocolField, from_be_32_checked};

/// Label of `SPEND`, the domain tag of `spendKey`.
pub const SPEND_DOMAIN_LABEL: &str = "curvy.owner.spend.v1";
/// Label of `OWNER_KEY`, the domain tag of `pkHash`.
pub const OWNER_KEY_DOMAIN_LABEL: &str = "curvy.owner.pk.v1";
/// Label of `NK`, the domain tag of `nk`.
pub const NULLIFIER_KEY_DOMAIN_LABEL: &str = "curvy.owner.nk.v1";
/// Label of `OWNER`, the domain tag of `ownerHash`.
pub const OWNER_DOMAIN_LABEL: &str = "curvy.note.owner.v1";
/// Label of `NOTE_ID`, the domain tag of `noteId`.
pub const NOTE_ID_DOMAIN_LABEL: &str = "curvy.note.id.v1";
/// Label of `NULLIFIER`, the domain tag of `nullifier`.
pub const NULLIFIER_DOMAIN_LABEL: &str = "curvy.note.nullifier.v1";
/// Label of `PADDING`, the domain tag of a padding slot's nullifier.
pub const PADDING_DOMAIN_LABEL: &str = "curvy.note.padding.v1";

/// The domain tag of `label`: `SHA-256(label)` read as a big-endian integer,
/// reduced modulo the field order.
pub fn domain_tag(label: &str) -> Fr {
    Fr::from_be_bytes_mod_order(&Sha256::digest(label.as_bytes()))
}

/// The domain tags, in table order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DomainTags {
    /// `SPEND`.
    pub spend: Fr,
    /// `OWNER_KEY`.
    pub owner_key: Fr,
    /// `NK`.
    pub nullifier_key: Fr,
    /// `OWNER`.
    pub owner: Fr,
    /// `NOTE_ID`.
    pub note_id: Fr,
    /// `NULLIFIER`.
    pub nullifier: Fr,
    /// `PADDING`.
    pub padding: Fr,
}

/// The domain tags.
pub fn domain_tags() -> &'static DomainTags {
    static TAGS: LazyLock<DomainTags> = LazyLock::new(|| DomainTags {
        spend: domain_tag(SPEND_DOMAIN_LABEL),
        owner_key: domain_tag(OWNER_KEY_DOMAIN_LABEL),
        nullifier_key: domain_tag(NULLIFIER_KEY_DOMAIN_LABEL),
        owner: domain_tag(OWNER_DOMAIN_LABEL),
        note_id: domain_tag(NOTE_ID_DOMAIN_LABEL),
        nullifier: domain_tag(NULLIFIER_DOMAIN_LABEL),
        padding: domain_tag(PADDING_DOMAIN_LABEL),
    });
    &TAGS
}

/// An input that no note has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidNote {
    /// The note secret is not below 2^254.
    NoteSecret,
    /// The amount is 0 or above 2^96 - 1.
    Amount,
}

impl fmt::Display for InvalidNote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoteSecret => "the note secret is not below 2^254",
            Self::Amount => "the amount is not from 1 to 2^96 - 1",
        })
    }
}

impl std::error::Error for InvalidNote {}

impl From<InvalidAmount> for InvalidNote {
    fn from(_: InvalidAmount) -> Self {
        Self::Amount
    }
}

impl InvalidNote {
    /// The stable name of the reason, which the JavaScript binding gives as `code`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NoteSecret => "invalid-note-secret",
            Self::Amount => "invalid-amount",
        }
    }
}

/// The spend key `spendKey`: a field element, the only credential that spends
/// the account's notes.
///
/// It is erased on drop, the type is not `Clone`, and `Debug` prints no key
/// material.
pub struct SpendKey(Box<Fr>);

impl SpendKey {
    /// The account's spend key, `Poseidon(SPEND, sk)`.
    pub fn from_account_secret(account_secret: &AccountSecret) -> Self {
        Self::from_spend_secret(&account_secret.spend_secret())
    }

    /// `Poseidon(SPEND, sk)` of a 254-bit `sk`.
    fn from_spend_secret(spend_secret: &[u8; 32]) -> Self {
        let mut inputs = Zeroizing::new([domain_tags().spend, Fr::from(0_u8)]);
        inputs[1] = from_be_32_checked(spend_secret).expect("a 254-bit value is below r");
        Self(Box::new(Fr::poseidon(&inputs[..])))
    }

    /// `pkHash = Poseidon(OWNER_KEY, spendKey)`, the public owner field of the
    /// account's notes.
    pub fn pk_hash(&self) -> Fr {
        let inputs = Zeroizing::new([domain_tags().owner_key, *self.0]);
        Fr::poseidon(&inputs[..])
    }

    /// The nullifier key `nk = Poseidon(NK, spendKey)`.
    pub fn nullifier_key(&self) -> NullifierKey {
        let inputs = Zeroizing::new([domain_tags().nullifier_key, *self.0]);
        NullifierKey(Box::new(Fr::poseidon(&inputs[..])))
    }

    /// The key as the circuits take it.
    pub(super) fn field(&self) -> &Fr {
        &self.0
    }

    /// A second copy, erased on its own drop.
    pub(super) fn duplicate(&self) -> Self {
        Self(self.0.clone())
    }
}

impl Zeroize for SpendKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for SpendKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SpendKey {}

impl fmt::Debug for SpendKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SpendKey(..)")
    }
}

/// The nullifier key `nk`: viewing-key material that computes the nullifiers
/// of the account's notes. It cannot spend.
///
/// It is erased on drop, the type is not `Clone`, and `Debug` prints no key
/// material.
pub struct NullifierKey(Box<Fr>);

impl NullifierKey {
    /// `nullifier = Poseidon(NULLIFIER, nk, noteId)`.
    pub fn nullifier(&self, note_id: Fr) -> Fr {
        let inputs = Zeroizing::new([domain_tags().nullifier, *self.0, note_id]);
        Fr::poseidon(&inputs[..])
    }

    /// The nullifier of padding slot `slot` in the spend whose slot 0 has
    /// `first_nullifier`: `Poseidon(PADDING, nk, first_nullifier, slot)`. `None` for
    /// a slot that is never padding: 0, or above 9.
    pub fn padding_nullifier(&self, first_nullifier: Fr, slot: u32) -> Option<Fr> {
        if !(1..=9).contains(&slot) {
            return None;
        }
        let tag = domain_tags().padding;
        let inputs = Zeroizing::new([tag, *self.0, first_nullifier, Fr::from(slot)]);
        Some(Fr::poseidon(&inputs[..]))
    }

    /// The key whose value is `scalar`, below r.
    #[cfg(feature = "leakage")]
    pub(crate) fn leakage_from_bytes(scalar: &[u8; 32]) -> Self {
        Self(Box::new(from_be_32_checked(scalar).expect("below r")))
    }
}

impl Zeroize for NullifierKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for NullifierKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for NullifierKey {}

impl fmt::Debug for NullifierKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NullifierKey(..)")
    }
}

/// `ownerHash = Poseidon(OWNER, pkHash, noteSecret)`. A portal's owner hash
/// takes the portal owner blinding of its record as `note_secret`.
pub fn owner_hash(pk_hash: Fr, note_secret: &[u8; 32]) -> Result<Fr, InvalidNote> {
    Ok(delivered_owner(pk_hash, note_secret)?.1)
}

/// `noteSecret` and `ownerHash`, from a note secret.
pub(super) fn delivered_owner(
    pk_hash: Fr,
    note_secret: &[u8; 32],
) -> Result<(Zeroizing<Fr>, Fr), InvalidNote> {
    let note_secret = Zeroizing::new(note_secret_field(note_secret)?);
    let owner_hash = owner_hash_of(pk_hash, *note_secret);
    Ok((note_secret, owner_hash))
}

fn owner_hash_of(pk_hash: Fr, note_secret: Fr) -> Fr {
    let inputs = Zeroizing::new([domain_tags().owner, pk_hash, note_secret]);
    Fr::poseidon(&inputs[..])
}

/// `noteId = Poseidon(NOTE_ID, ownerHash, amount, token)`.
pub fn note_id(owner_hash: Fr, amount: u128, token: u32) -> Result<Fr, InvalidNote> {
    check_amount(amount)?;
    let inputs = Zeroizing::new([
        domain_tags().note_id,
        owner_hash,
        field_from_u128(amount),
        field_from_u128(u128::from(token)),
    ]);
    Ok(Fr::poseidon(&inputs[..]))
}

/// A note secret as the field element `noteSecret`.
pub(super) fn note_secret_field(note_secret: &[u8; 32]) -> Result<Fr, InvalidNote> {
    let in_range = note_secret[0] & 0xc0 == 0;
    #[cfg(feature = "leakage")]
    let in_range = crate::leakage::public_flag(in_range);
    if !in_range {
        return Err(InvalidNote::NoteSecret);
    }
    Ok(from_be_32_checked(note_secret).expect("a 254-bit value is below r"))
}

/// The field element of an integer below 2^128, converted in constant time.
pub(super) fn field_from_u128(value: u128) -> Fr {
    let mut bytes = Zeroizing::new([0_u8; 32]);
    bytes[16..].copy_from_slice(&value.to_be_bytes());
    from_be_32_checked(&bytes[..]).expect("an integer below 2^128 is below r")
}

/// A delivered note's `noteSecret`, `ownerHash` and `noteId`. The note
/// secret is erased on drop.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeliveredNote {
    /// `noteSecret`, from the note secret.
    pub note_secret: Fr,
    /// `ownerHash = Poseidon(OWNER, pkHash, noteSecret)`.
    pub owner_hash: Fr,
    /// `noteId = Poseidon(NOTE_ID, ownerHash, amount, token)`.
    pub note_id: Fr,
}

impl Drop for DeliveredNote {
    fn drop(&mut self) {
        self.note_secret.zeroize();
    }
}

impl fmt::Debug for DeliveredNote {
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
/// The payer calls it with the recipient's `pkHash` and the note secret of the
/// record it made, to build the output note. The recipient calls it with its own
/// `pkHash` and an opened record, and treats it as a note only when `note_id` equals
/// the note id posted in the record's own slot and was not counted before
/// ([`super::received::ReceivedNotes::receive`]).
pub fn delivered_note(
    pk_hash: Fr,
    note_secret: &[u8; 32],
    amount: u128,
    token: u32,
) -> Result<DeliveredNote, InvalidNote> {
    check_amount(amount)?;
    let (note_secret, owner_hash) = delivered_owner(pk_hash, note_secret)?;
    Ok(DeliveredNote {
        note_id: note_id(owner_hash, amount, token)?,
        note_secret: *note_secret,
        owner_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bls12_381::field::{fr_from_dec, fr_to_be_32, fr_to_dec};
    use crate::mlkem_delivery::MAX_AMOUNT;

    #[test]
    fn field_from_u128_matches_arkworks() {
        for value in [0, 1, u128::from(u64::MAX), MAX_AMOUNT, u128::MAX] {
            assert_eq!(field_from_u128(value), Fr::from(value));
        }
    }

    /// The values that no public call returns: `sk`, `spendKey` and `nk`.
    #[test]
    fn published_secrets_match() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../testdata/v4_ownership.json")).unwrap();
        let accounts = vectors["accounts"].as_array().unwrap();
        assert_eq!(accounts.len(), 5);
        for account in accounts {
            let text = |key: &str| account[key].as_str().unwrap();
            let sk = fr_to_be_32(&fr_from_dec(text("sk")));
            let spend_key = SpendKey::from_spend_secret(&sk);
            if let Some(hex) = account["accountSecret"].as_str() {
                let bytes = core::array::from_fn(|i| {
                    u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()
                });
                let account_secret = AccountSecret::from_device_copy(&bytes).unwrap();
                assert_eq!(*account_secret.spend_secret(), sk);
                assert_eq!(
                    SpendKey::from_account_secret(&account_secret).0,
                    spend_key.0
                );
            }
            assert_eq!(*spend_key.0, fr_from_dec(text("spendKey")));
            assert_eq!(fr_to_dec(&spend_key.pk_hash()), text("pkHash"));
            assert_eq!(fr_to_dec(&spend_key.nullifier_key().0), text("nk"));
        }
        for note in vectors["notes"].as_array().unwrap() {
            let field = |key: &str| fr_from_dec(note[key].as_str().unwrap());
            let key = NullifierKey(Box::new(field("nk")));
            assert_eq!(key.nullifier(field("noteId")), field("nullifier"));
        }
    }

    #[test]
    fn debug_prints_no_key_material() {
        let secret = AccountSecret::from_device_copy(&[7; 32]).unwrap();
        let spend_key = SpendKey::from_account_secret(&secret);
        assert_eq!(format!("{spend_key:?}"), "SpendKey(..)");
        assert_eq!(
            format!("{:?}", spend_key.nullifier_key()),
            "NullifierKey(..)"
        );
        let note = delivered_note(spend_key.pk_hash(), &[5; 32], 9, 1).unwrap();
        assert!(!format!("{note:?}").contains(&note.note_secret.to_string()));
    }
}
