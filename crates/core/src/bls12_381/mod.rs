//! The v4 pool, over the BLS12-381 scalar field.
//!
//! An account's keys come from its [`AccountSecret`](crate::account_secret::AccountSecret):
//! a [`hash_ownership::SpendKey`] and, for delivery, an
//! [`MlKem1024ViewKey`](crate::mlkem_delivery::MlKem1024ViewKey). A note belongs to
//! whoever knows the spend key behind its owner hash; there is no signature.
//!
//! | Module | Contents |
//! |---|---|
//! | [`hash_ownership`] | spend key, `pkHash`, nullifier key, owner hash, note id and nullifier |
//! | [`delivery`] | the delivery word of a record, the address record and its code |
//! | [`received`] | which opened outputs are new notes of the account |
//! | [`notes_mmr`] | the notes tree: roots and paths at any note count |
//! | [`spend`] | payments, withdrawals and portal recoveries: the circuits' inputs and the contract's encoding |
//! | [`calldata`] | the calldata binding: commitment, challenge, evaluation, packed form |
//! | [`field`] | [`Fr`], the canonical boundary type [`Bls12381Fr`], decimal and byte codecs |
//!
//! Every value crossing a boundary is a canonical field element: decimal strings
//! and 32-byte big-endian packings are parsed by [`Bls12381Fr`] and
//! [`field::fr_from_be_32_checked`], which reject values at or above the modulus
//! [`FIELD_MODULUS_DEC`].

pub mod calldata;
pub mod delivery;
pub mod field;
pub mod hash_ownership;
pub mod notes_mmr;
pub mod received;
pub mod spend;

pub use crate::poseidon_bls12_381::{poseidon, poseidon_tagged};
pub use field::{Bls12381Fr, Bls12381FrError, FIELD_MODULUS_DEC, Fr};
