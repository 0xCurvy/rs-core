//! Spends of the v4 pool and recoveries of its portals: how each is encoded, and
//! the inputs of the circuits that prove them.
//!
//! | Item | Use |
//! |---|---|
//! | [`SpendBuilder`] | builds an aggregation or a withdrawal from the account's notes |
//! | [`PreparedSpend`] | the circuit input, and the nullifiers, effects and proof bytes the pool takes |
//! | [`bind_spend`] | the effects bytes, spend id and proof binding of [`SpendEffects`] |
//! | [`SpendEffects::from_bytes`], [`decode_records`] | the note ids and records of a posted spend, for a scan |
//! | [`prepare_portal_recovery`] | the circuit input and binding of a portal recovery |
//!
//! | Circuit | Built by |
//! |---|---|
//! | `VerifyAggregationV4Bound(size, 3)` | [`SpendBuilder::aggregation`] |
//! | `VerifyWithdrawalV4Bound(size)` | [`SpendBuilder::withdrawal`] |
//! | `VerifyPortalRecoveryV4Bound()` | [`prepare_portal_recovery`] |
//!
//! `size` is a [`SpendSize`]. A proof's public signals are `[commitment, y, x]`.
//! The pool derives the words, `y` and `x` from the nullifiers and effects, its
//! chain and its address, so a proof holds for that spend on that pool only.
//!
//! ## What a posted spend shows
//!
//! | Part | Visible |
//! |---|---|
//! | input slots | the nullifier of each; a padding slot's looks like any other |
//! | output slots | which hold a note: an empty slot has note id 0 and no record |
//! | records | the length: 1592 bytes for an announcement, 24 for a recipient that already shares a key with the payer, such as the account itself |
//! | fee | the rate, the fee owner and whether there is a fee note |
//! | withdrawal | the amount, token, destination and network fee |
//!
//! Whoever holds the fee owner's view key reads the amount of each fee note, and so
//! knows the amount that left the spender to within `1000 / rate` units.

mod builder;
mod encoding;
mod recovery;
mod witness_input;

#[cfg(feature = "leakage")]
pub(crate) use builder::leakage_input;
pub use builder::{PaidNote, PreparedSpend, SpendBuilder, SpendError, SpendTerms, protocol_fee};
pub use encoding::{
    AggregationEffects, BoundSpend, InvalidEffects, MAX_FEE_RATE, NotesRootName, PROOF_POINTS_LEN,
    SpendEffects, SpendSize, SpendTarget, WithdrawalEffects, bind_spend, decode_records,
    encode_records, proof_points,
};
pub use recovery::{PortalRecoveryCall, PreparedRecovery, prepare_portal_recovery};
