//! Spends of the v4 pool and recoveries of its portals: how each is encoded, and
//! the inputs of the circuits that prove them.
//!
//! | Item | Use |
//! |---|---|
//! | [`SpendBuilder`] | builds an aggregation or a withdrawal from the account's notes |
//! | [`PreparedSpend`] | the circuit input, and the nullifiers, effects and proof bytes the pool takes |
//! | [`bind_spend`] | the effects bytes, spend id and proof binding of [`SpendEffects`] |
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

mod builder;
mod encoding;
mod recovery;
mod witness_input;

#[cfg(feature = "leakage")]
pub(crate) use builder::leakage_input;
pub use builder::{PreparedSpend, SpendBuilder, SpendError, SpendTerms, protocol_fee};
pub use encoding::{
    AggregationEffects, BoundSpend, InvalidEffects, MAX_FEE_RATE, NotesRootName, PROOF_POINTS_LEN,
    SpendEffects, SpendSize, SpendTarget, WithdrawalEffects, bind_spend, encode_records,
    proof_points,
};
pub use recovery::{PortalRecoveryCall, PreparedRecovery, prepare_portal_recovery};
