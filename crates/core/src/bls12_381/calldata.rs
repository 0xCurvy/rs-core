//! The calldata binding over the BLS12-381 scalar field, from
//! [`crate::protocol::calldata`].
//!
//! A bound circuit takes the values it used to expose as public signals as plain
//! calldata words. [`bind_calldata`] computes the three public signals
//! `[commitment, y, x]` a proof of such a circuit verifies with:
//!
//! - `commitment`: Poseidon calls chained over the words, 15 at a time,
//!   zero-padded, starting from the domain constant plus the word count.
//! - `x`: `keccak256(word_0 ‖ … ‖ word_(n-1) ‖ commitment) mod r`, every value as
//!   32 big-endian bytes.
//! - `y`: the words read as polynomial coefficients and evaluated at `x`,
//!   `word_0 + word_1·x + … + word_(n-1)·x^(n-1) mod r`.
//!
//! Words are field elements: a caller parsing untrusted input rejects values at
//! or above `r` instead of reducing them. [`bind_calldata_packed`] does that
//! check itself.

use super::field::Fr;
use crate::protocol::calldata as generic;

pub use generic::{
    CALLDATA_COMMITMENT_TAG, CALLDATA_WORDS_PER_HASH, CalldataError, MAX_CALLDATA_WORDS,
};

/// The three values that tie a proof to its words, in the order of the proof's
/// public signals, `[commitment, y, x]`.
pub type CalldataBinding = generic::CalldataBinding<Fr>;

/// `SHA-256("curvy.calldata.commitment.v1") mod r`: the circuit's
/// `COMMITMENT_DOMAIN`. The digest is below the modulus of both supported
/// fields, so it is the same integer over BN254 and BLS12-381.
pub fn calldata_commitment_domain() -> Fr {
    generic::calldata_commitment_domain()
}

/// The circuit's commitment to `words`.
pub fn calldata_commitment(words: &[Fr]) -> Result<Fr, CalldataError> {
    generic::calldata_commitment(words)
}

/// The contract's challenge: `keccak256(word_0 ‖ … ‖ word_(n-1) ‖ commitment) mod r`.
pub fn calldata_challenge(words: &[Fr], commitment: &Fr) -> Result<Fr, CalldataError> {
    generic::calldata_challenge(words, commitment)
}

/// `words[0] + words[1]·x + … + words[n-1]·x^(n-1) mod r`, by Horner's rule.
pub fn calldata_evaluation(words: &[Fr], x: &Fr) -> Fr {
    generic::calldata_evaluation(words, x)
}

/// Everything a prover and the contract need for one list of words.
pub fn bind_calldata(words: &[Fr]) -> Result<CalldataBinding, CalldataError> {
    generic::bind_calldata(words)
}

/// [`bind_calldata`] over words packed as canonical 32-byte big-endian values.
/// The length is checked before anything is decoded, and a word at or above `r`
/// is rejected.
pub fn bind_calldata_packed(words: &[u8]) -> Result<CalldataBinding, CalldataError> {
    generic::bind_calldata_packed(words)
}
