//! The off-circuit side of the aggregator's calldata binding.
//!
//! The v2 aggregator takes the values of a circuit's statement as plain calldata words. A bound
//! circuit commits to those words and takes one public input, `x`, so its public signals are
//! `[commitment, y, x]`. `r` is the modulus of the [`ProtocolField`] the circuit is compiled for:
//!
//! - `commitment`: Poseidon calls chained over the words, 15 at a time, zero-padded, starting
//!   from the domain constant plus the word count. Computed by the circuit.
//! - `x`: `keccak256(word_0 ‖ … ‖ word_(n-1) ‖ commitment) mod r`, every value as 32 big-endian
//!   bytes. The contract derives it from the words it is sent, so it is fixed only after the
//!   words and the commitment are.
//! - `y`: the words read as polynomial coefficients and evaluated at `x`,
//!   `word_0 + word_1·x + … + word_(n-1)·x^(n-1) mod r`. Computed by both sides.
//!
//! A prover needs `commitment` and `x` before it proves; [`bind_calldata`] computes all three the
//! way the circuit and the contract do. Words are field elements, so a caller parsing untrusted
//! input must reject values at or above `r`, not reduce them: a word and that word plus `r` are
//! the same value to the proof but not to the contract. [`bind_calldata_packed`] takes
//! words as canonical 32-byte values and does that check itself.

use std::fmt;

use sha2::{Digest as _, Sha256};
use sha3::Keccak256;

use super::field::{
    PackedFieldsError, ProtocolField, from_be_32_packed, from_be_bytes_mod, to_be_32,
};

/// The tag whose SHA-256, reduced modulo `r`, is the commitment's domain constant.
pub const CALLDATA_COMMITMENT_TAG: &[u8] = b"curvy.calldata.commitment.v1";

/// Words absorbed per Poseidon call; the chained state takes the sixteenth input.
pub const CALLDATA_WORDS_PER_HASH: usize = 15;

/// The most words one binding takes: more than any bound circuit binds. The
/// bindings size their input budgets from it.
pub const MAX_CALLDATA_WORDS: usize = 8192;

/// The three values that tie a proof to its words, in the order of the proof's
/// public signals, `[commitment, y, x]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CalldataBinding<F: ProtocolField> {
    /// The Poseidon commitment to the words.
    pub commitment: F,
    /// The words as a polynomial, evaluated at `x`.
    pub y: F,
    /// The challenge.
    pub x: F,
}

impl<F: ProtocolField> CalldataBinding<F> {
    /// `[commitment, y, x]`, the proof's public signals.
    pub fn public_signals(&self) -> [F; 3] {
        [self.commitment, self.y, self.x]
    }
}

/// Why calldata words were not bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CalldataError {
    /// The circuits bind at least one word.
    NoWords,
    /// More than [`MAX_CALLDATA_WORDS`] words.
    TooManyWords {
        /// The number of words given.
        count: usize,
    },
    /// Packed words that are not canonical 32-byte field elements.
    PackedWords(PackedFieldsError),
}

impl fmt::Display for CalldataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoWords => f.write_str("calldata binding needs at least one word"),
            Self::TooManyWords { count } => write!(
                f,
                "calldata binding takes at most {MAX_CALLDATA_WORDS} words; got {count}"
            ),
            Self::PackedWords(error) => write!(f, "calldata words: {error}"),
        }
    }
}

impl std::error::Error for CalldataError {}

fn check_word_count<F: ProtocolField>(words: &[F]) -> Result<(), CalldataError> {
    match words.len() {
        0 => Err(CalldataError::NoWords),
        count if count > MAX_CALLDATA_WORDS => Err(CalldataError::TooManyWords { count }),
        _ => Ok(()),
    }
}

/// `SHA-256("curvy.calldata.commitment.v1") mod r`: the circuit's `COMMITMENT_DOMAIN`.
pub fn calldata_commitment_domain<F: ProtocolField>() -> F {
    from_be_bytes_mod(&Sha256::digest(CALLDATA_COMMITMENT_TAG))
}

/// The circuit's commitment to `words`.
pub fn calldata_commitment<F: ProtocolField>(words: &[F]) -> Result<F, CalldataError> {
    check_word_count(words)?;
    let mut state = calldata_commitment_domain::<F>() + F::from(words.len() as u64);
    let mut inputs = [F::ZERO; CALLDATA_WORDS_PER_HASH + 1];
    for chunk in words.chunks(CALLDATA_WORDS_PER_HASH) {
        inputs[0] = state;
        inputs[1..=chunk.len()].copy_from_slice(chunk);
        inputs[chunk.len() + 1..].fill(F::ZERO);
        state = F::poseidon(&inputs);
    }
    Ok(state)
}

/// The contract's challenge: `keccak256(word_0 ‖ … ‖ word_(n-1) ‖ commitment) mod r`.
pub fn calldata_challenge<F: ProtocolField>(
    words: &[F],
    commitment: &F,
) -> Result<F, CalldataError> {
    check_word_count(words)?;
    let mut hasher = Keccak256::new();
    for word in words {
        hasher.update(to_be_32(word));
    }
    hasher.update(to_be_32(commitment));
    Ok(from_be_bytes_mod(&hasher.finalize()))
}

/// `words[0] + words[1]·x + … + words[n-1]·x^(n-1) mod r`, by Horner's rule.
pub fn calldata_evaluation<F: ProtocolField>(words: &[F], x: &F) -> F {
    words
        .iter()
        .rev()
        .fold(F::ZERO, |accumulator, word| accumulator * x + word)
}

/// Everything a prover and the contract need for one list of words.
pub fn bind_calldata<F: ProtocolField>(words: &[F]) -> Result<CalldataBinding<F>, CalldataError> {
    let commitment = calldata_commitment(words)?;
    let x = calldata_challenge(words, &commitment)?;
    Ok(CalldataBinding {
        commitment,
        y: calldata_evaluation(words, &x),
        x,
    })
}

/// [`bind_calldata`] over words packed as canonical 32-byte big-endian values.
/// The length is checked before anything is decoded, and a word at or above `r`
/// is rejected.
pub fn bind_calldata_packed<F: ProtocolField>(
    words: &[u8],
) -> Result<CalldataBinding<F>, CalldataError> {
    if words.len() > MAX_CALLDATA_WORDS * 32 {
        return Err(CalldataError::TooManyWords {
            count: words.len().div_ceil(32),
        });
    }
    bind_calldata(&from_be_32_packed(words).map_err(CalldataError::PackedWords)?)
}

#[cfg(all(test, any(feature = "bn254", feature = "bls12-381")))]
mod tests {
    use super::*;

    /// A list of `0xff` bytes is no canonical field element, so only the length
    /// check can answer `TooManyWords`; at the limit the same bytes reach the
    /// decoder.
    fn packed_words_past_the_limit_are_refused_before_decoding<F: ProtocolField>() {
        let too_many = Err(CalldataError::TooManyWords {
            count: MAX_CALLDATA_WORDS + 1,
        });
        let words = vec![0xff; (MAX_CALLDATA_WORDS + 1) * 32];
        assert_eq!(bind_calldata_packed::<F>(&words), too_many);
        let partial_word = vec![0xff; MAX_CALLDATA_WORDS * 32 + 1];
        assert_eq!(bind_calldata_packed::<F>(&partial_word), too_many);

        let at_limit = vec![0xff; MAX_CALLDATA_WORDS * 32];
        assert_eq!(
            bind_calldata_packed::<F>(&at_limit),
            Err(CalldataError::PackedWords(PackedFieldsError::NonCanonical(
                0
            )))
        );
    }

    #[cfg(feature = "bn254")]
    #[test]
    fn bn254_packed_words_past_the_limit_are_refused_before_decoding() {
        packed_words_past_the_limit_are_refused_before_decoding::<ark_bn254::Fr>();
    }

    #[cfg(feature = "bls12-381")]
    #[test]
    fn bls12_381_packed_words_past_the_limit_are_refused_before_decoding() {
        packed_words_past_the_limit_are_refused_before_decoding::<ark_bls12_381::Fr>();
    }
}
