//! The BN254 calldata binding, from [`crate::protocol::calldata`].
//!
//! The binding ties a bound circuit's proof to the calldata words it was made
//! for; [`bind_calldata`] computes the public signals `[commitment, y, x]`. For
//! BLS12-381 see `crate::bls12_381::calldata` (feature `poseidon-bls12-381`).

use crate::field::Fr;
use crate::protocol::calldata as generic;

pub use generic::{
    CALLDATA_COMMITMENT_TAG, CALLDATA_WORDS_PER_HASH, CalldataError, MAX_CALLDATA_WORDS,
};

/// The three values that tie a proof to its words, in the order of the proof's
/// public signals, `[commitment, y, x]`.
pub type CalldataBinding = generic::CalldataBinding<Fr>;

/// `SHA-256("curvy.calldata.commitment.v1") mod r`: the circuit's `COMMITMENT_DOMAIN`.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::{PackedFieldsError, fr_from_dec};
    use crate::poseidon::poseidon;
    use ark_ff::AdditiveGroup;

    #[test]
    fn domain_is_the_circuit_constant() {
        assert_eq!(
            calldata_commitment_domain(),
            fr_from_dec(
                "18300137031496085478185388970637918535872325576548268881419552869913137247915"
            )
        );
    }

    #[test]
    fn no_words_is_an_error() {
        assert_eq!(calldata_commitment(&[]), Err(CalldataError::NoWords));
        assert_eq!(
            calldata_challenge(&[], &Fr::ZERO),
            Err(CalldataError::NoWords)
        );
        assert_eq!(bind_calldata(&[]), Err(CalldataError::NoWords));
        assert_eq!(bind_calldata_packed(&[]), Err(CalldataError::NoWords));
    }

    #[test]
    fn more_than_the_maximum_word_count_is_an_error() {
        let words = vec![Fr::from(1u64); MAX_CALLDATA_WORDS + 1];
        let too_many = CalldataError::TooManyWords {
            count: MAX_CALLDATA_WORDS + 1,
        };
        assert_eq!(calldata_commitment(&words), Err(too_many));
        assert_eq!(calldata_challenge(&words, &Fr::ZERO), Err(too_many));
        assert_eq!(bind_calldata(&words), Err(too_many));
        assert_eq!(
            bind_calldata_packed(&vec![0; (MAX_CALLDATA_WORDS + 1) * 32]),
            Err(too_many)
        );
        assert!(bind_calldata(&words[..MAX_CALLDATA_WORDS]).is_ok());
    }

    #[test]
    fn packed_words_bind_like_field_words_and_must_be_canonical() {
        use crate::field::fr_to_be_32_packed;

        let words = [Fr::from(3u64), Fr::ZERO, -Fr::from(1u64)];
        assert_eq!(
            bind_calldata_packed(&fr_to_be_32_packed(&words)),
            bind_calldata(&words)
        );
        assert_eq!(
            bind_calldata_packed(&[0; 33]),
            Err(CalldataError::PackedWords(PackedFieldsError::Length(33)))
        );
        assert_eq!(
            bind_calldata_packed(&[0xff; 64]),
            Err(CalldataError::PackedWords(PackedFieldsError::NonCanonical(
                0
            )))
        );
    }

    #[test]
    fn public_signals_are_commitment_y_x() {
        let binding = bind_calldata(&[Fr::from(3u64), Fr::from(5u64)]).expect("words");
        assert_eq!(
            binding.public_signals(),
            [binding.commitment, binding.y, binding.x]
        );
    }

    #[test]
    fn evaluation_is_the_polynomial_at_x() {
        let words = [Fr::from(3u64), Fr::from(5u64), Fr::from(7u64)];
        let x = Fr::from(10u64);
        assert_eq!(calldata_evaluation(&words, &x), Fr::from(753u64));
    }

    #[test]
    fn commitment_absorbs_fifteen_words_per_call() {
        // Sixteen words take two calls: the second absorbs one word and fourteen zeros.
        let words: Vec<Fr> = (1..=16u64).map(Fr::from).collect();
        let first = poseidon(
            &std::iter::once(calldata_commitment_domain() + Fr::from(16u64))
                .chain(words[..15].iter().copied())
                .collect::<Vec<_>>(),
        );
        let mut second = vec![first, words[15]];
        second.resize(16, Fr::ZERO);
        assert_eq!(calldata_commitment(&words), Ok(poseidon(&second)));
    }
}
