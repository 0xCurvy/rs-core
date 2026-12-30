//! Poseidon and the calldata binding over a curve's scalar field.

use std::ffi::c_char;

use curvy_core::protocol::calldata::{CalldataError, MAX_CALLDATA_WORDS, bind_calldata};
use curvy_core::protocol::field::{CanonicalFr, ProtocolField, to_dec};

use crate::abi::{CurvyStatus, guard, set_last_error, str_in, str_vec_in, str_vec_out, string_out};
use crate::curve::Curve;

/// The longest calldata words JSON that is parsed.
const MAX_CALLDATA_JSON_BYTES: usize = 1 << 20;

/// The Poseidon arity range.
const POSEIDON_INPUTS: std::ops::RangeInclusive<usize> = 1..=16;

/// # Safety
/// `inputs_json` must be a NUL-terminated JSON array of decimal strings.
pub(crate) unsafe fn poseidon<C: Curve>(
    inputs_json: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(out, || {
        // SAFETY: the caller's string.
        let inputs = match unsafe { str_vec_in(inputs_json) } {
            Ok(values) => values,
            Err(status) => return status,
        };
        if !POSEIDON_INPUTS.contains(&inputs.len()) {
            set_last_error("Poseidon requires 1..=16 inputs");
            return CurvyStatus::InvalidArgument;
        }
        let elements = checked!(
            inputs
                .iter()
                .map(|value| C::field_input(value))
                .collect::<Result<Vec<_>, _>>()
        );
        string_out(to_dec(&C::Field::poseidon(&elements)), out)
    })
}

/// Words are canonical for every curve: a word and that word plus the modulus
/// are one value to the proof but two to the contract.
///
/// # Safety
/// `words_json` must be a NUL-terminated JSON array of decimal strings.
pub(crate) unsafe fn bind_calldata_words<C: Curve>(
    words_json: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(out, || {
        // SAFETY: the caller's string.
        let inputs = unsafe {
            str_in(words_json).and_then(|json| {
                if json.len() > MAX_CALLDATA_JSON_BYTES {
                    set_last_error("calldata words JSON is longer than 1 MiB");
                    return Err(CurvyStatus::InvalidArgument);
                }
                str_vec_in(words_json)
            })
        };
        let words = match inputs {
            Ok(values) => values,
            Err(status) => return status,
        };
        // Refused before any word is parsed.
        if words.len() > MAX_CALLDATA_WORDS {
            set_last_error(CalldataError::TooManyWords { count: words.len() }.to_string());
            return CurvyStatus::InvalidArgument;
        }
        let words = checked!(
                words
                    .iter()
                    .map(|word| CanonicalFr::<C::Field>::try_from_dec(word)
                        .map(CanonicalFr::into_inner))
                    .collect::<Result<Vec<_>, _>>()
            );
        let binding = checked!(bind_calldata(&words));
        str_vec_out(binding.public_signals().iter().map(to_dec).collect(), out)
    })
}
