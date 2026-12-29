//! Poseidon, note hashes and the calldata binding over a curve's scalar field.

use std::ffi::c_char;

use curvy_core::protocol::calldata::{CalldataError, MAX_CALLDATA_WORDS, bind_calldata};
use curvy_core::protocol::field::{CanonicalFr, ProtocolField, to_dec};
use curvy_core::protocol::note;

use crate::abi::{CurvyStatus, guard, set_last_error, str_in, str_vec_in, str_vec_out, string_out};
use crate::curve::Curve;

/// The Poseidon arity range.
const POSEIDON_INPUTS: std::ops::RangeInclusive<usize> = 1..=16;

/// # Safety
/// `inputs_json` must be a NUL-terminated JSON array of decimal strings.
pub(crate) unsafe fn poseidon<C: Curve>(
    inputs_json: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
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
    guard(|| {
        let words = match unsafe { str_vec_in(words_json) } {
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

/// # Safety
/// All pointers must be NUL-terminated UTF-8 decimal strings.
pub(crate) unsafe fn owner_hash<C: Curve>(
    pub_x: *const c_char,
    pub_y: *const c_char,
    shared_secret: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let (pub_x, pub_y, shared_secret) =
            match unsafe { (str_in(pub_x), str_in(pub_y), str_in(shared_secret)) } {
                (Ok(x), Ok(y), Ok(secret)) => (x, y, secret),
                _ => return CurvyStatus::InvalidArgument,
            };
        string_out(
            to_dec(&note::owner_hash(
                (
                    checked!(C::field_input(pub_x)),
                    checked!(C::field_input(pub_y)),
                ),
                checked!(C::field_input(shared_secret)),
            )),
            out,
        )
    })
}

/// # Safety
/// All pointers must be NUL-terminated UTF-8 decimal strings.
pub(crate) unsafe fn note_id<C: Curve>(
    owner_hash: *const c_char,
    amount: *const c_char,
    token: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let (owner_hash, amount, token) =
            match unsafe { (str_in(owner_hash), str_in(amount), str_in(token)) } {
                (Ok(hash), Ok(amount), Ok(token)) => (hash, amount, token),
                _ => return CurvyStatus::InvalidArgument,
            };
        string_out(
            to_dec(&note::note_id(
                checked!(C::field_input(owner_hash)),
                checked!(C::field_input(amount)),
                checked!(C::field_input(token)),
            )),
            out,
        )
    })
}

/// # Safety
/// All pointers must be NUL-terminated UTF-8 decimal strings.
pub(crate) unsafe fn nullifier<C: Curve>(
    shared_secret: *const c_char,
    pub_x: *const c_char,
    pub_y: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let (shared_secret, pub_x, pub_y) =
            match unsafe { (str_in(shared_secret), str_in(pub_x), str_in(pub_y)) } {
                (Ok(secret), Ok(x), Ok(y)) => (secret, x, y),
                _ => return CurvyStatus::InvalidArgument,
            };
        string_out(
            to_dec(&note::nullifier(
                checked!(C::field_input(shared_secret)),
                (
                    checked!(C::field_input(pub_x)),
                    checked!(C::field_input(pub_y)),
                ),
            )),
            out,
        )
    })
}
