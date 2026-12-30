//! Poseidon, the calldata binding and the byte form of a field element over the
//! BLS12-381 scalar field.

use std::ffi::c_char;

use curvy_core::bls12_381::field::{fr_from_be_32_checked, fr_to_be_32, fr_to_dec};

use super::Bls12381;
use super::hash_ownership::{field_in, invalid_argument};
use crate::abi::{CurvyBytes, CurvyStatus, bytes_out, guard_call, string_out};
use crate::account_secret::fixed_in;
use crate::ops;

/// Poseidon hash of 1 to 16 field elements, as a decimal.
///
/// Every input is a canonical decimal below the scalar modulus.
///
/// # Safety
/// `inputs_json` must be a NUL-terminated JSON array of decimal strings.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_poseidon(
    inputs_json: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    // SAFETY: this function's contract is that of the body it calls.
    unsafe { ops::hash::poseidon::<Bls12381>(inputs_json, out) }
}

/// Binds calldata words the way the pool's circuits and contract do, as the proof's public signals `[commitment, y, x]`.
///
/// Words must be canonical decimals below the scalar modulus: a word and that
/// word plus the modulus are one value to the proof but two to the contract.
/// At most 8,192 words in at most 1 MiB of JSON.
///
/// # Safety
/// `words_json` must be a NUL-terminated JSON array of decimal strings.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_bind_calldata(
    words_json: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    // SAFETY: this function's contract is that of the body it calls.
    unsafe { ops::hash::bind_calldata_words::<Bls12381>(words_json, out) }
}

/// Writes the 32 big-endian bytes of a canonical decimal field element, such as a
/// note id, nullifier, owner hash or `pkHash`.
/// # Safety
/// `value` is NUL-terminated UTF-8; `out` points to writable `CurvyBytes`. Free
/// output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_field_to_bytes(
    value: *const c_char,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard_call(out, || {
        // SAFETY: the caller's string.
        let value = unsafe { field_in(value, "value") }?;
        Ok(bytes_out(fr_to_be_32(&value).to_vec(), out))
    })
}

/// Writes the canonical decimal of 32 big-endian bytes below the scalar modulus.
/// Any other bytes are `InvalidArgument`.
/// # Safety
/// `bytes` is readable for `len` bytes; `out` points to writable string-pointer
/// storage. Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_field_from_bytes(
    bytes: *const u8,
    len: usize,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard_call(out, || {
        // SAFETY: `bytes` is readable for `len` bytes.
        let bytes = unsafe { fixed_in::<32>(bytes, len, "field element") }?;
        let value = fr_from_be_32_checked(&bytes[..])
            .ok_or_else(|| invalid_argument("bytes are not a canonical field element"))?;
        Ok(string_out(fr_to_dec(&value), out))
    })
}
