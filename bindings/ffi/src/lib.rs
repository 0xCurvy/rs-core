//! C ABI for Curvy mobile and embedded hosts.
//!
//! The boundary mirrors `curvy-wasm`: scalars use decimal strings and bulk
//! Merkle data uses packed 32-byte big-endian fields. Conformance tests keep the
//! two APIs aligned.
//!
//! The field-specific exports exist for BLS12-381, as `curvy_bls12_381_*`, and
//! for BN254, as `curvy_*`. Every BN254 function has a BLS12-381 counterpart of
//! the same name, except `curvy_verify_scalar_signature`
//! (`curvy_bls12_381_verify_signature`), `curvy_is_valid_bn254_point`
//! (`curvy_bls12_381_is_valid_g1_point`), and `curvy_ephemeral_pub_key` and
//! `curvy_ephemeral_pub_key_bytes`, which have none: for a note with no
//! recipient, `curvy_bls12_381_padding_announcement` returns a random `R` and
//! the view tag, and no function derives a point from a given scalar.
//!
//! The BLS12-381 functions refuse a decimal that is not canonical, is over-long
//! or is at or above its modulus. The BN254 `curvy_poseidon`,
//! `curvy_owner_hash`, `curvy_note_id`, `curvy_nullifier`,
//! `curvy_encrypt_amount_token` and `curvy_decrypt_amount_token` reduce a
//! decimal modulo the field instead; `curvy_bind_calldata`,
//! `curvy_pub_from_scalar`, `curvy_sign_with_scalar`,
//! `curvy_verify_scalar_signature` and the BN254 scalar signer refuse a
//! non-canonical one, as the BLS12-381 functions do.
//!
//! The BN254 exports are deprecated and are removed in a future release; the
//! header marks each with `CURVY_DEPRECATED`. The notes of the key, signature,
//! signer, note-commitment, note-cipher and stealth functions name no
//! replacement; every other note names the `curvy_bls12_381_*` function to use.
//! `curvy_version`, `curvy_init`, `curvy_sha256_bigint`,
//! `curvy_is_valid_secp256k1_point`, the `curvy_notes_*` constants, the
//! `curvy_account_secret_*` and `curvy_mlkem1024_*` functions, which hold no
//! field element, and the `curvy_last_error`, `curvy_string_free` and
//! `curvy_bytes_free` helpers are shared by both curves.
//!
//! Handles belong to the curve that created them: a handle passed to another
//! curve's function is [`CurvyStatus::InvalidHandle`].

#[macro_use]
mod abi;
mod account_secret;
mod bls12_381;
mod bn254;
mod curve;
mod mlkem_delivery;
mod ops;
mod registry;
pub use account_secret::*;
pub use mlkem_delivery::*;

pub use abi::{CurvyBytes, CurvyStatus, curvy_bytes_free, curvy_last_error, curvy_string_free};
pub use bls12_381::*;
pub use bn254::*;

use std::ffi::{c_char, c_int};

use curvy_core::bls12_381::stealth::is_valid_secp256k1_point;
use curvy_core::encoding::try_dec_to_u256;
use curvy_core::hash_utils::sha256_bigint as core_sha256_bigint;
use curvy_core::protocol::tree::{
    NOTES_SHARD_HEIGHT, NOTES_SHARD_SIZE, NOTES_TREE_DEPTH, NOTES_TREE_VERSION,
};

use abi::{guard, guard_bool, str_in, str_vec_in, string_out};

/// Returns the boundary version shared with `curvy-wasm`.
#[unsafe(no_mangle)]
pub extern "C" fn curvy_version(out: *mut *mut c_char) -> CurvyStatus {
    guard(|| string_out(env!("CARGO_PKG_VERSION").to_string(), out))
}

/// Verifies that the native library is linked. Safe to call more than once.
#[unsafe(no_mangle)]
pub extern "C" fn curvy_init() -> CurvyStatus {
    guard(|| CurvyStatus::Ok)
}

/// Hashes raw 256-bit decimal inputs without field reduction.
///
/// # Safety
/// `inputs_json` must be a NUL-terminated JSON array of decimal strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_sha256_bigint(
    inputs_json: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let inputs = match unsafe { str_vec_in(inputs_json) } {
            Ok(values) => values,
            Err(status) => return status,
        };
        let integers = checked!(
            inputs
                .iter()
                .map(|value| try_dec_to_u256(value))
                .collect::<Result<Vec<_>, _>>()
        );
        string_out(core_sha256_bigint(&integers).to_string(), out)
    })
}

/// # Safety
/// `point` must be a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_is_valid_secp256k1_point(point: *const c_char) -> c_int {
    guard_bool(|| {
        unsafe { str_in(point) }
            .map(is_valid_secp256k1_point)
            .unwrap_or(false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_notes_tree_depth() -> u32 {
    NOTES_TREE_DEPTH as u32
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_notes_tree_version() -> u32 {
    NOTES_TREE_VERSION
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_notes_shard_height() -> u32 {
    NOTES_SHARD_HEIGHT as u32
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_notes_shard_size() -> u32 {
    NOTES_SHARD_SIZE as u32
}
