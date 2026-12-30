//! C ABI for Curvy mobile and embedded hosts.
//!
//! The boundary mirrors `curvy-wasm`: field elements are decimal strings, and
//! keys, records and note ids are byte buffers. Conformance tests keep the two
//! APIs aligned.
//!
//! | Functions | Contents |
//! |---|---|
//! | `curvy_account_secret_*` | the account secret and its recovery forms |
//! | `curvy_mlkem1024_*` | view keys, payments, records, scanning, account challenges |
//! | `curvy_bls12_381_*` | the v4 pool: spend keys, notes, the notes tree, spends, proving |
//! | `curvy_*` marked `CURVY_DEPRECATED` | the v2 and v3 protocol over BN254 (feature `bn254`, on by default) |
//!
//! Every out-pointer is set to nothing before anything else happens, and a call
//! that fails leaves it so. A failure has a message and a [`CurvyErrorCode`].
//!
//! Handles belong to the type that created them: a handle passed to another
//! type's function is [`CurvyStatus::InvalidHandle`].

#![deny(clippy::undocumented_unsafe_blocks)]

#[macro_use]
mod abi;
mod account_secret;
mod bls12_381;
#[cfg(feature = "bn254")]
mod bn254;
mod curve;
mod mlkem_delivery;
mod ops;
mod registry;
pub use account_secret::*;
pub use mlkem_delivery::*;

pub use abi::{
    CurvyBytes, CurvyErrorCode, CurvyStatus, curvy_bytes_free, curvy_last_error,
    curvy_last_error_code, curvy_last_error_value, curvy_string_free,
};
pub use bls12_381::*;
#[cfg(feature = "bn254")]
pub use bn254::*;

use std::ffi::c_char;

use abi::{guard, string_out};

/// Returns the boundary version shared with `curvy-wasm`.
#[unsafe(no_mangle)]
#[must_use]
pub extern "C" fn curvy_version(out: *mut *mut c_char) -> CurvyStatus {
    guard(out, || {
        string_out(env!("CARGO_PKG_VERSION").to_string(), out)
    })
}

/// Verifies that the native library is linked. Safe to call more than once.
#[unsafe(no_mangle)]
#[must_use]
pub extern "C" fn curvy_init() -> CurvyStatus {
    guard((), || CurvyStatus::Ok)
}
