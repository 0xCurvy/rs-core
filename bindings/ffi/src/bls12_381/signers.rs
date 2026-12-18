//! BLS12-381 owned Jubjub signing keys.

use std::ffi::c_char;

use curvy_core::bls12_381::eddsa::{
    NoteSigner, ScalarSigningKey, SeedNoteSigner, message_from_dec,
};

use crate::abi::{CurvyStatus, guard, set_last_error, str_in, str_vec_out};
use crate::ops::signers::{SignerRegistry, free_signer, invalid_argument, new_signer, with_signer};

static SEED_SIGNERS: SignerRegistry<SeedNoteSigner> = SignerRegistry::new();
static SCALAR_SIGNERS: SignerRegistry<ScalarSigningKey> = SignerRegistry::new();

/// Writes the signer's public key as `[x, y]`.
fn public_key<T: NoteSigner>(
    registry: &SignerRegistry<T>,
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        with_signer(registry, handle, |signer| {
            let (x, y) = signer.public_key().to_dec();
            str_vec_out(vec![x, y], out)
        })
    })
}

/// Signs a canonical field-element decimal and writes `[R8.x, R8.y, S]`. The
/// message is parsed before the handle is looked up.
///
/// # Safety
/// `message` must be a NUL-terminated UTF-8 string.
unsafe fn sign<T: NoteSigner>(
    registry: &SignerRegistry<T>,
    handle: u64,
    message: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let message = match unsafe { str_in(message) } {
            Ok(message) => message,
            Err(status) => return status,
        };
        let message = match message_from_dec(message) {
            Ok(message) => message,
            Err(error) => return invalid_argument(error),
        };
        with_signer(registry, handle, |signer| match signer.sign(message) {
            Ok(signature) => str_vec_out(signature.to_dec().into(), out),
            Err(error) => {
                set_last_error(error.to_string());
                CurvyStatus::Error
            }
        })
    })
}

/// Imports a 32-byte seed whose derived secret scalar is non-zero. The caller
/// owns the input and may wipe it after return.
/// # Safety
/// `seed` is readable for `len` bytes; `out` points to writable handle storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_seed_signer_new(
    seed: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    unsafe { new_signer(&SEED_SIGNERS, seed, len, out, SeedNoteSigner::from_bytes) }
}

/// Imports a canonical nonzero 32-byte little-endian scalar below the Jubjub
/// subgroup order. The caller owns the input and may wipe it after return.
/// # Safety
/// `scalar` is readable for `len` bytes; `out` points to writable handle storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_scalar_signer_new(
    scalar: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    unsafe {
        new_signer(
            &SCALAR_SIGNERS,
            scalar,
            len,
            out,
            ScalarSigningKey::from_le_bytes,
        )
    }
}

/// Erases and frees an owned seed signer after its active operation completes.
#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_seed_signer_free(handle: u64) -> CurvyStatus {
    free_signer(&SEED_SIGNERS, handle)
}

/// Erases and frees an owned scalar signer after its active operation completes.
#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_scalar_signer_free(handle: u64) -> CurvyStatus {
    free_signer(&SCALAR_SIGNERS, handle)
}

/// Returns `[x, y]` as a JSON array of decimal strings.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_seed_signer_public_key(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    public_key(&SEED_SIGNERS, handle, out)
}

/// Returns `[x, y]` as a JSON array of decimal strings.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_scalar_signer_public_key(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    public_key(&SCALAR_SIGNERS, handle, out)
}

/// Signs a canonical decimal field-element message, returning `[R8.x, R8.y, S]`
/// as JSON.
/// # Safety
/// `message` is NUL-terminated UTF-8; `out` is writable string-pointer storage.
/// Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_seed_signer_sign(
    handle: u64,
    message: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    unsafe { sign(&SEED_SIGNERS, handle, message, out) }
}

/// Signs a canonical decimal field-element message, returning `[R8.x, R8.y, S]`
/// as JSON.
/// # Safety
/// `message` is NUL-terminated UTF-8; `out` is writable string-pointer storage.
/// Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_scalar_signer_sign(
    handle: u64,
    message: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    unsafe { sign(&SCALAR_SIGNERS, handle, message, out) }
}
