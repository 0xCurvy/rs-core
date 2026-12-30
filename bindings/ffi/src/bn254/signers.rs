//! BN254 owned signing keys.
//!
//! A signer registry holds `Option<Box<T>>`: freeing a handle takes the key
//! out while holding the object lock, so an operation queued on the handle
//! observes an erased key and the key is dropped (and, by its `Drop`, wiped).

use std::convert::Infallible;
use std::ffi::c_char;
use std::fmt::Display;

use curvy_core::{
    eddsa::{ScalarSigningKey, Signature, ephemeral_pub_key_bytes},
    encoding::try_dec_to_u256,
    field::{Bn254Fr, fr_to_dec},
    witness::{NoteSigner, SeedNoteSigner},
};
use zeroize::Zeroizing;

use crate::abi::{CurvyStatus, bytes_in, free_status, guard, set_last_error, str_in, str_vec_out};
use crate::registry::Registry;

static SEED_SIGNERS: SignerRegistry<SeedNoteSigner> = SignerRegistry::new();
static SCALAR_SIGNERS: SignerRegistry<ScalarSigningKey> = SignerRegistry::new();

/// The registry of one signer type.
type SignerRegistry<T> = Registry<Option<Box<T>>>;

/// Copies a 32-byte key out of caller memory into storage that is wiped on drop.
///
/// # Safety
/// `input`/`len` must describe a readable region.
unsafe fn key_bytes(input: *const u8, len: usize) -> Result<Zeroizing<[u8; 32]>, CurvyStatus> {
    if len != 32 {
        set_last_error("key must contain exactly 32 bytes");
        return Err(CurvyStatus::InvalidArgument);
    }
    // SAFETY: the caller's pointers, valid as `# Safety` states.
    let input = unsafe { bytes_in(input, len) }?;
    let mut bytes = Zeroizing::new([0_u8; 32]);
    bytes.copy_from_slice(input);
    Ok(bytes)
}

/// Records `error` and returns [`CurvyStatus::InvalidArgument`].
fn invalid_argument(error: impl Display) -> CurvyStatus {
    set_last_error(error.to_string());
    CurvyStatus::InvalidArgument
}

/// Records the unknown-handle message and returns [`CurvyStatus::InvalidHandle`].
fn unknown_handle() -> CurvyStatus {
    set_last_error("unknown or freed signer handle");
    CurvyStatus::InvalidHandle
}

/// Imports a 32-byte key with `build` and registers the signer. The caller owns
/// the input and may wipe it after return; the out-pointer is validated first.
///
/// # Safety
/// `key`/`len` must describe a readable region; `out` points to writable handle
/// storage.
unsafe fn new_signer<T, E: Display>(
    registry: &'static SignerRegistry<T>,
    key: *const u8,
    len: usize,
    out: *mut u64,
    build: impl FnOnce(&[u8; 32]) -> Result<T, E>,
) -> CurvyStatus {
    guard(out, || {
        // SAFETY: the caller's pointers, valid as `# Safety` states.
        let bytes = match unsafe { key_bytes(key, len) } {
            Ok(bytes) => bytes,
            Err(status) => return status,
        };
        let signer = match build(&bytes) {
            Ok(signer) => Box::new(signer),
            Err(error) => return invalid_argument(error),
        };
        let handle = registry.insert(Some(signer));
        // SAFETY: the caller's pointers, valid as `# Safety` states.
        unsafe { std::ptr::write_unaligned(out, handle) };
        CurvyStatus::Ok
    })
}

/// Erases and frees a signer after its active operation completes.
fn free_signer<T>(registry: &SignerRegistry<T>, handle: u64) -> CurvyStatus {
    guard((), || {
        free_status(registry.remove_with(handle, |key| drop(key.take())))
    })
}

/// Runs `body` on the signer of `handle`; an unknown or freed handle is
/// [`CurvyStatus::InvalidHandle`]. The caller provides the guard.
fn with_signer<T>(
    registry: &SignerRegistry<T>,
    handle: u64,
    body: impl FnOnce(&T) -> CurvyStatus,
) -> CurvyStatus {
    registry
        .with(handle, |key| {
            key.as_deref().map_or_else(unknown_handle, body)
        })
        .unwrap_or_else(unknown_handle)
}

fn signature_out(signature: Signature, out: *mut *mut c_char) -> CurvyStatus {
    str_vec_out(
        vec![
            fr_to_dec(&signature.r8.0),
            fr_to_dec(&signature.r8.1),
            signature.s.to_string(),
        ],
        out,
    )
}

/// Imports a 32-byte seed. The caller owns the input and may wipe it after return.
/// # Safety
/// `seed` is readable for `len` bytes; `out` points to writable handle storage.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_seed_signer_new(
    seed: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    // SAFETY: this function's contract is that of the body it calls.
    unsafe {
        new_signer(&SEED_SIGNERS, seed, len, out, |bytes| {
            Ok::<_, Infallible>(SeedNoteSigner::from_bytes(*bytes))
        })
    }
}

/// Imports a canonical nonzero 32-byte little-endian scalar.
/// The caller owns the input and may wipe it after return.
/// # Safety
/// `scalar` is readable for `len` bytes; `out` points to writable handle storage.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_scalar_signer_new(
    scalar: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    // SAFETY: this function's contract is that of the body it calls.
    unsafe {
        new_signer(&SCALAR_SIGNERS, scalar, len, out, |bytes| {
            ScalarSigningKey::from_le_bytes(*bytes)
        })
    }
}

/// Erases and frees an owned seed signer after its active operation completes.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub extern "C" fn curvy_seed_signer_free(handle: u64) -> CurvyStatus {
    free_signer(&SEED_SIGNERS, handle)
}

/// Erases and frees an owned scalar signer after its active operation completes.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub extern "C" fn curvy_scalar_signer_free(handle: u64) -> CurvyStatus {
    free_signer(&SCALAR_SIGNERS, handle)
}

/// Returns `[x, y]` as a JSON array of decimal strings.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with `curvy_string_free`.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_seed_signer_public_key(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(out, || {
        with_signer(&SEED_SIGNERS, handle, |key| {
            let (x, y) = key.public_key();
            str_vec_out(vec![fr_to_dec(&x), fr_to_dec(&y)], out)
        })
    })
}

/// Returns `[x, y]` as a JSON array of decimal strings.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with `curvy_string_free`.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_scalar_signer_public_key(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(out, || {
        with_signer(&SCALAR_SIGNERS, handle, |key| {
            let public = key.verifying_key();
            str_vec_out(vec![fr_to_dec(&public.x()), fr_to_dec(&public.y())], out)
        })
    })
}

/// Signs an unsigned decimal message below `2^256`, returning `[R8.x, R8.y, S]` as JSON.
/// # Safety
/// `message` is NUL-terminated UTF-8; `out` is writable string-pointer storage.
/// Free output with `curvy_string_free`.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_seed_signer_sign(
    handle: u64,
    message: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(out, || {
        // SAFETY: the caller's pointers, valid as `# Safety` states.
        let message = match unsafe { str_in(message) } {
            Ok(message) => message,
            Err(status) => return status,
        };
        let message = match try_dec_to_u256(message) {
            Ok(message) => message,
            Err(error) => return invalid_argument(error),
        };
        with_signer(&SEED_SIGNERS, handle, |key| {
            signature_out(key.sign_raw(&message), out)
        })
    })
}

/// Signs a canonical decimal BN254 field message, returning `[R8.x, R8.y, S]` as JSON.
/// # Safety
/// `message` is NUL-terminated UTF-8; `out` is writable string-pointer storage.
/// Free output with `curvy_string_free`.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_scalar_signer_sign(
    handle: u64,
    message: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(out, || {
        // SAFETY: the caller's pointers, valid as `# Safety` states.
        let message = match unsafe { str_in(message) } {
            Ok(message) => message,
            Err(status) => return status,
        };
        let message = match Bn254Fr::try_from_dec(message) {
            Ok(message) => message,
            Err(error) => return invalid_argument(error),
        };
        with_signer(&SCALAR_SIGNERS, handle, |key| {
            match key.sign_curvy_v1(message) {
                Ok(signature) => signature_out(signature.to_signature(), out),
                Err(error) => {
                    set_last_error(error.to_string());
                    CurvyStatus::Error
                }
            }
        })
    })
}

/// Returns `[x, y]` for a raw 32-byte little-endian scalar, including zero.
/// # Safety
/// `scalar` is readable for `len` bytes; `out` is writable string-pointer storage.
/// Free output with `curvy_string_free`.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_ephemeral_pub_key_bytes(
    scalar: *const u8,
    len: usize,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(out, || {
        // SAFETY: the caller's pointers, valid as `# Safety` states.
        let bytes = match unsafe { key_bytes(scalar, len) } {
            Ok(bytes) => bytes,
            Err(status) => return status,
        };
        let (x, y) = ephemeral_pub_key_bytes(&bytes);
        str_vec_out(vec![fr_to_dec(&x), fr_to_dec(&y)], out)
    })
}
