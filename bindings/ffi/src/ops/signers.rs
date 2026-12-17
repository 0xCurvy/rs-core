//! Owned signing-key handles.
//!
//! A signer registry holds `Option<Box<T>>`: freeing a handle takes the key
//! out while holding the object lock, so an operation queued on the handle
//! observes an erased key and the key is dropped (and, by its `Drop`, wiped).

use std::fmt::Display;

use zeroize::Zeroizing;

use crate::abi::{CurvyStatus, bytes_in, free_status, guard, null_output, set_last_error};
use crate::registry::Registry;

/// The registry of one signer type.
pub(crate) type SignerRegistry<T> = Registry<Option<Box<T>>>;

/// Copies a 32-byte key out of caller memory into storage that is wiped on drop.
///
/// # Safety
/// `input`/`len` must describe a readable region.
pub(crate) unsafe fn key_bytes(
    input: *const u8,
    len: usize,
) -> Result<Zeroizing<[u8; 32]>, CurvyStatus> {
    if len != 32 {
        set_last_error("key must contain exactly 32 bytes");
        return Err(CurvyStatus::InvalidArgument);
    }
    let input = unsafe { bytes_in(input, len) }?;
    let mut bytes = Zeroizing::new([0_u8; 32]);
    bytes.copy_from_slice(input);
    Ok(bytes)
}

/// Records `error` and returns [`CurvyStatus::InvalidArgument`].
pub(crate) fn invalid_argument(error: impl Display) -> CurvyStatus {
    set_last_error(error.to_string());
    CurvyStatus::InvalidArgument
}

/// Records the unknown-handle message and returns [`CurvyStatus::InvalidHandle`].
pub(crate) fn unknown_handle() -> CurvyStatus {
    set_last_error("unknown or freed signer handle");
    CurvyStatus::InvalidHandle
}

/// Imports a 32-byte key with `build` and registers the signer. The caller owns
/// the input and may wipe it after return; the out-pointer is validated first.
///
/// # Safety
/// `key`/`len` must describe a readable region; `out` points to writable handle
/// storage.
pub(crate) unsafe fn new_signer<T, E: Display>(
    registry: &'static SignerRegistry<T>,
    key: *const u8,
    len: usize,
    out: *mut u64,
    build: impl FnOnce(&[u8; 32]) -> Result<T, E>,
) -> CurvyStatus {
    guard(|| {
        if out.is_null() {
            return null_output();
        }
        let bytes = match unsafe { key_bytes(key, len) } {
            Ok(bytes) => bytes,
            Err(status) => return status,
        };
        let signer = match build(&bytes) {
            Ok(signer) => Box::new(signer),
            Err(error) => return invalid_argument(error),
        };
        let handle = registry.insert(Some(signer));
        unsafe { std::ptr::write_unaligned(out, handle) };
        CurvyStatus::Ok
    })
}

/// Erases and frees a signer after its active operation completes.
pub(crate) fn free_signer<T>(registry: &SignerRegistry<T>, handle: u64) -> CurvyStatus {
    guard(|| free_status(registry.remove_with(handle, |key| drop(key.take()))))
}

/// Runs `body` on the signer of `handle`; an unknown or freed handle is
/// [`CurvyStatus::InvalidHandle`]. The caller provides the guard.
pub(crate) fn with_signer<T>(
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
