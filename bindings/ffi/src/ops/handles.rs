//! Handle construction, lookup and scalar out-parameters shared by the
//! stateful objects.
//!
//! Out-pointers are written unaligned. A constructor validates its out-pointer
//! before it builds anything or registers a handle, so a rejected call leaves no
//! unreachable object behind.

use crate::abi::{CurvyStatus, Failure, guard, null_output, set_last_error};
use crate::registry::Registry;

/// Writes a handle to `out`.
pub fn handle_out(handle: u64, out: *mut u64) -> CurvyStatus {
    if out.is_null() {
        return null_output();
    }
    unsafe { std::ptr::write_unaligned(out, handle) };
    CurvyStatus::Ok
}

/// Writes a `u32` to `out`.
pub fn u32_out(value: u32, out: *mut u32) -> CurvyStatus {
    if out.is_null() {
        return null_output();
    }
    unsafe { std::ptr::write_unaligned(out, value) };
    CurvyStatus::Ok
}

/// Writes a count to `out`, which is a `u32`.
pub fn usize_out(value: usize, out: *mut u32) -> CurvyStatus {
    u32_out(value as u32, out)
}

/// Builds an object and registers it, after validating the out-pointer.
pub fn construct<T>(
    registry: &'static Registry<T>,
    build: impl FnOnce() -> Result<T, Failure>,
    out: *mut u64,
) -> CurvyStatus {
    guard(|| {
        if out.is_null() {
            return null_output();
        }
        match build() {
            Ok(value) => handle_out(registry.insert(value), out),
            Err(failure) => failure.report(),
        }
    })
}

fn unknown_handle(handle: u64) -> CurvyStatus {
    set_last_error(format!("unknown or freed handle {handle}"));
    CurvyStatus::InvalidHandle
}

/// Runs `body` on the object of `handle`. An unknown handle is
/// [`CurvyStatus::InvalidHandle`].
pub fn with_handle<T, R>(
    registry: &Registry<T>,
    handle: u64,
    body: impl FnOnce(&T) -> Result<R, Failure>,
    finish: impl FnOnce(R) -> CurvyStatus,
) -> CurvyStatus {
    guard(|| match registry.with(handle, body) {
        None => unknown_handle(handle),
        Some(Ok(value)) => finish(value),
        Some(Err(failure)) => failure.report(),
    })
}

/// [`with_handle`] with exclusive access.
pub fn with_handle_mut<T, R>(
    registry: &Registry<T>,
    handle: u64,
    body: impl FnOnce(&mut T) -> Result<R, Failure>,
    finish: impl FnOnce(R) -> CurvyStatus,
) -> CurvyStatus {
    guard(|| match registry.with_mut(handle, body) {
        None => unknown_handle(handle),
        Some(Ok(value)) => finish(value),
        Some(Err(failure)) => failure.report(),
    })
}
