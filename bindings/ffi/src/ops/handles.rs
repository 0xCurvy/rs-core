//! Handle construction, lookup and scalar out-parameters shared by the
//! stateful objects.
//!
//! A constructor validates its out-pointer
//! before it builds anything or registers a handle, so a rejected call leaves no
//! unreachable object behind.

use crate::abi::{CurvyStatus, Failure, Outputs, guard, set_last_error, write_out};
use crate::registry::Registry;

/// Writes a handle to `out`.
pub fn handle_out(handle: u64, out: *mut u64) -> CurvyStatus {
    write_out(out, handle)
}

/// Writes a `u32` to `out`.
pub fn u32_out(value: u32, out: *mut u32) -> CurvyStatus {
    write_out(out, value)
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
    guard(out, || match build() {
        Ok(value) => handle_out(registry.insert(value), out),
        Err(failure) => failure.report(),
    })
}

fn unknown_handle(handle: u64) -> CurvyStatus {
    set_last_error(format!("unknown or freed handle {handle}"));
    CurvyStatus::InvalidHandle
}

/// Runs `body` on the object of `handle`. An unknown handle is
/// [`CurvyStatus::InvalidHandle`]. `out` is what `finish` writes to; a null one
/// is refused before `body` runs.
pub fn with_handle<T, R>(
    out: impl Outputs,
    registry: &Registry<T>,
    handle: u64,
    body: impl FnOnce(&T) -> Result<R, Failure>,
    finish: impl FnOnce(R) -> CurvyStatus,
) -> CurvyStatus {
    guard(out, || match registry.with(handle, body) {
        None => unknown_handle(handle),
        Some(Ok(value)) => finish(value),
        Some(Err(failure)) => failure.report(),
    })
}

/// [`with_handle`] with exclusive access.
pub fn with_handle_mut<T, R>(
    out: impl Outputs,
    registry: &Registry<T>,
    handle: u64,
    body: impl FnOnce(&mut T) -> Result<R, Failure>,
    finish: impl FnOnce(R) -> CurvyStatus,
) -> CurvyStatus {
    guard(out, || match registry.with_mut(handle, body) {
        None => unknown_handle(handle),
        Some(Ok(value)) => finish(value),
        Some(Err(failure)) => failure.report(),
    })
}

/// Runs `body` on the live object of `handle` in a registry that erases on free.
/// An unknown or freed handle is [`CurvyStatus::InvalidHandle`]. The caller
/// provides the guard.
pub fn with_live<T>(
    registry: &Registry<Option<T>>,
    handle: u64,
    what: &str,
    body: impl FnOnce(&mut T) -> CurvyStatus,
) -> CurvyStatus {
    registry
        .with_mut(handle, |value| value.as_mut().map(body))
        .flatten()
        .unwrap_or_else(|| {
            set_last_error(format!("unknown or freed {what} handle"));
            CurvyStatus::InvalidHandle
        })
}
