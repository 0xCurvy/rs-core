//! Hash note ownership bodies over a curve's scalar field: spend secret and
//! nullifier key handles, owner hashes, note ids and delivered notes.
//!
//! A spend secret or nullifier key lives behind a `u64` handle of its curve's
//! registries. Field elements cross as canonical decimal strings below the
//! curve's scalar modulus, key bytes as canonical 32-byte big-endian values;
//! nothing is reduced.

use std::ffi::c_char;

use curvy_core::protocol::field::{CanonicalFr, ProtocolField, to_dec};
use curvy_core::protocol::hash_ownership::{self, NullifierKey, SpendSecret};

use crate::abi::{
    CurvyBytes, CurvyStatus, bytes_out, free_status, guard, null_output, set_last_error, str_in,
    str_vec_out, string_out,
};
use crate::account_secret::{fixed_in, with_secret};
use crate::curve::Curve;
use crate::registry::Registry;

/// The handle registries of the spend secrets and nullifier keys of one field.
pub struct HashOwnershipRegistries<F: ProtocolField> {
    spend_secrets: Registry<Option<SpendSecret<F>>>,
    nullifier_keys: Registry<Option<NullifierKey<F>>>,
}

impl<F: ProtocolField> HashOwnershipRegistries<F> {
    pub const fn new() -> Self {
        Self {
            spend_secrets: Registry::new(),
            nullifier_keys: Registry::new(),
        }
    }
}

impl<F: ProtocolField> Default for HashOwnershipRegistries<F> {
    fn default() -> Self {
        Self::new()
    }
}

fn invalid_argument(message: impl Into<String>) -> CurvyStatus {
    set_last_error(message);
    CurvyStatus::InvalidArgument
}

fn unknown_spend_secret() -> CurvyStatus {
    set_last_error("unknown or freed spend secret handle");
    CurvyStatus::InvalidHandle
}

fn unknown_nullifier_key() -> CurvyStatus {
    set_last_error("unknown or freed nullifier key handle");
    CurvyStatus::InvalidHandle
}

fn insert_spend_secret<C: Curve>(secret: SpendSecret<C::Field>, out: *mut u64) -> CurvyStatus {
    let handle = C::hash_ownership().spend_secrets.insert(Some(secret));
    unsafe { std::ptr::write_unaligned(out, handle) };
    CurvyStatus::Ok
}

fn insert_nullifier_key<C: Curve>(key: NullifierKey<C::Field>, out: *mut u64) -> CurvyStatus {
    let handle = C::hash_ownership().nullifier_keys.insert(Some(key));
    unsafe { std::ptr::write_unaligned(out, handle) };
    CurvyStatus::Ok
}

fn with_spend_secret<C: Curve>(
    handle: u64,
    body: impl FnOnce(&SpendSecret<C::Field>) -> CurvyStatus,
) -> CurvyStatus {
    C::hash_ownership()
        .spend_secrets
        .with(handle, |secret| match secret.as_ref() {
            Some(secret) => body(secret),
            None => unknown_spend_secret(),
        })
        .unwrap_or_else(unknown_spend_secret)
}

fn with_nullifier_key<C: Curve>(
    handle: u64,
    body: impl FnOnce(&NullifierKey<C::Field>) -> CurvyStatus,
) -> CurvyStatus {
    C::hash_ownership()
        .nullifier_keys
        .with(handle, |key| match key.as_ref() {
            Some(key) => body(key),
            None => unknown_nullifier_key(),
        })
        .unwrap_or_else(unknown_nullifier_key)
}

/// Parses a NUL-terminated canonical decimal field element.
///
/// # Safety
/// `ptr` is null or a NUL-terminated UTF-8 string.
unsafe fn field_in<C: Curve>(ptr: *const c_char, argument: &str) -> Result<C::Field, CurvyStatus> {
    let text = unsafe { str_in(ptr) }?;
    CanonicalFr::<C::Field>::try_from_dec(text)
        .map(CanonicalFr::into_inner)
        .map_err(|_| {
            invalid_argument(format!(
                "{argument} is not a canonical {} field element",
                C::NAME
            ))
        })
}

/// Parses a NUL-terminated decimal amount below 2^128.
///
/// # Safety
/// `ptr` is null or a NUL-terminated UTF-8 string.
unsafe fn amount_in(ptr: *const c_char) -> Result<u128, CurvyStatus> {
    const MESSAGE: &str = "amount must be a decimal string below 2^128";
    let text = unsafe { str_in(ptr) }?;
    if text.is_empty() || text.len() > 39 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid_argument(MESSAGE));
    }
    text.parse::<u128>().map_err(|_| invalid_argument(MESSAGE))
}

/// # Safety
/// `out` points to writable handle storage.
pub(crate) unsafe fn spend_secret_from_account_secret<C: Curve>(
    account_secret: u64,
    out: *mut u64,
) -> CurvyStatus {
    guard(|| {
        if out.is_null() {
            return null_output();
        }
        with_secret(account_secret, |secret| {
            insert_spend_secret::<C>(SpendSecret::from_account_secret(secret), out)
        })
    })
}

/// # Safety
/// `bytes` is readable for `len` bytes; `out` points to writable handle storage.
pub(crate) unsafe fn spend_secret_from_bytes<C: Curve>(
    bytes: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    guard(|| {
        if out.is_null() {
            return null_output();
        }
        match unsafe { fixed_in::<32>(bytes, len, "spend secret") } {
            Ok(bytes) => match SpendSecret::from_bytes(&bytes) {
                Ok(secret) => insert_spend_secret::<C>(secret, out),
                Err(error) => invalid_argument(error.to_string()),
            },
            Err(status) => status,
        }
    })
}

pub(crate) fn spend_secret_free<C: Curve>(handle: u64) -> CurvyStatus {
    guard(|| {
        free_status(
            C::hash_ownership()
                .spend_secrets
                .remove_with(handle, |secret| drop(secret.take())),
        )
    })
}

/// # Safety
/// `out` points to writable `CurvyBytes`.
pub(crate) unsafe fn spend_secret_to_bytes<C: Curve>(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| with_spend_secret::<C>(handle, |secret| bytes_out(secret.to_bytes().to_vec(), out)))
}

/// # Safety
/// `out` points to writable string-pointer storage.
pub(crate) unsafe fn spend_secret_pk_hash<C: Curve>(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| with_spend_secret::<C>(handle, |secret| string_out(to_dec(&secret.pk_hash()), out)))
}

/// # Safety
/// `out` points to writable handle storage.
pub(crate) unsafe fn spend_secret_nullifier_key<C: Curve>(
    handle: u64,
    out: *mut u64,
) -> CurvyStatus {
    guard(|| {
        if out.is_null() {
            return null_output();
        }
        with_spend_secret::<C>(handle, |secret| {
            insert_nullifier_key::<C>(secret.nullifier_key(), out)
        })
    })
}

/// # Safety
/// `bytes` is readable for `len` bytes; `out` points to writable handle storage.
pub(crate) unsafe fn nullifier_key_from_bytes<C: Curve>(
    bytes: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    guard(|| {
        if out.is_null() {
            return null_output();
        }
        match unsafe { fixed_in::<32>(bytes, len, "nullifier key") } {
            Ok(bytes) => match NullifierKey::from_bytes(&bytes) {
                Ok(key) => insert_nullifier_key::<C>(key, out),
                Err(error) => invalid_argument(error.to_string()),
            },
            Err(status) => status,
        }
    })
}

pub(crate) fn nullifier_key_free<C: Curve>(handle: u64) -> CurvyStatus {
    guard(|| {
        free_status(
            C::hash_ownership()
                .nullifier_keys
                .remove_with(handle, |key| drop(key.take())),
        )
    })
}

/// # Safety
/// `out` points to writable `CurvyBytes`.
pub(crate) unsafe fn nullifier_key_to_bytes<C: Curve>(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| with_nullifier_key::<C>(handle, |key| bytes_out(key.to_bytes().to_vec(), out)))
}

/// # Safety
/// `note_id` is a NUL-terminated UTF-8 decimal string; `out` points to writable
/// string-pointer storage.
pub(crate) unsafe fn nullifier_key_nullifier<C: Curve>(
    handle: u64,
    note_id: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let note_id = match unsafe { field_in::<C>(note_id, "noteId") } {
            Ok(note_id) => note_id,
            Err(status) => return status,
        };
        with_nullifier_key::<C>(handle, |key| {
            string_out(to_dec(&key.nullifier(note_id)), out)
        })
    })
}

/// # Safety
/// `out` points to writable string-pointer storage.
pub(crate) unsafe fn domain_tags<C: Curve>(out: *mut *mut c_char) -> CurvyStatus {
    guard(|| {
        let tags = hash_ownership::domain_tags::<C::Field>();
        str_vec_out(
            [
                tags.spend_secret,
                tags.nullifier_key,
                tags.owner,
                tags.note_id,
                tags.nullifier,
            ]
            .iter()
            .map(to_dec)
            .collect(),
            out,
        )
    })
}

/// # Safety
/// The inputs are NUL-terminated UTF-8 decimal strings; `out` points to
/// writable string-pointer storage.
pub(crate) unsafe fn owner_hash<C: Curve>(
    pk_hash: *const c_char,
    shared_secret: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let inputs = unsafe {
            (
                field_in::<C>(pk_hash, "pkHash"),
                field_in::<C>(shared_secret, "sharedSecret"),
            )
        };
        match inputs {
            (Ok(pk_hash), Ok(shared_secret)) => string_out(
                to_dec(&hash_ownership::owner_hash(pk_hash, shared_secret)),
                out,
            ),
            (Err(status), _) | (_, Err(status)) => status,
        }
    })
}

/// # Safety
/// The inputs are NUL-terminated UTF-8 decimal strings; `out` points to
/// writable string-pointer storage.
pub(crate) unsafe fn note_id<C: Curve>(
    owner_hash: *const c_char,
    amount: *const c_char,
    token: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let inputs = unsafe {
            (
                field_in::<C>(owner_hash, "ownerHash"),
                field_in::<C>(amount, "amount"),
                field_in::<C>(token, "token"),
            )
        };
        match inputs {
            (Ok(owner_hash), Ok(amount), Ok(token)) => string_out(
                to_dec(&hash_ownership::note_id(owner_hash, amount, token)),
                out,
            ),
            (Err(status), _, _) | (_, Err(status), _) | (_, _, Err(status)) => status,
        }
    })
}

/// # Safety
/// `pk_hash`, `amount` and `token` are NUL-terminated UTF-8 decimal strings;
/// `note_secret` is readable for `len` bytes; `out` points to writable
/// string-pointer storage.
pub(crate) unsafe fn delivered_note<C: Curve>(
    pk_hash: *const c_char,
    note_secret: *const u8,
    len: usize,
    amount: *const c_char,
    token: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let pk_hash = match unsafe { field_in::<C>(pk_hash, "pkHash") } {
            Ok(pk_hash) => pk_hash,
            Err(status) => return status,
        };
        let note_secret = match unsafe { fixed_in::<32>(note_secret, len, "note secret") } {
            Ok(note_secret) => note_secret,
            Err(status) => return status,
        };
        let amount = match unsafe { amount_in(amount) } {
            Ok(amount) => amount,
            Err(status) => return status,
        };
        let token = match unsafe { field_in::<C>(token, "token") } {
            Ok(token) => token,
            Err(status) => return status,
        };
        match hash_ownership::delivered_note(pk_hash, &note_secret, amount, token) {
            Ok(note) => str_vec_out(
                vec![
                    to_dec(&note.shared_secret),
                    to_dec(&note.owner_hash),
                    to_dec(&note.note_id),
                ],
                out,
            ),
            Err(error) => invalid_argument(error.to_string()),
        }
    })
}
