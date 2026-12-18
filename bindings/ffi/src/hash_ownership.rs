//! Hash note ownership: spend secret and nullifier key handles, owner hashes,
//! note ids and delivered notes.
//!
//! A spend secret or nullifier key lives behind a `u64` handle and is erased by
//! its `*_free` function. Field elements cross as canonical decimal strings
//! below the BN254 order; key bytes are 32-byte big-endian [`CurvyBytes`] (free
//! with `curvy_bytes_free`, which erases them). String outputs are freed with
//! `curvy_string_free`, which erases them.
#![allow(deprecated)]

use std::ffi::c_char;

use curvy_core::field::{Bn254Fr, Fr, fr_to_dec};
use curvy_core::hash_ownership::{self, NullifierKey, SpendSecret, delivered_note, domain_tags};

use crate::abi::{
    CurvyBytes, CurvyStatus, bytes_out, free_status, guard, null_output, set_last_error, str_in,
    str_vec_out, string_out,
};
use crate::account_secret::{fixed_in, with_secret};
use crate::registry::Registry;

static SPEND_SECRETS: Registry<Option<SpendSecret>> = Registry::new();
static NULLIFIER_KEYS: Registry<Option<NullifierKey>> = Registry::new();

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

fn insert_spend_secret(secret: SpendSecret, out: *mut u64) -> CurvyStatus {
    let handle = SPEND_SECRETS.insert(Some(secret));
    unsafe { std::ptr::write_unaligned(out, handle) };
    CurvyStatus::Ok
}

fn insert_nullifier_key(key: NullifierKey, out: *mut u64) -> CurvyStatus {
    let handle = NULLIFIER_KEYS.insert(Some(key));
    unsafe { std::ptr::write_unaligned(out, handle) };
    CurvyStatus::Ok
}

fn with_spend_secret(handle: u64, body: impl FnOnce(&SpendSecret) -> CurvyStatus) -> CurvyStatus {
    SPEND_SECRETS
        .with(handle, |secret| match secret.as_ref() {
            Some(secret) => body(secret),
            None => unknown_spend_secret(),
        })
        .unwrap_or_else(unknown_spend_secret)
}

fn with_nullifier_key(handle: u64, body: impl FnOnce(&NullifierKey) -> CurvyStatus) -> CurvyStatus {
    NULLIFIER_KEYS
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
unsafe fn field_in(ptr: *const c_char, argument: &str) -> Result<Fr, CurvyStatus> {
    let text = unsafe { str_in(ptr) }?;
    Bn254Fr::try_from_dec(text)
        .map(Bn254Fr::into_inner)
        .map_err(|_| invalid_argument(format!("{argument} is not a canonical BN254 field element")))
}

/// Builds the account's spend secret from an account secret handle.
/// # Safety
/// `out` points to writable handle storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_spend_secret_from_account_secret(
    account_secret: u64,
    out: *mut u64,
) -> CurvyStatus {
    guard(|| {
        if out.is_null() {
            return null_output();
        }
        with_secret(account_secret, |secret| {
            insert_spend_secret(SpendSecret::from_account_secret(secret), out)
        })
    })
}

/// Imports a spend secret from a canonical 32-byte big-endian field element;
/// returns `InvalidArgument` for any other bytes. The caller owns `bytes` and
/// should erase them after return.
/// # Safety
/// `bytes` is readable for `len` bytes; `out` points to writable handle storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_spend_secret_from_bytes(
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
                Ok(secret) => insert_spend_secret(secret, out),
                Err(error) => invalid_argument(error.to_string()),
            },
            Err(status) => status,
        }
    })
}

/// Erases and frees a spend secret after its active operation completes.
#[unsafe(no_mangle)]
pub extern "C" fn curvy_spend_secret_free(handle: u64) -> CurvyStatus {
    guard(|| free_status(SPEND_SECRETS.remove_with(handle, |secret| drop(secret.take()))))
}

/// Writes the spend secret as 32 big-endian bytes, the private witness of a
/// spend proof. `curvy_bytes_free` erases the output.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_spend_secret_to_bytes(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| with_spend_secret(handle, |secret| bytes_out(secret.to_bytes().to_vec(), out)))
}

/// Writes `pkHash = Poseidon(SK_DOMAIN, sk)` as a decimal string.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with
/// `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_spend_secret_pk_hash(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        with_spend_secret(handle, |secret| {
            string_out(fr_to_dec(&secret.pk_hash()), out)
        })
    })
}

/// Builds the nullifier key `nk = Poseidon(NK_DOMAIN, sk)` and writes its handle.
/// # Safety
/// `out` points to writable handle storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_spend_secret_nullifier_key(
    handle: u64,
    out: *mut u64,
) -> CurvyStatus {
    guard(|| {
        if out.is_null() {
            return null_output();
        }
        with_spend_secret(handle, |secret| {
            insert_nullifier_key(secret.nullifier_key(), out)
        })
    })
}

/// Imports a nullifier key from a canonical 32-byte big-endian field element;
/// returns `InvalidArgument` for any other bytes. The caller owns `bytes` and
/// should erase them after return.
/// # Safety
/// `bytes` is readable for `len` bytes; `out` points to writable handle storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_nullifier_key_from_bytes(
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
                Ok(key) => insert_nullifier_key(key, out),
                Err(error) => invalid_argument(error.to_string()),
            },
            Err(status) => status,
        }
    })
}

/// Erases and frees a nullifier key after its active operation completes.
#[unsafe(no_mangle)]
pub extern "C" fn curvy_nullifier_key_free(handle: u64) -> CurvyStatus {
    guard(|| free_status(NULLIFIER_KEYS.remove_with(handle, |key| drop(key.take()))))
}

/// Writes the nullifier key as 32 big-endian bytes, for a viewing-key export.
/// `curvy_bytes_free` erases the output.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_nullifier_key_to_bytes(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| with_nullifier_key(handle, |key| bytes_out(key.to_bytes().to_vec(), out)))
}

/// Writes `nullifier = Poseidon(NULLIFIER_DOMAIN, nk, noteId)` as a decimal
/// string, from a canonical decimal note id.
/// # Safety
/// `note_id` is a NUL-terminated UTF-8 decimal string; `out` points to writable
/// string-pointer storage. Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_nullifier_key_nullifier(
    handle: u64,
    note_id: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let note_id = match unsafe { field_in(note_id, "noteId") } {
            Ok(note_id) => note_id,
            Err(status) => return status,
        };
        with_nullifier_key(handle, |key| {
            string_out(fr_to_dec(&key.nullifier(note_id)), out)
        })
    })
}

/// Writes the five BN254 domain tags as a JSON array of decimal strings:
/// `[spendSecret, nullifierKey, owner, noteId, nullifier]`.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with
/// `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_hash_ownership_domain_tags(out: *mut *mut c_char) -> CurvyStatus {
    guard(|| {
        let tags = domain_tags();
        str_vec_out(
            [
                tags.spend_secret,
                tags.nullifier_key,
                tags.owner,
                tags.note_id,
                tags.nullifier,
            ]
            .iter()
            .map(fr_to_dec)
            .collect(),
            out,
        )
    })
}

/// Writes `ownerHash = Poseidon(OWNER_DOMAIN, pkHash, sharedSecret)` from
/// canonical decimal field elements.
/// # Safety
/// The inputs are NUL-terminated UTF-8 decimal strings; `out` points to
/// writable string-pointer storage. Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_hash_ownership_owner_hash(
    pk_hash: *const c_char,
    shared_secret: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let inputs = unsafe {
            (
                field_in(pk_hash, "pkHash"),
                field_in(shared_secret, "sharedSecret"),
            )
        };
        match inputs {
            (Ok(pk_hash), Ok(shared_secret)) => string_out(
                fr_to_dec(&hash_ownership::owner_hash(pk_hash, shared_secret)),
                out,
            ),
            (Err(status), _) | (_, Err(status)) => status,
        }
    })
}

/// Writes `noteId = Poseidon(NOTE_ID_DOMAIN, ownerHash, amount, token)` from
/// canonical decimal field elements.
/// # Safety
/// The inputs are NUL-terminated UTF-8 decimal strings; `out` points to
/// writable string-pointer storage. Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_hash_ownership_note_id(
    owner_hash: *const c_char,
    amount: *const c_char,
    token: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let inputs = unsafe {
            (
                field_in(owner_hash, "ownerHash"),
                field_in(amount, "amount"),
                field_in(token, "token"),
            )
        };
        match inputs {
            (Ok(owner_hash), Ok(amount), Ok(token)) => string_out(
                fr_to_dec(&hash_ownership::note_id(owner_hash, amount, token)),
                out,
            ),
            (Err(status), _, _) | (_, Err(status), _) | (_, _, Err(status)) => status,
        }
    })
}

/// Writes `[sharedSecret, ownerHash, noteId]` as decimal strings for an output
/// delivered to the holder of `pk_hash`: `note_secret` is the 32-byte note
/// secret of a delivery (first two bytes zero), `amount` its decimal amount
/// below 2^128 and `token` the token's canonical decimal field element. A
/// received output is a note only when `noteId` equals the note id on chain.
/// # Safety
/// `pk_hash`, `amount` and `token` are NUL-terminated UTF-8 decimal strings;
/// `note_secret` is readable for `len` bytes; `out` points to writable
/// string-pointer storage. Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_hash_ownership_delivered_note(
    pk_hash: *const c_char,
    note_secret: *const u8,
    len: usize,
    amount: *const c_char,
    token: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let pk_hash = match unsafe { field_in(pk_hash, "pkHash") } {
            Ok(pk_hash) => pk_hash,
            Err(status) => return status,
        };
        let note_secret = match unsafe { fixed_in::<32>(note_secret, len, "note secret") } {
            Ok(note_secret) => note_secret,
            Err(status) => return status,
        };
        let amount = match unsafe { str_in(amount) } {
            Ok(text)
                if !text.is_empty()
                    && text.len() <= 39
                    && text.bytes().all(|b| b.is_ascii_digit()) =>
            {
                match text.parse::<u128>() {
                    Ok(amount) => amount,
                    Err(_) => {
                        return invalid_argument("amount must be a decimal string below 2^128");
                    }
                }
            }
            Ok(_) => return invalid_argument("amount must be a decimal string below 2^128"),
            Err(status) => return status,
        };
        let token = match unsafe { field_in(token, "token") } {
            Ok(token) => token,
            Err(status) => return status,
        };
        match delivered_note(pk_hash, &note_secret, amount, token) {
            Ok(note) => str_vec_out(
                vec![
                    fr_to_dec(&note.shared_secret),
                    fr_to_dec(&note.owner_hash),
                    fr_to_dec(&note.note_id),
                ],
                out,
            ),
            Err(error) => invalid_argument(error.to_string()),
        }
    })
}
