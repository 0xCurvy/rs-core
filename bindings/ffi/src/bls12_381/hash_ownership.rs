//! Hash note ownership: spend key and nullifier key handles, owner hashes, note
//! ids and delivered notes.
//!
//! A spend key or nullifier key lives behind a `u64` handle and is erased by its
//! `*_free` function. Only the circuit input of a spend or a recovery holds the spend
//! key, and no function returns the nullifier key. Field elements cross as
//! canonical decimal strings below the BLS12-381 scalar modulus; nothing is
//! reduced. String outputs are freed with `curvy_string_free`, which erases them.

use std::ffi::c_char;

use curvy_core::bls12_381::field::{Bls12381Fr, Fr, fr_to_dec};
use curvy_core::bls12_381::hash_ownership::{self, InvalidNote, NullifierKey, SpendKey};
use curvy_core::mlkem_delivery::amount_from_dec;

use crate::abi::{
    CurvyStatus, free_status, guard, null_output, set_last_error, str_in, str_vec_out, string_out,
};
use crate::account_secret::{fixed_in, with_secret};
use crate::registry::Registry;

static SPEND_KEYS: Registry<Option<SpendKey>> = Registry::new();
static NULLIFIER_KEYS: Registry<Option<NullifierKey>> = Registry::new();

pub(super) fn invalid_argument(message: impl Into<String>) -> CurvyStatus {
    set_last_error(message);
    CurvyStatus::InvalidArgument
}

fn unknown_spend_key() -> CurvyStatus {
    set_last_error("unknown or freed spend key handle");
    CurvyStatus::InvalidHandle
}

fn unknown_nullifier_key() -> CurvyStatus {
    set_last_error("unknown or freed nullifier key handle");
    CurvyStatus::InvalidHandle
}

pub(super) fn with_spend_key(
    handle: u64,
    body: impl FnOnce(&SpendKey) -> CurvyStatus,
) -> CurvyStatus {
    SPEND_KEYS
        .with(handle, |key| match key.as_ref() {
            Some(key) => body(key),
            None => unknown_spend_key(),
        })
        .unwrap_or_else(unknown_spend_key)
}

/// Parses a NUL-terminated canonical decimal field element.
///
/// # Safety
/// `ptr` is null or a NUL-terminated UTF-8 string.
pub(super) unsafe fn field_in(ptr: *const c_char, argument: &str) -> Result<Fr, CurvyStatus> {
    let text = unsafe { str_in(ptr) }?;
    Bls12381Fr::try_from_dec(text)
        .map(Bls12381Fr::into_inner)
        .map_err(|_| {
            invalid_argument(format!(
                "{argument} is not a canonical BLS12-381 field element"
            ))
        })
}

/// Parses a NUL-terminated note amount.
///
/// # Safety
/// `ptr` is null or a NUL-terminated UTF-8 string.
pub(super) unsafe fn amount_in(ptr: *const c_char) -> Result<u128, CurvyStatus> {
    let text = unsafe { str_in(ptr) }?;
    amount_from_dec(text).ok_or_else(|| invalid_argument(InvalidNote::Amount.to_string()))
}

fn field_out(value: Result<Fr, InvalidNote>, out: *mut *mut c_char) -> CurvyStatus {
    match value {
        Ok(value) => string_out(fr_to_dec(&value), out),
        Err(error) => invalid_argument(error.to_string()),
    }
}

/// Builds the account's spend key, `Poseidon(SPEND, sk)` of its spend secret
/// `sk`, from an account secret handle.
/// # Safety
/// `out` points to writable handle storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_spend_key_from_account_secret(
    account_secret: u64,
    out: *mut u64,
) -> CurvyStatus {
    guard(|| {
        if out.is_null() {
            return null_output();
        }
        with_secret(account_secret, |secret| {
            let handle = SPEND_KEYS.insert(Some(SpendKey::from_account_secret(secret)));
            unsafe { std::ptr::write_unaligned(out, handle) };
            CurvyStatus::Ok
        })
    })
}

/// Erases and frees a spend key after its active operation completes.
#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_spend_key_free(handle: u64) -> CurvyStatus {
    guard(|| free_status(SPEND_KEYS.remove_with(handle, |key| drop(key.take()))))
}

/// Writes `pkHash = Poseidon(OWNER_KEY, spendKey)` as a decimal string.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with
/// `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_spend_key_pk_hash(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| with_spend_key(handle, |key| string_out(fr_to_dec(&key.pk_hash()), out)))
}

/// Builds the nullifier key `nk = Poseidon(NK, spendKey)` and writes its handle.
/// # Safety
/// `out` points to writable handle storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_spend_key_nullifier_key(
    handle: u64,
    out: *mut u64,
) -> CurvyStatus {
    guard(|| {
        if out.is_null() {
            return null_output();
        }
        with_spend_key(handle, |key| {
            let handle = NULLIFIER_KEYS.insert(Some(key.nullifier_key()));
            unsafe { std::ptr::write_unaligned(out, handle) };
            CurvyStatus::Ok
        })
    })
}

/// Erases and frees a nullifier key after its active operation completes.
#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_nullifier_key_free(handle: u64) -> CurvyStatus {
    guard(|| free_status(NULLIFIER_KEYS.remove_with(handle, |key| drop(key.take()))))
}

/// Writes `nullifier = Poseidon(NULLIFIER, nk, noteId)` as a decimal string,
/// from a canonical decimal note id.
/// # Safety
/// `note_id` is a NUL-terminated UTF-8 decimal string; `out` points to writable
/// string-pointer storage. Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_nullifier_key_nullifier(
    handle: u64,
    note_id: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let note_id = match unsafe { field_in(note_id, "noteId") } {
            Ok(note_id) => note_id,
            Err(status) => return status,
        };
        NULLIFIER_KEYS
            .with(handle, |key| match key.as_ref() {
                Some(key) => string_out(fr_to_dec(&key.nullifier(note_id)), out),
                None => unknown_nullifier_key(),
            })
            .unwrap_or_else(unknown_nullifier_key)
    })
}

/// Writes the domain tags as a JSON array of decimal strings:
/// `[spend, ownerKey, nullifierKey, owner, noteId, nullifier, padding]`.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with
/// `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_hash_ownership_domain_tags(
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let tags = hash_ownership::domain_tags();
        str_vec_out(
            [
                tags.spend,
                tags.owner_key,
                tags.nullifier_key,
                tags.owner,
                tags.note_id,
                tags.nullifier,
                tags.padding,
            ]
            .iter()
            .map(fr_to_dec)
            .collect(),
            out,
        )
    })
}

/// Writes `ownerHash = Poseidon(OWNER, pkHash, sharedSecret)` as a decimal
/// string, from a canonical decimal `pk_hash` and a 32-byte note secret or
/// portal owner blinding, whose two highest bits are 0.
/// # Safety
/// `pk_hash` is a NUL-terminated UTF-8 decimal string; `shared_secret` is
/// readable for `len` bytes; `out` points to writable string-pointer storage.
/// Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_hash_ownership_owner_hash(
    pk_hash: *const c_char,
    shared_secret: *const u8,
    len: usize,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let pk_hash = match unsafe { field_in(pk_hash, "pkHash") } {
            Ok(pk_hash) => pk_hash,
            Err(status) => return status,
        };
        match unsafe { fixed_in::<32>(shared_secret, len, "shared secret") } {
            Ok(secret) => field_out(hash_ownership::owner_hash(pk_hash, &secret), out),
            Err(status) => status,
        }
    })
}

/// Writes `noteId = Poseidon(NOTE_ID, ownerHash, amount, token)` as a decimal
/// string, from a canonical decimal `owner_hash`, a decimal amount from 1 to
/// 2^96 - 1 and the token id.
/// # Safety
/// `owner_hash` and `amount` are NUL-terminated UTF-8 decimal strings; `out`
/// points to writable string-pointer storage. Free output with
/// `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_hash_ownership_note_id(
    owner_hash: *const c_char,
    amount: *const c_char,
    token_id: u32,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let owner_hash = match unsafe { field_in(owner_hash, "ownerHash") } {
            Ok(owner_hash) => owner_hash,
            Err(status) => return status,
        };
        match unsafe { amount_in(amount) } {
            Ok(amount) => field_out(hash_ownership::note_id(owner_hash, amount, token_id), out),
            Err(status) => status,
        }
    })
}

/// Writes `[ownerHash, noteId]` as decimal strings for an output
/// delivered to the holder of `pk_hash`: `note_secret` is the 32-byte note
/// secret of its record, `amount` its decimal amount from 1 to 2^96 - 1 and
/// `token_id` its token id. A received output is a note only when `noteId` equals
/// the note id on chain.
/// # Safety
/// `pk_hash` and `amount` are NUL-terminated UTF-8 decimal strings;
/// `note_secret` is readable for `len` bytes; `out` points to writable
/// string-pointer storage. Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_hash_ownership_delivered_note(
    pk_hash: *const c_char,
    note_secret: *const u8,
    len: usize,
    amount: *const c_char,
    token_id: u32,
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
        let amount = match unsafe { amount_in(amount) } {
            Ok(amount) => amount,
            Err(status) => return status,
        };
        match hash_ownership::delivered_note(pk_hash, &note_secret, amount, token_id) {
            Ok(note) => str_vec_out(
                [note.owner_hash, note.note_id]
                    .iter()
                    .map(fr_to_dec)
                    .collect(),
                out,
            ),
            Err(error) => invalid_argument(error.to_string()),
        }
    })
}
