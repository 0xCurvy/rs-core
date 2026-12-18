//! The BLS12-381 hash note ownership exports: spend secret and nullifier key
//! handles, owner hashes, note ids and delivered notes over the BLS12-381
//! scalar field.
//!
//! A spend secret or nullifier key lives behind a `u64` handle and is erased by
//! its `*_free` function; a BN254 handle is unknown here. Field elements cross
//! as canonical decimal strings below the BLS12-381 scalar modulus; key bytes
//! are canonical 32-byte big-endian [`CurvyBytes`] (free with
//! `curvy_bytes_free`, which erases them). String outputs are freed with
//! `curvy_string_free`, which erases them. Nothing is reduced.

use std::ffi::c_char;

use super::Bls12381;
use crate::abi::{CurvyBytes, CurvyStatus};
use crate::ops;

/// Builds the account's spend secret from an account secret handle: the
/// 240-bit value `curvy_account_secret_spend_secret` writes, which is the same
/// for both curves, as a BLS12-381 field element.
/// # Safety
/// `out` points to writable handle storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_spend_secret_from_account_secret(
    account_secret: u64,
    out: *mut u64,
) -> CurvyStatus {
    unsafe {
        ops::hash_ownership::spend_secret_from_account_secret::<Bls12381>(account_secret, out)
    }
}

/// Imports a spend secret from a canonical 32-byte big-endian BLS12-381 field
/// element; returns `InvalidArgument` for any other bytes. The caller owns
/// `bytes` and should erase them after return.
/// # Safety
/// `bytes` is readable for `len` bytes; `out` points to writable handle storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_spend_secret_from_bytes(
    bytes: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    unsafe { ops::hash_ownership::spend_secret_from_bytes::<Bls12381>(bytes, len, out) }
}

/// Erases and frees a spend secret after its active operation completes.
#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_spend_secret_free(handle: u64) -> CurvyStatus {
    ops::hash_ownership::spend_secret_free::<Bls12381>(handle)
}

/// Writes the spend secret as 32 big-endian bytes, the private witness of a
/// spend proof. `curvy_bytes_free` erases the output.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_spend_secret_to_bytes(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    unsafe { ops::hash_ownership::spend_secret_to_bytes::<Bls12381>(handle, out) }
}

/// Writes `pkHash = Poseidon(SK_DOMAIN, sk)` over the BLS12-381 scalar field as
/// a decimal string.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with
/// `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_spend_secret_pk_hash(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    unsafe { ops::hash_ownership::spend_secret_pk_hash::<Bls12381>(handle, out) }
}

/// Builds the nullifier key `nk = Poseidon(NK_DOMAIN, sk)` and writes its handle.
/// # Safety
/// `out` points to writable handle storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_spend_secret_nullifier_key(
    handle: u64,
    out: *mut u64,
) -> CurvyStatus {
    unsafe { ops::hash_ownership::spend_secret_nullifier_key::<Bls12381>(handle, out) }
}

/// Imports a nullifier key from a canonical 32-byte big-endian BLS12-381 field
/// element; returns `InvalidArgument` for any other bytes. The caller owns
/// `bytes` and should erase them after return.
/// # Safety
/// `bytes` is readable for `len` bytes; `out` points to writable handle storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_nullifier_key_from_bytes(
    bytes: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    unsafe { ops::hash_ownership::nullifier_key_from_bytes::<Bls12381>(bytes, len, out) }
}

/// Erases and frees a nullifier key after its active operation completes.
#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_nullifier_key_free(handle: u64) -> CurvyStatus {
    ops::hash_ownership::nullifier_key_free::<Bls12381>(handle)
}

/// Writes the nullifier key as 32 big-endian bytes, for a viewing-key export.
/// `curvy_bytes_free` erases the output.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_nullifier_key_to_bytes(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    unsafe { ops::hash_ownership::nullifier_key_to_bytes::<Bls12381>(handle, out) }
}

/// Writes `nullifier = Poseidon(NULLIFIER_DOMAIN, nk, noteId)` as a decimal
/// string, from a canonical decimal note id below the BLS12-381 scalar modulus.
/// # Safety
/// `note_id` is a NUL-terminated UTF-8 decimal string; `out` points to writable
/// string-pointer storage. Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_nullifier_key_nullifier(
    handle: u64,
    note_id: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    unsafe { ops::hash_ownership::nullifier_key_nullifier::<Bls12381>(handle, note_id, out) }
}

/// Writes the five BLS12-381 domain tags as a JSON array of decimal strings:
/// `[spendSecret, nullifierKey, owner, noteId, nullifier]`.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with
/// `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_hash_ownership_domain_tags(
    out: *mut *mut c_char,
) -> CurvyStatus {
    unsafe { ops::hash_ownership::domain_tags::<Bls12381>(out) }
}

/// Writes `ownerHash = Poseidon(OWNER_DOMAIN, pkHash, sharedSecret)` from
/// canonical decimal field elements below the BLS12-381 scalar modulus.
/// # Safety
/// The inputs are NUL-terminated UTF-8 decimal strings; `out` points to
/// writable string-pointer storage. Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_hash_ownership_owner_hash(
    pk_hash: *const c_char,
    shared_secret: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    unsafe { ops::hash_ownership::owner_hash::<Bls12381>(pk_hash, shared_secret, out) }
}

/// Writes `noteId = Poseidon(NOTE_ID_DOMAIN, ownerHash, amount, token)` from
/// canonical decimal field elements below the BLS12-381 scalar modulus.
/// # Safety
/// The inputs are NUL-terminated UTF-8 decimal strings; `out` points to
/// writable string-pointer storage. Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_hash_ownership_note_id(
    owner_hash: *const c_char,
    amount: *const c_char,
    token: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    unsafe { ops::hash_ownership::note_id::<Bls12381>(owner_hash, amount, token, out) }
}

/// Writes `[sharedSecret, ownerHash, noteId]` as decimal strings for an output
/// delivered to the holder of `pk_hash`: `note_secret` is the 32-byte note
/// secret of a delivery (first two bytes zero), `amount` its decimal amount
/// below 2^128 and `token` the token's canonical decimal BLS12-381 field
/// element. A received output is a note only when `noteId` equals the note id
/// on chain.
/// # Safety
/// `pk_hash`, `amount` and `token` are NUL-terminated UTF-8 decimal strings;
/// `note_secret` is readable for `len` bytes; `out` points to writable
/// string-pointer storage. Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_hash_ownership_delivered_note(
    pk_hash: *const c_char,
    note_secret: *const u8,
    len: usize,
    amount: *const c_char,
    token: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    unsafe {
        ops::hash_ownership::delivered_note::<Bls12381>(
            pk_hash,
            note_secret,
            len,
            amount,
            token,
            out,
        )
    }
}
