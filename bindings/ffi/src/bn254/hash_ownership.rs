//! The BN254 hash note ownership exports: spend secret and nullifier key
//! handles, owner hashes, note ids and delivered notes.
//!
//! A spend secret or nullifier key lives behind a `u64` handle and is erased by
//! its `*_free` function. Field elements cross as canonical decimal strings
//! below the BN254 order; key bytes are 32-byte big-endian [`CurvyBytes`] (free
//! with `curvy_bytes_free`, which erases them). String outputs are freed with
//! `curvy_string_free`, which erases them.

use std::ffi::c_char;

use super::Bn254;
use crate::abi::{CurvyBytes, CurvyStatus};
use crate::ops;

/// Builds the account's spend secret from an account secret handle: the 254-bit
/// value `curvy_account_secret_spend_secret` writes, reduced modulo the BN254 order.
/// # Safety
/// `out` points to writable handle storage.
#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_spend_secret_from_account_secret"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_spend_secret_from_account_secret(
    account_secret: u64,
    out: *mut u64,
) -> CurvyStatus {
    unsafe { ops::hash_ownership::spend_secret_from_account_secret::<Bn254>(account_secret, out) }
}

/// Imports a spend secret from a canonical 32-byte big-endian field element;
/// returns `InvalidArgument` for any other bytes. The caller owns `bytes` and
/// should erase them after return.
/// # Safety
/// `bytes` is readable for `len` bytes; `out` points to writable handle storage.
#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_spend_secret_from_bytes"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_spend_secret_from_bytes(
    bytes: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    unsafe { ops::hash_ownership::spend_secret_from_bytes::<Bn254>(bytes, len, out) }
}

/// Erases and frees a spend secret after its active operation completes.
#[deprecated(note = "BN254 is removed in a future release; use curvy_bls12_381_spend_secret_free")]
#[unsafe(no_mangle)]
pub extern "C" fn curvy_spend_secret_free(handle: u64) -> CurvyStatus {
    ops::hash_ownership::spend_secret_free::<Bn254>(handle)
}

/// Writes the spend secret as 32 big-endian bytes, the private witness of a
/// spend proof. `curvy_bytes_free` erases the output.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_spend_secret_to_bytes"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_spend_secret_to_bytes(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    unsafe { ops::hash_ownership::spend_secret_to_bytes::<Bn254>(handle, out) }
}

/// Writes `pkHash = Poseidon(SK_DOMAIN, sk)` as a decimal string.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with
/// `curvy_string_free`.
#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_spend_secret_pk_hash"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_spend_secret_pk_hash(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    unsafe { ops::hash_ownership::spend_secret_pk_hash::<Bn254>(handle, out) }
}

/// Builds the nullifier key `nk = Poseidon(NK_DOMAIN, sk)` and writes its handle.
/// # Safety
/// `out` points to writable handle storage.
#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_spend_secret_nullifier_key"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_spend_secret_nullifier_key(
    handle: u64,
    out: *mut u64,
) -> CurvyStatus {
    unsafe { ops::hash_ownership::spend_secret_nullifier_key::<Bn254>(handle, out) }
}

/// Imports a nullifier key from a canonical 32-byte big-endian field element;
/// returns `InvalidArgument` for any other bytes. The caller owns `bytes` and
/// should erase them after return.
/// # Safety
/// `bytes` is readable for `len` bytes; `out` points to writable handle storage.
#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_nullifier_key_from_bytes"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_nullifier_key_from_bytes(
    bytes: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    unsafe { ops::hash_ownership::nullifier_key_from_bytes::<Bn254>(bytes, len, out) }
}

/// Erases and frees a nullifier key after its active operation completes.
#[deprecated(note = "BN254 is removed in a future release; use curvy_bls12_381_nullifier_key_free")]
#[unsafe(no_mangle)]
pub extern "C" fn curvy_nullifier_key_free(handle: u64) -> CurvyStatus {
    ops::hash_ownership::nullifier_key_free::<Bn254>(handle)
}

/// Writes the nullifier key as 32 big-endian bytes, for a viewing-key export.
/// `curvy_bytes_free` erases the output.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_nullifier_key_to_bytes"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_nullifier_key_to_bytes(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    unsafe { ops::hash_ownership::nullifier_key_to_bytes::<Bn254>(handle, out) }
}

/// Writes `nullifier = Poseidon(NULLIFIER_DOMAIN, nk, noteId)` as a decimal
/// string, from a canonical decimal note id.
/// # Safety
/// `note_id` is a NUL-terminated UTF-8 decimal string; `out` points to writable
/// string-pointer storage. Free output with `curvy_string_free`.
#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_nullifier_key_nullifier"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_nullifier_key_nullifier(
    handle: u64,
    note_id: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    unsafe { ops::hash_ownership::nullifier_key_nullifier::<Bn254>(handle, note_id, out) }
}

/// Writes the five BN254 domain tags as a JSON array of decimal strings:
/// `[spendSecret, nullifierKey, owner, noteId, nullifier]`.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with
/// `curvy_string_free`.
#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_hash_ownership_domain_tags"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_hash_ownership_domain_tags(out: *mut *mut c_char) -> CurvyStatus {
    unsafe { ops::hash_ownership::domain_tags::<Bn254>(out) }
}

/// Writes `ownerHash = Poseidon(OWNER_DOMAIN, pkHash, sharedSecret)` from
/// canonical decimal field elements.
/// # Safety
/// The inputs are NUL-terminated UTF-8 decimal strings; `out` points to
/// writable string-pointer storage. Free output with `curvy_string_free`.
#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_hash_ownership_owner_hash"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_hash_ownership_owner_hash(
    pk_hash: *const c_char,
    shared_secret: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    unsafe { ops::hash_ownership::owner_hash::<Bn254>(pk_hash, shared_secret, out) }
}

/// Writes `noteId = Poseidon(NOTE_ID_DOMAIN, ownerHash, amount, token)` from
/// canonical decimal field elements.
/// # Safety
/// The inputs are NUL-terminated UTF-8 decimal strings; `out` points to
/// writable string-pointer storage. Free output with `curvy_string_free`.
#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_hash_ownership_note_id"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_hash_ownership_note_id(
    owner_hash: *const c_char,
    amount: *const c_char,
    token: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    unsafe { ops::hash_ownership::note_id::<Bn254>(owner_hash, amount, token, out) }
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
#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_hash_ownership_delivered_note"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_hash_ownership_delivered_note(
    pk_hash: *const c_char,
    note_secret: *const u8,
    len: usize,
    amount: *const c_char,
    token: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    unsafe {
        ops::hash_ownership::delivered_note::<Bn254>(pk_hash, note_secret, len, amount, token, out)
    }
}
