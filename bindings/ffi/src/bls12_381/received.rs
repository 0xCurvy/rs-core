//! Received notes: which opened outputs are new notes of the account.
//!
//! A payer can post one note id twice, in one spend's records or in two spends. Both
//! copies open and both match the chain, and only one of them can be spent. Credit a
//! payment only when `curvy_bls12_381_received_notes_receive` accepts it.

use std::ffi::{c_char, c_int};

use curvy_core::bls12_381::field::fr_to_be_32;
use curvy_core::bls12_381::received::{ReceiveError, ReceivedNotes};

use super::hash_ownership::{field_in, invalid_argument};
use crate::abi::{
    CurvyBytes, CurvyErrorCode, CurvyStatus, bytes_in, bytes_out, free_status, guard, guard_call,
    refuse, write_out,
};
use crate::account_secret::fixed_in;
use crate::mlkem_delivery::opened_output_in;
use crate::ops::handles::{handle_out, with_live};
use crate::registry::Registry;

static RECEIVED: Registry<Option<ReceivedNotes>> = Registry::new();

fn with_received(handle: u64, body: impl FnOnce(&mut ReceivedNotes) -> CurvyStatus) -> CurvyStatus {
    with_live(&RECEIVED, handle, "received notes", body)
}

/// Creates the set of the account with the canonical decimal `pk_hash`, which has
/// counted `note_ids`, 32 bytes each, and writes its handle. Store
/// `curvy_bls12_381_received_notes_note_ids` with the account's state and pass them
/// here: a set that starts empty accepts an old note again.
/// # Safety
/// `pk_hash` is NUL-terminated UTF-8; `note_ids` is readable for `note_ids_len`
/// bytes, or null when that is 0; `out` points to writable handle storage.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_received_notes_new(
    pk_hash: *const c_char,
    note_ids: *const u8,
    note_ids_len: usize,
    out: *mut u64,
) -> CurvyStatus {
    guard_call(out, || {
        // SAFETY: the caller's inputs, as `# Safety` states.
        let (pk_hash, note_ids) = unsafe {
            (
                field_in(pk_hash, "pkHash")?,
                bytes_in(note_ids, note_ids_len)?,
            )
        };
        let (note_ids, []) = note_ids.as_chunks::<32>() else {
            return Err(invalid_argument(
                "note ids must hold 32 bytes for each note",
            ));
        };
        let notes = ReceivedNotes::restore(pk_hash, note_ids.iter().copied());
        Ok(handle_out(RECEIVED.insert(Some(notes)), out))
    })
}

/// Erases and frees a set of received notes after its active operation completes.
#[unsafe(no_mangle)]
#[must_use]
pub extern "C" fn curvy_bls12_381_received_notes_free(handle: u64) -> CurvyStatus {
    guard((), || {
        free_status(RECEIVED.remove_with(handle, |value| drop(value.take())))
    })
}

/// Counts an opened output as a note of the account and writes its 32-byte owner
/// hash. `opened_output` is the 52 bytes of a scan or of
/// `curvy_mlkem1024_short_records_open`; for a portal deposit it is the deposit's
/// amount (16, big-endian), token id (4, big-endian) and the portal owner blinding.
/// `posted_note_id` is the 32-byte note id that the pool appended for the output's
/// own slot of the same spend, or for the same portal deposit.
///
/// `Error` with `CurvyErrorCode_NotPosted` for an output that does not make that id
/// and `CurvyErrorCode_RepeatedNote` for an id counted before. A refused output
/// changes nothing.
/// # Safety
/// `opened_output` and `posted_note_id` are readable for their lengths;
/// `out_owner_hash` points to writable `CurvyBytes`. Free output with
/// `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_received_notes_receive(
    handle: u64,
    opened_output: *const u8,
    opened_output_len: usize,
    posted_note_id: *const u8,
    posted_note_id_len: usize,
    out_owner_hash: *mut CurvyBytes,
) -> CurvyStatus {
    guard_call(out_owner_hash, || {
        // SAFETY: the caller's inputs, readable for their lengths.
        let (output, posted_note_id) = unsafe {
            (
                opened_output_in(opened_output, opened_output_len)?,
                fixed_in::<32>(posted_note_id, posted_note_id_len, "posted note id")?,
            )
        };
        Ok(with_received(handle, |notes| {
            match notes.receive(&output, &posted_note_id) {
                Ok(note) => bytes_out(fr_to_be_32(&note.owner_hash).to_vec(), out_owner_hash),
                Err(error @ ReceiveError::Note(_)) => invalid_argument(error.to_string()),
                Err(error) => {
                    let code = match error {
                        ReceiveError::Repeated => CurvyErrorCode::RepeatedNote,
                        _ => CurvyErrorCode::NotPosted,
                    };
                    refuse(CurvyStatus::Error, code, 0, error)
                }
            }
        }))
    })
}

/// Forgets a counted note by its 32-byte id and writes `1` when it was counted, else
/// `0`. For a note whose block a reorganisation removed.
/// # Safety
/// `note_id` is readable for `len` bytes; `out_forgotten` points to writable `int`
/// storage.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_received_notes_forget(
    handle: u64,
    note_id: *const u8,
    len: usize,
    out_forgotten: *mut c_int,
) -> CurvyStatus {
    guard_call(out_forgotten, || {
        // SAFETY: `note_id` is readable for `len` bytes.
        let note_id = unsafe { fixed_in::<32>(note_id, len, "note id") }?;
        Ok(with_received(handle, |notes| {
            write_out(out_forgotten, c_int::from(notes.forget(&note_id)))
        }))
    })
}

/// Writes the counted note ids, 32 bytes each, for storage and
/// `curvy_bls12_381_received_notes_new`.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_received_notes_note_ids(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard_call(out, || {
        Ok(with_received(handle, |notes| {
            let mut ids = Vec::with_capacity(32 * notes.note_ids().len());
            notes.note_ids().for_each(|id| ids.extend_from_slice(id));
            bytes_out(ids, out)
        }))
    })
}
