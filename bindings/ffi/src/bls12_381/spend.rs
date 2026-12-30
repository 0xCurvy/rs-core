//! Spends of the v4 pool and recoveries of its portals.
//!
//! A builder, a spend and a recovery each live behind a `u64` handle and are erased by
//! their `*_free` function. `pkHash` and amounts are decimal strings; nullifiers, note
//! ids and roots are 32 big-endian bytes.

use std::ffi::c_char;
use std::num::{NonZeroU16, NonZeroU64};

use curvy_core::bls12_381::field::{
    Fr, fr_from_be_32_checked, fr_to_be_32, fr_to_be_32_packed, fr_to_dec,
};
use curvy_core::bls12_381::notes_mmr::NotePath;
use curvy_core::bls12_381::spend::{
    self, NotesRootName, PortalRecoveryCall, PreparedRecovery, PreparedSpend, SpendBuilder,
    SpendEffects, SpendError, SpendSize, SpendTarget, SpendTerms, prepare_portal_recovery,
};
use curvy_core::mlkem_delivery::{ANNOUNCEMENT_LEN, NOTE_SLOTS, SHORT_RECORD_LEN, amount_from_dec};

use super::delivery::record_in;
use super::hash_ownership::{amount_in, field_in, invalid_argument, with_spend_key};
use crate::abi::{
    CurvyBytes, CurvyErrorCode, CurvyStatus, LengthsOut, bytes_in, bytes_out, free_status, guard,
    guard_call, refuse, str_in, string_out, write_out,
};
use crate::account_secret::fixed_in;
use crate::mlkem_delivery::{slot_in, with_view_key};
use crate::ops::handles::{handle_out, with_live};
use crate::registry::Registry;

static BUILDERS: Registry<Option<SpendBuilder>> = Registry::new();
static SPENDS: Registry<Option<PreparedSpend>> = Registry::new();
static RECOVERIES: Registry<Option<PreparedRecovery>> = Registry::new();

fn builder(handle: u64, body: impl FnOnce(&mut SpendBuilder) -> CurvyStatus) -> CurvyStatus {
    with_live(&BUILDERS, handle, "spend builder", body)
}

fn spend(handle: u64, body: impl FnOnce(&mut PreparedSpend) -> CurvyStatus) -> CurvyStatus {
    with_live(&SPENDS, handle, "spend", body)
}

fn recovery(handle: u64, body: impl FnOnce(&mut PreparedRecovery) -> CurvyStatus) -> CurvyStatus {
    with_live(&RECOVERIES, handle, "portal recovery", body)
}

/// A spend that the core refuses: a malformed note is an invalid argument, a broken
/// rule of the circuit an error.
fn refused(error: SpendError) -> CurvyStatus {
    let (code, value) = match error {
        SpendError::Note(_) => return invalid_argument(error.to_string()),
        SpendError::NoInputs => (CurvyErrorCode::NoInputs, 0),
        SpendError::TooManyInputs => (CurvyErrorCode::TooManyInputs, 0),
        SpendError::RepeatedInput => (CurvyErrorCode::RepeatedInput, 0),
        SpendError::NoteNotUnderRoot => (CurvyErrorCode::NoteNotUnderRoot, 0),
        SpendError::FeeSlot => (CurvyErrorCode::FeeSlot, 0),
        SpendError::RepeatedOwnerHash => (CurvyErrorCode::RepeatedOwnerHash, 0),
        SpendError::NoOwner => (CurvyErrorCode::NoOwner, 0),
        SpendError::Unbalanced => (CurvyErrorCode::Unbalanced, 0),
        SpendError::FeeNote => (CurvyErrorCode::FeeNoteMismatch, 0),
        SpendError::Record { slot } => (CurvyErrorCode::RecordMismatch, slot as u64),
        SpendError::WithdrawalHasOutputs => (CurvyErrorCode::WithdrawalHasOutputs, 0),
        SpendError::Effects(_) => (CurvyErrorCode::OutOfRange, 0),
        SpendError::Randomness => (CurvyErrorCode::Randomness, 0),
        _ => (CurvyErrorCode::Other, 0),
    };
    refuse(CurvyStatus::Error, code, value, error)
}

fn u16_in(value: u32, what: &str) -> Result<u16, CurvyStatus> {
    u16::try_from(value).map_err(|_| invalid_argument(format!("{what} must be below 65536")))
}

fn chain_id_in(chain_id: u64) -> Result<NonZeroU64, CurvyStatus> {
    NonZeroU64::new(chain_id).ok_or_else(|| invalid_argument("chain_id must not be 0"))
}

/// # Safety
/// `ptr` is null or readable for `len` bytes.
unsafe fn address_in(ptr: *const u8, len: usize, what: &str) -> Result<[u8; 20], CurvyStatus> {
    // SAFETY: the caller's contract is that of `fixed_in`.
    Ok(*unsafe { fixed_in::<20>(ptr, len, what) }?)
}

fn new_spend(result: Result<PreparedSpend, SpendError>, out: *mut u64) -> CurvyStatus {
    match result {
        Ok(spend) => handle_out(SPENDS.insert(Some(spend)), out),
        Err(error) => refused(error),
    }
}

/// Creates a builder of one spend of the v4 pool and writes its handle. The spend is of
/// notes of `token_id` that `spend_key` owns, in the pool at the 20-byte address `pool`
/// on chain `chain_id`, for the circuit `version` with `size` input slots: 2, 5 or 10.
/// Every path leads to the 32-byte `notes_root`. `version` is from 1 to 65535.
///
/// Add the input notes, then finish with `curvy_bls12_381_spend_builder_withdrawal`, or
/// set the output notes and their records and finish with
/// `curvy_bls12_381_spend_builder_aggregation`. A call that breaks a rule of the circuit
/// returns `Error` and changes nothing.
/// # Safety
/// `pool` and `notes_root` are readable for their lengths; `out` points to writable
/// handle storage.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_spend_builder_new(
    spend_key: u64,
    chain_id: u64,
    pool: *const u8,
    pool_len: usize,
    version: u32,
    size: u32,
    token_id: u32,
    notes_root: *const u8,
    notes_root_len: usize,
    out: *mut u64,
) -> CurvyStatus {
    guard_call(out, || {
        let size = SpendSize::new(size as usize)
            .ok_or_else(|| invalid_argument("size must be 2, 5 or 10"))?;
        // SAFETY: the caller's inputs, readable for their lengths.
        let (notes_root, pool) = unsafe {
            (
                fixed_in::<32>(notes_root, notes_root_len, "notes root")?,
                address_in(pool, pool_len, "pool address")?,
            )
        };
        let version = NonZeroU16::new(u16_in(version, "version")?)
            .ok_or_else(|| invalid_argument("version must not be 0"))?;
        let terms = SpendTerms {
            target: SpendTarget {
                chain_id: chain_id_in(chain_id)?,
                pool,
            },
            version,
            size,
            token: token_id,
            notes_root: fr_from_be_32_checked(&notes_root[..])
                .ok_or_else(|| invalid_argument("notes root is not a canonical field element"))?,
        };
        Ok(with_spend_key(spend_key, |key| {
            handle_out(BUILDERS.insert(Some(SpendBuilder::new(key, terms))), out)
        }))
    })
}

/// Erases and frees a spend builder after its active operation completes.
#[unsafe(no_mangle)]
#[must_use]
pub extern "C" fn curvy_bls12_381_spend_builder_free(handle: u64) -> CurvyStatus {
    guard((), || {
        free_status(BUILDERS.remove_with(handle, |value| drop(value.take())))
    })
}

/// Adds a note to spend, from its 32-byte note secret and decimal amount, with its
/// `curvy_bls12_381_notes_mmr_path` to the notes root. The first note goes into slot 0:
/// when a payment is proved again, add the first attempt's first note first, until a
/// final block holds its nullifier.
/// # Safety
/// `note_secret` and `path` are readable for their lengths; `amount` is a NUL-terminated
/// UTF-8 string.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_spend_builder_add_input(
    handle: u64,
    note_secret: *const u8,
    note_secret_len: usize,
    amount: *const c_char,
    path: *const u8,
    path_len: usize,
) -> CurvyStatus {
    guard_call((), || {
        // SAFETY: the caller's inputs, as `# Safety` states.
        let (note_secret, amount, path) = unsafe {
            (
                fixed_in::<32>(note_secret, note_secret_len, "note secret")?,
                amount_in(amount)?,
                bytes_in(path, path_len)?,
            )
        };
        let path =
            NotePath::from_bytes(path).map_err(|error| invalid_argument(error.to_string()))?;
        Ok(builder(handle, |builder| {
            match builder.add_input(&note_secret, amount, path) {
                Ok(()) => CurvyStatus::Ok,
                Err(error) => refused(error),
            }
        }))
    })
}

/// Writes the 32-byte nullifier of the first note added, for
/// `curvy_mlkem1024_view_key_self_records`. `Error` before it.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_spend_builder_first_nullifier(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard_call(out, || {
        Ok(builder(handle, |builder| match builder.first_nullifier() {
            Some(first) => bytes_out(fr_to_be_32(&first).to_vec(), out),
            None => refused(SpendError::NoInputs),
        }))
    })
}

/// Writes the sum of the input notes as a decimal string.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with
/// `curvy_string_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_spend_builder_total(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard_call(out, || {
        Ok(builder(handle, |builder| {
            string_out(builder.total().to_string(), out)
        }))
    })
}

/// Sets the note of `slot`, 0 to 2, for the owner `pk_hash`, from the 32-byte note secret
/// of the slot's record and a decimal amount, and writes its 32-byte note id. A slot set
/// before is replaced and its record dropped, so set the record after the note.
/// # Safety
/// `pk_hash` and `amount` are NUL-terminated UTF-8 strings; `note_secret` is readable for
/// its length; `out_note_id` points to writable `CurvyBytes`. Free output with
/// `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_spend_builder_set_output(
    handle: u64,
    slot: u32,
    pk_hash: *const c_char,
    note_secret: *const u8,
    note_secret_len: usize,
    amount: *const c_char,
    out_note_id: *mut CurvyBytes,
) -> CurvyStatus {
    guard_call(out_note_id, || {
        let slot = slot_in(slot)?;
        // SAFETY: the caller's inputs, as `# Safety` states.
        let (pk_hash, note_secret, amount) = unsafe {
            (
                field_in(pk_hash, "pk_hash")?,
                fixed_in::<32>(note_secret, note_secret_len, "note secret")?,
                amount_in(amount)?,
            )
        };
        Ok(builder(handle, |builder| {
            match builder.set_output(slot, pk_hash, &note_secret, amount) {
                Ok(note_id) => bytes_out(fr_to_be_32(&note_id).to_vec(), out_note_id),
                Err(error) => refused(error),
            }
        }))
    })
}

/// Sets the protocol fee note from the record of slot 3: its 32-byte note secret and the
/// decimal amount the record was made for, which must still be
/// `curvy_bls12_381_spend_builder_protocol_fee` when the aggregation is finished. Leave it
/// unset when that is 0. It drops the record of slot 3, so set the record after the note.
/// # Safety
/// `note_secret` is readable for `len` bytes; `amount` is a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_spend_builder_set_fee_note(
    handle: u64,
    note_secret: *const u8,
    len: usize,
    amount: *const c_char,
) -> CurvyStatus {
    guard_call((), || {
        // SAFETY: the caller's inputs, as `# Safety` states.
        let (note_secret, amount) = unsafe {
            (
                fixed_in::<32>(note_secret, len, "note secret")?,
                amount_in(amount)?,
            )
        };
        Ok(builder(handle, |builder| {
            match builder.set_fee_note(&note_secret, amount) {
                Ok(()) => CurvyStatus::Ok,
                Err(error) => refused(error),
            }
        }))
    })
}

/// Sets the record that delivers the note of `slot`: a 1592-byte announcement, or in slots
/// 0 to 2 a 24-byte short record. Another length is `InvalidArgument`. The builder does not
/// check that it opens to that note.
/// # Safety
/// `record` is readable for `len` bytes.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_spend_builder_set_record(
    handle: u64,
    slot: u32,
    record: *const u8,
    len: usize,
) -> CurvyStatus {
    guard_call((), || {
        let slot = slot_in(slot)?;
        // SAFETY: `record` is readable for `len` bytes.
        let record = unsafe { bytes_in(record, len) }?;
        if record.len() != ANNOUNCEMENT_LEN && record.len() != SHORT_RECORD_LEN {
            return Err(invalid_argument("a record is 1592 or 24 bytes"));
        }
        Ok(builder(handle, |builder| {
            match builder.set_record(slot, record) {
                Ok(()) => CurvyStatus::Ok,
                Err(error) => refused(error),
            }
        }))
    })
}

/// Pays the decimal `amount` to the account of the 1606-byte address record `payee` in
/// `slot`, 0 to 2: makes the note and the announcement that delivers it. Writes the
/// 32-byte note id to `out_note_id` and the 32-byte secret the announcement shares with
/// the payee, the key of a session, to `out_payment_secret`. A slot set before is
/// replaced.
/// # Safety
/// `payee` is readable for `payee_len` bytes; `amount` is a NUL-terminated UTF-8 string;
/// the outputs point to writable `CurvyBytes`. Free outputs with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_spend_builder_pay(
    handle: u64,
    slot: u32,
    payee: *const u8,
    payee_len: usize,
    amount: *const c_char,
    out_note_id: *mut CurvyBytes,
    out_payment_secret: *mut CurvyBytes,
) -> CurvyStatus {
    guard_call((out_note_id, out_payment_secret), || {
        let slot = slot_in(slot)?;
        // SAFETY: the caller's inputs, as `# Safety` states.
        let (payee, amount) = unsafe { (record_in(payee, payee_len)?, amount_in(amount)?) };
        Ok(builder(handle, |builder| {
            let paid = match builder.pay(slot, &payee, amount) {
                Ok(paid) => paid,
                Err(error) => return refused(error),
            };
            let status = bytes_out(paid.payment_secret.to_bytes().to_vec(), out_payment_secret);
            if status != CurvyStatus::Ok {
                return status;
            }
            bytes_out(fr_to_be_32(&paid.note_id).to_vec(), out_note_id)
        }))
    })
}

/// Makes a note of the decimal `amount` for the spender itself in `slot`, 0 to 2, with
/// the self record that delivers it, and writes its 32-byte note id. `view_key` is the
/// handle of the account's view key of the version its address record has. Add the first
/// input before this call. A slot set before is replaced.
/// # Safety
/// `amount` is a NUL-terminated UTF-8 string; `out_note_id` points to writable
/// `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_spend_builder_keep(
    handle: u64,
    slot: u32,
    view_key: u64,
    amount: *const c_char,
    out_note_id: *mut CurvyBytes,
) -> CurvyStatus {
    guard_call(out_note_id, || {
        let slot = slot_in(slot)?;
        // SAFETY: the caller's string.
        let amount = unsafe { amount_in(amount) }?;
        Ok(builder(handle, |builder| {
            with_view_key(view_key, |key| match builder.keep(slot, key, amount) {
                Ok(note_id) => bytes_out(fr_to_be_32(&note_id).to_vec(), out_note_id),
                Err(error) => refused(error),
            })
        }))
    })
}

/// Pays the protocol fee on the outputs set so far, at the pool's current `fee_rate` in
/// parts per thousand, to the 1606-byte address record `fee_owner`, and writes the fee as
/// a decimal string: makes the fee note and its announcement, or no note when the fee is
/// 0. Call it after every other output is set, and again when one changes. A fee note set
/// before is replaced.
/// # Safety
/// `fee_owner` is readable for `fee_owner_len` bytes; `out_fee` points to writable
/// string-pointer storage. Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_spend_builder_pay_fee(
    handle: u64,
    fee_rate: u32,
    fee_owner: *const u8,
    fee_owner_len: usize,
    out_fee: *mut *mut c_char,
) -> CurvyStatus {
    guard_call(out_fee, || {
        let fee_rate = u16_in(fee_rate, "fee_rate")?;
        // SAFETY: `fee_owner` is readable for `fee_owner_len` bytes.
        let fee_owner = unsafe { record_in(fee_owner, fee_owner_len) }?;
        Ok(builder(handle, |builder| {
            match builder.pay_fee(fee_rate, &fee_owner) {
                Ok(fee) => string_out(fee.to_string(), out_fee),
                Err(error) => refused(error),
            }
        }))
    })
}

/// Removes the note of `slot`, 0 to 2, and its record. Slot 3 is
/// `CurvyErrorCode_FeeSlot`.
#[unsafe(no_mangle)]
#[must_use]
pub extern "C" fn curvy_bls12_381_spend_builder_clear_output(
    handle: u64,
    slot: u32,
) -> CurvyStatus {
    guard_call((), || {
        let slot = slot_in(slot)?;
        Ok(builder(handle, |builder| {
            match builder.clear_output(slot) {
                Ok(()) => CurvyStatus::Ok,
                Err(error) => refused(error),
            }
        }))
    })
}

/// Removes the fee note, its record and the short records that
/// `curvy_bls12_381_spend_builder_set_record` set.
#[unsafe(no_mangle)]
#[must_use]
pub extern "C" fn curvy_bls12_381_spend_builder_clear_fee_note(handle: u64) -> CurvyStatus {
    guard((), || {
        builder(handle, |builder| {
            builder.clear_fee_note();
            CurvyStatus::Ok
        })
    })
}

/// Writes the protocol fee on the outputs set so far as a decimal string, at `fee_rate`
/// parts per thousand. Outputs to the spender's own `pkHash` pay none.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with
/// `curvy_string_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_spend_builder_protocol_fee(
    handle: u64,
    fee_rate: u32,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard_call(out, || {
        let fee_rate = u16_in(fee_rate, "fee_rate")?;
        Ok(builder(handle, |builder| {
            match builder.protocol_fee(fee_rate) {
                Ok(fee) => string_out(fee.to_string(), out),
                Err(error) => refused(error),
            }
        }))
    })
}

/// Finishes an aggregation at the pool's current fee rate and fee owner, and writes the
/// handle of the spend. The builder stays usable.
/// # Safety
/// `fee_pk_hash` is a NUL-terminated UTF-8 decimal string; `out` points to writable
/// handle storage.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_spend_builder_aggregation(
    handle: u64,
    fee_rate: u32,
    fee_pk_hash: *const c_char,
    out: *mut u64,
) -> CurvyStatus {
    guard_call(out, || {
        let fee_rate = u16_in(fee_rate, "fee_rate")?;
        // SAFETY: the caller's string.
        let fee_pk_hash = unsafe { field_in(fee_pk_hash, "fee_pk_hash") }?;
        Ok(builder(handle, |builder| {
            new_spend(builder.aggregation(fee_rate, fee_pk_hash), out)
        }))
    })
}

/// Finishes a withdrawal of every input note, whole, to the 20-byte address
/// `destination`, and writes the handle of the spend. The pool takes the decimal
/// `network_fee`, from 0 to 2^96 - 1, and its own fee out of the amount. The builder
/// stays usable.
/// # Safety
/// `destination` is readable for its length; `network_fee` is a NUL-terminated UTF-8
/// string; `out` points to writable handle storage.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_spend_builder_withdrawal(
    handle: u64,
    destination: *const u8,
    destination_len: usize,
    network_fee: *const c_char,
    payout_gas: u32,
    out: *mut u64,
) -> CurvyStatus {
    guard_call(out, || {
        // SAFETY: the caller's inputs, as `# Safety` states.
        let (destination, network_fee) = unsafe {
            (
                address_in(destination, destination_len, "destination")?,
                str_in(network_fee)?,
            )
        };
        let network_fee = match network_fee {
            "0" => 0,
            text => amount_from_dec(text).ok_or_else(|| {
                invalid_argument("network_fee must be a decimal from 0 to 2^96 - 1")
            })?,
        };
        Ok(builder(handle, |builder| {
            new_spend(
                builder.withdrawal(destination, network_fee, payout_gas),
                out,
            )
        }))
    })
}

/// Erases and frees a spend after its active operation completes.
#[unsafe(no_mangle)]
#[must_use]
pub extern "C" fn curvy_bls12_381_spend_free(handle: u64) -> CurvyStatus {
    guard((), || {
        free_status(SPENDS.remove_with(handle, |value| drop(value.take())))
    })
}

/// Writes the input of the circuit as JSON, for a prover. It holds the spend key and the
/// notes' secrets: keep it on this device, and never store it.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with
/// `curvy_string_free`, which erases it.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_spend_circuit_input(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard_call(out, || {
        Ok(spend(handle, |spend| {
            string_out(spend.circuit_input().to_owned(), out)
        }))
    })
}

/// Writes the nullifier of every input slot, 32 bytes each, in order.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_spend_nullifiers(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard_call(out, || {
        Ok(spend(handle, |spend| {
            bytes_out(fr_to_be_32_packed(spend.nullifiers()), out)
        }))
    })
}

/// Writes the effects bytes: 326 for an aggregation, 108 for a withdrawal.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_spend_effects(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard_call(out, || {
        Ok(spend(handle, |spend| {
            bytes_out(spend.bound().effects.clone(), out)
        }))
    })
}

/// Writes the 32-byte spend id.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_spend_id(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard_call(out, || {
        Ok(spend(handle, |spend| {
            bytes_out(spend.bound().spend_id.to_vec(), out)
        }))
    })
}

/// Writes the proof's public signals `[commitment, y, x]`, 32 bytes each.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_spend_public_signals(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard_call(out, || {
        Ok(spend(handle, |spend| {
            let signals = spend.bound().binding.public_signals();
            bytes_out(fr_to_be_32_packed(&signals), out)
        }))
    })
}

/// Writes the pool's proof argument, from a proof's JSON and the name of the notes
/// root. `proof_json` is the object under `proof` of a prove call's JSON, without
/// `publicSignals`. `root_kind` 0 is the current root, whose `root_index` is 0, 1 the root of ring
/// period `root_index`, and 2 kept root `root_index`. The proof does not cover the name,
/// so one proof can be sent again under another name of the same root.
/// # Safety
/// `proof_json` is a NUL-terminated UTF-8 string; `out` points to writable `CurvyBytes`.
/// Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_spend_proof_bytes(
    handle: u64,
    proof_json: *const c_char,
    root_kind: u32,
    root_index: u32,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard_call(out, || {
        // SAFETY: the caller's string.
        let points = unsafe { points_in(proof_json) }?;
        let root = NotesRootName::new(root_kind, root_index)
            .ok_or_else(|| invalid_argument("root_kind must be 0 with root_index 0, 1 or 2"))?;
        Ok(spend(handle, |spend| {
            bytes_out(spend.proof_bytes(&points, root), out)
        }))
    })
}

/// # Safety
/// `proof_json` is null or a NUL-terminated UTF-8 string.
unsafe fn points_in(
    proof_json: *const c_char,
) -> Result<[u8; spend::PROOF_POINTS_LEN], CurvyStatus> {
    // SAFETY: the caller's contract is that of `str_in`.
    spend::proof_points(unsafe { str_in(proof_json) }?)
        .ok_or_else(|| invalid_argument("proof_json is not a BLS12-381 Groth16 proof"))
}

/// Writes the points A, B and C of a proof in 512 bytes, as the EIP-2537 precompiles read
/// them. `proof_json` is the object under `proof` of a prove call's JSON, without
/// `publicSignals`.
/// # Safety
/// `proof_json` is a NUL-terminated UTF-8 string; `out` points to writable `CurvyBytes`.
/// Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_proof_points(
    proof_json: *const c_char,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard_call(out, || {
        // SAFETY: the caller's string.
        let points = unsafe { points_in(proof_json) }?;
        Ok(bytes_out(points.to_vec(), out))
    })
}

/// Prepares the recovery of all of one token from a portal that `spend_key` owns, and
/// writes its handle. `blinding` is the 32-byte note secret of the portal's record;
/// `portal`, `token` and `to` are 20-byte addresses, `token` as the portal's call names
/// it. The proof stays valid for this portal, token and recipient, and anyone who has
/// read it can send it again.
/// # Safety
/// Every pointer is readable for its length; `out` points to writable handle storage.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_portal_recovery_new(
    spend_key: u64,
    blinding: *const u8,
    blinding_len: usize,
    chain_id: u64,
    portal: *const u8,
    portal_len: usize,
    token: *const u8,
    token_len: usize,
    to: *const u8,
    to_len: usize,
    out: *mut u64,
) -> CurvyStatus {
    guard_call(out, || {
        let chain_id = chain_id_in(chain_id)?;
        // SAFETY: the caller's inputs, readable for their lengths.
        let (blinding, portal, token, to) = unsafe {
            (
                fixed_in::<32>(blinding, blinding_len, "blinding")?,
                address_in(portal, portal_len, "portal")?,
                address_in(token, token_len, "token")?,
                address_in(to, to_len, "to")?,
            )
        };
        let call = PortalRecoveryCall {
            chain_id,
            portal,
            token,
            to,
        };
        Ok(with_spend_key(
            spend_key,
            |key| match prepare_portal_recovery(key, &blinding, &call) {
                Ok(recovery) => handle_out(RECOVERIES.insert(Some(recovery)), out),
                Err(error) => invalid_argument(error.to_string()),
            },
        ))
    })
}

/// Erases and frees a portal recovery after its active operation completes.
#[unsafe(no_mangle)]
#[must_use]
pub extern "C" fn curvy_bls12_381_portal_recovery_free(handle: u64) -> CurvyStatus {
    guard((), || {
        free_status(RECOVERIES.remove_with(handle, |value| drop(value.take())))
    })
}

/// Writes the input of the circuit as JSON, for a prover. It holds the spend key: keep it
/// on this device, and never store it.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with
/// `curvy_string_free`, which erases it.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_portal_recovery_circuit_input(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard_call(out, || {
        Ok(recovery(handle, |recovery| {
            string_out(recovery.circuit_input().to_owned(), out)
        }))
    })
}

/// Writes the portal's owner hash as a decimal string.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with
/// `curvy_string_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_portal_recovery_owner_hash(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard_call(out, || {
        Ok(recovery(handle, |recovery| {
            string_out(fr_to_dec(&recovery.owner_hash), out)
        }))
    })
}

/// Writes the proof's public signals `[commitment, y, x]`, 32 bytes each.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_portal_recovery_public_signals(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard_call(out, || {
        Ok(recovery(handle, |recovery| {
            bytes_out(fr_to_be_32_packed(&recovery.binding.public_signals()), out)
        }))
    })
}

/// Reads the effects bytes of a posted spend, 326 bytes for an aggregation and 108 for a
/// withdrawal, and writes them as a JSON object. Field elements and amounts are decimal
/// strings.
///
/// | `kind` | Members |
/// |---|---|
/// | both | `kind`, `size` (2, 5 or 10), `version`, `notesRoot` |
/// | `"aggregation"` | `feeRate`, `feePkHash`, `noteIds` and `deliveryWords`: 4 each, slots 0 to 2 then the fee note, `"0"` for an empty slot |
/// | `"withdrawal"` | `amount`, `tokenId`, `destination` (40 lowercase hex characters), `networkFee`, `payoutGas` |
///
/// Other bytes are `InvalidArgument`.
/// # Safety
/// `effects` is readable for `len` bytes; `out` points to writable string-pointer
/// storage. Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_decode_effects(
    effects: *const u8,
    len: usize,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard_call(out, || {
        // SAFETY: `effects` is readable for `len` bytes.
        let effects = unsafe { bytes_in(effects, len) }?;
        let (size, effects) = SpendEffects::from_bytes(effects)
            .map_err(|error| invalid_argument(format!("effects are refused: {error}")))?;
        Ok(string_out(effects_json(size, &effects), out))
    })
}

fn effects_json(size: SpendSize, effects: &SpendEffects) -> String {
    let fields = |fields: &[Fr]| fields.iter().map(fr_to_dec).collect::<Vec<_>>();
    let (kind, version, notes_root, mut object) = match effects {
        SpendEffects::Aggregation(e) => (
            "aggregation",
            e.version,
            e.notes_root,
            serde_json::json!({
                "feeRate": e.fee_rate,
                "feePkHash": fr_to_dec(&e.fee_pk_hash),
                "noteIds": fields(&e.note_ids),
                "deliveryWords": fields(&e.delivery_words),
            }),
        ),
        SpendEffects::Withdrawal(e) => {
            let destination: String = e.destination.iter().map(|b| format!("{b:02x}")).collect();
            (
                "withdrawal",
                e.version,
                e.notes_root,
                serde_json::json!({
                    "amount": e.amount.to_string(),
                    "tokenId": e.token,
                    "destination": destination,
                    "networkFee": e.network_fee.to_string(),
                    "payoutGas": e.payout_gas,
                }),
            )
        }
    };
    object["kind"] = kind.into();
    object["size"] = size.inputs().into();
    object["version"] = version.get().into();
    object["notesRoot"] = fr_to_dec(&notes_root).into();
    object.to_string()
}

/// Reads the records of the four note slots of a posted aggregation: the pool's proof
/// argument after its first 549 bytes. Writes the records laid end to end to
/// `out_records` and the length of each to the 4 values of `out_lengths`, 0 for an empty
/// slot, as `curvy_mlkem1024_view_key_scan_announcements` takes a page. Other bytes are
/// `InvalidArgument`.
/// # Safety
/// `records` is readable for `len` bytes; `out_records` points to writable `CurvyBytes`
/// and `out_lengths` to writable storage for 4 `size_t` values. Free the bytes with
/// `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_decode_records(
    records: *const u8,
    len: usize,
    out_records: *mut CurvyBytes,
    out_lengths: *mut usize,
) -> CurvyStatus {
    let lengths_out = LengthsOut::<NOTE_SLOTS>(out_lengths);
    guard_call((out_records, lengths_out), || {
        // SAFETY: `records` is readable for `len` bytes.
        let records = unsafe { bytes_in(records, len) }?;
        let records = spend::decode_records(records)
            .ok_or_else(|| invalid_argument("bytes are not the records of four note slots"))?;
        let status = write_out(
            out_lengths.cast::<[usize; NOTE_SLOTS]>(),
            records.map(<[u8]>::len),
        );
        if status != CurvyStatus::Ok {
            return Err(status);
        }
        Ok(bytes_out(records.concat(), out_records))
    })
}
