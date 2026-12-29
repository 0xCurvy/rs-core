//! Spends of the v4 pool and recoveries of its portals.
//!
//! A builder, a spend and a recovery each live behind a `u64` handle and are erased by
//! their `*_free` function. `pkHash` and amounts are decimal strings; nullifiers, note
//! ids and roots are 32 big-endian bytes.

use std::ffi::c_char;

use curvy_core::bls12_381::field::{fr_from_be_32_checked, fr_to_be_32, fr_to_be_32_packed};
use curvy_core::bls12_381::notes_mmr::NotePath;
use curvy_core::bls12_381::spend::{
    self, NotesRootName, PortalRecoveryCall, PreparedRecovery, PreparedSpend, SpendBuilder,
    SpendSize, SpendTarget, SpendTerms, prepare_portal_recovery,
};
use curvy_core::mlkem_delivery::{NoteSlot, amount_from_dec};

use super::hash_ownership::{amount_in, field_in, invalid_argument, with_spend_key};
use crate::abi::{
    CurvyBytes, CurvyStatus, bytes_in, bytes_out, free_status, guard, null_output, set_last_error,
    str_in, string_out,
};
use crate::account_secret::fixed_in;
use crate::ops::handles::handle_out;
use crate::registry::Registry;

static BUILDERS: Registry<Option<SpendBuilder>> = Registry::new();
static SPENDS: Registry<Option<PreparedSpend>> = Registry::new();
static RECOVERIES: Registry<Option<PreparedRecovery>> = Registry::new();

/// Runs `body` with `?` over statuses.
fn call(body: impl FnOnce() -> Result<CurvyStatus, CurvyStatus>) -> CurvyStatus {
    guard(|| body().unwrap_or_else(|status| status))
}

fn unknown(what: &str) -> CurvyStatus {
    set_last_error(format!("unknown or freed {what} handle"));
    CurvyStatus::InvalidHandle
}

fn with<T>(
    registry: &Registry<Option<T>>,
    handle: u64,
    what: &str,
    body: impl FnOnce(&mut T) -> CurvyStatus,
) -> CurvyStatus {
    registry
        .with_mut(handle, |value| value.as_mut().map(body))
        .flatten()
        .unwrap_or_else(|| unknown(what))
}

fn builder(handle: u64, body: impl FnOnce(&mut SpendBuilder) -> CurvyStatus) -> CurvyStatus {
    with(&BUILDERS, handle, "spend builder", body)
}

fn spend(handle: u64, body: impl FnOnce(&mut PreparedSpend) -> CurvyStatus) -> CurvyStatus {
    with(&SPENDS, handle, "spend", body)
}

fn recovery(handle: u64, body: impl FnOnce(&mut PreparedRecovery) -> CurvyStatus) -> CurvyStatus {
    with(&RECOVERIES, handle, "portal recovery", body)
}

/// A spend that breaks a rule of its circuit.
fn refused(error: impl std::fmt::Display) -> CurvyStatus {
    set_last_error(error.to_string());
    CurvyStatus::Error
}

fn slot_in(slot: u32) -> Result<NoteSlot, CurvyStatus> {
    NoteSlot::new(slot).ok_or_else(|| invalid_argument("slot must be from 0 to 3"))
}

fn u16_in(value: u32, what: &str) -> Result<u16, CurvyStatus> {
    u16::try_from(value).map_err(|_| invalid_argument(format!("{what} must be below 65536")))
}

fn chain_id_in(chain_id: u64) -> Result<u64, CurvyStatus> {
    match chain_id {
        0 => Err(invalid_argument("chain_id must not be 0")),
        id => Ok(id),
    }
}

/// # Safety
/// `ptr` is null or readable for `len` bytes.
unsafe fn address_in(ptr: *const u8, len: usize, what: &str) -> Result<[u8; 20], CurvyStatus> {
    Ok(*unsafe { fixed_in::<20>(ptr, len, what) }?)
}

fn new_spend(result: Result<PreparedSpend, spend::SpendError>, out: *mut u64) -> CurvyStatus {
    match result {
        Ok(spend) => handle_out(SPENDS.insert(Some(spend)), out),
        Err(error) => refused(error),
    }
}

/// Creates a builder of one spend of the v4 pool and writes its handle. The spend is of
/// notes of `token_id` that `spend_key` owns, in the pool at the 20-byte address `pool`
/// on chain `chain_id`, for the circuit `version` with `size` input slots: 2, 5 or 10.
/// Every path leads to the 32-byte `notes_root`.
///
/// Add the input notes, then finish with `curvy_bls12_381_spend_builder_withdrawal`, or
/// set the output notes and their records and finish with
/// `curvy_bls12_381_spend_builder_aggregation`. A call that breaks a rule of the circuit
/// returns `Error` and changes nothing.
/// # Safety
/// `pool` and `notes_root` are readable for their lengths; `out` points to writable
/// handle storage.
#[unsafe(no_mangle)]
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
    call(|| {
        if out.is_null() {
            return Err(null_output());
        }
        let size = SpendSize::new(size as usize)
            .ok_or_else(|| invalid_argument("size must be 2, 5 or 10"))?;
        let notes_root = unsafe { fixed_in::<32>(notes_root, notes_root_len, "notes root") }?;
        let terms = SpendTerms {
            target: SpendTarget {
                chain_id: chain_id_in(chain_id)?,
                pool: unsafe { address_in(pool, pool_len, "pool address") }?,
            },
            version: u16_in(version, "version")?,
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
pub extern "C" fn curvy_bls12_381_spend_builder_free(handle: u64) -> CurvyStatus {
    guard(|| free_status(BUILDERS.remove_with(handle, |value| drop(value.take()))))
}

/// Adds a note to spend, from its 32-byte note secret and decimal amount, with its
/// `curvy_bls12_381_notes_mmr_path` to the notes root. The first note goes into slot 0:
/// when a payment is proved again, add the first attempt's first note first, until a
/// final block holds its nullifier.
/// # Safety
/// `note_secret` and `path` are readable for their lengths; `amount` is a NUL-terminated
/// UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_spend_builder_add_input(
    handle: u64,
    note_secret: *const u8,
    note_secret_len: usize,
    amount: *const c_char,
    path: *const u8,
    path_len: usize,
) -> CurvyStatus {
    call(|| {
        let note_secret = unsafe { fixed_in::<32>(note_secret, note_secret_len, "note secret") }?;
        let amount = unsafe { amount_in(amount) }?;
        let path = NotePath::from_bytes(unsafe { bytes_in(path, path_len) }?)
            .map_err(|error| invalid_argument(error.to_string()))?;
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
pub unsafe extern "C" fn curvy_bls12_381_spend_builder_first_nullifier(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| {
        builder(handle, |builder| match builder.first_nullifier() {
            Some(first) => bytes_out(fr_to_be_32(&first).to_vec(), out),
            None => refused(spend::SpendError::NoInputs),
        })
    })
}

/// Writes the sum of the input notes as a decimal string.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with
/// `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_spend_builder_total(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        builder(handle, |builder| {
            string_out(builder.total().to_string(), out)
        })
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
pub unsafe extern "C" fn curvy_bls12_381_spend_builder_set_output(
    handle: u64,
    slot: u32,
    pk_hash: *const c_char,
    note_secret: *const u8,
    note_secret_len: usize,
    amount: *const c_char,
    out_note_id: *mut CurvyBytes,
) -> CurvyStatus {
    call(|| {
        if out_note_id.is_null() {
            return Err(null_output());
        }
        let slot = slot_in(slot)?;
        let pk_hash = unsafe { field_in(pk_hash, "pk_hash") }?;
        let note_secret = unsafe { fixed_in::<32>(note_secret, note_secret_len, "note secret") }?;
        let amount = unsafe { amount_in(amount) }?;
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
pub unsafe extern "C" fn curvy_bls12_381_spend_builder_set_fee_note(
    handle: u64,
    note_secret: *const u8,
    len: usize,
    amount: *const c_char,
) -> CurvyStatus {
    call(|| {
        let note_secret = unsafe { fixed_in::<32>(note_secret, len, "note secret") }?;
        let amount = unsafe { amount_in(amount) }?;
        Ok(builder(handle, |builder| {
            match builder.set_fee_note(&note_secret, amount) {
                Ok(()) => CurvyStatus::Ok,
                Err(error) => invalid_argument(error.to_string()),
            }
        }))
    })
}

/// Sets the record that delivers the note of `slot`: a 1592-byte announcement, or in slots
/// 0 to 2 a 24-byte short record. The builder does not check that it opens to that note.
/// # Safety
/// `record` is readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_spend_builder_set_record(
    handle: u64,
    slot: u32,
    record: *const u8,
    len: usize,
) -> CurvyStatus {
    call(|| {
        let slot = slot_in(slot)?;
        let record = unsafe { bytes_in(record, len) }?;
        Ok(builder(handle, |builder| {
            match builder.set_record(slot, record) {
                Ok(()) => CurvyStatus::Ok,
                Err(error) => refused(error),
            }
        }))
    })
}

/// Writes the protocol fee on the outputs set so far as a decimal string, at `fee_rate`
/// parts per thousand. Outputs to the spender's own `pkHash` pay none.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with
/// `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_spend_builder_protocol_fee(
    handle: u64,
    fee_rate: u32,
    out: *mut *mut c_char,
) -> CurvyStatus {
    call(|| {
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
pub unsafe extern "C" fn curvy_bls12_381_spend_builder_aggregation(
    handle: u64,
    fee_rate: u32,
    fee_pk_hash: *const c_char,
    out: *mut u64,
) -> CurvyStatus {
    call(|| {
        if out.is_null() {
            return Err(null_output());
        }
        let fee_rate = u16_in(fee_rate, "fee_rate")?;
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
pub unsafe extern "C" fn curvy_bls12_381_spend_builder_withdrawal(
    handle: u64,
    destination: *const u8,
    destination_len: usize,
    network_fee: *const c_char,
    payout_gas: u32,
    out: *mut u64,
) -> CurvyStatus {
    call(|| {
        if out.is_null() {
            return Err(null_output());
        }
        let destination = unsafe { address_in(destination, destination_len, "destination") }?;
        let network_fee = match unsafe { str_in(network_fee) }? {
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
pub extern "C" fn curvy_bls12_381_spend_free(handle: u64) -> CurvyStatus {
    guard(|| free_status(SPENDS.remove_with(handle, |value| drop(value.take()))))
}

/// Writes the input of the circuit as JSON, for a prover. It holds the spend key and the
/// notes' secrets: keep it on this device, and never store it.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with
/// `curvy_string_free`, which erases it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_spend_circuit_input(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        spend(handle, |spend| {
            string_out(spend.circuit_input().to_owned(), out)
        })
    })
}

/// Writes the nullifier of every input slot, 32 bytes each, in order.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_spend_nullifiers(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| {
        spend(handle, |spend| {
            bytes_out(fr_to_be_32_packed(spend.nullifiers()), out)
        })
    })
}

/// Writes the effects bytes: 326 for an aggregation, 108 for a withdrawal.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_spend_effects(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| {
        spend(handle, |spend| {
            bytes_out(spend.bound().effects.clone(), out)
        })
    })
}

/// Writes the 32-byte spend id.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_spend_id(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| {
        spend(handle, |spend| {
            bytes_out(spend.bound().spend_id.to_vec(), out)
        })
    })
}

/// Writes the proof's public signals `[commitment, y, x]`, 32 bytes each.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_spend_public_signals(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| {
        spend(handle, |spend| {
            let signals = spend.bound().binding.public_signals();
            bytes_out(fr_to_be_32_packed(&signals), out)
        })
    })
}

/// Writes the pool's proof argument, from a prover's proof JSON and the name of the notes
/// root: `root_kind` 0 is the current root, whose `root_index` is 0, 1 the root of ring
/// period `root_index`, and 2 kept root `root_index`. The proof does not cover the name,
/// so one proof can be sent again under another name of the same root.
/// # Safety
/// `proof_json` is a NUL-terminated UTF-8 string; `out` points to writable `CurvyBytes`.
/// Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_spend_proof_bytes(
    handle: u64,
    proof_json: *const c_char,
    root_kind: u32,
    root_index: u32,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    call(|| {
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
    spend::proof_points(unsafe { str_in(proof_json) }?)
        .ok_or_else(|| invalid_argument("proof_json is not a BLS12-381 Groth16 proof"))
}

/// Writes the points A, B and C of a proof in 512 bytes, as the EIP-2537 precompiles read
/// them.
/// # Safety
/// `proof_json` is a NUL-terminated UTF-8 string; `out` points to writable `CurvyBytes`.
/// Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_proof_points(
    proof_json: *const c_char,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    call(|| Ok(bytes_out(unsafe { points_in(proof_json) }?.to_vec(), out)))
}

/// Prepares the recovery of all of one token from a portal that `spend_key` owns, and
/// writes its handle. `blinding` is the 32-byte note secret of the portal's record;
/// `portal`, `token` and `to` are 20-byte addresses, `token` as the portal's call names
/// it. The proof stays valid for this portal, token and recipient, and anyone who has
/// read it can send it again.
/// # Safety
/// Every pointer is readable for its length; `out` points to writable handle storage.
#[unsafe(no_mangle)]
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
    call(|| {
        if out.is_null() {
            return Err(null_output());
        }
        let blinding = unsafe { fixed_in::<32>(blinding, blinding_len, "blinding") }?;
        let call = PortalRecoveryCall {
            chain_id: chain_id_in(chain_id)?,
            portal: unsafe { address_in(portal, portal_len, "portal") }?,
            token: unsafe { address_in(token, token_len, "token") }?,
            to: unsafe { address_in(to, to_len, "to") }?,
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
pub extern "C" fn curvy_bls12_381_portal_recovery_free(handle: u64) -> CurvyStatus {
    guard(|| free_status(RECOVERIES.remove_with(handle, |value| drop(value.take()))))
}

/// Writes the input of the circuit as JSON, for a prover. It holds the spend key: keep it
/// on this device, and never store it.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with
/// `curvy_string_free`, which erases it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_portal_recovery_circuit_input(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        recovery(handle, |recovery| {
            string_out(recovery.circuit_input().to_owned(), out)
        })
    })
}

/// Writes the portal's owner hash as a decimal string.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with
/// `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_portal_recovery_owner_hash(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        recovery(handle, |recovery| {
            string_out(
                curvy_core::bls12_381::field::fr_to_dec(&recovery.owner_hash),
                out,
            )
        })
    })
}

/// Writes the proof's public signals `[commitment, y, x]`, 32 bytes each.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_portal_recovery_public_signals(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| {
        recovery(handle, |recovery| {
            bytes_out(fr_to_be_32_packed(&recovery.binding.public_signals()), out)
        })
    })
}
