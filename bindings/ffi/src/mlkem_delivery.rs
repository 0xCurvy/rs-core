//! ML-KEM-1024 delivery: view key and short record handles, payer functions and
//! scans.
//!
//! A view key lives behind a `u64` handle and is erased by
//! [`curvy_mlkem1024_view_key_free`]; the key of short records likewise by
//! [`curvy_mlkem1024_short_records_free`]. Byte outputs are [`CurvyBytes`] (free
//! with `curvy_bytes_free`, which erases them); string outputs are JSON string
//! arrays freed with `curvy_string_free`, which erases them. Amounts are decimal
//! strings from 1 to 2^96 - 1. Note secrets, payment secrets, portal owner
//! blindings and session keys are 32 bytes, written as 64 lowercase hex
//! characters inside JSON. Note ids and nullifiers are 32 big-endian bytes.
//!
//! Scan results and opened records are candidates: the host checks each output's
//! note id on chain before treating it as a note, and lets nothing observable
//! outside the device depend on an unconfirmed result.

use std::ffi::c_char;
use std::fmt::Write as _;

use curvy_core::account_secret::MLKEM_SEED_LEN;
use curvy_core::mlkem_delivery::{
    self, ACCOUNT_CHALLENGE_LEN, InvalidAmount, MlKem1024ViewKey, MlKem1024ViewPublicKey, NoteSlot,
    PaymentOutput, PaymentSecret, ReceivedOutput, ReceivedPayment, SHORT_RECORD_LEN, ScanMode,
    SendError, SessionKey, ShortRecords, SpendContext, VIEW_PUBLIC_KEY_LEN, amount_from_dec,
};
use zeroize::Zeroizing;

use crate::abi::{
    CurvyBytes, CurvyStatus, bytes_in, bytes_out, free_status, guard, null_output, set_last_error,
    str_in, str_vec_out,
};
use crate::account_secret::{fixed_in, with_secret};
use crate::registry::Registry;

static VIEW_KEYS: Registry<Option<MlKem1024ViewKey>> = Registry::new();
static SHORT_RECORDS: Registry<Option<ShortRecords>> = Registry::new();

fn unknown_handle() -> CurvyStatus {
    set_last_error("unknown or freed ML-KEM-1024 view key handle");
    CurvyStatus::InvalidHandle
}

fn insert(key: MlKem1024ViewKey, out: *mut u64) -> CurvyStatus {
    let handle = VIEW_KEYS.insert(Some(key));
    unsafe { std::ptr::write_unaligned(out, handle) };
    CurvyStatus::Ok
}

fn with_view_key(handle: u64, body: impl FnOnce(&MlKem1024ViewKey) -> CurvyStatus) -> CurvyStatus {
    VIEW_KEYS
        .with(handle, |key| match key.as_ref() {
            Some(key) => body(key),
            None => unknown_handle(),
        })
        .unwrap_or_else(unknown_handle)
}

fn invalid_argument(message: impl Into<String>) -> CurvyStatus {
    set_last_error(message);
    CurvyStatus::InvalidArgument
}

fn hex(bytes: &[u8]) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for byte in bytes {
        write!(text, "{byte:02x}").expect("writing to a String");
    }
    text
}

unsafe fn view_public_key_in(
    ptr: *const u8,
    len: usize,
) -> Result<MlKem1024ViewPublicKey, CurvyStatus> {
    let bytes = unsafe { fixed_in::<VIEW_PUBLIC_KEY_LEN>(ptr, len, "view public key") }?;
    MlKem1024ViewPublicKey::from_bytes(&bytes).map_err(|error| invalid_argument(error.to_string()))
}

/// Appends `amount, tokenId, noteSecret` for one output.
fn push_output(flat: &mut Vec<String>, output: &ReceivedOutput) {
    flat.push(output.amount.to_string());
    flat.push(output.token_id.to_string());
    flat.push(std::mem::take(&mut *hex(&output.note_secret[..])));
}

/// Appends `paymentSecret, amount, tokenId, noteSecret`.
fn push_payment(flat: &mut Vec<String>, payment: &ReceivedPayment) {
    let payment_secret = payment.payment_secret.to_bytes();
    flat.push(std::mem::take(&mut *hex(&payment_secret[..])));
    push_output(flat, &payment.output);
}

/// Parses a NUL-terminated decimal amount.
///
/// # Safety
/// `amount` is null or NUL-terminated UTF-8.
unsafe fn output_in(amount: *const c_char, token_id: u32) -> Result<PaymentOutput, CurvyStatus> {
    let amount = amount_from_dec(unsafe { str_in(amount) }?)
        .ok_or_else(|| invalid_argument(InvalidAmount.to_string()))?;
    Ok(PaymentOutput { amount, token_id })
}

fn slot_in(slot: u32) -> Result<NoteSlot, CurvyStatus> {
    NoteSlot::new(slot).ok_or_else(|| invalid_argument("slot must be from 0 to 3"))
}

/// The chain id, pool address and first nullifier of a self record.
///
/// # Safety
/// `pool` is null or readable for `pool_len` bytes.
unsafe fn spend_in(
    chain_id: u64,
    pool: *const u8,
    pool_len: usize,
    first_nullifier: [u8; 32],
) -> Result<SpendContext, CurvyStatus> {
    if chain_id == 0 {
        return Err(invalid_argument("chain_id must not be 0"));
    }
    Ok(SpendContext {
        chain_id,
        pool: *unsafe { fixed_in::<20>(pool, pool_len, "pool address") }?,
        first_nullifier,
    })
}

/// Builds a view key from a 64-byte ML-KEM seed `d ‖ z`. The caller owns
/// `seed` and should erase it after return.
/// # Safety
/// `seed` is readable for `len` bytes; `out` points to writable handle storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_from_view_key_seed(
    seed: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    guard(|| {
        if out.is_null() {
            return null_output();
        }
        match unsafe { fixed_in::<MLKEM_SEED_LEN>(seed, len, "view key seed") } {
            Ok(seed) => insert(MlKem1024ViewKey::from_view_key_seed(&seed), out),
            Err(status) => status,
        }
    })
}

/// Builds the view key of `key_version` from an account secret handle.
/// # Safety
/// `out` points to writable handle storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_from_account_secret(
    account_secret: u64,
    key_version: u32,
    out: *mut u64,
) -> CurvyStatus {
    guard(|| {
        if out.is_null() {
            return null_output();
        }
        with_secret(account_secret, |secret| {
            insert(
                MlKem1024ViewKey::from_account_secret(secret, key_version),
                out,
            )
        })
    })
}

/// Erases and frees a view key after its active operation completes.
#[unsafe(no_mangle)]
pub extern "C" fn curvy_mlkem1024_view_key_free(handle: u64) -> CurvyStatus {
    guard(|| free_status(VIEW_KEYS.remove_with(handle, |key| drop(key.take()))))
}

/// Sets how a view key scans: 0 is conformant, FIPS 203 ML-KEM.Decaps on every
/// announcement and the starting mode; 1 is fast, K-PKE.Decrypt and `G` on every
/// announcement and full decapsulation only when the scan tag matches, which is
/// not a FIPS 203 algorithm. Both modes accept the same announcements. Any other
/// value returns `InvalidArgument`.
#[unsafe(no_mangle)]
pub extern "C" fn curvy_mlkem1024_view_key_set_scan_mode(handle: u64, mode: u32) -> CurvyStatus {
    guard(|| {
        let mode = match mode {
            0 => ScanMode::Conformant,
            1 => ScanMode::Fast,
            _ => return invalid_argument("scan mode must be 0 (conformant) or 1 (fast)"),
        };
        VIEW_KEYS
            .with_mut(handle, |key| match key.as_mut() {
                Some(key) => {
                    key.set_scan_mode(mode);
                    CurvyStatus::Ok
                }
                None => unknown_handle(),
            })
            .unwrap_or_else(unknown_handle)
    })
}

/// Writes how a view key scans: 0 is conformant, 1 is fast.
/// # Safety
/// `out` points to writable `uint32_t` storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_scan_mode(
    handle: u64,
    out: *mut u32,
) -> CurvyStatus {
    guard(|| {
        if out.is_null() {
            return null_output();
        }
        with_view_key(handle, |key| {
            let mode = match key.scan_mode() {
                ScanMode::Conformant => 0,
                ScanMode::Fast => 1,
            };
            unsafe { std::ptr::write_unaligned(out, mode) };
            CurvyStatus::Ok
        })
    })
}

/// Writes the 1568-byte view public key payers send to.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_view_public_key(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| {
        with_view_key(handle, |key| {
            bytes_out(key.view_public_key().to_bytes().to_vec(), out)
        })
    })
}

/// Writes SHA3-256 of the view public key (FIPS 203 `H(ek)`), 32 bytes.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_view_public_key_hash(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| {
        with_view_key(handle, |key| {
            bytes_out(key.view_public_key().hash().to_vec(), out)
        })
    })
}

/// Builds the records of the notes the account makes for itself in one spend,
/// from the pool's chain id (not 0), its 20-byte address and the spend's 32-byte first
/// nullifier, and writes their handle.
/// # Safety
/// `pool` and `first_nullifier` are readable for their lengths; `out` points to
/// writable handle storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_self_records(
    handle: u64,
    chain_id: u64,
    pool: *const u8,
    pool_len: usize,
    first_nullifier: *const u8,
    first_nullifier_len: usize,
    out: *mut u64,
) -> CurvyStatus {
    guard(|| {
        if out.is_null() {
            return null_output();
        }
        let first_nullifier = match unsafe {
            fixed_in::<32>(first_nullifier, first_nullifier_len, "first nullifier")
        } {
            Ok(first_nullifier) => *first_nullifier,
            Err(status) => return status,
        };
        let spend = match unsafe { spend_in(chain_id, pool, pool_len, first_nullifier) } {
            Ok(spend) => spend,
            Err(status) => return status,
        };
        with_view_key(handle, |key| insert_records(key.self_records(&spend), out))
    })
}

/// Writes the self record tags of many spends of one pool, for a scan.
/// `first_nullifiers` holds 32 bytes for each spend; the output holds, for each
/// spend in the same order, the 8-byte tags of its four note slots. A spend
/// whose slot holds a 24-byte record that starts with that slot's tag is a
/// candidate: open the record, and count it as this account's only when its note
/// id is the one on chain. `chain_id` is not 0.
/// # Safety
/// `pool` and `first_nullifiers` are readable for their lengths; `out` points to
/// writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_self_record_tags(
    handle: u64,
    chain_id: u64,
    pool: *const u8,
    pool_len: usize,
    first_nullifiers: *const u8,
    first_nullifiers_len: usize,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| {
        let first_nullifiers = match unsafe { bytes_in(first_nullifiers, first_nullifiers_len) } {
            Ok(first_nullifiers) => first_nullifiers,
            Err(status) => return status,
        };
        let (first_nullifiers, []) = first_nullifiers.as_chunks::<32>() else {
            return invalid_argument("first nullifiers must hold 32 bytes for each spend");
        };
        let spend = match unsafe { spend_in(chain_id, pool, pool_len, [0; 32]) } {
            Ok(spend) => spend,
            Err(status) => return status,
        };
        let spends: Vec<SpendContext> = first_nullifiers
            .iter()
            .map(|&first_nullifier| SpendContext {
                first_nullifier,
                ..spend
            })
            .collect();
        with_view_key(handle, |key| {
            let tags = key.self_record_tags(&spends);
            bytes_out(tags.as_flattened().as_flattened().to_vec(), out)
        })
    })
}

/// Scans one announcement. Writes `[]` when it is not addressed to this view key
/// or is not 1592 bytes, else `[paymentSecret, amount, tokenId, noteSecret]`.
/// # Safety
/// `announcement` is readable for `len` bytes; `out` points to writable
/// string-pointer storage. Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_scan_announcement(
    handle: u64,
    announcement: *const u8,
    len: usize,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let announcement = match unsafe { bytes_in(announcement, len) } {
            Ok(announcement) => announcement,
            Err(status) => return status,
        };
        with_view_key(handle, |key| {
            let mut flat = Vec::new();
            if let Some(payment) = key.scan_announcement(announcement) {
                push_payment(&mut flat, &payment);
            }
            str_vec_out(flat, out)
        })
    })
}

/// The records laid end to end in `data`, record `i` holding `lengths[i]` bytes.
///
/// # Safety
/// `lengths` is null or readable for `count` values.
unsafe fn page_in(
    data: &[u8],
    lengths: *const usize,
    count: usize,
) -> Result<Vec<&[u8]>, CurvyStatus> {
    if count > 0 && lengths.is_null() {
        return Err(invalid_argument("null lengths argument"));
    }
    let mut page = Vec::new();
    let mut rest = data;
    for i in 0..count {
        let len = unsafe { lengths.add(i).read_unaligned() };
        let (record, after) = rest
            .split_at_checked(len)
            .ok_or_else(|| invalid_argument("record lengths exceed the data length"))?;
        page.push(record);
        rest = after;
    }
    if !rest.is_empty() {
        return Err(invalid_argument(
            "record lengths do not sum to the data length",
        ));
    }
    Ok(page)
}

/// Scans a page of `count` announcements laid end to end in `data`, the
/// length of each given in `lengths`. Writes `index, paymentSecret, amount,
/// tokenId, noteSecret` for each match, in page order. Records of another length
/// are skipped; `lengths` must sum to `data_len`.
/// # Safety
/// `data` is readable for `data_len` bytes and `lengths` for `count` values;
/// `out` points to writable string-pointer storage. Free output with
/// `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_scan_announcements(
    handle: u64,
    data: *const u8,
    data_len: usize,
    lengths: *const usize,
    count: usize,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let data = match unsafe { bytes_in(data, data_len) } {
            Ok(data) => data,
            Err(status) => return status,
        };
        let page = match unsafe { page_in(data, lengths, count) } {
            Ok(page) => page,
            Err(status) => return status,
        };
        with_view_key(handle, |key| {
            let mut flat = Vec::new();
            for (index, payment) in key.scan_announcements(&page) {
                flat.push(index.to_string());
                push_payment(&mut flat, &payment);
            }
            str_vec_out(flat, out)
        })
    })
}

/// Scans one portal record. Writes the 32-byte portal owner blinding when the
/// record is addressed to this view key, and 0 bytes when it is not or is not
/// 1576 bytes.
/// # Safety
/// `portal_record` is readable for `len` bytes; `out` points to writable
/// `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_scan_portal_record(
    handle: u64,
    portal_record: *const u8,
    len: usize,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| {
        let record = match unsafe { bytes_in(portal_record, len) } {
            Ok(record) => record,
            Err(status) => return status,
        };
        with_view_key(handle, |key| {
            let blinding = key.scan_portal_record(record);
            bytes_out(blinding.map_or_else(Vec::new, |b| b.to_vec()), out)
        })
    })
}

/// Scans a page of portal records laid end to end in `data`, record `i` holding
/// `lengths[i]` bytes; a record of another length than 1576 is skipped. Writes
/// `[index, portalOwnerBlinding, …]` for each match, in page order.
/// # Safety
/// `data` is readable for `data_len` bytes, `lengths` for `count` values; `out` points
/// to writable string-pointer storage. Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_scan_portal_records(
    handle: u64,
    data: *const u8,
    data_len: usize,
    lengths: *const usize,
    count: usize,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let data = match unsafe { bytes_in(data, data_len) } {
            Ok(data) => data,
            Err(status) => return status,
        };
        let page = match unsafe { page_in(data, lengths, count) } {
            Ok(page) => page,
            Err(status) => return status,
        };
        with_view_key(handle, |key| {
            let mut flat = Vec::new();
            for (index, blinding) in key.scan_portal_records(&page) {
                flat.push(index.to_string());
                flat.push(std::mem::take(&mut *hex(&blinding[..])));
            }
            str_vec_out(flat, out)
        })
    })
}

/// Writes the 32-byte answer of this view key to a 1568-byte account challenge
/// for `context`, which may be empty: proof that the caller holds the view key,
/// not the spend key. Build `context` from what the user approves, not from
/// bytes the verifier supplies. A challenge made for another key gets a wrong
/// answer, not an error. `curvy_bytes_free` erases the output.
/// # Safety
/// `challenge` is readable for `challenge_len` bytes; `context` is readable for
/// `context_len` bytes, or null when `context_len` is 0; `out` points to writable
/// `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_answer_account_challenge(
    handle: u64,
    challenge: *const u8,
    challenge_len: usize,
    context: *const u8,
    context_len: usize,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| {
        if out.is_null() {
            return null_output();
        }
        let challenge = match unsafe {
            fixed_in::<ACCOUNT_CHALLENGE_LEN>(challenge, challenge_len, "challenge")
        } {
            Ok(challenge) => challenge,
            Err(status) => return status,
        };
        let context = match unsafe { bytes_in(context, context_len) } {
            Ok(context) => context,
            Err(status) => return status,
        };
        with_view_key(handle, |key| {
            let answer = key.answer_account_challenge(&challenge, context);
            bytes_out(answer.to_vec(), out)
        })
    })
}

/// Encapsulates to a recipient's 1568-byte view public key and builds an
/// announcement carrying a decimal `amount` and a `token_id`. Writes the
/// 1592-byte announcement to `out_announcement`, the 32-byte note secret to
/// `out_note_secret`, and the 32-byte payment secret the recipient will share to
/// `out_payment_secret`.
/// # Safety
/// `view_public_key` is readable for `view_public_key_len` bytes; `amount` is
/// NUL-terminated UTF-8; the outputs point to writable `CurvyBytes`. Free outputs
/// with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_send_payment(
    view_public_key: *const u8,
    view_public_key_len: usize,
    amount: *const c_char,
    token_id: u32,
    out_announcement: *mut CurvyBytes,
    out_note_secret: *mut CurvyBytes,
    out_payment_secret: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| {
        if out_announcement.is_null() || out_note_secret.is_null() || out_payment_secret.is_null() {
            return null_output();
        }
        let recipient = match unsafe { view_public_key_in(view_public_key, view_public_key_len) } {
            Ok(recipient) => recipient,
            Err(status) => return status,
        };
        let output = match unsafe { output_in(amount, token_id) } {
            Ok(output) => output,
            Err(status) => return status,
        };
        let sent = match mlkem_delivery::send_payment(&recipient, &output) {
            Ok(sent) => sent,
            Err(error) => {
                set_last_error(error.to_string());
                return match error {
                    SendError::Amount(_) => CurvyStatus::InvalidArgument,
                    SendError::Randomness(_) => CurvyStatus::Error,
                };
            }
        };
        for (bytes, out) in [
            (sent.payment_secret.to_bytes().to_vec(), out_payment_secret),
            (sent.note_secret.to_vec(), out_note_secret),
        ] {
            let status = bytes_out(bytes, out);
            if status != CurvyStatus::Ok {
                return status;
            }
        }
        bytes_out(sent.announcement.to_vec(), out_announcement)
    })
}

/// Encapsulates to a recipient's 1568-byte view public key and builds a
/// 1576-byte portal record. Writes the record to `out_portal_record` and the
/// 32-byte portal owner blinding to `out_portal_owner_blinding`.
/// # Safety
/// `view_public_key` is readable for `len` bytes; the outputs point to writable
/// `CurvyBytes`. Free outputs with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_send_portal_record(
    view_public_key: *const u8,
    len: usize,
    out_portal_record: *mut CurvyBytes,
    out_portal_owner_blinding: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| {
        if out_portal_record.is_null() || out_portal_owner_blinding.is_null() {
            return null_output();
        }
        let recipient = match unsafe { view_public_key_in(view_public_key, len) } {
            Ok(recipient) => recipient,
            Err(status) => return status,
        };
        let sent = match mlkem_delivery::send_portal_record(&recipient) {
            Ok(sent) => sent,
            Err(error) => {
                set_last_error(error.to_string());
                return CurvyStatus::Error;
            }
        };
        let status = bytes_out(
            sent.portal_owner_blinding.to_vec(),
            out_portal_owner_blinding,
        );
        if status != CurvyStatus::Ok {
            return status;
        }
        bytes_out(sent.portal_record.to_vec(), out_portal_record)
    })
}

/// Builds an account challenge for the holder of a 1568-byte view public key and
/// the answer it gives for `context`, which may be empty. Writes the 1568-byte
/// challenge to send to `out_challenge` and the 32-byte answer to expect to
/// `out_answer`. Keep the answer secret until the challenge is used up, accept
/// each challenge once, and compare answers in constant time.
/// # Safety
/// `view_public_key` is readable for `view_public_key_len` bytes; `context` is
/// readable for `context_len` bytes, or null when `context_len` is 0; the outputs
/// point to writable `CurvyBytes`. Free outputs with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_account_challenge(
    view_public_key: *const u8,
    view_public_key_len: usize,
    context: *const u8,
    context_len: usize,
    out_challenge: *mut CurvyBytes,
    out_answer: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| {
        if out_challenge.is_null() || out_answer.is_null() {
            return null_output();
        }
        let holder = match unsafe { view_public_key_in(view_public_key, view_public_key_len) } {
            Ok(holder) => holder,
            Err(status) => return status,
        };
        let context = match unsafe { bytes_in(context, context_len) } {
            Ok(context) => context,
            Err(status) => return status,
        };
        let sent = match mlkem_delivery::account_challenge(&holder, context) {
            Ok(sent) => sent,
            Err(error) => {
                set_last_error(error.to_string());
                return CurvyStatus::Error;
            }
        };
        let status = bytes_out(sent.answer.to_vec(), out_answer);
        if status != CurvyStatus::Ok {
            return status;
        }
        bytes_out(sent.challenge.to_vec(), out_challenge)
    })
}

/// Writes SHA3-256 of a 1568-byte view public key (FIPS 203 `H(ek)`) after the
/// FIPS 203 encapsulation key check; returns `InvalidArgument` when it fails.
/// # Safety
/// `view_public_key` is readable for `len` bytes; `out` points to writable
/// `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_view_public_key_hash(
    view_public_key: *const u8,
    len: usize,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(
        || match unsafe { view_public_key_in(view_public_key, len) } {
            Ok(key) => bytes_out(key.hash().to_vec(), out),
            Err(status) => status,
        },
    )
}

/// Writes the 32-byte key of the session whose first announcement has the 32-byte
/// `payment_secret`, for storage. `curvy_bytes_free` erases the output.
/// # Safety
/// `payment_secret` is readable for `len` bytes; `out` points to writable
/// `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_session_key(
    payment_secret: *const u8,
    len: usize,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(
        || match unsafe { fixed_in::<32>(payment_secret, len, "payment secret") } {
            Ok(secret) => {
                let key = PaymentSecret::from_bytes(&secret).session_key();
                bytes_out(key.to_bytes().to_vec(), out)
            }
            Err(status) => status,
        },
    )
}

fn unknown_records() -> CurvyStatus {
    set_last_error("unknown or freed ML-KEM-1024 short records handle");
    CurvyStatus::InvalidHandle
}

fn insert_records(records: ShortRecords, out: *mut u64) -> CurvyStatus {
    let handle = SHORT_RECORDS.insert(Some(records));
    unsafe { std::ptr::write_unaligned(out, handle) };
    CurvyStatus::Ok
}

fn with_records(handle: u64, body: impl FnOnce(&ShortRecords) -> CurvyStatus) -> CurvyStatus {
    SHORT_RECORDS
        .with(handle, |records| match records.as_ref() {
            Some(records) => body(records),
            None => unknown_records(),
        })
        .unwrap_or_else(unknown_records)
}

/// Builds the records of the notes beside the announcement in slot 3 that has the
/// 32-byte `payment_secret`, in the same spend, and writes their handle.
/// # Safety
/// `payment_secret` is readable for `len` bytes; `out` points to writable handle
/// storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_short_records_linked(
    payment_secret: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    guard(|| {
        if out.is_null() {
            return null_output();
        }
        match unsafe { fixed_in::<32>(payment_secret, len, "payment secret") } {
            Ok(secret) => insert_records(PaymentSecret::from_bytes(&secret).linked_records(), out),
            Err(status) => status,
        }
    })
}

/// Builds the records of `cycle`, from 2, of the session with the 32-byte
/// `session_key`, and writes their handle. A payer uses each cycle once.
/// # Safety
/// `session_key` is readable for `len` bytes; `out` points to writable handle
/// storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_short_records_session(
    session_key: *const u8,
    len: usize,
    cycle: u32,
    out: *mut u64,
) -> CurvyStatus {
    guard(|| {
        if out.is_null() {
            return null_output();
        }
        let key = match unsafe { fixed_in::<32>(session_key, len, "session key") } {
            Ok(key) => SessionKey::from_bytes(&key),
            Err(status) => return status,
        };
        match key.records(cycle) {
            Some(records) => insert_records(records, out),
            None => invalid_argument("cycle must be at least 2"),
        }
    })
}

/// Erases and frees the key of short records after its active operation completes.
#[unsafe(no_mangle)]
pub extern "C" fn curvy_mlkem1024_short_records_free(handle: u64) -> CurvyStatus {
    guard(|| free_status(SHORT_RECORDS.remove_with(handle, |records| drop(records.take()))))
}

/// Writes the 8-byte tags of the four note slots, concatenated.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_short_records_tags(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| {
        with_records(handle, |records| {
            bytes_out(records.tags().as_flattened().to_vec(), out)
        })
    })
}

/// Writes the 32-byte note secret of the note in `slot`, 0 to 3.
/// `curvy_bytes_free` erases the output.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_short_records_note_secret(
    handle: u64,
    slot: u32,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| match slot_in(slot) {
        Ok(slot) => with_records(handle, |records| {
            bytes_out(records.note_secret(slot).to_vec(), out)
        }),
        Err(status) => status,
    })
}

/// Writes the 24-byte record of the note in `slot`. `note_id` is the 32-byte id
/// of the note that the slot's note secret, `amount` and `token_id` make.
/// # Safety
/// `amount` is NUL-terminated UTF-8; `note_id` is readable for `note_id_len`
/// bytes; `out` points to writable `CurvyBytes`. Free output with
/// `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_short_records_seal(
    handle: u64,
    slot: u32,
    amount: *const c_char,
    token_id: u32,
    note_id: *const u8,
    note_id_len: usize,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| {
        let slot = match slot_in(slot) {
            Ok(slot) => slot,
            Err(status) => return status,
        };
        let output = match unsafe { output_in(amount, token_id) } {
            Ok(output) => output,
            Err(status) => return status,
        };
        let note_id = match unsafe { fixed_in::<32>(note_id, note_id_len, "note id") } {
            Ok(note_id) => note_id,
            Err(status) => return status,
        };
        with_records(handle, |records| {
            match records.seal(slot, &output, &note_id) {
                Ok(record) => bytes_out(record.to_vec(), out),
                Err(error) => invalid_argument(error.to_string()),
            }
        })
    })
}

/// Opens the record in `slot` posted beside the note with the 32-byte `note_id`.
/// Writes `[amount, tokenId, noteSecret]`, or `[]` when its tag is not that slot's
/// tag or it is not 24 bytes.
/// # Safety
/// `record` and `note_id` are readable for their lengths; `out` points to
/// writable string-pointer storage. Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_short_records_open(
    handle: u64,
    slot: u32,
    record: *const u8,
    record_len: usize,
    note_id: *const u8,
    note_id_len: usize,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let slot = match slot_in(slot) {
            Ok(slot) => slot,
            Err(status) => return status,
        };
        let record = match unsafe { bytes_in(record, record_len) } {
            Ok(record) => record,
            Err(status) => return status,
        };
        let note_id = match unsafe { fixed_in::<32>(note_id, note_id_len, "note id") } {
            Ok(note_id) => note_id,
            Err(status) => return status,
        };
        with_records(handle, |records| {
            let mut flat = Vec::new();
            if let Ok(record) = <&[u8; SHORT_RECORD_LEN]>::try_from(record)
                && let Some(output) = records.open(slot, record, &note_id)
            {
                push_output(&mut flat, &output);
            }
            str_vec_out(flat, out)
        })
    })
}
