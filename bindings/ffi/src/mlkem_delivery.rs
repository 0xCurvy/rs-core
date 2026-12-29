//! ML-KEM-1024 delivery: view key handles, payer functions and scans.
//!
//! A view key lives behind a `u64` handle and is erased by
//! [`curvy_mlkem1024_view_key_free`]. Byte outputs are [`CurvyBytes`] (free with
//! `curvy_bytes_free`, which erases them); string outputs are JSON string
//! arrays freed with `curvy_string_free`, which erases them. Amounts are
//! decimal strings below 2^96; note secrets and portal owner blindings are 32
//! bytes, written as 64 lowercase hex characters inside JSON.
//!
//! Scan results are candidates: the host checks each output's note id on chain
//! before treating it as a note, and lets nothing observable outside the device
//! depend on an unconfirmed result.

use std::ffi::c_char;
use std::fmt::Write as _;

use curvy_core::account_secret::MLKEM_SEED_LEN;
use curvy_core::mlkem_delivery::{
    self, MAX_AMOUNT, MlKem1024ViewKey, MlKem1024ViewPublicKey, PORTAL_RECORD_LEN, PaymentOutput,
    ReceivedPayment, ScanMode, SendError, VIEW_PUBLIC_KEY_LEN,
};
use zeroize::Zeroizing;

use crate::abi::{
    CurvyBytes, CurvyStatus, bytes_in, bytes_out, free_status, guard, null_output, set_last_error,
    str_vec_in, str_vec_out,
};
use crate::account_secret::{fixed_in, with_secret};
use crate::registry::Registry;

static VIEW_KEYS: Registry<Option<MlKem1024ViewKey>> = Registry::new();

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

/// Appends `amount, tokenId, noteSecret` for each output.
fn push_outputs(flat: &mut Vec<String>, payment: &ReceivedPayment) {
    for output in &payment.outputs {
        flat.push(output.amount.to_string());
        flat.push(output.token_id.to_string());
        flat.push(std::mem::take(&mut *hex(&output.note_secret[..])));
    }
}

/// Parses a decimal amount: ASCII digits only, at most `2^96 - 1`.
fn amount_in(text: &str, output_index: usize) -> Result<u128, CurvyStatus> {
    if text.is_empty() || text.len() > 30 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid_argument(format!(
            "output {output_index} amount must be a decimal string"
        )));
    }
    match text.parse::<u128>() {
        Ok(amount) if amount <= MAX_AMOUNT => Ok(amount),
        _ => Err(invalid_argument(format!(
            "output {output_index} has an amount above 2^96 - 1"
        ))),
    }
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

/// How a view key scans.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CurvyMlKem1024ScanMode {
    /// FIPS 203 ML-KEM.Decaps on every announcement; the starting mode.
    Conformant = 0,
    /// K-PKE.Decrypt and `G` on every announcement, full decapsulation only
    /// when the scan tag matches. Not a FIPS 203 algorithm.
    Fast = 1,
}

/// Sets how a view key scans. Both modes accept the same announcements.
#[unsafe(no_mangle)]
pub extern "C" fn curvy_mlkem1024_view_key_set_scan_mode(
    handle: u64,
    mode: CurvyMlKem1024ScanMode,
) -> CurvyStatus {
    guard(|| {
        let mode = match mode {
            CurvyMlKem1024ScanMode::Conformant => ScanMode::Conformant,
            CurvyMlKem1024ScanMode::Fast => ScanMode::Fast,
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

/// Writes how a view key scans.
/// # Safety
/// `out` points to writable `CurvyMlKem1024ScanMode` storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_scan_mode(
    handle: u64,
    out: *mut CurvyMlKem1024ScanMode,
) -> CurvyStatus {
    guard(|| {
        if out.is_null() {
            return null_output();
        }
        with_view_key(handle, |key| {
            let mode = match key.scan_mode() {
                ScanMode::Conformant => CurvyMlKem1024ScanMode::Conformant,
                ScanMode::Fast => CurvyMlKem1024ScanMode::Fast,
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

/// Scans one announcement. Writes `[]` when it is not addressed to this view
/// key, else `[amount, tokenId, noteSecret, …]` with three strings per output.
/// Returns `InvalidArgument` when its length is not `1576 + 16·n`, n ≥ 1.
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
        with_view_key(handle, |key| match key.scan_announcement(announcement) {
            Ok(found) => {
                let mut flat = Vec::new();
                if let Some(payment) = found {
                    push_outputs(&mut flat, &payment);
                }
                str_vec_out(flat, out)
            }
            Err(error) => invalid_argument(error.to_string()),
        })
    })
}

/// Scans a page of `count` announcements laid end to end in `data`, the
/// length of each given in `lengths`. Writes `[index, outputCount, amount,
/// tokenId, noteSecret, …]` for each match, in page order. Announcements with
/// an invalid length are skipped; `lengths` must sum to `data_len`.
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
        if count > 0 && lengths.is_null() {
            return invalid_argument("null lengths argument");
        }
        let mut page = Vec::with_capacity(count);
        let mut offset = 0_usize;
        for i in 0..count {
            let len = unsafe { lengths.add(i).read_unaligned() };
            let Some(end) = offset.checked_add(len).filter(|end| *end <= data.len()) else {
                return invalid_argument("announcement lengths exceed the data length");
            };
            page.push(&data[offset..end]);
            offset = end;
        }
        if offset != data.len() {
            return invalid_argument("announcement lengths do not sum to the data length");
        }
        with_view_key(handle, |key| {
            let mut flat = Vec::new();
            for (index, payment) in key.scan_announcements(&page) {
                flat.push(index.to_string());
                flat.push(payment.outputs.len().to_string());
                push_outputs(&mut flat, &payment);
            }
            str_vec_out(flat, out)
        })
    })
}

/// Scans one 1576-byte portal record. Writes the 32-byte portal owner
/// blinding when the record is addressed to this view key, else 0 bytes.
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
        let record =
            match unsafe { fixed_in::<PORTAL_RECORD_LEN>(portal_record, len, "portal record") } {
                Ok(record) => record,
                Err(status) => return status,
            };
        with_view_key(handle, |key| {
            let blinding = key.scan_portal_record(&record);
            bytes_out(blinding.map_or_else(Vec::new, |b| b.to_vec()), out)
        })
    })
}

/// Scans a page of 1576-byte portal records laid end to end in `data`.
/// Writes `[index, portalOwnerBlinding, …]` for each match, in page order.
/// # Safety
/// `data` is readable for `data_len` bytes, a multiple of 1576; `out` points to
/// writable string-pointer storage. Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_scan_portal_records(
    handle: u64,
    data: *const u8,
    data_len: usize,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let data = match unsafe { bytes_in(data, data_len) } {
            Ok(data) => data,
            Err(status) => return status,
        };
        let (records, remainder) = data.as_chunks::<PORTAL_RECORD_LEN>();
        if !remainder.is_empty() {
            return invalid_argument("portal record data is not a multiple of 1576 bytes");
        }
        let page: Vec<&[u8; PORTAL_RECORD_LEN]> = records.iter().collect();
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

/// Encapsulates to a recipient's 1568-byte view public key and builds an
/// announcement. `amounts` is a JSON array of decimal strings and `token_ids`
/// holds one id per amount. Writes the announcement to `out_announcement` and
/// the 32-byte note secret of each output, concatenated, to `out_note_secrets`.
/// # Safety
/// `view_public_key` is readable for `view_public_key_len` bytes; `amounts` is
/// NUL-terminated UTF-8; `token_ids` is readable for `token_ids_len` values;
/// the outputs point to writable `CurvyBytes`. Free outputs with
/// `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_mlkem1024_send_payment(
    view_public_key: *const u8,
    view_public_key_len: usize,
    amounts: *const c_char,
    token_ids: *const u32,
    token_ids_len: usize,
    out_announcement: *mut CurvyBytes,
    out_note_secrets: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| {
        if out_announcement.is_null() || out_note_secrets.is_null() {
            return null_output();
        }
        let recipient = match unsafe { view_public_key_in(view_public_key, view_public_key_len) } {
            Ok(recipient) => recipient,
            Err(status) => return status,
        };
        let amounts = match unsafe { str_vec_in(amounts) } {
            Ok(amounts) => amounts,
            Err(status) => return status,
        };
        if amounts.len() != token_ids_len || (token_ids_len > 0 && token_ids.is_null()) {
            return invalid_argument("token_ids must hold one id per amount");
        }
        let mut outputs = Vec::with_capacity(amounts.len());
        for (output_index, amount) in amounts.iter().enumerate() {
            let amount = match amount_in(amount, output_index) {
                Ok(amount) => amount,
                Err(status) => return status,
            };
            let token_id = unsafe { token_ids.add(output_index).read_unaligned() };
            outputs.push(PaymentOutput { amount, token_id });
        }
        let sent = match mlkem_delivery::send_payment(&recipient, &outputs) {
            Ok(sent) => sent,
            Err(error @ SendError::Randomness(_)) => {
                set_last_error(error.to_string());
                return CurvyStatus::Error;
            }
            Err(error) => return invalid_argument(error.to_string()),
        };
        let mut note_secrets = Vec::with_capacity(32 * sent.note_secrets.len());
        for secret in &sent.note_secrets {
            note_secrets.extend_from_slice(&secret[..]);
        }
        let status = bytes_out(note_secrets, out_note_secrets);
        if status != CurvyStatus::Ok {
            return status;
        }
        bytes_out(sent.announcement, out_announcement)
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
