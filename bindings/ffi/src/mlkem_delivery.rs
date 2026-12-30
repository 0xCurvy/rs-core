//! ML-KEM-1024 delivery: view key and short record handles, payer functions,
//! scans and account challenges.
//!
//! A view key lives behind a `u64` handle and is erased by
//! [`curvy_mlkem1024_view_key_free`]; the key of short records likewise by
//! [`curvy_mlkem1024_short_records_free`]. Outputs are [`CurvyBytes`] (free with
//! `curvy_bytes_free`, which erases them). Amounts are decimal strings from 1 to
//! 2^96 - 1. Note secrets, payment secrets, portal owner blindings and session keys
//! are 32 bytes. Note ids and nullifiers are 32 big-endian bytes.
//!
//! An opened output is 52 bytes: amount (16, big-endian) ‖ token id (4, big-endian)
//! ‖ note secret (32). [`curvy_mlkem1024_decode_opened_output`] reads the amount and
//! token id.
//!
//! Scan results and opened records are candidates: the host counts an output as a
//! note only when `curvy_bls12_381_received_notes_receive` accepts it, and lets
//! nothing observable outside the device depend on an unconfirmed result.

use std::ffi::{c_char, c_int};

use curvy_core::account_secret::MLKEM_SEED_LEN;
use curvy_core::mlkem_delivery::{
    self, ACCOUNT_CHALLENGE_ANSWER_LEN, ACCOUNT_CHALLENGE_LEN, ChallengeContext, ChallengeError,
    InvalidAmount, MAX_AMOUNT, MlKem1024ViewKey, MlKem1024ViewPublicKey, NoteSlot, PaymentOutput,
    PaymentSecret, ReceivedOutput, ReceivedPayment, SHORT_RECORD_LEN, ScanMode, SendError,
    SessionKey, ShortRecords, SpendContext, VIEW_PUBLIC_KEY_LEN, amount_from_dec,
};
use zeroize::Zeroizing;

use crate::abi::{
    CurvyBytes, CurvyErrorCode, CurvyStatus, bytes_in, bytes_out, free_status, guard, guard_call,
    refuse, set_last_error, str_in, string_out, write_out,
};
use crate::account_secret::{fixed_in, no_randomness, with_secret};
use crate::ops::handles::{handle_out, u32_out, with_live};
use crate::registry::Registry;

static VIEW_KEYS: Registry<Option<MlKem1024ViewKey>> = Registry::new();
static SHORT_RECORDS: Registry<Option<ShortRecords>> = Registry::new();

/// Length of an opened output: amount, token id and note secret.
pub(crate) const OPENED_OUTPUT_LEN: usize = 16 + 4 + 32;
/// Length of one match of an announcement page scan.
const SCANNED_PAYMENT_LEN: usize = 4 + 32 + OPENED_OUTPUT_LEN;
/// Length of one match of a portal record page scan.
const SCANNED_PORTAL_LEN: usize = 4 + 32;

fn insert(key: MlKem1024ViewKey, out: *mut u64) -> CurvyStatus {
    handle_out(VIEW_KEYS.insert(Some(key)), out)
}

pub(crate) fn with_view_key(
    handle: u64,
    body: impl FnOnce(&MlKem1024ViewKey) -> CurvyStatus,
) -> CurvyStatus {
    with_live(&VIEW_KEYS, handle, "ML-KEM-1024 view key", |key| body(key))
}

fn invalid_argument(message: impl Into<String>) -> CurvyStatus {
    set_last_error(message);
    CurvyStatus::InvalidArgument
}

/// Reads a 1568-byte view public key.
///
/// # Safety
/// `ptr` is null or readable for `len` bytes.
pub(crate) unsafe fn view_public_key_in(
    ptr: *const u8,
    len: usize,
) -> Result<MlKem1024ViewPublicKey, CurvyStatus> {
    // SAFETY: the caller's contract is that of `fixed_in`.
    let bytes = unsafe { fixed_in::<VIEW_PUBLIC_KEY_LEN>(ptr, len, "view public key") }?;
    MlKem1024ViewPublicKey::from_bytes(&bytes).map_err(|error| {
        refuse(
            CurvyStatus::InvalidArgument,
            CurvyErrorCode::InvalidViewPublicKey,
            0,
            error,
        )
    })
}

/// Reads an opened output.
///
/// # Safety
/// `ptr` is null or readable for `len` bytes.
pub(crate) unsafe fn opened_output_in(
    ptr: *const u8,
    len: usize,
) -> Result<ReceivedOutput, CurvyStatus> {
    // SAFETY: the caller's contract is that of `fixed_in`.
    let bytes = unsafe { fixed_in::<OPENED_OUTPUT_LEN>(ptr, len, "opened output") }?;
    let amount = u128::from_be_bytes(bytes[..16].try_into().expect("16 bytes"));
    if amount == 0 || amount > MAX_AMOUNT {
        return Err(invalid_argument(InvalidAmount.to_string()));
    }
    let mut note_secret = Zeroizing::new([0_u8; 32]);
    note_secret.copy_from_slice(&bytes[20..]);
    if note_secret[0] & 0xc0 != 0 {
        return Err(invalid_argument("the note secret is not below 2^254"));
    }
    Ok(ReceivedOutput {
        amount,
        token_id: u32::from_be_bytes(bytes[16..20].try_into().expect("4 bytes")),
        note_secret,
    })
}

/// Appends the opened output form of `output`.
fn push_output(out: &mut Vec<u8>, output: &ReceivedOutput) {
    out.extend_from_slice(&output.amount.to_be_bytes());
    out.extend_from_slice(&output.token_id.to_be_bytes());
    out.extend_from_slice(&output.note_secret[..]);
}

/// Appends `paymentSecret ‖ opened output`.
fn push_payment(out: &mut Vec<u8>, payment: &ReceivedPayment) {
    out.extend_from_slice(&payment.payment_secret.to_bytes()[..]);
    push_output(out, &payment.output);
}

/// The index of a match, as its 4 big-endian bytes.
fn index_bytes(index: usize) -> [u8; 4] {
    u32::try_from(index)
        .expect("a page has fewer than 2^32 records")
        .to_be_bytes()
}

/// Parses a NUL-terminated decimal amount.
///
/// # Safety
/// `amount` is null or NUL-terminated UTF-8.
unsafe fn output_in(amount: *const c_char, token_id: u32) -> Result<PaymentOutput, CurvyStatus> {
    // SAFETY: the caller's contract is that of `str_in`.
    let amount = amount_from_dec(unsafe { str_in(amount) }?)
        .ok_or_else(|| invalid_argument(InvalidAmount.to_string()))?;
    Ok(PaymentOutput { amount, token_id })
}

pub(crate) fn slot_in(slot: u32) -> Result<NoteSlot, CurvyStatus> {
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
    let chain_id = std::num::NonZeroU64::new(chain_id)
        .ok_or_else(|| invalid_argument("chain_id must not be 0"))?;
    Ok(SpendContext {
        chain_id,
        // SAFETY: the caller's contract is that of `fixed_in`.
        pool: *unsafe { fixed_in::<20>(pool, pool_len, "pool address") }?,
        first_nullifier,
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
    let size = count
        .checked_mul(size_of::<usize>())
        .ok_or_else(|| invalid_argument("count is out of range"))?;
    // SAFETY: `lengths` holds `count` values, which are `size` bytes; `bytes_in`
    // refuses a null pointer and a range that no allocation has.
    let lengths = unsafe { bytes_in(lengths.cast::<u8>(), size) }?;
    let mut page = Vec::new();
    let mut rest = data;
    for len in lengths.as_chunks::<{ size_of::<usize>() }>().0 {
        let (record, after) = rest
            .split_at_checked(usize::from_ne_bytes(*len))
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

/// Builds a view key from a 64-byte ML-KEM seed `d ‖ z`. The caller owns
/// `seed` and should erase it after return.
/// # Safety
/// `seed` is readable for `len` bytes; `out` points to writable handle storage.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_from_view_key_seed(
    seed: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    guard(out, || {
        // SAFETY: `seed` is readable for `len` bytes.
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
#[must_use]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_from_account_secret(
    account_secret: u64,
    key_version: u32,
    out: *mut u64,
) -> CurvyStatus {
    guard(out, || {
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
#[must_use]
pub extern "C" fn curvy_mlkem1024_view_key_free(handle: u64) -> CurvyStatus {
    guard((), || {
        free_status(VIEW_KEYS.remove_with(handle, |key| drop(key.take())))
    })
}

/// Sets how a view key scans: 0 is conformant, FIPS 203 ML-KEM.Decaps on every
/// announcement and the starting mode; 1 is fast, K-PKE.Decrypt and `G` on every
/// announcement and full decapsulation only when the scan tag matches, which is
/// not a FIPS 203 algorithm. Both modes give the same result for every announcement
/// that encapsulates correctly. Any other
/// value returns `InvalidArgument`.
#[unsafe(no_mangle)]
#[must_use]
pub extern "C" fn curvy_mlkem1024_view_key_set_scan_mode(handle: u64, mode: u32) -> CurvyStatus {
    guard((), || {
        let mode = match mode {
            0 => ScanMode::Conformant,
            1 => ScanMode::Fast,
            _ => return invalid_argument("scan mode must be 0 (conformant) or 1 (fast)"),
        };
        with_live(&VIEW_KEYS, handle, "ML-KEM-1024 view key", |key| {
            key.set_scan_mode(mode);
            CurvyStatus::Ok
        })
    })
}

/// Writes how a view key scans: 0 is conformant, 1 is fast.
/// # Safety
/// `out` points to writable `uint32_t` storage.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_scan_mode(
    handle: u64,
    out: *mut u32,
) -> CurvyStatus {
    guard(out, || {
        with_view_key(handle, |key| {
            let mode = match key.scan_mode() {
                ScanMode::Conformant => 0,
                ScanMode::Fast => 1,
            };
            u32_out(mode, out)
        })
    })
}

/// Writes the 1568-byte view public key payers send to.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_view_public_key(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(out, || {
        with_view_key(handle, |key| {
            bytes_out(key.view_public_key().to_bytes().to_vec(), out)
        })
    })
}

/// Writes SHA3-256 of the view public key (FIPS 203 `H(ek)`), 32 bytes.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_view_public_key_hash(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(out, || {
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
#[must_use]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_self_records(
    handle: u64,
    chain_id: u64,
    pool: *const u8,
    pool_len: usize,
    first_nullifier: *const u8,
    first_nullifier_len: usize,
    out: *mut u64,
) -> CurvyStatus {
    guard(out, || {
        // SAFETY: the caller's inputs, readable for their lengths.
        let spend = unsafe {
            fixed_in::<32>(first_nullifier, first_nullifier_len, "first nullifier")
                .and_then(|first| spend_in(chain_id, pool, pool_len, *first))
        };
        let spend = match spend {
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
#[must_use]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_self_record_tags(
    handle: u64,
    chain_id: u64,
    pool: *const u8,
    pool_len: usize,
    first_nullifiers: *const u8,
    first_nullifiers_len: usize,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(out, || {
        // SAFETY: the caller's inputs, readable for their lengths.
        let inputs = unsafe {
            bytes_in(first_nullifiers, first_nullifiers_len).and_then(|first_nullifiers| {
                Ok((
                    first_nullifiers,
                    spend_in(chain_id, pool, pool_len, [0; 32])?,
                ))
            })
        };
        let (first_nullifiers, spend) = match inputs {
            Ok(inputs) => inputs,
            Err(status) => return status,
        };
        let (first_nullifiers, []) = first_nullifiers.as_chunks::<32>() else {
            return invalid_argument("first nullifiers must hold 32 bytes for each spend");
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

/// Scans one announcement. Writes `paymentSecret (32) ‖ opened output (52)`, 84
/// bytes, or nothing when it is not addressed to this view key or is not 1592
/// bytes. `curvy_bytes_free` erases the output.
/// # Safety
/// `announcement` is readable for `len` bytes; `out` points to writable
/// `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_scan_announcement(
    handle: u64,
    announcement: *const u8,
    len: usize,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard_call(out, || {
        // SAFETY: `announcement` is readable for `len` bytes.
        let announcement = unsafe { bytes_in(announcement, len) }?;
        Ok(with_view_key(handle, |key| {
            let mut found = Vec::new();
            if let Some(payment) = key.scan_announcement(announcement) {
                found.reserve_exact(32 + OPENED_OUTPUT_LEN);
                push_payment(&mut found, &payment);
            }
            bytes_out(found, out)
        }))
    })
}

/// Scans a page of `count` announcements laid end to end in `data`, the
/// length of each given in `lengths`. Writes one 88-byte row for each match, in
/// page order: `index (4, big-endian) ‖ paymentSecret (32) ‖ opened output (52)`.
/// Records of another length than 1592 are skipped; `lengths` must sum to
/// `data_len`. `curvy_bytes_free` erases the output.
/// # Safety
/// `data` is readable for `data_len` bytes and `lengths` for `count` values;
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_scan_announcements(
    handle: u64,
    data: *const u8,
    data_len: usize,
    lengths: *const usize,
    count: usize,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard_call(out, || {
        // SAFETY: the caller's page, readable for its lengths.
        let page =
            unsafe { bytes_in(data, data_len).and_then(|data| page_in(data, lengths, count)) }?;
        Ok(with_view_key(handle, |key| {
            let found = key.scan_announcements(&page);
            let mut rows = Vec::with_capacity(found.len() * SCANNED_PAYMENT_LEN);
            for (index, payment) in &found {
                rows.extend_from_slice(&index_bytes(*index));
                push_payment(&mut rows, payment);
            }
            bytes_out(rows, out)
        }))
    })
}

/// Scans one portal record. Writes the 32-byte portal owner blinding when the
/// record is addressed to this view key, and nothing when it is not or is not
/// 1576 bytes.
/// # Safety
/// `portal_record` is readable for `len` bytes; `out` points to writable
/// `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_scan_portal_record(
    handle: u64,
    portal_record: *const u8,
    len: usize,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard_call(out, || {
        // SAFETY: `portal_record` is readable for `len` bytes.
        let record = unsafe { bytes_in(portal_record, len) }?;
        Ok(with_view_key(handle, |key| {
            let blinding = key.scan_portal_record(record);
            bytes_out(blinding.map_or_else(Vec::new, |b| b.to_vec()), out)
        }))
    })
}

/// Scans a page of portal records laid end to end in `data`, record `i` holding
/// `lengths[i]` bytes; a record of another length than 1576 is skipped. Writes one
/// 36-byte row for each match, in page order: `index (4, big-endian) ‖
/// portalOwnerBlinding (32)`. `curvy_bytes_free` erases the output.
/// # Safety
/// `data` is readable for `data_len` bytes, `lengths` for `count` values; `out` points
/// to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_scan_portal_records(
    handle: u64,
    data: *const u8,
    data_len: usize,
    lengths: *const usize,
    count: usize,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard_call(out, || {
        // SAFETY: the caller's page, readable for its lengths.
        let page =
            unsafe { bytes_in(data, data_len).and_then(|data| page_in(data, lengths, count)) }?;
        Ok(with_view_key(handle, |key| {
            let found = key.scan_portal_records(&page);
            let mut rows = Vec::with_capacity(found.len() * SCANNED_PORTAL_LEN);
            for (index, blinding) in &found {
                rows.extend_from_slice(&index_bytes(*index));
                rows.extend_from_slice(&blinding[..]);
            }
            bytes_out(rows, out)
        }))
    })
}

/// Reads a 52-byte opened output and writes its amount as a decimal string and its
/// token id.
/// # Safety
/// `opened_output` is readable for `len` bytes; `out_amount` points to writable
/// string-pointer storage and `out_token_id` to writable `uint32_t` storage. Free
/// the string with `curvy_string_free`, which erases it.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_mlkem1024_decode_opened_output(
    opened_output: *const u8,
    len: usize,
    out_amount: *mut *mut c_char,
    out_token_id: *mut u32,
) -> CurvyStatus {
    guard_call((out_amount, out_token_id), || {
        // SAFETY: `opened_output` is readable for `len` bytes.
        let output = unsafe { opened_output_in(opened_output, len) }?;
        let status = string_out(output.amount.to_string(), out_amount);
        if status != CurvyStatus::Ok {
            return Err(status);
        }
        Ok(u32_out(output.token_id, out_token_id))
    })
}

/// The C arguments of a challenge context.
struct ContextArguments {
    service: *const c_char,
    action: *const c_char,
    id: *const c_char,
    expires_at: u64,
    parameters: *const u8,
    parameters_len: usize,
    parameter_lengths: *const usize,
    parameter_count: usize,
}

impl ContextArguments {
    /// Runs `body` with the context the arguments hold.
    ///
    /// # Safety
    /// The strings are null or NUL-terminated, `parameters` is null or readable
    /// for `parameters_len` bytes and `parameter_lengths` for `parameter_count`
    /// values.
    unsafe fn read(
        &self,
        body: impl FnOnce(&ChallengeContext<'_>) -> CurvyStatus,
    ) -> Result<CurvyStatus, CurvyStatus> {
        // SAFETY: the caller's contract is that of this function.
        let (service, action, id, parameters) = unsafe {
            (
                str_in(self.service)?,
                str_in(self.action)?,
                str_in(self.id)?,
                page_in(
                    bytes_in(self.parameters, self.parameters_len)?,
                    self.parameter_lengths,
                    self.parameter_count,
                )?,
            )
        };
        if service.is_empty() || action.is_empty() || id.is_empty() {
            return Err(invalid_argument(
                "a challenge context needs a service, an action and an id",
            ));
        }
        Ok(body(&ChallengeContext {
            service,
            action,
            id,
            expires_at: self.expires_at,
            parameters: &parameters,
        }))
    }
}

/// Writes the 32-byte answer of this view key to a 1568-byte account challenge
/// for a context: proof that the caller holds the view key, not the spend key.
///
/// The context is what the user approves: `service` (the verifier, by a name its
/// users know), `action`, the challenge's `id`, `expires_at` in Unix seconds and
/// the action's parameters, `parameter_count` of them laid end to end in
/// `parameters` with the length of each in `parameter_lengths`. Build it on this
/// side and take only the id and the expiry from the verifier: an account that
/// answers for a service named by the sender can be made to log someone else in
/// elsewhere. `service`, `action` and `id` are not empty. A challenge made for
/// another key gets a wrong answer, not an error. `curvy_bytes_free` erases the
/// output.
/// # Safety
/// `challenge` is readable for `challenge_len` bytes; `service`, `action` and `id`
/// are NUL-terminated UTF-8; `parameters` is readable for `parameters_len` bytes
/// and `parameter_lengths` for `parameter_count` values, and both may be null
/// when there are none; `out` points to writable `CurvyBytes`. Free output with
/// `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_mlkem1024_view_key_answer_account_challenge(
    handle: u64,
    challenge: *const u8,
    challenge_len: usize,
    service: *const c_char,
    action: *const c_char,
    id: *const c_char,
    expires_at: u64,
    parameters: *const u8,
    parameters_len: usize,
    parameter_lengths: *const usize,
    parameter_count: usize,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    let context = ContextArguments {
        service,
        action,
        id,
        expires_at,
        parameters,
        parameters_len,
        parameter_lengths,
        parameter_count,
    };
    guard_call(out, || {
        // SAFETY: `challenge` is readable for `challenge_len` bytes.
        let challenge =
            unsafe { fixed_in::<ACCOUNT_CHALLENGE_LEN>(challenge, challenge_len, "challenge") }?;
        let answer = |context: &ChallengeContext<'_>| {
            with_view_key(handle, |key| {
                match key.answer_account_challenge(&challenge, context) {
                    Ok(answer) => bytes_out(answer.to_vec(), out),
                    Err(error) => invalid_argument(error.to_string()),
                }
            })
        };
        // SAFETY: the context arguments, as `# Safety` states.
        unsafe { context.read(answer) }
    })
}

/// Builds an account challenge for the holder of a 1568-byte view public key and
/// the answer it gives for a context, whose arguments are those of
/// `curvy_mlkem1024_view_key_answer_account_challenge`. Writes the 1568-byte
/// challenge to send to `out_challenge` and the 32-byte answer to expect to
/// `out_answer`. Keep the answer secret until the challenge is used up, accept
/// each challenge once and before it expires, and compare answers with
/// `curvy_mlkem1024_verify_account_answer`.
/// # Safety
/// `view_public_key` is readable for `view_public_key_len` bytes; `service`,
/// `action` and `id` are NUL-terminated UTF-8; `parameters` is readable for
/// `parameters_len` bytes and `parameter_lengths` for `parameter_count` values,
/// and both may be null when there are none; the outputs point to writable
/// `CurvyBytes`. Free outputs with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_mlkem1024_account_challenge(
    view_public_key: *const u8,
    view_public_key_len: usize,
    service: *const c_char,
    action: *const c_char,
    id: *const c_char,
    expires_at: u64,
    parameters: *const u8,
    parameters_len: usize,
    parameter_lengths: *const usize,
    parameter_count: usize,
    out_challenge: *mut CurvyBytes,
    out_answer: *mut CurvyBytes,
) -> CurvyStatus {
    let context = ContextArguments {
        service,
        action,
        id,
        expires_at,
        parameters,
        parameters_len,
        parameter_lengths,
        parameter_count,
    };
    guard_call((out_challenge, out_answer), || {
        // SAFETY: `view_public_key` is readable for `view_public_key_len` bytes.
        let holder = unsafe { view_public_key_in(view_public_key, view_public_key_len) }?;
        let build = |context: &ChallengeContext<'_>| {
            let sent = match mlkem_delivery::account_challenge(&holder, context) {
                Ok(sent) => sent,
                Err(error @ ChallengeError::Context(_)) => {
                    return invalid_argument(error.to_string());
                }
                Err(error) => return no_randomness(error),
            };
            let status = bytes_out(sent.answer.to_vec(), out_answer);
            if status != CurvyStatus::Ok {
                return status;
            }
            bytes_out(sent.challenge.to_vec(), out_challenge)
        };
        // SAFETY: the context arguments, as `# Safety` states.
        unsafe { context.read(build) }
    })
}

/// Writes `1` when `answer` is the `expected` one of
/// `curvy_mlkem1024_account_challenge`, compared in constant time, and `0` when it
/// is not or has another length than 32. `expected` is 32 bytes.
/// # Safety
/// `expected` is readable for `expected_len` bytes and `answer` for `answer_len`
/// bytes; `out_valid` points to writable `int` storage.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_mlkem1024_verify_account_answer(
    expected: *const u8,
    expected_len: usize,
    answer: *const u8,
    answer_len: usize,
    out_valid: *mut c_int,
) -> CurvyStatus {
    guard_call(out_valid, || {
        // SAFETY: the caller's inputs, readable for their lengths.
        let (expected, answer) = unsafe {
            (
                fixed_in::<ACCOUNT_CHALLENGE_ANSWER_LEN>(
                    expected,
                    expected_len,
                    "expected answer",
                )?,
                bytes_in(answer, answer_len)?,
            )
        };
        let valid = mlkem_delivery::verify_account_answer(&expected, answer);
        Ok(write_out(out_valid, c_int::from(valid)))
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
#[must_use]
pub unsafe extern "C" fn curvy_mlkem1024_send_payment(
    view_public_key: *const u8,
    view_public_key_len: usize,
    amount: *const c_char,
    token_id: u32,
    out_announcement: *mut CurvyBytes,
    out_note_secret: *mut CurvyBytes,
    out_payment_secret: *mut CurvyBytes,
) -> CurvyStatus {
    guard_call(
        (out_announcement, out_note_secret, out_payment_secret),
        || {
            // SAFETY: the caller's inputs, as `# Safety` states.
            let (recipient, output) = unsafe {
                (
                    view_public_key_in(view_public_key, view_public_key_len)?,
                    output_in(amount, token_id)?,
                )
            };
            let sent =
                mlkem_delivery::send_payment(&recipient, &output).map_err(|error| match error {
                    SendError::Amount(_) => invalid_argument(error.to_string()),
                    _ => no_randomness(error),
                })?;
            for (bytes, out) in [
                (sent.payment_secret.to_bytes().to_vec(), out_payment_secret),
                (sent.note_secret.to_vec(), out_note_secret),
            ] {
                let status = bytes_out(bytes, out);
                if status != CurvyStatus::Ok {
                    return Err(status);
                }
            }
            Ok(bytes_out(sent.announcement.to_vec(), out_announcement))
        },
    )
}

/// Encapsulates to a recipient's 1568-byte view public key and builds a
/// 1576-byte portal record. Writes the record to `out_portal_record` and the
/// 32-byte portal owner blinding to `out_portal_owner_blinding`.
/// # Safety
/// `view_public_key` is readable for `len` bytes; the outputs point to writable
/// `CurvyBytes`. Free outputs with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_mlkem1024_send_portal_record(
    view_public_key: *const u8,
    len: usize,
    out_portal_record: *mut CurvyBytes,
    out_portal_owner_blinding: *mut CurvyBytes,
) -> CurvyStatus {
    guard_call((out_portal_record, out_portal_owner_blinding), || {
        // SAFETY: `view_public_key` is readable for `len` bytes.
        let recipient = unsafe { view_public_key_in(view_public_key, len) }?;
        let sent = mlkem_delivery::send_portal_record(&recipient).map_err(no_randomness)?;
        let status = bytes_out(
            sent.portal_owner_blinding.to_vec(),
            out_portal_owner_blinding,
        );
        if status != CurvyStatus::Ok {
            return Err(status);
        }
        Ok(bytes_out(sent.portal_record.to_vec(), out_portal_record))
    })
}

/// Writes SHA3-256 of a 1568-byte view public key (FIPS 203 `H(ek)`) after the
/// FIPS 203 encapsulation key check; returns `InvalidArgument` when it fails.
/// # Safety
/// `view_public_key` is readable for `len` bytes; `out` points to writable
/// `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_mlkem1024_view_public_key_hash(
    view_public_key: *const u8,
    len: usize,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(
        out,
        // SAFETY: `view_public_key` is readable for `len` bytes.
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
#[must_use]
pub unsafe extern "C" fn curvy_mlkem1024_session_key(
    payment_secret: *const u8,
    len: usize,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(
        out,
        // SAFETY: `payment_secret` is readable for `len` bytes.
        || match unsafe { fixed_in::<32>(payment_secret, len, "payment secret") } {
            Ok(secret) => {
                let key = PaymentSecret::from_bytes(&secret).session_key();
                bytes_out(key.to_bytes().to_vec(), out)
            }
            Err(status) => status,
        },
    )
}

fn insert_records(records: ShortRecords, out: *mut u64) -> CurvyStatus {
    handle_out(SHORT_RECORDS.insert(Some(records)), out)
}

fn with_records(handle: u64, body: impl FnOnce(&ShortRecords) -> CurvyStatus) -> CurvyStatus {
    with_live(
        &SHORT_RECORDS,
        handle,
        "ML-KEM-1024 short records",
        |records| body(records),
    )
}

/// Builds the records of the notes beside the announcement in slot 3 that has the
/// 32-byte `payment_secret`, in the same spend, and writes their handle.
/// # Safety
/// `payment_secret` is readable for `len` bytes; `out` points to writable handle
/// storage.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_mlkem1024_short_records_linked(
    payment_secret: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    guard(out, || {
        // SAFETY: `payment_secret` is readable for `len` bytes.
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
#[must_use]
pub unsafe extern "C" fn curvy_mlkem1024_short_records_session(
    session_key: *const u8,
    len: usize,
    cycle: u32,
    out: *mut u64,
) -> CurvyStatus {
    guard(out, || {
        // SAFETY: `session_key` is readable for `len` bytes.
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
#[must_use]
pub extern "C" fn curvy_mlkem1024_short_records_free(handle: u64) -> CurvyStatus {
    guard((), || {
        free_status(SHORT_RECORDS.remove_with(handle, |records| drop(records.take())))
    })
}

/// Writes the 8-byte tags of the four note slots, concatenated.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_mlkem1024_short_records_tags(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(out, || {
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
#[must_use]
pub unsafe extern "C" fn curvy_mlkem1024_short_records_note_secret(
    handle: u64,
    slot: u32,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(out, || match slot_in(slot) {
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
#[must_use]
pub unsafe extern "C" fn curvy_mlkem1024_short_records_seal(
    handle: u64,
    slot: u32,
    amount: *const c_char,
    token_id: u32,
    note_id: *const u8,
    note_id_len: usize,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(out, || {
        let slot = match slot_in(slot) {
            Ok(slot) => slot,
            Err(status) => return status,
        };
        // SAFETY: the caller's inputs, as `# Safety` states.
        let inputs = unsafe {
            output_in(amount, token_id)
                .and_then(|output| Ok((output, fixed_in::<32>(note_id, note_id_len, "note id")?)))
        };
        let (output, note_id) = match inputs {
            Ok(inputs) => inputs,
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
/// Writes the 52-byte opened output, or nothing when the record's tag is not that
/// slot's tag or the record is not 24 bytes. `curvy_bytes_free` erases the output.
/// # Safety
/// `record` and `note_id` are readable for their lengths; `out` points to
/// writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_mlkem1024_short_records_open(
    handle: u64,
    slot: u32,
    record: *const u8,
    record_len: usize,
    note_id: *const u8,
    note_id_len: usize,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard_call(out, || {
        let slot = slot_in(slot)?;
        // SAFETY: the caller's inputs, readable for their lengths.
        let (record, note_id) = unsafe {
            (
                bytes_in(record, record_len)?,
                fixed_in::<32>(note_id, note_id_len, "note id")?,
            )
        };
        Ok(with_records(handle, |records| {
            let mut found = Vec::new();
            if let Ok(record) = <&[u8; SHORT_RECORD_LEN]>::try_from(record)
                && let Some(output) = records.open(slot, record, &note_id)
            {
                found.reserve_exact(OPENED_OUTPUT_LEN);
                push_output(&mut found, &output);
            }
            bytes_out(found, out)
        }))
    })
}
