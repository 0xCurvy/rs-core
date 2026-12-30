//! Account secret handles.
//!
//! A secret lives behind a `u64` handle and is erased by
//! [`curvy_account_secret_free`]. Byte outputs are [`CurvyBytes`] (free with
//! `curvy_bytes_free`, which erases them); string outputs are freed with
//! `curvy_string_free`, which erases them.
//!
//! Every constructor refuses a secret or a `prf` output of all zeros with
//! `CurvyErrorCode_ZeroSecret`.

use std::ffi::c_char;

use curvy_core::account_secret::{
    self, AccountSecret, CHECK_ID_LEN, PRF_OUTPUT_LEN, PasskeyError, PhraseError, SECRET_LEN,
    UnwrapError,
};
use zeroize::Zeroizing;

use crate::abi::{
    CurvyBytes, CurvyErrorCode, CurvyStatus, bytes_in, bytes_out, free_status, guard, guard_call,
    refuse, set_last_error, str_in, str_vec_out, string_out,
};
use crate::ops::handles::{handle_out, with_live};
use crate::registry::Registry;

static ACCOUNT_SECRETS: Registry<Option<AccountSecret>> = Registry::new();

/// Reads exactly `N` bytes.
///
/// # Safety
/// `ptr` is null or readable for `len` bytes.
pub(crate) unsafe fn fixed_in<const N: usize>(
    ptr: *const u8,
    len: usize,
    what: &str,
) -> Result<Zeroizing<[u8; N]>, CurvyStatus> {
    if len != N {
        set_last_error(format!("{what} must contain exactly {N} bytes"));
        return Err(CurvyStatus::InvalidArgument);
    }
    // SAFETY: the caller's contract is that of `bytes_in`.
    let input = unsafe { bytes_in(ptr, len) }?;
    let mut bytes = Zeroizing::new([0_u8; N]);
    bytes.copy_from_slice(input);
    Ok(bytes)
}

fn zero_bytes(error: impl std::fmt::Display) -> CurvyStatus {
    refuse(
        CurvyStatus::InvalidArgument,
        CurvyErrorCode::ZeroSecret,
        0,
        error,
    )
}

pub(crate) fn no_randomness(error: impl std::fmt::Display) -> CurvyStatus {
    refuse(CurvyStatus::Error, CurvyErrorCode::Randomness, 0, error)
}

fn insert(secret: AccountSecret, out: *mut u64) -> CurvyStatus {
    handle_out(ACCOUNT_SECRETS.insert(Some(secret)), out)
}

pub(crate) fn with_secret(
    handle: u64,
    body: impl FnOnce(&AccountSecret) -> CurvyStatus,
) -> CurvyStatus {
    with_live(&ACCOUNT_SECRETS, handle, "account secret", |secret| {
        body(secret)
    })
}

/// Derives a secret from the 32-byte WebAuthn `prf` output for
/// `curvy_account_secret_prf_input_derive`.
///
/// Every passkey gives a valid secret, so the wrong one opens another, empty
/// account. Store `curvy_account_secret_account_check_id` when the account is made
/// and pass its 32 bytes as `expected_check_id` at every later sign-in; `NULL` and
/// 0 accept any passkey. The passkey is the account: without a recovery phrase or a
/// wrapped copy, losing it loses the account. Another account is `Error` with
/// `CurvyErrorCode_OtherAccount`, an all-zero `prf` `InvalidArgument` with
/// `CurvyErrorCode_ZeroSecret`.
/// # Safety
/// `prf` is readable for `len` bytes and `expected_check_id` for
/// `expected_check_id_len` bytes; `out` points to writable handle storage.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_account_secret_from_passkey_prf(
    prf: *const u8,
    len: usize,
    expected_check_id: *const u8,
    expected_check_id_len: usize,
    out: *mut u64,
) -> CurvyStatus {
    guard_call(out, || {
        // SAFETY: the caller's inputs, readable for their lengths.
        let (prf, expected) = unsafe {
            let prf = fixed_in::<PRF_OUTPUT_LEN>(prf, len, "prf output")?;
            let expected = if expected_check_id.is_null() && expected_check_id_len == 0 {
                None
            } else {
                Some(fixed_in::<CHECK_ID_LEN>(
                    expected_check_id,
                    expected_check_id_len,
                    "expected check id",
                )?)
            };
            (prf, expected)
        };
        match AccountSecret::from_passkey_prf(&prf, expected.as_deref()) {
            Ok(secret) => Ok(insert(secret, out)),
            Err(error @ PasskeyError::OtherAccount) => Err(refuse(
                CurvyStatus::Error,
                CurvyErrorCode::OtherAccount,
                0,
                error,
            )),
            Err(error) => Err(zero_bytes(error)),
        }
    })
}

/// Generates a secret from the system generator. Writes the handle to `out` and
/// the generator's label to `out_source` (free with `curvy_string_free`).
/// # Safety
/// `out` points to writable handle storage; `out_source` to writable
/// string-pointer storage.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_account_secret_generate(
    out: *mut u64,
    out_source: *mut *mut c_char,
) -> CurvyStatus {
    guard_call((out, out_source), || {
        let (secret, origin) = AccountSecret::generate().map_err(no_randomness)?;
        let account_secret::SecretOrigin::Generated { source } = origin else {
            unreachable!("generate reports a generated origin");
        };
        let status = string_out(source.to_owned(), out_source);
        if status != CurvyStatus::Ok {
            return Err(status);
        }
        Ok(insert(secret, out))
    })
}

/// Builds a secret from 32 random bytes the host generated. `source` names the
/// host's generator; the caller already holds it as the secret's origin. The
/// caller owns `bytes` and should erase them after return.
/// # Safety
/// `bytes` is readable for `len` bytes; `source` is NUL-terminated UTF-8; `out`
/// points to writable handle storage.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_account_secret_from_host_random(
    bytes: *const u8,
    len: usize,
    source: *const c_char,
    out: *mut u64,
) -> CurvyStatus {
    guard_call(out, || {
        // SAFETY: the caller's inputs, as `# Safety` states.
        let (source, bytes) = unsafe {
            (
                str_in(source)?,
                fixed_in::<SECRET_LEN>(bytes, len, "host random bytes")?,
            )
        };
        let (secret, _) = AccountSecret::from_host_random(&bytes, source).map_err(zero_bytes)?;
        Ok(insert(secret, out))
    })
}

/// Restores a secret from its 24-word recovery phrase. A rejected phrase is
/// `InvalidArgument`, and `curvy_last_error_code` is `WordCount` (the value is the
/// count found), `UnknownWord` (the value is the word's 1-based position),
/// `Checksum` or `ZeroSecret`.
/// # Safety
/// `phrase` is NUL-terminated UTF-8; `out` points to writable handle storage.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_account_secret_from_phrase(
    phrase: *const c_char,
    out: *mut u64,
) -> CurvyStatus {
    guard_call(out, || {
        // SAFETY: the caller's string.
        let phrase = unsafe { str_in(phrase) }?;
        let secret = AccountSecret::from_phrase(phrase).map_err(|rejected| {
            let (code, value) = match rejected {
                PhraseError::WordCount(count) => (CurvyErrorCode::WordCount, count),
                PhraseError::UnknownWord { position } => (CurvyErrorCode::UnknownWord, position),
                PhraseError::ZeroSecret => (CurvyErrorCode::ZeroSecret, 0),
                _ => (CurvyErrorCode::Checksum, 0),
            };
            refuse(CurvyStatus::InvalidArgument, code, value as u64, rejected)
        })?;
        Ok(insert(secret, out))
    })
}

/// Restores a secret from the 32 bytes `curvy_account_secret_export_for_device_copy`
/// returned. The caller owns `bytes` and should erase them after return.
/// # Safety
/// `bytes` is readable for `len` bytes; `out` points to writable handle storage.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_account_secret_from_device_copy(
    bytes: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    guard_call(out, || {
        // SAFETY: `bytes` is readable for `len` bytes.
        let bytes = unsafe { fixed_in::<SECRET_LEN>(bytes, len, "device copy") }?;
        let secret = AccountSecret::from_device_copy(&bytes).map_err(zero_bytes)?;
        Ok(insert(secret, out))
    })
}

/// Opens a passkey blob, 73 bytes in version 1, with the passkey's 32-byte `prf`
/// output for `curvy_account_secret_prf_input_wrap`. The version is checked before
/// the length. `Error` with `CurvyErrorCode_UnknownVersion` (the value is the
/// version byte) for a blob of a newer format, and with
/// `CurvyErrorCode_UnwrapFailed` for one of another passkey or altered. A blob of
/// this version with another length is `InvalidArgument`, as is an all-zero `prf`
/// (`CurvyErrorCode_ZeroSecret`).
/// # Safety
/// `prf` is readable for `prf_len` bytes, `blob` for `blob_len` bytes; `out`
/// points to writable handle storage.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_account_secret_unwrap_with_passkey(
    prf: *const u8,
    prf_len: usize,
    blob: *const u8,
    blob_len: usize,
    out: *mut u64,
) -> CurvyStatus {
    guard_call(out, || {
        // SAFETY: the caller's inputs, readable for their lengths.
        let (prf, blob) = unsafe {
            (
                fixed_in::<PRF_OUTPUT_LEN>(prf, prf_len, "prf output")?,
                bytes_in(blob, blob_len)?,
            )
        };
        let secret = AccountSecret::unwrap_with_passkey(&prf, blob).map_err(|error| {
            let (status, code, value) = match error {
                UnwrapError::UnknownVersion(version) => (
                    CurvyStatus::Error,
                    CurvyErrorCode::UnknownVersion,
                    u64::from(version),
                ),
                UnwrapError::Length(_) => (
                    CurvyStatus::InvalidArgument,
                    CurvyErrorCode::InvalidArgument,
                    0,
                ),
                UnwrapError::ZeroPrfOutput => {
                    (CurvyStatus::InvalidArgument, CurvyErrorCode::ZeroSecret, 0)
                }
                _ => (CurvyStatus::Error, CurvyErrorCode::UnwrapFailed, 0),
            };
            refuse(status, code, value, error)
        })?;
        Ok(insert(secret, out))
    })
}

/// Erases and frees an account secret after its active operation completes.
#[unsafe(no_mangle)]
#[must_use]
pub extern "C" fn curvy_account_secret_free(handle: u64) -> CurvyStatus {
    guard((), || {
        free_status(ACCOUNT_SECRETS.remove_with(handle, |secret| drop(secret.take())))
    })
}

/// Writes the 24-word recovery phrase, words separated by single spaces. Free it
/// with `curvy_string_free`, which erases it.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with
/// `curvy_string_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_account_secret_phrase(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(out, || {
        with_secret(handle, |secret| {
            let mut phrase = secret.phrase();
            string_out(std::mem::take(&mut *phrase), out)
        })
    })
}

/// Wraps the secret for a passkey given its 32-byte `prf` output for the wrap
/// PRF input; writes the 73-byte blob.
/// # Safety
/// `prf` is readable for `len` bytes; `out` points to writable `CurvyBytes`.
/// Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_account_secret_wrap_for_passkey(
    handle: u64,
    prf: *const u8,
    len: usize,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(out, || {
        // SAFETY: `prf` is readable for `len` bytes.
        let prf = match unsafe { fixed_in::<PRF_OUTPUT_LEN>(prf, len, "prf output") } {
            Ok(prf) => prf,
            Err(status) => return status,
        };
        with_secret(handle, |secret| match secret.wrap_for_passkey(&prf) {
            Ok(blob) => bytes_out(blob.to_vec(), out),
            Err(error) => zero_bytes(error),
        })
    })
}

/// Writes the public 32-byte account check id.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_account_secret_account_check_id(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(out, || {
        with_secret(handle, |secret| {
            bytes_out(secret.account_check_id().to_vec(), out)
        })
    })
}

/// Writes the 32 secret bytes for a device copy. `curvy_bytes_free` erases the output.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_account_secret_export_for_device_copy(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(out, || {
        with_secret(handle, |secret| {
            bytes_out(secret.export_for_device_copy().to_vec(), out)
        })
    })
}

/// Writes the 64-byte ML-KEM-1024 view key seed `d ‖ z` (FIPS 203) for
/// `key_version`. The seed is secret; `curvy_bytes_free` erases the output.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_account_secret_mlkem1024_view_key_seed(
    handle: u64,
    key_version: u32,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(out, || {
        with_secret(handle, |secret| {
            bytes_out(secret.mlkem1024_view_key_seed(key_version).to_vec(), out)
        })
    })
}

/// Writes the WebAuthn `prf` evaluation input for the passkey that derives the secret.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_account_secret_prf_input_derive(
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(out, || {
        bytes_out(account_secret::PRF_INPUT_DERIVE.to_vec(), out)
    })
}

/// Writes the WebAuthn `prf` evaluation input for a passkey that wraps the secret.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_account_secret_prf_input_wrap(out: *mut CurvyBytes) -> CurvyStatus {
    guard(out, || {
        bytes_out(account_secret::PRF_INPUT_WRAP.to_vec(), out)
    })
}

/// Writes the 2048-word English BIP-39 list as a JSON array, in list order.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with
/// `curvy_string_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_account_secret_english_wordlist(
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(out, || {
        str_vec_out(
            account_secret::english_wordlist()
                .iter()
                .map(|word| (*word).to_owned())
                .collect(),
            out,
        )
    })
}

/// Writes the English words that start with `prefix` (lowercase ASCII) as a
/// JSON array, in list order.
/// # Safety
/// `prefix` is NUL-terminated UTF-8; `out` points to writable string-pointer
/// storage. Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_account_secret_english_words_by_prefix(
    prefix: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(out, || {
        // SAFETY: the caller's string.
        let prefix = match unsafe { str_in(prefix) } {
            Ok(prefix) => prefix,
            Err(status) => return status,
        };
        str_vec_out(
            account_secret::english_words_by_prefix(prefix)
                .iter()
                .map(|word| (*word).to_owned())
                .collect(),
            out,
        )
    })
}
