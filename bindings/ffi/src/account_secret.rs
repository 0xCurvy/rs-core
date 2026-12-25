//! Account secret handles.
//!
//! A secret lives behind a `u64` handle and is erased by
//! [`curvy_account_secret_free`]. Byte outputs are [`CurvyBytes`] (free with
//! `curvy_bytes_free`, which erases them); string outputs are freed with
//! `curvy_string_free`, which erases them.
//!
//! Every constructor refuses a secret or a `prf` output of all zeros.

use std::ffi::c_char;

use curvy_core::account_secret::{
    self, AccountSecret, PASSKEY_BLOB_LEN, PRF_OUTPUT_LEN, PhraseError, SECRET_LEN, ZeroBytesError,
};
use zeroize::Zeroizing;

use crate::abi::{
    CurvyBytes, CurvyStatus, bytes_in, bytes_out, free_status, guard, null_output, set_last_error,
    str_in, str_vec_out, string_out,
};
use crate::registry::Registry;

static ACCOUNT_SECRETS: Registry<Option<AccountSecret>> = Registry::new();

/// Why a recovery phrase was rejected.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CurvyPhraseErrorCode {
    /// The phrase decoded.
    None = 0,
    /// Not exactly 24 words; `value` is the count found.
    WordCount = 1,
    /// A word outside the English list; `value` is its 1-based position.
    UnknownWord = 2,
    /// Every word is known but the checksum does not match.
    Checksum = 3,
    /// A valid phrase of the all-zero secret.
    ZeroSecret = 4,
}

/// Details of a rejected recovery phrase.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CurvyPhraseError {
    pub code: CurvyPhraseErrorCode,
    /// The word count for `WordCount`, the 1-based position for `UnknownWord`,
    /// otherwise 0.
    pub value: usize,
}

pub(crate) unsafe fn fixed_in<const N: usize>(
    ptr: *const u8,
    len: usize,
    what: &str,
) -> Result<Zeroizing<[u8; N]>, CurvyStatus> {
    if len != N {
        set_last_error(format!("{what} must contain exactly {N} bytes"));
        return Err(CurvyStatus::InvalidArgument);
    }
    let input = unsafe { bytes_in(ptr, len) }?;
    let mut bytes = Zeroizing::new([0_u8; N]);
    bytes.copy_from_slice(input);
    Ok(bytes)
}

fn unknown_handle() -> CurvyStatus {
    set_last_error("unknown or freed account secret handle");
    CurvyStatus::InvalidHandle
}

fn zero_bytes(error: ZeroBytesError) -> CurvyStatus {
    set_last_error(error.to_string());
    CurvyStatus::InvalidArgument
}

fn insert(secret: AccountSecret, out: *mut u64) -> CurvyStatus {
    let handle = ACCOUNT_SECRETS.insert(Some(secret));
    unsafe { std::ptr::write_unaligned(out, handle) };
    CurvyStatus::Ok
}

pub(crate) fn with_secret(
    handle: u64,
    body: impl FnOnce(&AccountSecret) -> CurvyStatus,
) -> CurvyStatus {
    ACCOUNT_SECRETS
        .with(handle, |secret| match secret.as_ref() {
            Some(secret) => body(secret),
            None => unknown_handle(),
        })
        .unwrap_or_else(unknown_handle)
}

/// Derives a secret from a 32-byte WebAuthn `prf` output for the secret PRF input.
/// # Safety
/// `prf` is readable for `len` bytes; `out` points to writable handle storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_account_secret_from_passkey_prf(
    prf: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    guard(|| {
        if out.is_null() {
            return null_output();
        }
        match unsafe { fixed_in::<PRF_OUTPUT_LEN>(prf, len, "prf output") } {
            Ok(prf) => match AccountSecret::from_passkey_prf(&prf) {
                Ok(secret) => insert(secret, out),
                Err(error) => zero_bytes(error),
            },
            Err(status) => status,
        }
    })
}

/// Generates a secret from the system generator. Writes the handle to `out` and
/// the generator's label to `out_source` (free with `curvy_string_free`).
/// # Safety
/// `out` points to writable handle storage; `out_source` to writable
/// string-pointer storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_account_secret_generate(
    out: *mut u64,
    out_source: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        if out.is_null() || out_source.is_null() {
            return null_output();
        }
        let (secret, origin) = match AccountSecret::generate() {
            Ok(generated) => generated,
            Err(error) => {
                set_last_error(error.to_string());
                return CurvyStatus::Error;
            }
        };
        let account_secret::SecretOrigin::Generated { source } = origin else {
            unreachable!("generate reports a generated origin");
        };
        let status = string_out(source.to_owned(), out_source);
        if status != CurvyStatus::Ok {
            return status;
        }
        insert(secret, out)
    })
}

/// Builds a secret from 32 random bytes the host generated. `source` names the
/// host's generator; the caller already holds it as the secret's origin. The
/// caller owns `bytes` and should erase them after return.
/// # Safety
/// `bytes` is readable for `len` bytes; `source` is NUL-terminated UTF-8; `out`
/// points to writable handle storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_account_secret_from_host_random(
    bytes: *const u8,
    len: usize,
    source: *const c_char,
    out: *mut u64,
) -> CurvyStatus {
    guard(|| {
        if out.is_null() {
            return null_output();
        }
        let source = match unsafe { str_in(source) } {
            Ok(source) => source,
            Err(status) => return status,
        };
        match unsafe { fixed_in::<SECRET_LEN>(bytes, len, "host random bytes") } {
            Ok(bytes) => match AccountSecret::from_host_random(&bytes, source) {
                Ok((secret, _)) => insert(secret, out),
                Err(error) => zero_bytes(error),
            },
            Err(status) => status,
        }
    })
}

/// Restores a secret from its 24-word recovery phrase. On a rejected phrase
/// returns `InvalidArgument` and, when `error` is not null, writes the reason
/// to it; on success writes `None` there.
/// # Safety
/// `phrase` is NUL-terminated UTF-8; `out` points to writable handle storage;
/// `error` is null or points to writable `CurvyPhraseError` storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_account_secret_from_phrase(
    phrase: *const c_char,
    out: *mut u64,
    error: *mut CurvyPhraseError,
) -> CurvyStatus {
    guard(|| {
        let report = |code, value| {
            if !error.is_null() {
                unsafe { std::ptr::write_unaligned(error, CurvyPhraseError { code, value }) };
            }
        };
        report(CurvyPhraseErrorCode::None, 0);
        if out.is_null() {
            return null_output();
        }
        let phrase = match unsafe { str_in(phrase) } {
            Ok(phrase) => phrase,
            Err(status) => return status,
        };
        match AccountSecret::from_phrase(phrase) {
            Ok(secret) => insert(secret, out),
            Err(rejected) => {
                match rejected {
                    PhraseError::WordCount(count) => report(CurvyPhraseErrorCode::WordCount, count),
                    PhraseError::UnknownWord { position } => {
                        report(CurvyPhraseErrorCode::UnknownWord, position)
                    }
                    PhraseError::Checksum => report(CurvyPhraseErrorCode::Checksum, 0),
                    PhraseError::ZeroSecret => report(CurvyPhraseErrorCode::ZeroSecret, 0),
                }
                set_last_error(rejected.to_string());
                CurvyStatus::InvalidArgument
            }
        }
    })
}

/// Restores a secret from the 32 bytes `curvy_account_secret_export_for_device_copy`
/// returned. The caller owns `bytes` and should erase them after return.
/// # Safety
/// `bytes` is readable for `len` bytes; `out` points to writable handle storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_account_secret_from_device_copy(
    bytes: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    guard(|| {
        if out.is_null() {
            return null_output();
        }
        match unsafe { fixed_in::<SECRET_LEN>(bytes, len, "device copy") } {
            Ok(bytes) => match AccountSecret::from_device_copy(&bytes) {
                Ok(secret) => insert(secret, out),
                Err(error) => zero_bytes(error),
            },
            Err(status) => status,
        }
    })
}

/// Opens a 73-byte passkey blob with the passkey's 32-byte `prf` output for the
/// wrap PRF input. Returns `Error` when the blob has an unknown version, belongs
/// to another passkey or was altered; the last error says which.
/// # Safety
/// `prf` is readable for `prf_len` bytes, `blob` for `blob_len` bytes; `out`
/// points to writable handle storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_account_secret_unwrap_with_passkey(
    prf: *const u8,
    prf_len: usize,
    blob: *const u8,
    blob_len: usize,
    out: *mut u64,
) -> CurvyStatus {
    guard(|| {
        if out.is_null() {
            return null_output();
        }
        let prf = match unsafe { fixed_in::<PRF_OUTPUT_LEN>(prf, prf_len, "prf output") } {
            Ok(prf) => prf,
            Err(status) => return status,
        };
        let blob = match unsafe { fixed_in::<PASSKEY_BLOB_LEN>(blob, blob_len, "passkey blob") } {
            Ok(blob) => blob,
            Err(status) => return status,
        };
        match AccountSecret::unwrap_with_passkey(&prf, &blob) {
            Ok(secret) => insert(secret, out),
            Err(error) => {
                set_last_error(error.to_string());
                CurvyStatus::Error
            }
        }
    })
}

/// Erases and frees an account secret after its active operation completes.
#[unsafe(no_mangle)]
pub extern "C" fn curvy_account_secret_free(handle: u64) -> CurvyStatus {
    guard(|| free_status(ACCOUNT_SECRETS.remove_with(handle, |secret| drop(secret.take()))))
}

/// Writes the 24-word recovery phrase, words separated by single spaces.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with
/// `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_account_secret_phrase(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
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
pub unsafe extern "C" fn curvy_account_secret_wrap_for_passkey(
    handle: u64,
    prf: *const u8,
    len: usize,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| {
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
pub unsafe extern "C" fn curvy_account_secret_account_check_id(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| {
        with_secret(handle, |secret| {
            bytes_out(secret.account_check_id().to_vec(), out)
        })
    })
}

/// Writes the secret 32 secret bytes for a device copy. This is the only call
/// that exposes the secret; `curvy_bytes_free` erases the output.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_account_secret_export_for_device_copy(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| {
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
pub unsafe extern "C" fn curvy_account_secret_mlkem1024_view_key_seed(
    handle: u64,
    key_version: u32,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| {
        with_secret(handle, |secret| {
            bytes_out(secret.mlkem1024_view_key_seed(key_version).to_vec(), out)
        })
    })
}

/// Writes the account's 32-byte spend secret, a big-endian 254-bit value. It
/// spends every note the account owns; `curvy_bytes_free` erases the output.
/// `curvy_spend_secret_from_account_secret` keeps it behind a handle instead.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_account_secret_spend_secret(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| {
        with_secret(handle, |secret| {
            bytes_out(secret.spend_secret().to_vec(), out)
        })
    })
}

/// Writes the WebAuthn `prf` evaluation input for the passkey that derives the secret.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_account_secret_prf_input_derive(
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| bytes_out(account_secret::PRF_INPUT_DERIVE.to_vec(), out))
}

/// Writes the WebAuthn `prf` evaluation input for a passkey that wraps the secret.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_account_secret_prf_input_wrap(out: *mut CurvyBytes) -> CurvyStatus {
    guard(|| bytes_out(account_secret::PRF_INPUT_WRAP.to_vec(), out))
}

/// Writes the 2048-word English BIP-39 list as a JSON array, in list order.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with
/// `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_account_secret_english_wordlist(
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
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
pub unsafe extern "C" fn curvy_account_secret_english_words_by_prefix(
    prefix: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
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
