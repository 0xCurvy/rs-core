//! The delivery word of a record, and address records.

use std::ffi::c_char;
use std::fmt::Write as _;

use curvy_core::bls12_381::delivery::{AddressRecord, InvalidAddressRecord, delivery_word};
use curvy_core::bls12_381::field::{Bls12381Fr, fr_to_dec};
use curvy_core::mlkem_delivery::{MlKem1024ViewPublicKey, VIEW_PUBLIC_KEY_LEN};

use crate::abi::{
    CurvyBytes, CurvyErrorCode, CurvyStatus, bytes_in, bytes_out, guard, guard_call, refuse,
    str_in, str_vec_out, string_out,
};
use crate::account_secret::with_secret;

fn record_error(error: InvalidAddressRecord) -> CurvyStatus {
    let (code, value) = match error {
        InvalidAddressRecord::Version(version) => {
            (CurvyErrorCode::UnknownVersion, u64::from(version))
        }
        InvalidAddressRecord::Length(length) => (CurvyErrorCode::InvalidLength, length as u64),
        InvalidAddressRecord::PkHash => (CurvyErrorCode::InvalidPkHash, 0),
        _ => (CurvyErrorCode::InvalidViewPublicKey, 0),
    };
    refuse(CurvyStatus::InvalidArgument, code, value, error)
}

/// Reads an address record.
///
/// # Safety
/// `ptr` is null or readable for `len` bytes.
pub(super) unsafe fn record_in(ptr: *const u8, len: usize) -> Result<AddressRecord, CurvyStatus> {
    // SAFETY: the caller's contract is that of `bytes_in`.
    let bytes = unsafe { bytes_in(ptr, len) }?;
    AddressRecord::from_bytes(bytes).map_err(record_error)
}

/// Writes the delivery word of a record, `keccak256(record) mod r`, as a decimal
/// string: `0` for the empty record of an empty note slot.
/// # Safety
/// `record` is readable for `len` bytes; `out` points to writable string-pointer
/// storage. Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_delivery_word(
    record: *const u8,
    len: usize,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(out, || {
        // SAFETY: `record` is readable for `len` bytes.
        match unsafe { bytes_in(record, len) } {
            Ok(record) => string_out(fr_to_dec(&delivery_word(record)), out),
            Err(status) => status,
        }
    })
}

/// Writes the 1606-byte address record of an account with its view key of
/// `key_version`: what the account publishes to be paid. An account's first key
/// version is 0.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_account_address_record(
    account_secret: u64,
    key_version: u32,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard_call(out, || {
        Ok(with_secret(account_secret, |secret| {
            let record = AddressRecord::of_account(secret, key_version);
            bytes_out(record.to_bytes().to_vec(), out)
        }))
    })
}

/// Writes the 1606-byte address record of an account: its canonical decimal
/// `pk_hash` and its 1568-byte view public key of `key_version`. Both keys must be
/// of one account: a payment to a mixed pair is lost.
/// `curvy_bls12_381_account_address_record` takes both from one account.
/// `InvalidArgument` with `CurvyErrorCode_InvalidPkHash` for a `pk_hash` that is 0
/// or not canonical, and `CurvyErrorCode_InvalidViewPublicKey` for a key of another
/// length or one that fails the FIPS 203 encapsulation key check.
/// # Safety
/// `pk_hash` is NUL-terminated UTF-8; `view_public_key` is readable for
/// `view_public_key_len` bytes; `out` points to writable `CurvyBytes`. Free
/// output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_encode_address_record(
    key_version: u32,
    pk_hash: *const c_char,
    view_public_key: *const u8,
    view_public_key_len: usize,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard_call(out, || {
        // SAFETY: the caller's inputs, as `# Safety` states.
        let (pk_hash, view_public_key) = unsafe {
            (
                str_in(pk_hash)?,
                bytes_in(view_public_key, view_public_key_len)?,
            )
        };
        let pk_hash = Bls12381Fr::try_from_dec(pk_hash)
            .map_err(|_| record_error(InvalidAddressRecord::PkHash))?
            .into_inner();
        let view_public_key = <&[u8; VIEW_PUBLIC_KEY_LEN]>::try_from(view_public_key)
            .ok()
            .and_then(|bytes| MlKem1024ViewPublicKey::from_bytes(bytes).ok())
            .ok_or_else(|| record_error(InvalidAddressRecord::ViewPublicKey))?;
        let record =
            AddressRecord::new(key_version, pk_hash, view_public_key).map_err(record_error)?;
        Ok(bytes_out(record.to_bytes().to_vec(), out))
    })
}

/// Reads a 1606-byte address record and writes `[features, keyVersion, pkHash,
/// viewPublicKey, code]` as a JSON string array: decimals, 3136 lowercase hex
/// characters, and the 24-character code two people compare. A payer ignores
/// features it does not know. `InvalidArgument` with
/// `CurvyErrorCode_UnknownVersion` (the value is the version byte),
/// `CurvyErrorCode_InvalidLength` (the value is the length),
/// `CurvyErrorCode_InvalidPkHash` for a `pkHash` that is 0 or not below the scalar
/// modulus, or `CurvyErrorCode_InvalidViewPublicKey` for a key that fails the FIPS
/// 203 encapsulation key check.
/// # Safety
/// `record` is readable for `len` bytes; `out` points to writable string-pointer
/// storage. Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bls12_381_decode_address_record(
    record: *const u8,
    len: usize,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard_call(out, || {
        // SAFETY: `record` is readable for `len` bytes.
        let record = unsafe { record_in(record, len) }?;
        let mut view_public_key = String::with_capacity(2 * VIEW_PUBLIC_KEY_LEN);
        for byte in record.view_public_key().as_bytes() {
            write!(view_public_key, "{byte:02x}").expect("writing to a String");
        }
        Ok(str_vec_out(
            vec![
                record.features().to_string(),
                record.key_version().to_string(),
                fr_to_dec(&record.pk_hash()),
                view_public_key,
                record.code(),
            ],
            out,
        ))
    })
}
