//! The delivery word of a record, and address records.

use std::ffi::c_char;
use std::fmt::Write as _;

use curvy_core::bls12_381::delivery::{AddressRecord, InvalidAddressRecord, delivery_word};
use curvy_core::bls12_381::field::{Bls12381Fr, fr_to_dec};
use curvy_core::mlkem_delivery::{MlKem1024ViewPublicKey, VIEW_PUBLIC_KEY_LEN};

use crate::abi::{
    CurvyBytes, CurvyStatus, bytes_in, bytes_out, guard, set_last_error, str_in, str_vec_out,
    string_out,
};

fn record_error(error: InvalidAddressRecord) -> CurvyStatus {
    set_last_error(error.to_string());
    CurvyStatus::InvalidArgument
}

/// Writes the delivery word of a record, `keccak256(record) mod r`, as a decimal
/// string: `0` for the empty record of an empty note slot.
/// # Safety
/// `record` is readable for `len` bytes; `out` points to writable string-pointer
/// storage. Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_delivery_word(
    record: *const u8,
    len: usize,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| match unsafe { bytes_in(record, len) } {
        Ok(record) => string_out(fr_to_dec(&delivery_word(record)), out),
        Err(status) => status,
    })
}

/// Writes the 1606-byte address record of an account: its canonical decimal
/// `pk_hash` and its 1568-byte view public key of `key_version`. Returns
/// `InvalidArgument` for a `pk_hash` that is 0 or not canonical, or a key that
/// fails the FIPS 203 encapsulation key check.
/// # Safety
/// `pk_hash` is NUL-terminated UTF-8; `view_public_key` is readable for
/// `view_public_key_len` bytes; `out` points to writable `CurvyBytes`. Free
/// output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_encode_address_record(
    key_version: u32,
    pk_hash: *const c_char,
    view_public_key: *const u8,
    view_public_key_len: usize,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    guard(|| {
        let pk_hash = match unsafe { str_in(pk_hash) }.map(Bls12381Fr::try_from_dec) {
            Ok(Ok(pk_hash)) => pk_hash.into_inner(),
            Ok(Err(_)) => return record_error(InvalidAddressRecord::PkHash),
            Err(status) => return status,
        };
        let view_public_key = match unsafe { bytes_in(view_public_key, view_public_key_len) } {
            Ok(view_public_key) => view_public_key,
            Err(status) => return status,
        };
        let view_public_key = <&[u8; VIEW_PUBLIC_KEY_LEN]>::try_from(view_public_key)
            .ok()
            .and_then(|bytes| MlKem1024ViewPublicKey::from_bytes(bytes).ok());
        let Some(view_public_key) = view_public_key else {
            return record_error(InvalidAddressRecord::ViewPublicKey);
        };
        match AddressRecord::new(key_version, pk_hash, view_public_key) {
            Ok(record) => bytes_out(record.to_bytes().to_vec(), out),
            Err(error) => record_error(error),
        }
    })
}

/// Reads an address record and writes `[features, keyVersion, pkHash,
/// viewPublicKey, code]` as a JSON string array: decimals, 3136 lowercase hex
/// characters, and the code two people compare. Returns `InvalidArgument` for
/// another version or length, a `pkHash` that is 0 or not below the scalar
/// modulus, or a key that fails the FIPS 203 encapsulation key check.
/// # Safety
/// `record` is readable for `len` bytes; `out` points to writable string-pointer
/// storage. Free output with `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_decode_address_record(
    record: *const u8,
    len: usize,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let record = match unsafe { bytes_in(record, len) }.map(AddressRecord::from_bytes) {
            Ok(Ok(record)) => record,
            Ok(Err(error)) => return record_error(error),
            Err(status) => return status,
        };
        let mut view_public_key = String::with_capacity(2 * VIEW_PUBLIC_KEY_LEN);
        for byte in record.view_public_key().as_bytes() {
            write!(view_public_key, "{byte:02x}").expect("writing to a String");
        }
        str_vec_out(
            vec![
                record.features().to_string(),
                record.key_version().to_string(),
                fr_to_dec(&record.pk_hash()),
                view_public_key,
                record.code(),
            ],
            out,
        )
    })
}
