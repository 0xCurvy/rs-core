//! Helpers shared by the BLS12-381 integration tests: call wrappers that take
//! ownership of Rust-allocated outputs, packed-field encoders and the committed
//! test data.
#![allow(dead_code)]

use std::ffi::{CStr, CString, c_char};

use curvy_core::bls12_381::field::{Bls12381Fr, fr_from_be_32_checked, fr_to_be_32, fr_to_dec};
use curvy_ffi::{CurvyBytes, CurvyStatus, curvy_bytes_free, curvy_last_error, curvy_string_free};
use serde_json::Value;

/// The BLS12-381 scalar modulus `r`.
pub const R: &str = "52435875175126190479447740508185965837690552500527637822603658699938581184513";
/// The BLS12-381 base-field modulus `q`.
pub const Q: &str = "4002409555221667393417789825735904156556882819939007885332058136124031650490837864442687629129015664037894272559787";
/// The order `l` of the prime-order subgroup of Jubjub.
pub const L: &str = "6554484396890773809930967563523245729705921265872317281365359162392183254199";
/// The BN254 scalar modulus.
pub const BN254_R: &str =
    "21888242871839275222246405745257275088548364400416034343698204186575808495617";

pub const PROTOCOL_VECTORS: &str =
    include_str!("../../../../crates/core/testdata/bls12_381_protocol_vectors.json");
pub const POSEIDON_VECTORS: &str =
    include_str!("../../../../crates/core/testdata/poseidon_bls12_381_vectors.json");
pub const EDDSA_VECTORS: &str =
    include_str!("../../../../crates/core/testdata/eddsa_jubjub_vectors.json");
pub const STEALTH_VECTORS: &str =
    include_str!("../../../../crates/core/testdata/stealth_bls12_381_vectors.json");
pub const CIPHER_VECTORS: &str =
    include_str!("../../../../crates/core/testdata/cipher_bls12_381_vectors.json");
pub const WITNESS_VECTORS: &str =
    include_str!("../../../../crates/core/testdata/bls12_381_witness_vectors.json");
pub const BOUND_PENDING_256_30: &str =
    include_str!("../../../../crates/core/testdata/bls12_381_pending_notes_bound_256_30.json");

pub fn json(text: &str) -> Value {
    serde_json::from_str(text).expect("committed test data is JSON")
}

/// The string at `value`, which test data holds as a decimal or hex string.
pub fn text(value: &Value) -> &str {
    value.as_str().expect("a string in the test data")
}

pub fn texts(value: &Value) -> Vec<&str> {
    value
        .as_array()
        .expect("an array in the test data")
        .iter()
        .map(text)
        .collect()
}

pub fn c(value: &str) -> CString {
    CString::new(value).expect("test input contained a NUL")
}

/// A JSON array of strings, as the string-array inputs take it.
pub fn json_array(values: &[&str]) -> CString {
    c(&serde_json::to_string(values).expect("encodable"))
}

pub fn last_error() -> String {
    let pointer = curvy_last_error();
    assert!(!pointer.is_null(), "a failed call must set the last error");
    unsafe { CStr::from_ptr(pointer) }
        .to_string_lossy()
        .into_owned()
}

/// A rejected call: its status and the last-error message.
#[derive(Debug)]
pub struct Refusal {
    pub status: CurvyStatus,
    pub message: String,
}

fn refusal(status: CurvyStatus) -> Refusal {
    Refusal {
        status,
        message: last_error(),
    }
}

/// Calls `call` with a string out-pointer and takes ownership of the result. A
/// refused call must leave the out-pointer untouched.
pub fn string_call(call: impl FnOnce(*mut *mut c_char) -> CurvyStatus) -> Result<String, Refusal> {
    let mut out: *mut c_char = std::ptr::null_mut();
    let status = call(&mut out);
    if status != CurvyStatus::Ok {
        assert!(out.is_null(), "a refused call wrote its output");
        return Err(refusal(status));
    }
    assert!(!out.is_null());
    let value = unsafe { CStr::from_ptr(out) }
        .to_str()
        .expect("UTF-8 output")
        .to_owned();
    unsafe { curvy_string_free(out) };
    Ok(value)
}

/// [`string_call`] for the JSON string-array outputs.
pub fn strings_call(
    call: impl FnOnce(*mut *mut c_char) -> CurvyStatus,
) -> Result<Vec<String>, Refusal> {
    string_call(call).map(|json| serde_json::from_str(&json).expect("a JSON array of strings"))
}

/// Calls `call` with a byte-buffer out-pointer and takes ownership of the result.
pub fn bytes_call(call: impl FnOnce(*mut CurvyBytes) -> CurvyStatus) -> Result<Vec<u8>, Refusal> {
    let mut out = CurvyBytes::empty();
    let status = call(&mut out);
    if status != CurvyStatus::Ok {
        assert!(out.ptr.is_null(), "a refused call wrote its output");
        return Err(refusal(status));
    }
    let value = if out.ptr.is_null() {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(out.ptr, out.len) }.to_vec()
    };
    unsafe { curvy_bytes_free(out) };
    Ok(value)
}

pub fn u32_call(call: impl FnOnce(*mut u32) -> CurvyStatus) -> Result<u32, Refusal> {
    let mut out = u32::MAX;
    match call(&mut out) {
        CurvyStatus::Ok => Ok(out),
        status => {
            assert_eq!(out, u32::MAX, "a refused call wrote its output");
            Err(refusal(status))
        }
    }
}

pub fn handle_call(call: impl FnOnce(*mut u64) -> CurvyStatus) -> Result<u64, Refusal> {
    let mut out = 0_u64;
    match call(&mut out) {
        CurvyStatus::Ok => {
            assert_ne!(out, 0);
            Ok(out)
        }
        status => {
            assert_eq!(out, 0, "a refused call wrote its output");
            Err(refusal(status))
        }
    }
}

/// An `int` flag output: `Ok(true)` for `1`.
pub fn flag_call(call: impl FnOnce(*mut i32) -> CurvyStatus) -> Result<bool, Refusal> {
    let mut out = -1;
    match call(&mut out) {
        CurvyStatus::Ok => {
            assert!(out == 0 || out == 1);
            Ok(out == 1)
        }
        status => {
            assert_eq!(out, -1, "a refused call wrote its output");
            Err(refusal(status))
        }
    }
}

/// Asserts that `result` is a refusal with `status` and a message.
#[track_caller]
pub fn assert_refused<T: std::fmt::Debug>(
    result: Result<T, Refusal>,
    status: CurvyStatus,
) -> String {
    match result {
        Ok(value) => panic!("expected {status:?}, got Ok({value:?})"),
        Err(refusal) => {
            assert_eq!(refusal.status, status, "{}", refusal.message);
            assert!(!refusal.message.is_empty());
            refusal.message
        }
    }
}

/// A canonical decimal below `r` as 32 big-endian bytes.
pub fn field_be(decimal: &str) -> [u8; 32] {
    fr_to_be_32(
        Bls12381Fr::try_from_dec(decimal)
            .expect("a canonical field element")
            .as_fr(),
    )
}

/// Decimals concatenated as canonical 32-byte big-endian fields.
pub fn packed(decimals: &[&str]) -> Vec<u8> {
    decimals
        .iter()
        .flat_map(|decimal| field_be(decimal))
        .collect()
}

pub fn packed_u64(values: impl IntoIterator<Item = u64>) -> Vec<u8> {
    values
        .into_iter()
        .flat_map(|value| field_be(&value.to_string()))
        .collect()
}

/// Packed 32-byte big-endian fields as decimals.
pub fn unpack(bytes: &[u8]) -> Vec<String> {
    assert_eq!(bytes.len() % 32, 0);
    bytes
        .chunks(32)
        .map(|chunk| fr_to_dec(&fr_from_be_32_checked(chunk).expect("a canonical field element")))
        .collect()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn from_hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).expect("hex"))
        .collect()
}

/// A decimal below `2^256` as 32 little-endian bytes.
pub fn decimal_le(decimal: &str) -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    for digit in decimal.bytes() {
        let mut carry = u32::from(digit - b'0');
        for byte in bytes.iter_mut() {
            let value = u32::from(*byte) * 10 + carry;
            *byte = (value & 0xff) as u8;
            carry = value >> 8;
        }
        assert_eq!(carry, 0, "the decimal exceeds 256 bits");
    }
    bytes
}

pub fn sha256_hex(bytes: &[u8]) -> CString {
    use sha2::{Digest, Sha256};
    c(&hex(&Sha256::digest(bytes)))
}

/// A SHA-256 pin that matches no artifact.
pub fn wrong_pin() -> CString {
    c(&"00".repeat(32))
}
