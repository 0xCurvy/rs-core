//! The BN254 hash note ownership functions against the committed vectors.
#![allow(deprecated)]

use curvy_ffi::*;
use serde_json::Value;
use std::{
    ffi::{CStr, CString, c_char},
    ptr,
};

const VECTORS: &str = include_str!("../../../crates/core/testdata/hash_ownership_vectors.json");

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap()
}

fn c(text: &str) -> CString {
    CString::new(text).unwrap()
}

fn take_string(call: impl FnOnce(*mut *mut c_char) -> CurvyStatus) -> String {
    let mut out: *mut c_char = ptr::null_mut();
    assert_eq!(call(&mut out), CurvyStatus::Ok);
    let value = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_owned();
    unsafe { curvy_string_free(out) };
    value
}

fn take_strings(call: impl FnOnce(*mut *mut c_char) -> CurvyStatus) -> Vec<String> {
    serde_json::from_str(&take_string(call)).unwrap()
}

fn take_bytes(call: impl FnOnce(*mut CurvyBytes) -> CurvyStatus) -> Vec<u8> {
    let mut out = CurvyBytes {
        ptr: ptr::null_mut(),
        len: 0,
    };
    assert_eq!(call(&mut out), CurvyStatus::Ok);
    let value = unsafe { std::slice::from_raw_parts(out.ptr, out.len) }.to_vec();
    unsafe { curvy_bytes_free(out) };
    value
}

fn take_handle(call: impl FnOnce(*mut u64) -> CurvyStatus) -> u64 {
    let mut handle = 0;
    assert_eq!(call(&mut handle), CurvyStatus::Ok);
    handle
}

#[test]
fn handles_and_functions_match_the_committed_vectors() {
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let tags = &v["domainTags"];
    assert_eq!(
        take_strings(|out| unsafe { curvy_hash_ownership_domain_tags(out) }),
        [
            "spendSecret",
            "nullifierKey",
            "owner",
            "noteId",
            "nullifier"
        ]
        .map(|name| text(tags, name).to_owned())
    );

    for vector in v["spendSecrets"].as_array().unwrap() {
        let bytes = unhex(text(vector, "accountSecret"));
        let account = take_handle(|out| unsafe {
            curvy_account_secret_from_device_copy(bytes.as_ptr(), bytes.len(), out)
        });
        assert_eq!(
            hex(&take_bytes(|out| unsafe {
                curvy_account_secret_spend_secret(account, out)
            })),
            text(vector, "spendSecret")
        );
        let spend_secret =
            take_handle(|out| unsafe { curvy_spend_secret_from_account_secret(account, out) });
        assert_eq!(
            hex(&take_bytes(|out| unsafe {
                curvy_spend_secret_to_bytes(spend_secret, out)
            })),
            text(vector, "spendSecret")
        );
        assert_eq!(
            take_string(|out| unsafe { curvy_spend_secret_pk_hash(spend_secret, out) }),
            text(vector, "pkHash")
        );
        let nullifier_key =
            take_handle(|out| unsafe { curvy_spend_secret_nullifier_key(spend_secret, out) });
        assert_eq!(
            hex(&take_bytes(|out| unsafe {
                curvy_nullifier_key_to_bytes(nullifier_key, out)
            })),
            text(vector, "nullifierKey")
        );
        assert_eq!(curvy_nullifier_key_free(nullifier_key), CurvyStatus::Ok);
        assert_eq!(curvy_spend_secret_free(spend_secret), CurvyStatus::Ok);
        assert_eq!(
            curvy_spend_secret_free(spend_secret),
            CurvyStatus::InvalidHandle
        );
        assert_eq!(curvy_account_secret_free(account), CurvyStatus::Ok);
    }

    for vector in v["importedSpendSecrets"].as_array().unwrap() {
        let bytes = unhex(text(vector, "spendSecret"));
        let spend_secret = take_handle(|out| unsafe {
            curvy_spend_secret_from_bytes(bytes.as_ptr(), bytes.len(), out)
        });
        assert_eq!(
            take_string(|out| unsafe { curvy_spend_secret_pk_hash(spend_secret, out) }),
            text(vector, "pkHash")
        );
        assert_eq!(curvy_spend_secret_free(spend_secret), CurvyStatus::Ok);
    }
    for rejected in v["rejectedFieldElements"].as_array().unwrap() {
        let bytes = unhex(rejected.as_str().unwrap());
        let mut handle = 0;
        assert_eq!(
            unsafe { curvy_spend_secret_from_bytes(bytes.as_ptr(), bytes.len(), &mut handle) },
            CurvyStatus::InvalidArgument
        );
        assert_eq!(
            unsafe { curvy_nullifier_key_from_bytes(bytes.as_ptr(), bytes.len(), &mut handle) },
            CurvyStatus::InvalidArgument
        );
    }

    for note in v["notes"].as_array().unwrap() {
        let (pk_hash, shared_secret) = (c(text(note, "pkHash")), c(text(note, "sharedSecret")));
        let owner_hash = take_string(|out| unsafe {
            curvy_hash_ownership_owner_hash(pk_hash.as_ptr(), shared_secret.as_ptr(), out)
        });
        assert_eq!(owner_hash, text(note, "ownerHash"));
        let (owner_hash, amount, token) = (
            c(&owner_hash),
            c(text(note, "amount")),
            c(text(note, "token")),
        );
        assert_eq!(
            take_string(|out| unsafe {
                curvy_hash_ownership_note_id(
                    owner_hash.as_ptr(),
                    amount.as_ptr(),
                    token.as_ptr(),
                    out,
                )
            }),
            text(note, "noteId")
        );
    }
    for vector in v["nullifiers"].as_array().unwrap() {
        let bytes = unhex(text(vector, "nullifierKey"));
        let key = take_handle(|out| unsafe {
            curvy_nullifier_key_from_bytes(bytes.as_ptr(), bytes.len(), out)
        });
        let note_id = c(text(vector, "noteId"));
        assert_eq!(
            take_string(|out| unsafe { curvy_nullifier_key_nullifier(key, note_id.as_ptr(), out) }),
            text(vector, "nullifier")
        );
        assert_eq!(curvy_nullifier_key_free(key), CurvyStatus::Ok);
    }
    for note in v["deliveredNotes"].as_array().unwrap() {
        let pk_hash = c(text(note, "pkHash"));
        let note_secret = unhex(text(note, "noteSecret"));
        let (amount, token) = (c(text(note, "amount")), c(text(note, "token")));
        assert_eq!(
            take_strings(|out| unsafe {
                curvy_hash_ownership_delivered_note(
                    pk_hash.as_ptr(),
                    note_secret.as_ptr(),
                    note_secret.len(),
                    amount.as_ptr(),
                    token.as_ptr(),
                    out,
                )
            }),
            ["sharedSecret", "ownerHash", "noteId"].map(|key| text(note, key).to_owned())
        );
    }
}

#[test]
fn invalid_inputs_are_rejected() {
    let modulus =
        c("21888242871839275222246405745257275088548364400416034343698204186575808495617");
    let one = c("1");
    let mut out: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { curvy_hash_ownership_owner_hash(modulus.as_ptr(), one.as_ptr(), &mut out) },
        CurvyStatus::InvalidArgument
    );
    let leading_zero = c("01");
    assert_eq!(
        unsafe {
            curvy_hash_ownership_note_id(
                one.as_ptr(),
                leading_zero.as_ptr(),
                one.as_ptr(),
                &mut out,
            )
        },
        CurvyStatus::InvalidArgument
    );
    let wide = [1_u8; 32];
    assert_eq!(
        unsafe {
            curvy_hash_ownership_delivered_note(
                one.as_ptr(),
                wide.as_ptr(),
                wide.len(),
                one.as_ptr(),
                one.as_ptr(),
                &mut out,
            )
        },
        CurvyStatus::InvalidArgument
    );
    let narrow = [0_u8; 32];
    for amount in ["", "-1", "1.5", "340282366920938463463374607431768211456"] {
        let amount = c(amount);
        assert_eq!(
            unsafe {
                curvy_hash_ownership_delivered_note(
                    one.as_ptr(),
                    narrow.as_ptr(),
                    narrow.len(),
                    amount.as_ptr(),
                    one.as_ptr(),
                    &mut out,
                )
            },
            CurvyStatus::InvalidArgument
        );
    }
    let mut handle = 0;
    assert_eq!(
        unsafe { curvy_spend_secret_from_bytes(narrow.as_ptr(), 31, &mut handle) },
        CurvyStatus::InvalidArgument
    );
    assert_eq!(
        unsafe { curvy_spend_secret_from_account_secret(u64::MAX, &mut handle) },
        CurvyStatus::InvalidHandle
    );
    assert_eq!(
        unsafe { curvy_spend_secret_pk_hash(u64::MAX, &mut out) },
        CurvyStatus::InvalidHandle
    );
    assert_eq!(
        unsafe { curvy_nullifier_key_nullifier(u64::MAX, one.as_ptr(), &mut out) },
        CurvyStatus::InvalidHandle
    );
}
