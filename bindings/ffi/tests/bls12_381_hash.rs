//! The BLS12-381 hashing, calldata, cipher, stealth and point functions against
//! the committed vectors, and their strict boundary.

mod common;

use std::ffi::c_char;

use common::*;
use curvy_ffi::*;

fn poseidon(inputs: &[&str]) -> Result<String, Refusal> {
    let inputs = json_array(inputs);
    string_call(|out| unsafe { curvy_bls12_381_poseidon(inputs.as_ptr(), out) })
}

fn bind_calldata(words: &[&str]) -> Result<Vec<String>, Refusal> {
    let words = json_array(words);
    strings_call(|out| unsafe { curvy_bls12_381_bind_calldata(words.as_ptr(), out) })
}

#[test]
fn poseidon_matches_the_committed_vectors() {
    let vectors = json(POSEIDON_VECTORS);
    let vectors = vectors.as_array().expect("an array of vectors");
    assert!(vectors.len() >= 16);
    for vector in vectors {
        let inputs = texts(&vector["inputs"]);
        assert_eq!(inputs.len() as u64, vector["arity"].as_u64().unwrap());
        assert_eq!(
            poseidon(&inputs).unwrap(),
            text(&vector["output"]),
            "{inputs:?}"
        );
    }
}

#[test]
fn calldata_binding_matches_the_committed_vectors_in_public_signal_order() {
    for case in json(CALLDATA_VECTORS)["calldata"].as_array().unwrap() {
        let words = texts(&case["words"]);
        assert_eq!(
            bind_calldata(&words).unwrap(),
            [
                text(&case["commitment"]),
                text(&case["y"]),
                text(&case["x"])
            ],
            "{}",
            text(&case["name"])
        );
    }
}

/// Every field input of a hashing function is a canonical decimal below `r`:
/// nothing is reduced, and the message does not echo the input.
#[test]
fn field_inputs_are_strict() {
    let over_modulus = format!("{R}0");
    let long = "9".repeat(4097);
    let r_plus_five =
        "52435875175126190479447740508185965837690552500527637822603658699938581184518";
    let rejected = [
        "",
        " 1",
        "1 ",
        "+1",
        "-1",
        "01",
        "00",
        "1.0",
        "0x1",
        "1e3",
        "١٢",
        R,
        r_plus_five,
        over_modulus.as_str(),
        long.as_str(),
    ];
    for input in rejected {
        for result in [
            poseidon(&[input]).map(drop),
            poseidon(&["1", input]).map(drop),
            bind_calldata(&[input]).map(drop),
            bind_calldata(&["1", input]).map(drop),
        ] {
            let message = assert_refused(result, CurvyStatus::InvalidArgument);
            assert!(
                input.len() < 8 || !message.contains(input),
                "the message repeats the input: {message}"
            );
        }
    }
    // The largest accepted value and zero.
    assert!(poseidon(&["0"]).is_ok());
    let below = "52435875175126190479447740508185965837690552500527637822603658699938581184512";
    assert!(poseidon(&[below]).is_ok());
    assert!(bind_calldata(&[below]).is_ok());
}

#[test]
fn poseidon_and_calldata_refuse_the_wrong_number_of_inputs() {
    assert_refused(poseidon(&[]), CurvyStatus::InvalidArgument);
    let seventeen = ["1"; 17];
    assert_refused(poseidon(&seventeen), CurvyStatus::InvalidArgument);
    assert!(poseidon(&seventeen[..16]).is_ok());
    assert_refused(bind_calldata(&[]), CurvyStatus::InvalidArgument);
    let too_many = vec!["1"; 8193];
    assert_refused(bind_calldata(&too_many), CurvyStatus::InvalidArgument);
    assert!(bind_calldata(&too_many[..8192]).is_ok());
}

#[test]
fn string_array_inputs_must_be_json_arrays_of_strings() {
    for json in [
        "",
        "1",
        "[1]",
        "[null]",
        "{\"a\":\"1\"}",
        "[\"1\"",
        "[\"1\"] x",
    ] {
        let json = c(json);
        assert_refused(
            string_call(|out| unsafe { curvy_bls12_381_poseidon(json.as_ptr(), out) }),
            CurvyStatus::InvalidArgument,
        );
        assert_refused(
            string_call(|out| unsafe { curvy_bls12_381_bind_calldata(json.as_ptr(), out) }),
            CurvyStatus::InvalidArgument,
        );
    }
}

#[test]
fn null_pointers_and_invalid_utf8_are_invalid_arguments_for_every_string_input() {
    let not_utf8 = [0xff_u8, 0];
    let bad = [std::ptr::null(), not_utf8.as_ptr().cast::<c_char>()];
    for bad in bad {
        let mut out: *mut c_char = std::ptr::null_mut();
        let statuses = unsafe {
            [
                curvy_bls12_381_poseidon(bad, &mut out),
                curvy_bls12_381_bind_calldata(bad, &mut out),
            ]
        };
        for status in statuses {
            assert_eq!(status, CurvyStatus::InvalidArgument);
            assert!(!last_error().is_empty());
        }
        assert!(out.is_null());
    }
}

#[test]
fn null_out_pointers_are_rejected_without_a_result() {
    let one = json_array(&["1"]);
    let o = one.as_ptr();
    let null = std::ptr::null_mut::<*mut c_char>();
    let statuses = unsafe {
        [
            curvy_bls12_381_poseidon(o, null),
            curvy_bls12_381_bind_calldata(o, null),
        ]
    };
    for status in statuses {
        assert_eq!(status, CurvyStatus::InvalidArgument);
        assert_eq!(last_error(), "null output pointer");
    }
}

#[test]
fn string_outputs_support_unaligned_storage() {
    let mut storage = [0_u8; 16];
    let offset = usize::from((storage.as_ptr() as usize).is_multiple_of(8));
    let output = unsafe { storage.as_mut_ptr().add(offset) }.cast::<*mut c_char>();
    assert!(!(output as usize).is_multiple_of(8));
    let inputs = json_array(&["1", "2"]);
    assert_eq!(
        unsafe { curvy_bls12_381_poseidon(inputs.as_ptr(), output) },
        CurvyStatus::Ok
    );
    let value = unsafe { std::ptr::read_unaligned(output) };
    assert_eq!(
        unsafe { std::ffi::CStr::from_ptr(value) }.to_str().unwrap(),
        poseidon(&["1", "2"]).unwrap()
    );
    unsafe { curvy_string_free(value) };
}
