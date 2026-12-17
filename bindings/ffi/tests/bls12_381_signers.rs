//! The BLS12-381 Jubjub EdDSA functions and signer handles against the
//! committed vectors, and their strict boundary.

mod common;

use std::ffi::c_char;
use std::ptr;

use common::*;
use curvy_ffi::*;
use serde_json::Value;

const OK: CurvyStatus = CurvyStatus::Ok;
const INVALID: CurvyStatus = CurvyStatus::InvalidArgument;
const BAD_HANDLE: CurvyStatus = CurvyStatus::InvalidHandle;

fn seed_signer(seed: &[u8]) -> Result<u64, Refusal> {
    handle_call(|out| unsafe { curvy_bls12_381_seed_signer_new(seed.as_ptr(), seed.len(), out) })
}

fn scalar_signer(scalar: &[u8]) -> Result<u64, Refusal> {
    handle_call(|out| unsafe {
        curvy_bls12_381_scalar_signer_new(scalar.as_ptr(), scalar.len(), out)
    })
}

fn seed_public_key(handle: u64) -> Result<Vec<String>, Refusal> {
    strings_call(|out| unsafe { curvy_bls12_381_seed_signer_public_key(handle, out) })
}

fn scalar_public_key(handle: u64) -> Result<Vec<String>, Refusal> {
    strings_call(|out| unsafe { curvy_bls12_381_scalar_signer_public_key(handle, out) })
}

fn seed_sign(handle: u64, message: &str) -> Result<Vec<String>, Refusal> {
    let message = c(message);
    strings_call(|out| unsafe { curvy_bls12_381_seed_signer_sign(handle, message.as_ptr(), out) })
}

fn scalar_sign(handle: u64, message: &str) -> Result<Vec<String>, Refusal> {
    let message = c(message);
    strings_call(|out| unsafe { curvy_bls12_381_scalar_signer_sign(handle, message.as_ptr(), out) })
}

fn pub_from_private_key(hex: &str) -> Result<Vec<String>, Refusal> {
    let hex = c(hex);
    strings_call(|out| unsafe { curvy_bls12_381_pub_from_private_key(hex.as_ptr(), out) })
}

fn pub_from_scalar(scalar: &str) -> Result<Vec<String>, Refusal> {
    let scalar = c(scalar);
    strings_call(|out| unsafe { curvy_bls12_381_pub_from_scalar(scalar.as_ptr(), out) })
}

fn sign(message: &str, hex: &str) -> Result<Vec<String>, Refusal> {
    let (message, hex) = (c(message), c(hex));
    strings_call(|out| unsafe { curvy_bls12_381_sign(message.as_ptr(), hex.as_ptr(), out) })
}

fn sign_with_scalar(message: &str, scalar: &str) -> Result<Vec<String>, Refusal> {
    let (message, scalar) = (c(message), c(scalar));
    strings_call(|out| unsafe {
        curvy_bls12_381_sign_with_scalar(message.as_ptr(), scalar.as_ptr(), out)
    })
}

fn verify(message: &str, public: [&str; 2], r8: [&str; 2], s: &str) -> Result<bool, Refusal> {
    let (message, px, py, rx, ry, s) = (
        c(message),
        c(public[0]),
        c(public[1]),
        c(r8[0]),
        c(r8[1]),
        c(s),
    );
    flag_call(|out| unsafe {
        curvy_bls12_381_verify_signature(
            message.as_ptr(),
            px.as_ptr(),
            py.as_ptr(),
            rx.as_ptr(),
            ry.as_ptr(),
            s.as_ptr(),
            out,
        )
    })
}

/// A vector's `[R8.x, R8.y, S]`.
fn signature_of(vector: &Value) -> [&str; 3] {
    [
        text(&vector["R8"]["x"]),
        text(&vector["R8"]["y"]),
        text(&vector["S"]),
    ]
}

fn public_of(vector: &Value) -> [&str; 2] {
    [
        text(&vector["publicKey"]["x"]),
        text(&vector["publicKey"]["y"]),
    ]
}

fn verifies(message: &str, vector: &Value) -> Result<bool, Refusal> {
    let [rx, ry, s] = signature_of(vector);
    verify(message, public_of(vector), [rx, ry], s)
}

#[test]
fn seed_signers_match_the_committed_vectors() {
    let vectors = json(EDDSA_VECTORS);
    for vector in vectors["seedSignatures"].as_array().unwrap() {
        let (seed_hex, message) = (text(&vector["seed"]), text(&vector["message"]));
        let handle = seed_signer(&from_hex(seed_hex)).unwrap();
        assert_eq!(seed_public_key(handle).unwrap(), public_of(vector));
        assert_eq!(seed_sign(handle, message).unwrap(), signature_of(vector));
        // The string functions are the same computation.
        assert_eq!(pub_from_private_key(seed_hex).unwrap(), public_of(vector));
        assert_eq!(sign(message, seed_hex).unwrap(), signature_of(vector));
        assert!(verifies(message, vector).unwrap(), "seed {seed_hex}");
        assert_eq!(curvy_bls12_381_seed_signer_free(handle), OK);
    }
}

#[test]
fn scalar_signers_match_the_committed_vectors() {
    let vectors = json(EDDSA_VECTORS);
    for vector in vectors["scalarSignatures"].as_array().unwrap() {
        let (secret, message) = (text(&vector["secret"]), text(&vector["message"]));
        let handle = scalar_signer(&decimal_le(secret)).unwrap();
        assert_eq!(scalar_public_key(handle).unwrap(), public_of(vector));
        assert_eq!(scalar_sign(handle, message).unwrap(), signature_of(vector));
        assert_eq!(pub_from_scalar(secret).unwrap(), public_of(vector));
        assert_eq!(
            sign_with_scalar(message, secret).unwrap(),
            signature_of(vector)
        );
        assert!(verifies(message, vector).unwrap(), "secret {secret}");
        assert_eq!(curvy_bls12_381_scalar_signer_free(handle), OK);
    }
}

#[test]
fn verification_accepts_group_signatures_and_rejects_altered_ones_without_an_error() {
    let vectors = json(EDDSA_VECTORS);
    for vector in vectors["groupSignatures"].as_array().unwrap() {
        let message = text(&vector["message"]);
        assert_eq!(
            verifies(message, vector).unwrap(),
            vector["verifies"].as_bool().unwrap()
        );
    }

    let seeds = vectors["seedSignatures"].as_array().unwrap();
    let (one, other) = (&seeds[0], &seeds[1]);
    let message = text(&one["message"]);
    assert!(verifies(message, one).unwrap());
    // A different message, key, R8 or S: well formed, so `Ok(false)`.
    assert!(!verifies(text(&other["message"]), one).unwrap());
    let [rx, ry, s] = signature_of(one);
    let [other_rx, other_ry, other_s] = signature_of(other);
    assert!(!verify(message, public_of(other), [rx, ry], s).unwrap());
    assert!(!verify(message, public_of(one), [other_rx, other_ry], s).unwrap());
    assert!(!verify(message, public_of(one), [rx, ry], other_s).unwrap());
    // The largest message below `r` is a message; 0 is a message.
    assert!(!verify("0", public_of(one), [rx, ry], s).unwrap());
    let r_minus_one =
        "52435875175126190479447740508185965837690552500527637822603658699938581184512";
    assert!(!verify(r_minus_one, public_of(one), [rx, ry], s).unwrap());
}

#[test]
fn verification_refuses_what_is_not_a_canonical_value_or_a_valid_point() {
    let vectors = json(EDDSA_VECTORS);
    let one = &vectors["seedSignatures"][0];
    let message = text(&one["message"]);
    let public = public_of(one);
    let [rx, ry, s] = signature_of(one);
    let over = format!("{R}0");
    let long = "9".repeat(4097);

    // None of these is a canonical unsigned decimal below `r`, so none is a
    // message, a coordinate or a scalar.
    for bad in [
        "",
        "-1",
        "+1",
        "01",
        " 1",
        "1 ",
        "0x1",
        "1.0",
        R,
        over.as_str(),
        long.as_str(),
    ] {
        assert_refused(verify(bad, public, [rx, ry], s), INVALID);
        assert_refused(verify(message, public, [rx, ry], bad), INVALID);
        assert_refused(verify(message, [bad, public[1]], [rx, ry], s), INVALID);
        assert_refused(verify(message, [public[0], bad], [rx, ry], s), INVALID);
        assert_refused(verify(message, public, [bad, ry], s), INVALID);
        assert_refused(verify(message, public, [rx, bad], s), INVALID);
    }
    // `S` is below `l`: `l` itself is refused, though it is a field element.
    assert_refused(verify(message, public, [rx, ry], L), INVALID);
    let above_l = "6554484396890773809930967563523245729705921265872317281365359162392183254200";
    assert_refused(verify(message, public, [rx, ry], above_l), INVALID);

    // Points: off the curve, outside the subgroup, the identity.
    let order_2 = [
        "0",
        "52435875175126190479447740508185965837690552500527637822603658699938581184512",
    ];
    for point in [["1", "1"], order_2, ["0", "1"], ["0", "0"]] {
        assert_refused(verify(message, point, [rx, ry], s), INVALID);
        assert_refused(verify(message, public, point, s), INVALID);
    }
    // The error does not echo the inputs.
    let sentinel = "9".repeat(90);
    let message = assert_refused(verify(&sentinel, public, [rx, ry], s), INVALID);
    assert!(!message.contains(&sentinel));
}

#[test]
fn signing_refuses_non_canonical_messages_and_keys_and_never_echoes_them() {
    let vectors = json(EDDSA_VECTORS);
    let seed_hex = text(&vectors["seedSignatures"][0]["seed"]);
    let over = format!("{R}0");
    for bad in [
        "",
        "-1",
        "+1",
        "01",
        " 1",
        "1 ",
        "0x1",
        "1.5",
        R,
        over.as_str(),
    ] {
        assert_refused(sign(bad, seed_hex), INVALID);
        assert_refused(sign_with_scalar(bad, "7"), INVALID);
        let seed = seed_signer(&from_hex(seed_hex)).unwrap();
        let scalar = scalar_signer(&decimal_le("7")).unwrap();
        assert_refused(seed_sign(seed, bad), INVALID);
        assert_refused(scalar_sign(scalar, bad), INVALID);
        // A rejected message leaves the signer usable.
        assert!(seed_sign(seed, "1").is_ok());
        assert!(scalar_sign(scalar, "1").is_ok());
        assert_eq!(curvy_bls12_381_seed_signer_free(seed), OK);
        assert_eq!(curvy_bls12_381_scalar_signer_free(scalar), OK);
    }

    // Scalars: canonical, non-zero, below `l`.
    let above_l = "6554484396890773809930967563523245729705921265872317281365359162392183254200";
    for bad in [
        "0", "00", "-1", "+1", "01", "", " 7", "7 ", "0x7", L, above_l, R,
    ] {
        assert_refused(pub_from_scalar(bad), INVALID);
        assert_refused(sign_with_scalar("1", bad), INVALID);
    }
    let max = "6554484396890773809930967563523245729705921265872317281365359162392183254198";
    assert!(pub_from_scalar(max).is_ok());
    assert!(pub_from_scalar("1").is_ok());

    // Seeds: exactly 32 bytes of unprefixed hex.
    let sentinel = "PRIVATE_SENTINEL_01234567890123456789012345678901234567890123456789";
    for bad in [
        "",
        "ab",
        &seed_hex[..62],
        &seed_hex[..63],
        &format!("{seed_hex}00"),
        &format!("0x{}", &seed_hex[2..]),
        &format!("0X{}", &seed_hex[2..]),
        &"zz".repeat(32),
        sentinel,
    ] {
        let message = assert_refused(pub_from_private_key(bad), INVALID);
        assert!(!message.contains(sentinel), "{message}");
        let message = assert_refused(sign("1", bad), INVALID);
        assert!(!message.contains(sentinel), "{message}");
    }
    assert!(pub_from_private_key(&seed_hex.to_uppercase()).is_ok());
}

#[test]
fn byte_imports_refuse_bad_lengths_nulls_and_non_canonical_scalars() {
    let mut handle = 0_u64;
    for len in [0, 1, 31, 33, usize::MAX] {
        assert_eq!(
            unsafe { curvy_bls12_381_seed_signer_new(ptr::null(), len, &mut handle) },
            INVALID
        );
        assert_eq!(
            unsafe { curvy_bls12_381_scalar_signer_new(ptr::null(), len, &mut handle) },
            INVALID
        );
    }
    assert_eq!(
        unsafe { curvy_bls12_381_seed_signer_new(ptr::null(), 32, &mut handle) },
        INVALID
    );
    let bytes = [1_u8; 32];
    assert_eq!(
        unsafe { curvy_bls12_381_seed_signer_new(bytes.as_ptr(), 32, ptr::null_mut()) },
        INVALID
    );
    assert_eq!(last_error(), "null output pointer");
    assert_eq!(
        unsafe { curvy_bls12_381_scalar_signer_new(bytes.as_ptr(), 32, ptr::null_mut()) },
        INVALID
    );
    assert_eq!(handle, 0);

    let order = decimal_le(L);
    let mut above = decimal_le(L);
    above[0] += 1;
    for scalar in [[0_u8; 32], [0xff_u8; 32], order, above] {
        assert_eq!(
            unsafe { curvy_bls12_381_scalar_signer_new(scalar.as_ptr(), 32, &mut handle) },
            INVALID
        );
        assert_eq!(handle, 0);
    }
    let mut below = decimal_le(L);
    below[0] -= 1;
    let handle = scalar_signer(&below).unwrap();
    assert_eq!(curvy_bls12_381_scalar_signer_free(handle), OK);
}

#[test]
fn a_rejected_import_registers_no_handle() {
    const REJECTED: u64 = 500;
    let first = seed_signer(&[1_u8; 32]).unwrap();
    for _ in 0..REJECTED {
        assert_eq!(
            unsafe { curvy_bls12_381_seed_signer_new([1_u8; 32].as_ptr(), 32, ptr::null_mut()) },
            INVALID
        );
        assert_eq!(
            unsafe { curvy_bls12_381_scalar_signer_new([0_u8; 32].as_ptr(), 32, &mut 0) },
            INVALID
        );
    }
    let second = seed_signer(&[1_u8; 32]).unwrap();
    assert!(second - first < 400, "rejected imports stranded handles");
}

#[test]
fn signer_handles_are_released_once_and_belong_to_their_type() {
    let seed = seed_signer(&[3_u8; 32]).unwrap();
    let scalar = scalar_signer(&decimal_le("7")).unwrap();
    assert_ne!(seed, scalar);
    // The owner of the other registry does not know the handle.
    assert_eq!(curvy_bls12_381_seed_signer_free(scalar), BAD_HANDLE);
    assert_eq!(curvy_bls12_381_scalar_signer_free(seed), BAD_HANDLE);
    assert_refused(seed_public_key(scalar), BAD_HANDLE);
    assert_refused(scalar_public_key(seed), BAD_HANDLE);
    assert_refused(seed_sign(scalar, "1"), BAD_HANDLE);
    assert_refused(scalar_sign(seed, "1"), BAD_HANDLE);
    // They are still usable by their own type.
    assert!(seed_sign(seed, "1").is_ok());
    assert!(scalar_sign(scalar, "1").is_ok());

    assert_eq!(curvy_bls12_381_seed_signer_free(seed), OK);
    assert_eq!(curvy_bls12_381_scalar_signer_free(scalar), OK);
    assert_eq!(curvy_bls12_381_seed_signer_free(seed), BAD_HANDLE);
    assert_eq!(curvy_bls12_381_scalar_signer_free(scalar), BAD_HANDLE);
    assert_refused(seed_public_key(seed), BAD_HANDLE);
    assert_refused(scalar_public_key(scalar), BAD_HANDLE);
    assert_refused(seed_sign(seed, "1"), BAD_HANDLE);
    assert_refused(scalar_sign(scalar, "1"), BAD_HANDLE);
    for unknown in [0_u64, u64::MAX] {
        assert_refused(seed_public_key(unknown), BAD_HANDLE);
        assert_eq!(curvy_bls12_381_scalar_signer_free(unknown), BAD_HANDLE);
    }
    // A handle is never reused.
    let next = seed_signer(&[3_u8; 32]).unwrap();
    assert!(next > scalar);
    assert_eq!(curvy_bls12_381_seed_signer_free(next), OK);
}

#[test]
fn a_signer_owns_its_import_and_signatures_are_deterministic() {
    let mut seed = [9_u8; 32];
    let handle = seed_signer(&seed).unwrap();
    let before = seed_sign(handle, "42").unwrap();
    seed.fill(0);
    assert_eq!(seed_sign(handle, "42").unwrap(), before);
    assert_eq!(seed_sign(handle, "42").unwrap(), before);
    assert_ne!(seed_sign(handle, "43").unwrap(), before);
    assert_eq!(curvy_bls12_381_seed_signer_free(handle), OK);
}

#[test]
fn outputs_and_handles_support_unaligned_storage() {
    let mut storage = [0_u8; 32];
    let base = storage.as_mut_ptr();
    let offset = usize::from((base as usize).is_multiple_of(8));
    let handle_out = unsafe { base.add(offset) }.cast::<u64>();
    assert!(!(handle_out as usize).is_multiple_of(8));
    assert_eq!(
        unsafe { curvy_bls12_381_seed_signer_new([5_u8; 32].as_ptr(), 32, handle_out) },
        OK
    );
    let handle = unsafe { ptr::read_unaligned(handle_out) };
    let string_out = unsafe { base.add(16 + offset) }.cast::<*mut c_char>();
    assert!(!(string_out as usize).is_multiple_of(8));
    assert_eq!(
        unsafe { curvy_bls12_381_seed_signer_public_key(handle, string_out) },
        OK
    );
    unsafe { curvy_string_free(ptr::read_unaligned(string_out)) };

    let flag_out = unsafe { base.add(1) }.cast::<i32>();
    let vectors = json(EDDSA_VECTORS);
    let one = &vectors["seedSignatures"][0];
    let [rx, ry, s] = signature_of(one);
    let [px, py] = public_of(one);
    let (message, px, py, rx, ry, s) = (c(text(&one["message"])), c(px), c(py), c(rx), c(ry), c(s));
    assert_eq!(
        unsafe {
            curvy_bls12_381_verify_signature(
                message.as_ptr(),
                px.as_ptr(),
                py.as_ptr(),
                rx.as_ptr(),
                ry.as_ptr(),
                s.as_ptr(),
                flag_out,
            )
        },
        OK
    );
    assert_eq!(unsafe { ptr::read_unaligned(flag_out) }, 1);
    assert_eq!(curvy_bls12_381_seed_signer_free(handle), OK);
}

#[test]
fn null_outputs_are_rejected_before_any_signing() {
    let handle = seed_signer(&[5_u8; 32]).unwrap();
    let message = c("1");
    for status in unsafe {
        [
            curvy_bls12_381_seed_signer_public_key(handle, ptr::null_mut()),
            curvy_bls12_381_seed_signer_sign(handle, message.as_ptr(), ptr::null_mut()),
            curvy_bls12_381_verify_signature(
                message.as_ptr(),
                message.as_ptr(),
                message.as_ptr(),
                message.as_ptr(),
                message.as_ptr(),
                message.as_ptr(),
                ptr::null_mut(),
            ),
        ]
    } {
        assert_ne!(status, OK);
    }
    assert_eq!(curvy_bls12_381_seed_signer_free(handle), OK);
}
