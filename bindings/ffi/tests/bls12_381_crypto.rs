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

fn owner_hash(x: &str, y: &str, secret: &str) -> Result<String, Refusal> {
    let (x, y, secret) = (c(x), c(y), c(secret));
    string_call(|out| unsafe {
        curvy_bls12_381_owner_hash(x.as_ptr(), y.as_ptr(), secret.as_ptr(), out)
    })
}

fn note_id(owner: &str, amount: &str, token: &str) -> Result<String, Refusal> {
    let (owner, amount, token) = (c(owner), c(amount), c(token));
    string_call(|out| unsafe {
        curvy_bls12_381_note_id(owner.as_ptr(), amount.as_ptr(), token.as_ptr(), out)
    })
}

fn nullifier(secret: &str, x: &str, y: &str) -> Result<String, Refusal> {
    let (secret, x, y) = (c(secret), c(x), c(y));
    string_call(|out| unsafe {
        curvy_bls12_381_nullifier(secret.as_ptr(), x.as_ptr(), y.as_ptr(), out)
    })
}

fn bind_calldata(words: &[&str]) -> Result<Vec<String>, Refusal> {
    let words = json_array(words);
    strings_call(|out| unsafe { curvy_bls12_381_bind_calldata(words.as_ptr(), out) })
}

fn encrypt(
    amount: &str,
    token: &str,
    secret: &str,
    ex: &str,
    ey: &str,
) -> Result<Vec<String>, Refusal> {
    let (amount, token, secret, ex, ey) = (c(amount), c(token), c(secret), c(ex), c(ey));
    strings_call(|out| unsafe {
        curvy_bls12_381_encrypt_amount_token(
            amount.as_ptr(),
            token.as_ptr(),
            secret.as_ptr(),
            ex.as_ptr(),
            ey.as_ptr(),
            out,
        )
    })
}

fn decrypt(
    amount: &str,
    token: &str,
    secret: &str,
    ex: &str,
    ey: &str,
) -> Result<Vec<String>, Refusal> {
    let (amount, token, secret, ex, ey) = (c(amount), c(token), c(secret), c(ex), c(ey));
    strings_call(|out| unsafe {
        curvy_bls12_381_decrypt_amount_token(
            amount.as_ptr(),
            token.as_ptr(),
            secret.as_ptr(),
            ex.as_ptr(),
            ey.as_ptr(),
            out,
        )
    })
}

fn get_meta(k: &str, v: &str) -> Result<Vec<String>, Refusal> {
    let (k, v) = (c(k), c(v));
    strings_call(|out| unsafe { curvy_bls12_381_get_meta(k.as_ptr(), v.as_ptr(), out) })
}

fn send(big_k: &str, big_v: &str) -> Result<Vec<String>, Refusal> {
    let (big_k, big_v) = (c(big_k), c(big_v));
    strings_call(|out| unsafe { curvy_bls12_381_send(big_k.as_ptr(), big_v.as_ptr(), out) })
}

fn scan(k: &str, v: &str, rs: &[&str], tags: &[&str]) -> Result<Vec<String>, Refusal> {
    let (k, v, rs, tags) = (c(k), c(v), json_array(rs), json_array(tags));
    strings_call(|out| unsafe {
        curvy_bls12_381_scan(k.as_ptr(), v.as_ptr(), rs.as_ptr(), tags.as_ptr(), out)
    })
}

fn viewer_scan(v: &str, big_k: &str, rs: &[&str], tags: &[&str]) -> Result<Vec<String>, Refusal> {
    let (v, big_k, rs, tags) = (c(v), c(big_k), json_array(rs), json_array(tags));
    strings_call(|out| unsafe {
        curvy_bls12_381_viewer_scan(v.as_ptr(), big_k.as_ptr(), rs.as_ptr(), tags.as_ptr(), out)
    })
}

fn shared_secret(spending_pub_key: &str) -> Result<String, Refusal> {
    let key = c(spending_pub_key);
    string_call(|out| unsafe { curvy_bls12_381_shared_secret(key.as_ptr(), out) })
}

fn encode_ephemeral_key(x: &str, y: &str) -> Result<Vec<String>, Refusal> {
    let (x, y) = (c(x), c(y));
    strings_call(|out| unsafe { curvy_bls12_381_encode_ephemeral_key(x.as_ptr(), y.as_ptr(), out) })
}

fn decode_ephemeral_key(hi: &str, lo: &str) -> Result<Vec<String>, Refusal> {
    let (hi, lo) = (c(hi), c(lo));
    strings_call(|out| unsafe {
        curvy_bls12_381_decode_ephemeral_key(hi.as_ptr(), lo.as_ptr(), out)
    })
}

fn is_valid_g1_point(point: &str) -> bool {
    let point = c(point);
    unsafe { curvy_bls12_381_is_valid_g1_point(point.as_ptr()) == 1 }
}

/// Splits an `"X.Y"` point.
fn xy(point: &str) -> (&str, &str) {
    point.split_once('.').expect("an X.Y point")
}

/// The BLS12-381 G1 generator.
const G1_X: &str = "3685416753713387016781088315183077757961620795782546409894578378688607592378376318836054947676345821548104185464507";
const G1_Y: &str = "1339506544944476473020471379941921221584933875938349620426543736416511423956333506472724655353366534992391756441569";

/// A point of `y² = x³ + 4` of order 3, outside the prime-order subgroup.
const G1_ORDER_3: (&str, &str) = ("0", "2");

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
fn note_hashes_match_the_protocol_vectors() {
    for note in json(PROTOCOL_VECTORS)["notes"].as_array().unwrap() {
        let [x, y] = texts(&note["publicKey"])[..] else {
            panic!("a public key is two coordinates");
        };
        let secret = text(&note["sharedSecret"]);
        let owner = owner_hash(x, y, secret).unwrap();
        assert_eq!(owner, text(&note["ownerHash"]));
        assert_eq!(
            note_id(&owner, text(&note["amount"]), text(&note["token"])).unwrap(),
            text(&note["id"])
        );
        assert_eq!(nullifier(secret, x, y).unwrap(), text(&note["nullifier"]));
    }
}

#[test]
fn calldata_binding_matches_the_protocol_vectors_in_public_signal_order() {
    for case in json(PROTOCOL_VECTORS)["calldata"].as_array().unwrap() {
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
            owner_hash(input, "1", "1").map(drop),
            owner_hash("1", input, "1").map(drop),
            owner_hash("1", "1", input).map(drop),
            note_id(input, "1", "1").map(drop),
            note_id("1", input, "1").map(drop),
            note_id("1", "1", input).map(drop),
            nullifier(input, "1", "1").map(drop),
            nullifier("1", input, "1").map(drop),
            nullifier("1", "1", input).map(drop),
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
    let one = c("1");
    let not_utf8 = [0xff_u8, 0];
    let bad = [std::ptr::null(), not_utf8.as_ptr().cast::<c_char>()];
    for bad in bad {
        let mut out: *mut c_char = std::ptr::null_mut();
        let (o, b) = (one.as_ptr(), bad);
        let statuses = unsafe {
            [
                curvy_bls12_381_poseidon(b, &mut out),
                curvy_bls12_381_bind_calldata(b, &mut out),
                curvy_bls12_381_owner_hash(b, o, o, &mut out),
                curvy_bls12_381_owner_hash(o, b, o, &mut out),
                curvy_bls12_381_owner_hash(o, o, b, &mut out),
                curvy_bls12_381_note_id(b, o, o, &mut out),
                curvy_bls12_381_note_id(o, o, b, &mut out),
                curvy_bls12_381_nullifier(b, o, o, &mut out),
                curvy_bls12_381_nullifier(o, o, b, &mut out),
                curvy_bls12_381_encrypt_amount_token(b, o, o, o, o, &mut out),
                curvy_bls12_381_encrypt_amount_token(o, o, o, o, b, &mut out),
                curvy_bls12_381_decrypt_amount_token(b, o, o, o, o, &mut out),
                curvy_bls12_381_decrypt_amount_token(o, o, o, b, o, &mut out),
                curvy_bls12_381_get_meta(b, o, &mut out),
                curvy_bls12_381_get_meta(o, b, &mut out),
                curvy_bls12_381_send(b, o, &mut out),
                curvy_bls12_381_send(o, b, &mut out),
                curvy_bls12_381_scan(b, o, o, o, &mut out),
                curvy_bls12_381_scan(o, o, b, o, &mut out),
                curvy_bls12_381_scan(o, o, o, b, &mut out),
                curvy_bls12_381_viewer_scan(b, o, o, o, &mut out),
                curvy_bls12_381_viewer_scan(o, b, o, o, &mut out),
                curvy_bls12_381_shared_secret(b, &mut out),
                curvy_bls12_381_encode_ephemeral_key(b, o, &mut out),
                curvy_bls12_381_encode_ephemeral_key(o, b, &mut out),
                curvy_bls12_381_decode_ephemeral_key(b, o, &mut out),
                curvy_bls12_381_decode_ephemeral_key(o, b, &mut out),
                curvy_bls12_381_pub_from_private_key(b, &mut out),
                curvy_bls12_381_pub_from_scalar(b, &mut out),
                curvy_bls12_381_sign(b, o, &mut out),
                curvy_bls12_381_sign(o, b, &mut out),
                curvy_bls12_381_sign_with_scalar(b, o, &mut out),
                curvy_bls12_381_sign_with_scalar(o, b, &mut out),
            ]
        };
        for status in statuses {
            assert_eq!(status, CurvyStatus::InvalidArgument);
            assert!(!last_error().is_empty());
        }
        assert!(out.is_null());
        assert_eq!(unsafe { curvy_bls12_381_is_valid_g1_point(bad) }, 0);
    }
}

#[test]
fn null_out_pointers_are_rejected_without_a_result() {
    let one = c("1");
    let o = one.as_ptr();
    let null = std::ptr::null_mut::<*mut c_char>();
    let statuses = unsafe {
        [
            curvy_bls12_381_poseidon(o, null),
            curvy_bls12_381_owner_hash(o, o, o, null),
            curvy_bls12_381_note_id(o, o, o, null),
            curvy_bls12_381_nullifier(o, o, o, null),
            curvy_bls12_381_encrypt_amount_token(o, o, o, o, o, null),
            curvy_bls12_381_new_meta(null),
            curvy_bls12_381_padding_announcement(null),
            curvy_bls12_381_sign_with_scalar(o, o, null),
            curvy_bls12_381_pub_from_scalar(o, null),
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

#[test]
fn encryption_matches_the_committed_vectors_and_decrypts_back() {
    let vectors = json(CIPHER_VECTORS);
    for row in vectors["cipher"].as_array().unwrap() {
        let [ex, ey] = texts(&row["ephemeralKey"])[..] else {
            panic!("an ephemeral key is two coordinates");
        };
        let secret = text(&row["sharedSecret"]);
        let (amount, token) = (text(&row["amount"]), text(&row["token"]));
        let expected = [text(&row["encryptedAmount"]), text(&row["encryptedToken"])];
        assert_eq!(encrypt(amount, token, secret, ex, ey).unwrap(), expected);
        assert_eq!(
            decrypt(expected[0], expected[1], secret, ex, ey).unwrap(),
            [amount, token]
        );
        // The shared secret is the one the stealth function derives from the
        // note's spending public key.
        if let Some(key) = row.get("spendingPubKey") {
            assert_eq!(shared_secret(text(key)).unwrap(), secret);
        }
    }
}

#[test]
fn the_cipher_refuses_what_it_cannot_encrypt_under() {
    let (gx, gy) = (G1_X, G1_Y);
    assert!(encrypt("1", "2", "3", gx, gy).is_ok());
    let q_plus = format!("{Q}0");
    let g1_cases = [
        ("the identity", "0", "0"),
        ("off the curve", gx, "1"),
        ("coordinates swapped", gy, gx),
        ("outside the subgroup", G1_ORDER_3.0, G1_ORDER_3.1),
        ("x at the field modulus", Q, gy),
        ("x above the field modulus", q_plus.as_str(), gy),
        ("leading zero", "03", gy),
        ("signed", "-1", gy),
        ("empty", "", gy),
        ("a decimal point", "1.5", gy),
    ];
    for (name, ex, ey) in g1_cases {
        assert_refused(encrypt("1", "2", "3", ex, ey), CurvyStatus::InvalidArgument);
        assert_refused(decrypt("1", "2", "3", ex, ey), CurvyStatus::InvalidArgument);
        assert!(!name.is_empty());
    }
    for bad in [R, "01", "-1", "", "x"] {
        for result in [
            encrypt(bad, "2", "3", gx, gy),
            encrypt("1", bad, "3", gx, gy),
            encrypt("1", "2", bad, gx, gy),
            decrypt(bad, "2", "3", gx, gy),
            decrypt("1", bad, "3", gx, gy),
            decrypt("1", "2", bad, gx, gy),
        ] {
            assert_refused(result, CurvyStatus::InvalidArgument);
        }
    }
    let long = "9".repeat(5000);
    assert_refused(
        encrypt("1", "2", "3", &long, gy),
        CurvyStatus::InvalidArgument,
    );
}

#[test]
fn point_validation_matches_the_g1_rules() {
    assert!(is_valid_g1_point(&format!("{G1_X}.{G1_Y}")));
    let neg_y = "2662903010277190920397318445793982934971948944000658264905514399707520226534504357969962973775649129045502516118218";
    assert!(is_valid_g1_point(&format!("{G1_X}.{neg_y}")));
    let q_plus_y = format!("{G1_X}.{}", Q);
    for point in [
        "0.0".to_string(),
        format!("{}.{}", G1_ORDER_3.0, G1_ORDER_3.1),
        format!("{G1_X}.1"),
        G1_X.to_string(),
        format!("{G1_X}."),
        format!(".{G1_Y}"),
        format!("{G1_X}.{G1_Y}.1"),
        format!("{G1_X} .{G1_Y}"),
        format!("0{G1_X}.{G1_Y}"),
        format!("+{G1_X}.{G1_Y}"),
        q_plus_y,
        String::new(),
        "x".repeat(10_000),
    ] {
        assert!(!is_valid_g1_point(&point), "{point:.40}");
    }
    // A secp256k1 point is not a G1 point, and the reverse.
    let secp = "55066263022277343669578718895168534326250603453777594175500187360389116729240.32670510020758816978083085130507043184471273380659243275938904335757337482424";
    assert!(!is_valid_g1_point(secp));
    let g1 = c(&format!("{G1_X}.{G1_Y}"));
    assert_eq!(unsafe { curvy_is_valid_secp256k1_point(g1.as_ptr()) }, 0);
    let secp = c(secp);
    assert_eq!(unsafe { curvy_is_valid_secp256k1_point(secp.as_ptr()) }, 1);
}

#[test]
fn meta_keys_match_the_committed_vectors() {
    let vectors = json(STEALTH_VECTORS);
    for key in vectors["keys"].as_array().unwrap() {
        let (k, v) = (text(&key["k"]), text(&key["v"]));
        assert_eq!(
            get_meta(k, v).unwrap(),
            [k, v, text(&key["K"]), text(&key["V"])]
        );
    }
}

#[test]
fn scans_match_the_committed_vectors() {
    let vectors = json(STEALTH_VECTORS);
    for case in vectors["scan"].as_array().unwrap() {
        let (k, v) = (text(&case["k"]), text(&case["v"]));
        let rs = texts(&case["Rs"]);
        let tags = texts(&case["viewTags"]);
        let pubs = texts(&case["spendingPubKeys"]);
        let privs = texts(&case["spendingPrivKeys"]);

        let found = scan(k, v, &rs, &tags).unwrap();
        assert_eq!(found.len() % 3, 0);
        assert!(!found.is_empty());
        for (position, entry) in found.chunks(3).enumerate() {
            let index: usize = entry[0].parse().unwrap();
            assert_eq!(entry[1], pubs[index], "match {position}");
            assert_eq!(entry[2], privs[index], "match {position}");
        }

        // The viewer scan finds the same announcements and public keys.
        let meta = get_meta(k, v).unwrap();
        let viewer = viewer_scan(v, &meta[2], &rs, &tags).unwrap();
        let scanned: Vec<_> = found
            .chunks(3)
            .map(|entry| (&entry[0], &entry[1]))
            .collect();
        let viewed: Vec<_> = viewer
            .chunks(2)
            .map(|entry| (&entry[0], &entry[1]))
            .collect();
        assert_eq!(scanned, viewed);
    }
}

#[test]
fn a_sent_note_is_found_by_the_scan_and_its_shared_secret_is_the_cipher_key() {
    let (k, v) = (
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff",
    );
    let meta = get_meta(k, v).unwrap();
    let sent = send(&meta[2], &meta[3]).unwrap();
    let [r, big_r, tag, spending_pub_key] = &sent[..] else {
        panic!("send returns r, R, the view tag and the spending public key");
    };
    assert!(is_valid_g1_point(big_r));
    assert!(r.parse::<u128>().is_ok() || r.len() > 30);
    let found = scan(k, v, &[big_r], &[tag]).unwrap();
    assert_eq!(found[0], "0");
    assert_eq!(&found[1], spending_pub_key);
    assert_eq!(found.len(), 3);
    let viewed = viewer_scan(v, &meta[2], &[big_r], &[tag]).unwrap();
    assert_eq!(viewed, [found[0].as_str(), found[1].as_str()]);

    // Announcements are random: two sends differ.
    assert_ne!(send(&meta[2], &meta[3]).unwrap()[1], *big_r);

    // The note's secret encrypts under the announcement and decrypts back.
    let secret = shared_secret(spending_pub_key).unwrap();
    let (x, y) = xy(big_r);
    let encrypted = encrypt("1000000", "5", &secret, x, y).unwrap();
    assert_eq!(
        decrypt(&encrypted[0], &encrypted[1], &secret, x, y).unwrap(),
        ["1000000", "5"]
    );
}

#[test]
fn key_derivation_refuses_malformed_private_keys() {
    let good = "0000000000000000000000000000000000000000000000000000000000000001";
    let order = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001";
    let secp_order = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
    for (k, v) in [
        ("", good),
        (good, ""),
        ("0x01", good),
        (&format!("0x{}", &good[2..]), good),
        (&good[2..], good),
        (&format!("{good}00"), good),
        (&"g".repeat(64), good),
        ("0".repeat(64).as_str(), good),
        (good, "0".repeat(64).as_str()),
        (secp_order, good),
        (good, order),
        (&"ff".repeat(32), good),
        (good, &"ff".repeat(32)),
    ] {
        let message = assert_refused(get_meta(k, v), CurvyStatus::InvalidArgument);
        assert!(!message.contains(k) || k.len() < 8, "{message}");
    }
    assert!(get_meta(good, good).is_ok());
}

#[test]
fn send_refuses_keys_that_are_not_valid_points() {
    let meta = get_meta(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "0edcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
    )
    .unwrap();
    let (big_k, big_v) = (&meta[2], &meta[3]);
    let order_3 = format!("{}.{}", G1_ORDER_3.0, G1_ORDER_3.1);
    let g1 = format!("{G1_X}.{G1_Y}");
    for (spend, view) in [
        ("0.0", big_v.as_str()),
        (big_k.as_str(), "0.0"),
        (big_k.as_str(), order_3.as_str()),
        (big_k.as_str(), big_k.as_str()),
        (g1.as_str(), big_v.as_str()),
        ("", big_v.as_str()),
        (big_k.as_str(), ""),
        (big_k.as_str(), "1.1"),
    ] {
        assert_refused(send(spend, view), CurvyStatus::InvalidArgument);
    }
}

/// The identity, malformed and out-of-subgroup announcements are skipped by a
/// scan, not errors; a malformed key is an error.
#[test]
fn scans_skip_bad_announcements_and_refuse_bad_keys() {
    let (k, v) = (
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "0edcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
    );
    let meta = get_meta(k, v).unwrap();
    let order_3 = format!("{}.{}", G1_ORDER_3.0, G1_ORDER_3.1);
    let rs = [
        "0.0",
        order_3.as_str(),
        "x",
        "1.1",
        "",
        &format!("{G1_X}.{Q}"),
    ];
    let tags = ["00"; 6];
    assert_eq!(scan(k, v, &rs, &tags).unwrap(), Vec::<String>::new());
    assert_eq!(
        viewer_scan(v, &meta[2], &rs, &tags).unwrap(),
        Vec::<String>::new()
    );
    // Mismatched lengths and unparseable arrays are the caller's mistake.
    assert_refused(scan("00", v, &rs, &tags), CurvyStatus::InvalidArgument);
    assert_refused(scan(k, "00", &rs, &tags), CurvyStatus::InvalidArgument);
    assert_refused(
        viewer_scan(v, "0.0", &rs, &tags),
        CurvyStatus::InvalidArgument,
    );
    assert_refused(
        viewer_scan("zz", &meta[2], &rs, &tags),
        CurvyStatus::InvalidArgument,
    );
}

#[test]
fn new_meta_keys_derive_the_public_keys_they_carry() {
    let meta = strings_call(|out| curvy_bls12_381_new_meta(out)).unwrap();
    assert_eq!(meta.len(), 4);
    assert_eq!(meta[0].len(), 64);
    assert_eq!(meta[1].len(), 64);
    assert_eq!(get_meta(&meta[0], &meta[1]).unwrap(), meta);
    let again = strings_call(|out| curvy_bls12_381_new_meta(out)).unwrap();
    assert_ne!(meta[0], again[0]);
    assert!(is_valid_g1_point(&meta[3]));
}

#[test]
fn shared_secret_refuses_malformed_or_off_curve_keys() {
    let secp = "55066263022277343669578718895168534326250603453777594175500187360389116729240.32670510020758816978083085130507043184471273380659243275938904335757337482424";
    assert!(shared_secret(secp).is_ok());
    for key in [
        "0.0",
        "1.1",
        "",
        "x.y",
        &format!("{G1_X}.{G1_Y}"),
        &format!("0{secp}"),
        &format!("{secp}.1"),
    ] {
        assert_refused(shared_secret(key), CurvyStatus::InvalidArgument);
    }
}

#[test]
fn ephemeral_keys_encode_and_decode_as_the_committed_vectors() {
    let vectors = json(WITNESS_VECTORS);
    let keys = vectors["ephemeral"].as_array().unwrap();
    assert!(keys.len() >= 10);
    for key in keys {
        let [x, y] = texts(&key["point"])[..] else {
            panic!("a point is two coordinates");
        };
        let limbs = texts(&key["limbs"]);
        assert_eq!(
            encode_ephemeral_key(x, y).unwrap(),
            limbs,
            "scalar {}",
            text(&key["scalar"])
        );
        assert_eq!(decode_ephemeral_key(limbs[0], limbs[1]).unwrap(), [x, y]);
    }
}

#[test]
fn ephemeral_key_encoding_refuses_invalid_points_and_limbs() {
    let (gx, gy) = (G1_X, G1_Y);
    for (x, y) in [
        ("0", "0"),
        (gx, "1"),
        (G1_ORDER_3.0, G1_ORDER_3.1),
        (Q, gy),
        ("01", gy),
    ] {
        // The message gives the reason and not the coordinates.
        let message = assert_refused(encode_ephemeral_key(x, y), CurvyStatus::InvalidArgument);
        for coordinate in [x, y] {
            assert!(
                coordinate.len() < 8 || !message.contains(coordinate),
                "{message}"
            );
        }
    }
    let limbs = encode_ephemeral_key(gx, gy).unwrap();
    // 2^192 is not a limb.
    let two_192 = "6277101735386680763835789423207666416102355444464034512896";
    let two_192_minus_one = "6277101735386680763835789423207666416102355444464034512895";
    assert_refused(
        decode_ephemeral_key(two_192, &limbs[1]),
        CurvyStatus::InvalidArgument,
    );
    assert_refused(
        decode_ephemeral_key(&limbs[0], two_192),
        CurvyStatus::InvalidArgument,
    );
    // The compression flag is clear; the infinity flag is set; x is not on the curve.
    assert_refused(decode_ephemeral_key("0", "0"), CurvyStatus::InvalidArgument);
    assert_refused(
        decode_ephemeral_key(two_192_minus_one, two_192_minus_one),
        CurvyStatus::InvalidArgument,
    );
    for bad in [R, "01", "-1", "", "x"] {
        assert_refused(
            decode_ephemeral_key(bad, &limbs[1]),
            CurvyStatus::InvalidArgument,
        );
        assert_refused(
            decode_ephemeral_key(&limbs[0], bad),
            CurvyStatus::InvalidArgument,
        );
    }
    assert!(decode_ephemeral_key(&limbs[0], &limbs[1]).is_ok());
}

fn padding_announcement() -> Result<Vec<String>, Refusal> {
    strings_call(|out| curvy_bls12_381_padding_announcement(out))
}

/// A note with no recipient takes `R` and the view tag from
/// `curvy_bls12_381_padding_announcement`: `R` is a G1 point that the witness
/// encoding accepts and returns, and every call is a fresh announcement.
#[test]
fn a_padding_announcement_is_a_fresh_g1_point_and_a_view_tag() {
    let announcements: Vec<Vec<String>> =
        (0..16).map(|_| padding_announcement().unwrap()).collect();
    for announcement in &announcements {
        let [big_r, view_tag] = &announcement[..] else {
            panic!("a padding announcement is [R, viewTag]");
        };
        assert!(is_valid_g1_point(big_r), "{big_r}");
        assert_eq!(view_tag.len(), 2, "{view_tag}");
        assert!(
            view_tag.chars().all(|c| c.is_ascii_hexdigit()),
            "{view_tag}"
        );
        let (x, y) = xy(big_r);
        let limbs = encode_ephemeral_key(x, y).unwrap();
        assert_eq!(limbs.len(), 2);
        assert_eq!(decode_ephemeral_key(&limbs[0], &limbs[1]).unwrap(), [x, y]);
    }
    let mut points: Vec<&String> = announcements.iter().map(|pair| &pair[0]).collect();
    points.sort();
    points.dedup();
    assert_eq!(
        points.len(),
        announcements.len(),
        "two calls gave the same R"
    );
}

#[test]
fn a_padding_announcement_has_the_form_of_a_send() {
    let meta = strings_call(|out| curvy_bls12_381_new_meta(out)).unwrap();
    let sent = send(&meta[2], &meta[3]).unwrap();
    let padding = padding_announcement().unwrap();
    // `send` returns [r, R, viewTag, spendingPubKey]; a padding announcement is
    // [R, viewTag] with R and the view tag in that form.
    assert_eq!(padding[0].split('.').count(), sent[1].split('.').count());
    assert_eq!(padding[1].len(), sent[2].len());
}

#[test]
fn a_padding_announcement_refuses_a_null_output() {
    assert_eq!(
        curvy_bls12_381_padding_announcement(std::ptr::null_mut()),
        CurvyStatus::InvalidArgument
    );
    assert_eq!(last_error(), "null output pointer");
    // The refusal does not disturb the next call.
    assert!(padding_announcement().is_ok());
}

#[test]
fn the_binding_of_words_is_shared_by_every_calldata_entry_point() {
    // [commitment, y, x] of the words 1, 2, 3 are the circuit tests' constants.
    assert_eq!(
        bind_calldata(&["1", "2", "3"]).unwrap(),
        [
            "10855474731355853343805641235361809991112699948243199371777541276611060055944",
            "1508746167632794316697443433512729192768801869667142933033099093731592640806",
            "11803849896597247254042521430127988868207229689344086513497377315353929143347",
        ]
    );
}
