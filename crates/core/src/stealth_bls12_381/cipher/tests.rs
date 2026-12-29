//! Tests of the BLS12-381 note cipher: round trip, malleability, key
//! sensitivity, key packing, sender and recipient agreement on a shared secret
//! reduced from `x ≥ r`, and regression vectors.
//!
//! `testdata/cipher_bls12_381_vectors.json` is written by
//! `testdata/cipher_bls12_381_vectors.py`, a standard-library Python model of
//! the cipher.

use std::str::FromStr;

use ark_bls12_381::{Fq, Fr, G1Affine};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{BigInteger, PrimeField, Zero};
use num_bigint::BigUint;
use serde::Deserialize;

use super::{
    EPHEMERAL_COORDINATE_BYTES, SHARED_SECRET_BYTES, decrypt_amount_token, encrypt_amount_token,
    keystream_fields,
};
use crate::bls12_381::field::{Bls12381Fr, fr_from_biguint};
use crate::bls12_381::stealth::{get_meta, scan, send_with_r, shared_secret};

fn big<F: PrimeField>(x: F) -> BigUint {
    BigUint::from_bytes_be(&x.into_bigint().to_bytes_be())
}
fn dec(x: Fr) -> String {
    big(x).to_str_radix(10)
}
fn fr(s: &str) -> Fr {
    fr_from_biguint(&int(s))
}
fn int(s: &str) -> BigUint {
    BigUint::parse_bytes(s.as_bytes(), 10).unwrap()
}
fn modulus() -> BigUint {
    big(-Fr::from(1u8)) + 1u8
}
fn secret(value: Fr) -> Bls12381Fr {
    Bls12381Fr::from_fr(value)
}
fn multiple(scalar: u64) -> G1Affine {
    (G1Affine::generator() * Fr::from(scalar)).into_affine()
}
fn g1(x: &str, y: &str) -> G1Affine {
    let point = G1Affine::new_unchecked(Fq::from_str(x).unwrap(), Fq::from_str(y).unwrap());
    assert!(point.is_on_curve() && point.is_in_correct_subgroup_assuming_on_curve());
    point
}
fn parse_point(point: &str) -> G1Affine {
    let (x, y) = point.split_once('.').unwrap();
    g1(x, y)
}
fn be<const N: usize>(v: &BigUint) -> [u8; N] {
    let b = v.to_bytes_be();
    let mut out = [0u8; N];
    out[N - b.len()..].copy_from_slice(&b);
    out
}

fn key_sets() -> Vec<(Fr, G1Affine)> {
    vec![
        (Fr::zero(), G1Affine::generator()),
        (Fr::from(1u8), multiple(2)),
        (-Fr::from(1u8), -multiple(3)),
        (
            fr("12235083090311588295267576486823813127643617593999488648694618250306799161016"),
            g1(
                "3685416753713387016781088315183077757961620795782546409894578378688607592378376318836054947676345821548104185464507",
                "1339506544944476473020471379941921221584933875938349620426543736416511423956333506472724655353366534992391756441569",
            ),
        ),
    ]
}

fn values() -> Vec<(Fr, Fr)> {
    let max = -Fr::from(1u8);
    vec![
        (Fr::zero(), Fr::zero()),
        (Fr::from(1_000_000u64), Fr::from(5u8)),
        (max, max),
        (
            fr("17042815251365818907218275206802619813341675761102087521090529494556020406758"),
            fr("3819627810373378006798356016813903334965974967943954285245604615532125275579"),
        ),
    ]
}

#[test]
fn round_trips() {
    for (ss, point) in key_sets() {
        for (amount, token) in values() {
            let enc = encrypt_amount_token(amount, token, &secret(ss), &point);
            let (a, t) = decrypt_amount_token(
                enc.encrypted_amount,
                enc.encrypted_token,
                &secret(ss),
                &point,
            );
            assert_eq!((a, t), (amount, token));
        }
    }
}

#[test]
fn encryption_adds_a_pad_in_the_field() {
    let (ss, point) = key_sets().remove(3);
    let zero = encrypt_amount_token(Fr::zero(), Fr::zero(), &secret(ss), &point);
    for (amount, token) in values() {
        let enc = encrypt_amount_token(amount, token, &secret(ss), &point);
        assert_eq!(enc.encrypted_amount, amount + zero.encrypted_amount);
        assert_eq!(enc.encrypted_token, token + zero.encrypted_token);
    }
    // The two slots use different pads.
    assert_ne!(zero.encrypted_amount, zero.encrypted_token);
    assert_ne!(zero.encrypted_amount, Fr::zero());
}

#[test]
fn modified_ciphertext_shifts_only_its_slot() {
    let (ss, point) = key_sets().remove(3);
    let (amount, token) = (Fr::from(1_000u64), Fr::from(7u8));
    let enc = encrypt_amount_token(amount, token, &secret(ss), &point);
    let delta = Fr::from(12_345u64);

    let (a, t) = decrypt_amount_token(
        enc.encrypted_amount + delta,
        enc.encrypted_token,
        &secret(ss),
        &point,
    );
    assert_eq!((a, t), (amount + delta, token));

    let (a, t) = decrypt_amount_token(
        enc.encrypted_amount,
        enc.encrypted_token + delta,
        &secret(ss),
        &point,
    );
    assert_eq!((a, t), (amount, token + delta));
}

#[test]
fn wrong_key_material_decrypts_to_other_values() {
    let (ss, point) = key_sets().remove(3);
    let (amount, token) = (Fr::from(1_000u64), Fr::from(7u8));
    let enc = encrypt_amount_token(amount, token, &secret(ss), &point);
    for (s, p) in [
        (ss + Fr::from(1u8), point),
        (ss, multiple(5)),
        // `-R` has the same x and the opposite y: the nonce covers both.
        (ss, -point),
    ] {
        let (a, t) =
            decrypt_amount_token(enc.encrypted_amount, enc.encrypted_token, &secret(s), &p);
        assert_ne!(a, amount);
        assert_ne!(t, token);
    }
}

#[test]
fn pads_come_from_the_packed_key_material() {
    let ss = fr("12235083090311588295267576486823813127643617593999488648694618250306799161016");
    let point = multiple(7);
    let enc = encrypt_amount_token(Fr::zero(), Fr::zero(), &secret(ss), &point);
    let (ks_amount, ks_token) = keystream_fields::<Fr>(
        &be::<SHARED_SECRET_BYTES>(&big(ss)),
        &be::<EPHEMERAL_COORDINATE_BYTES>(&big(point.x)),
        &be::<EPHEMERAL_COORDINATE_BYTES>(&big(point.y)),
    );
    assert_eq!(enc.encrypted_amount, ks_amount);
    assert_eq!(enc.encrypted_token, ks_token);

    // Packing at another width gives other pads: the width is part of the key.
    let (other, _) = keystream_fields::<Fr>(
        &be::<SHARED_SECRET_BYTES>(&big(ss)),
        &be::<EPHEMERAL_COORDINATE_BYTES>(&big(point.x))[1..],
        &be::<EPHEMERAL_COORDINATE_BYTES>(&big(point.y)),
    );
    assert_ne!(other, ks_amount);
}

#[test]
fn the_key_is_the_canonical_value_of_the_secret() {
    // A secret reduced from `x ≥ r` keys the cipher by `x mod r`, not by `x`.
    let r = modulus();
    let x = &r + 12_345u32;
    let reduced = fr_from_biguint(&x);
    assert_eq!(big(reduced), BigUint::from(12_345u32));
    let point = multiple(11);

    let enc = encrypt_amount_token(Fr::zero(), Fr::zero(), &secret(reduced), &point);
    let keyed_by = |value: &BigUint| {
        keystream_fields::<Fr>(
            &be::<SHARED_SECRET_BYTES>(value),
            &be::<EPHEMERAL_COORDINATE_BYTES>(&big(point.x)),
            &be::<EPHEMERAL_COORDINATE_BYTES>(&big(point.y)),
        )
    };
    assert_eq!(
        (enc.encrypted_amount, enc.encrypted_token),
        keyed_by(&BigUint::from(12_345u32))
    );
    assert_ne!(
        (enc.encrypted_amount, enc.encrypted_token),
        keyed_by(&x),
        "the unreduced x is not the key"
    );
}

/// Whether the one-time spending public key of `spending_pub_key` has `x ≥ r`.
fn x_is_at_least_r(spending_pub_key: &str) -> bool {
    int(spending_pub_key.split_once('.').unwrap().0) >= modulus()
}

#[test]
fn sender_and_recipient_derive_one_secret_for_every_x() {
    let k = "11".repeat(32);
    let v = "22".repeat(32);
    let (big_k, big_v) = get_meta(&k, &v).unwrap();
    let (mut below, mut at_or_above) = (0, 0);
    // `send_with_r("1001", ..)` has `x ≥ r`; scanning r upward reaches both sides.
    for scalar in std::iter::once(1001u64).chain(1..64) {
        let sent = send_with_r(&scalar.to_string(), &big_k, &big_v).unwrap();
        if x_is_at_least_r(&sent.spending_pub_key) {
            at_or_above += 1;
        } else {
            below += 1;
        }

        let sender_secret = shared_secret(&sent.spending_pub_key).unwrap();
        let found = scan(
            &k,
            &v,
            std::slice::from_ref(&sent.big_r),
            std::slice::from_ref(&sent.view_tag),
        )
        .unwrap();
        let recipient_secret = shared_secret(&found[0].spending_pub_key).unwrap();
        assert_eq!(sender_secret, recipient_secret, "r = {scalar}");

        let x = int(sent.spending_pub_key.split_once('.').unwrap().0);
        assert_eq!(big(*sender_secret.as_fr()), &x % modulus());

        let point = parse_point(&sent.big_r);
        let (amount, token) = (Fr::from(250_000u64), Fr::from(3u8));
        let enc = encrypt_amount_token(amount, token, &sender_secret, &point);
        let opened = decrypt_amount_token(
            enc.encrypted_amount,
            enc.encrypted_token,
            &recipient_secret,
            &point,
        );
        assert_eq!(opened, (amount, token), "r = {scalar}");

        if at_or_above >= 2 && below >= 2 {
            break;
        }
    }
    assert!(at_or_above >= 2, "no spending key with x at or above r");
    assert!(below >= 2, "no spending key with x below r");
}

// ── regression vectors ──────────────────────────────────────────────────────

const VECTORS_JSON: &str = include_str!("../../../testdata/cipher_bls12_381_vectors.json");

#[derive(Deserialize)]
struct CipherVec {
    amount: String,
    token: String,
    #[serde(rename = "spendingKeyX")]
    x: String,
    #[serde(rename = "sharedSecret")]
    shared_secret: String,
    #[serde(rename = "spendingPubKey")]
    spending_pub_key: Option<String>,
    #[serde(rename = "ephemeralKey")]
    ephemeral_key: [String; 2],
    #[serde(rename = "encryptedAmount")]
    encrypted_amount: String,
    #[serde(rename = "encryptedToken")]
    encrypted_token: String,
}

#[derive(Deserialize)]
struct Vectors {
    cipher: Vec<CipherVec>,
}

#[test]
fn regression_vectors_hold() {
    let r = modulus();
    let v: Vectors = serde_json::from_str(VECTORS_JSON).unwrap();
    assert!(v.cipher.len() >= 20);
    let (mut reduced, mut unreduced, mut announced, mut leading_zero) = (0, 0, 0, 0);
    for (i, c) in v.cipher.iter().enumerate() {
        let x = int(&c.x);
        assert!(x.bits() <= 256, "row {i}: x fits 32 bytes");
        let expected = Bls12381Fr::try_from_dec(&c.shared_secret).expect("canonical secret");
        assert_eq!(
            big(*expected.as_fr()),
            &x % &r,
            "row {i}: secret is x mod r"
        );
        if x >= r {
            reduced += 1;
        } else {
            unreduced += 1;
        }

        let point = g1(&c.ephemeral_key[0], &c.ephemeral_key[1]);
        if big(point.x).bits() <= 376 {
            leading_zero += 1;
        }
        if let Some(spending_pub_key) = &c.spending_pub_key {
            announced += 1;
            assert_eq!(
                int(spending_pub_key.split_once('.').unwrap().0),
                x,
                "row {i}: x is the spending key's x"
            );
            assert_eq!(
                shared_secret(spending_pub_key).unwrap(),
                expected,
                "row {i}: the helper derives the secret"
            );
        }

        let enc = encrypt_amount_token(fr(&c.amount), fr(&c.token), &expected, &point);
        assert_eq!(dec(enc.encrypted_amount), c.encrypted_amount, "amount {i}");
        assert_eq!(dec(enc.encrypted_token), c.encrypted_token, "token {i}");
        let (a, t) = decrypt_amount_token(
            fr(&c.encrypted_amount),
            fr(&c.encrypted_token),
            &expected,
            &point,
        );
        assert_eq!((dec(a), dec(t)), (c.amount.clone(), c.token.clone()), "{i}");
    }
    assert!(reduced >= 4, "rows with x at or above r");
    assert!(unreduced >= 4, "rows with x below r");
    assert!(announced >= 8, "rows from send_with_r announcements");
    assert!(leading_zero >= 1, "a row whose R.x has a leading zero byte");
}
