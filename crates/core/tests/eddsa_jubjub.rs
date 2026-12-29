//! EdDSA-Poseidon over Jubjub (`curvy_core::bls12_381::eddsa`, feature `bls12-381`).
//!
//! `testdata/eddsa_jubjub_vectors.json` is written by
//! `testdata/eddsa_jubjub_vectors.mjs`. Its `seedSignatures` are the 8
//! signatures of the curvy-bls12-381-stack `vectors/eddsa_ts.json` plus six
//! more from the stack's TypeScript implementation; the stack's xcheck binary
//! (arkworks, light-poseidon, RustCrypto BLAKE2b) recomputes every public key,
//! `R8` and `S` of them. `groupSignatures` are the stack's FROST signatures
//! with its circuit verdict, and `scalarSignatures` follow the scalar-backed
//! signer's HMAC nonce, computed in the TypeScript with `node:crypto`.
#![cfg(feature = "bls12-381")]

use std::str::FromStr;

use ark_ec::{AffineRepr, CurveGroup};
use ark_ed_on_bls12_381::EdwardsAffine;
use ark_ff::{BigInteger, PrimeField};
use curvy_core::bls12_381::eddsa::{
    EddsaJubjubError, NoteSigner, SCALAR_NONCE_LABEL, ScalarSigningKey, SeedNoteSigner, Signature,
    derive_public_key, derive_secret_scalar, message_from_dec, message_from_le_bytes,
    message_to_dec, public_key_from_bytes, sign, verify, verify_affine,
};
use curvy_core::encoding::{HexDecodeError, from_hex_exact};
use curvy_core::jubjub::{
    BASE_FIELD_MODULUS_DEC, Fq, JubjubError, JubjubPoint, JubjubScalar, SUBGROUP_ORDER,
    SUBGROUP_ORDER_DEC,
};
use curvy_core::poseidon_bls12_381::poseidon;
use hmac::{Hmac, KeyInit, Mac};
use num_bigint::BigUint;
use serde::Deserialize;
use sha2::Sha512;
use zeroize::ZeroizeOnDrop;

const VECTORS_JSON: &str = include_str!("../testdata/eddsa_jubjub_vectors.json");
const JUBJUB_VECTORS_JSON: &str = include_str!("../testdata/jubjub_vectors.json");

#[derive(Deserialize)]
struct PointVector {
    x: String,
    y: String,
    encoding: String,
}

#[derive(Deserialize)]
struct SeedVector {
    source: String,
    seed: String,
    message: String,
    #[serde(rename = "publicKey")]
    public_key: PointVector,
    #[serde(rename = "R8")]
    r8: PointVector,
    #[serde(rename = "S")]
    s: String,
    signature: String,
}

#[derive(Deserialize)]
struct ScalarVector {
    secret: String,
    message: String,
    #[serde(rename = "publicKey")]
    public_key: PointVector,
    #[serde(rename = "nonceCounter")]
    nonce_counter: u32,
    #[serde(rename = "nonceHmacSha512")]
    nonce_hmac_sha512: String,
    nonce: String,
    #[serde(rename = "R8")]
    r8: PointVector,
    challenge: String,
    #[serde(rename = "S")]
    s: String,
    signature: String,
}

#[derive(Deserialize)]
struct GroupVector {
    source: String,
    keys: String,
    message: String,
    #[serde(rename = "publicKey")]
    public_key: PointVector,
    #[serde(rename = "R8")]
    r8: PointVector,
    #[serde(rename = "S")]
    s: String,
    verifies: bool,
    signature: String,
}

#[derive(Deserialize)]
struct Vectors {
    scheme: String,
    field: String,
    order: String,
    #[serde(rename = "seedSignatures")]
    seed_signatures: Vec<SeedVector>,
    #[serde(rename = "scalarSignatures")]
    scalar_signatures: Vec<ScalarVector>,
    #[serde(rename = "groupSignatures")]
    group_signatures: Vec<GroupVector>,
}

#[derive(Deserialize)]
struct SmallOrderPoint {
    x: String,
    y: String,
    order: u32,
    encoding: String,
}

#[derive(Deserialize)]
struct JubjubVectors {
    #[serde(rename = "smallOrderPoints")]
    small_order_points: Vec<SmallOrderPoint>,
}

fn vectors() -> Vectors {
    serde_json::from_str(VECTORS_JSON).expect("vectors parse")
}

fn small_order_points() -> Vec<SmallOrderPoint> {
    let all: JubjubVectors = serde_json::from_str(JUBJUB_VECTORS_JSON).expect("jubjub vectors");
    all.small_order_points
        .into_iter()
        .filter(|p| p.order > 1)
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    from_hex_exact::<N>(s).expect("hex")
}

fn fq(s: &str) -> Fq {
    Fq::from_str(s).expect("field decimal")
}

fn scalar(s: &str) -> JubjubScalar {
    JubjubScalar::try_from_dec(s).expect("scalar decimal")
}

fn order() -> BigUint {
    SUBGROUP_ORDER.clone()
}

fn field_modulus() -> BigUint {
    BigUint::parse_bytes(BASE_FIELD_MODULUS_DEC.as_bytes(), 10).unwrap()
}

fn le_32(value: &BigUint) -> [u8; 32] {
    let mut out = [0_u8; 32];
    let bytes = value.to_bytes_le();
    out[..bytes.len()].copy_from_slice(&bytes);
    out
}

fn dec_point(v: &PointVector) -> JubjubPoint {
    JubjubPoint::try_from_dec(&v.x, &v.y).expect("subgroup point")
}

/// The Zcash encoding of any curve point, subgroup or not.
fn encode_affine(x: Fq, y: Fq) -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    bytes.copy_from_slice(&y.into_bigint().to_bytes_le());
    bytes[31] |= u8::from(x.into_bigint().is_odd()) << 7;
    bytes
}

fn scalar_biguint(s: &JubjubScalar) -> BigUint {
    s.as_biguint().clone()
}

/// `c = 8·Poseidon(R8, A, M) mod l`.
fn challenge(r8: (Fq, Fq), public_key: (Fq, Fq), message: Fq) -> BigUint {
    let h = poseidon(&[r8.0, r8.1, public_key.0, public_key.1, message]);
    (BigUint::from_bytes_le(&h.into_bigint().to_bytes_le()) * 8_u8) % order()
}

/// Valid seed vector 0 as `(message, signature, public key)`.
fn first_vector() -> (Fq, Signature, JubjubPoint) {
    let v = vectors();
    let vector = &v.seed_signatures[0];
    let signature = Signature::from_bytes(&unhex(&vector.signature)).unwrap();
    (
        message_from_dec(&vector.message).unwrap(),
        signature,
        dec_point(&vector.public_key),
    )
}

#[test]
fn seed_signatures_match_the_reference_vectors_byte_for_byte() {
    let v = vectors();
    assert_eq!(v.scheme, "curvy.eddsa.jubjub.v1");
    assert_eq!(v.field, BASE_FIELD_MODULUS_DEC);
    assert_eq!(v.order, SUBGROUP_ORDER_DEC);
    assert_eq!(v.seed_signatures.len(), 14);
    let stack_vectors = v
        .seed_signatures
        .iter()
        .filter(|s| s.source == "vectors/eddsa_ts.json")
        .count();
    assert_eq!(stack_vectors, 8);

    for vector in &v.seed_signatures {
        let seed: [u8; 32] = unhex(&vector.seed);
        let message = message_from_dec(&vector.message).unwrap();
        assert_eq!(message_to_dec(&message), vector.message);

        let public_key = derive_public_key(&seed).unwrap();
        assert_eq!(
            public_key.to_dec(),
            (vector.public_key.x.clone(), vector.public_key.y.clone())
        );
        assert_eq!(hex(&public_key.to_bytes()), vector.public_key.encoding);
        assert_eq!(
            derive_secret_scalar(&seed).unwrap().public_key(),
            public_key
        );

        let signature = sign(&seed, message).unwrap();
        assert_eq!(
            signature.r8().to_dec(),
            (vector.r8.x.clone(), vector.r8.y.clone())
        );
        assert_eq!(hex(&signature.r8().to_bytes()), vector.r8.encoding);
        assert_eq!(signature.s().to_dec(), vector.s);
        assert_eq!(hex(&signature.to_bytes()), vector.signature);
        assert_eq!(
            signature.to_dec(),
            [vector.r8.x.clone(), vector.r8.y.clone(), vector.s.clone()]
        );
        assert_eq!(
            signature.to_witness_dec(),
            [vector.s.clone(), vector.r8.x.clone(), vector.r8.y.clone()]
        );
        assert!(verify(message, &signature, &public_key));

        let signer = SeedNoteSigner::new(&vector.seed).unwrap();
        assert_eq!(signer.verifying_key(), &public_key);
        assert_eq!(NoteSigner::public_key(&signer), public_key);
        assert_eq!(signer.sign(message).unwrap(), signature);

        assert_eq!(
            Signature::from_bytes(&unhex(&vector.signature)).unwrap(),
            signature
        );
        assert_eq!(
            Signature::from_dec(&vector.r8.x, &vector.r8.y, &vector.s).unwrap(),
            signature
        );
        assert_eq!(
            public_key_from_bytes(unhex(&vector.public_key.encoding)).unwrap(),
            public_key
        );
    }
}

#[test]
fn scalar_signatures_follow_the_documented_nonce() {
    let v = vectors();
    assert_eq!(v.scalar_signatures.len(), 6);
    for vector in &v.scalar_signatures {
        assert_eq!(vector.nonce_counter, 0);
        assert_eq!(vector.nonce_hmac_sha512.len(), 128);
        let message = message_from_dec(&vector.message).unwrap();
        let key = ScalarSigningKey::from_decimal(&vector.secret).unwrap();
        assert_eq!(
            key.verifying_key().to_dec(),
            (vector.public_key.x.clone(), vector.public_key.y.clone())
        );
        assert_eq!(
            hex(&key.verifying_key().to_bytes()),
            vector.public_key.encoding
        );

        let signature = key.sign(message).unwrap();
        assert_eq!(
            signature.r8().to_dec(),
            (vector.r8.x.clone(), vector.r8.y.clone())
        );
        assert_eq!(signature.s().to_dec(), vector.s);
        assert_eq!(hex(&signature.to_bytes()), vector.signature);
        assert!(verify(message, &signature, key.verifying_key()));
        assert_eq!(NoteSigner::sign(&key, message).unwrap(), signature);

        let challenge = challenge(
            (signature.r8().x(), signature.r8().y()),
            (key.verifying_key().x(), key.verifying_key().y()),
            message,
        );
        assert_eq!(challenge.to_string(), vector.challenge);
        let nonce = BigUint::from_str(&vector.nonce).unwrap();
        let secret = BigUint::from_str(&vector.secret).unwrap();

        // The documented construction, recomputed from the primitives.
        let mut mac = Hmac::<Sha512>::new_from_slice(&le_32(&secret)).unwrap();
        mac.update(SCALAR_NONCE_LABEL);
        mac.update(&key.verifying_key().x().into_bigint().to_bytes_le());
        mac.update(&key.verifying_key().y().into_bigint().to_bytes_le());
        mac.update(&message.into_bigint().to_bytes_le());
        mac.update(&vector.nonce_counter.to_be_bytes());
        let digest = mac.finalize().into_bytes();
        assert_eq!(hex(&digest), vector.nonce_hmac_sha512);
        assert_eq!(BigUint::from_bytes_le(&digest) % order(), nonce);
        assert_eq!(
            (nonce + challenge * &secret) % order(),
            BigUint::from_str(&vector.s).unwrap()
        );

        let from_bytes = ScalarSigningKey::from_le_bytes(&le_32(&secret)).unwrap();
        assert_eq!(from_bytes.verifying_key(), key.verifying_key());
        assert_eq!(from_bytes.sign(message).unwrap(), signature);
    }
}

#[test]
fn group_signatures_verify_as_the_stack_circuit_decides() {
    let v = vectors();
    assert_eq!(v.group_signatures.len(), 9);
    let mut accepted = 0;
    let mut refused = 0;
    for vector in &v.group_signatures {
        let public_key = dec_point(&vector.public_key);
        let message = message_from_dec(&vector.message).unwrap();
        let signature = Signature::from_dec(&vector.r8.x, &vector.r8.y, &vector.s).unwrap();
        assert_eq!(
            hex(&signature.to_bytes()),
            vector.signature,
            "{} {}",
            vector.source,
            vector.keys
        );
        assert_eq!(
            hex(&public_key.to_bytes()),
            vector.public_key.encoding,
            "{} {}",
            vector.source,
            vector.keys
        );
        assert_eq!(
            verify(message, &signature, &public_key),
            vector.verifies,
            "{} {}",
            vector.source,
            vector.keys
        );
        if vector.verifies {
            accepted += 1;
        } else {
            refused += 1;
        }
    }
    assert_eq!((accepted, refused), (8, 1));
}

#[test]
fn signatures_are_deterministic_and_bound_to_the_seed_and_message() {
    let seed = [0x42_u8; 32];
    let other_seed = [0x43_u8; 32];
    let message = Fq::from(1234_u64);
    let signature = sign(&seed, message).unwrap();
    assert_eq!(sign(&seed, message).unwrap(), signature);
    assert_ne!(sign(&seed, Fq::from(1235_u64)).unwrap(), signature);
    assert_ne!(sign(&other_seed, message).unwrap(), signature);
    assert_ne!(
        derive_public_key(&seed).unwrap(),
        derive_public_key(&other_seed).unwrap()
    );
}

#[test]
fn both_signers_share_one_trait_and_one_verifier() {
    fn check(signer: &impl NoteSigner, message: Fq) {
        let signature = signer.sign(message).unwrap();
        assert!(verify(message, &signature, &signer.public_key()));
        assert!(!verify(
            message + Fq::from(1_u64),
            &signature,
            &signer.public_key()
        ));
    }

    let seed = [9_u8; 32];
    let seed_signer = SeedNoteSigner::from_bytes(&seed).unwrap();
    let scalar_signer = ScalarSigningKey::from_secret(derive_secret_scalar(&seed).unwrap());
    assert_eq!(seed_signer.verifying_key(), scalar_signer.verifying_key());
    for message in [Fq::from(0_u64), Fq::from(1_u64), -Fq::from(1_u64)] {
        check(&seed_signer, message);
        check(&scalar_signer, message);
        // The nonce constructions differ, so the signatures do.
        assert_ne!(
            seed_signer.sign(message).unwrap(),
            scalar_signer.sign(message).unwrap()
        );
    }
}

/// The byte constructors borrow the caller's array: it keeps its value, whether
/// the key is accepted or refused.
#[test]
fn the_byte_constructors_leave_the_callers_array_unchanged() {
    let seed = [9_u8; 32];
    let signer = SeedNoteSigner::from_bytes(&seed).unwrap();
    assert_eq!(seed, [9_u8; 32]);
    assert_eq!(signer.verifying_key(), &derive_public_key(&seed).unwrap());
    let message = Fq::from(5_u64);
    assert_eq!(signer.sign(message).unwrap(), sign(&seed, message).unwrap());

    let scalar = le_32(&BigUint::from(123_456_789_u64));
    let key = ScalarSigningKey::from_le_bytes(&scalar).unwrap();
    assert_eq!(scalar, le_32(&BigUint::from(123_456_789_u64)));
    assert_eq!(
        key.verifying_key(),
        ScalarSigningKey::from_decimal("123456789")
            .unwrap()
            .verifying_key()
    );

    for refused in [[0_u8; 32], [0xff_u8; 32], le_32(&order())] {
        let copy = refused;
        assert!(ScalarSigningKey::from_le_bytes(&refused).is_err());
        assert_eq!(refused, copy);
    }
}

#[test]
fn signers_clear_their_secrets_on_drop() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<SeedNoteSigner>();
    assert_zeroize_on_drop::<ScalarSigningKey>();
}

#[test]
fn tampered_signatures_are_refused() {
    let (message, signature, public_key) = first_vector();
    assert!(verify(message, &signature, &public_key));

    // Message.
    for other in [
        message + Fq::from(1_u64),
        message - Fq::from(1_u64),
        Fq::from(0_u64),
    ] {
        assert!(!verify(other, &signature, &public_key));
    }

    // Response scalar.
    let s = scalar_biguint(signature.s());
    let l = order();
    for tampered in [(&s + 1_u8) % &l, (&s + &l - 1_u8) % &l, BigUint::from(0_u8)] {
        let tampered = Signature::new(
            *signature.r8(),
            JubjubScalar::try_from_biguint(tampered).unwrap(),
        )
        .unwrap();
        assert!(!verify(message, &tampered, &public_key));
    }

    // Commitment point.
    let generator = JubjubPoint::generator();
    for r8 in [
        signature.r8().add(&generator),
        signature.r8().neg(),
        generator,
    ] {
        let tampered = Signature::new(r8, signature.s().clone()).unwrap();
        assert!(!verify(message, &tampered, &public_key));
    }

    // Public key.
    let other_key = dec_point(&vectors().seed_signatures[1].public_key);
    for key in [other_key, public_key.add(&generator), public_key.neg()] {
        assert!(!verify(message, &signature, &key));
    }
}

#[test]
fn every_single_bit_flip_of_a_signature_or_key_is_refused() {
    let (message, signature, public_key) = first_vector();
    let signature_bytes = signature.to_bytes();
    for bit in 0..signature_bytes.len() * 8 {
        let mut flipped = signature_bytes;
        flipped[bit / 8] ^= 1 << (bit % 8);
        if let Ok(parsed) = Signature::from_bytes(&flipped) {
            assert!(
                !verify(message, &parsed, &public_key),
                "signature bit {bit}"
            );
        }
    }
    let key_bytes = public_key.to_bytes();
    for bit in 0..key_bytes.len() * 8 {
        let mut flipped = key_bytes;
        flipped[bit / 8] ^= 1 << (bit % 8);
        if let Ok(key) = public_key_from_bytes(flipped) {
            assert!(!verify(message, &signature, &key), "key bit {bit}");
        }
    }
    let message_bytes = {
        let mut bytes = [0_u8; 32];
        bytes.copy_from_slice(&message.into_bigint().to_bytes_le());
        bytes
    };
    for bit in 0..message_bytes.len() * 8 {
        let mut flipped = message_bytes;
        flipped[bit / 8] ^= 1 << (bit % 8);
        if let Ok(other) = message_from_le_bytes(&flipped) {
            assert!(!verify(other, &signature, &public_key), "message bit {bit}");
        }
    }
}

#[test]
fn non_canonical_signature_encodings_are_refused() {
    let (_, signature, _) = first_vector();
    let valid = signature.to_bytes();
    let l = order();
    let q = field_modulus();
    let with_s = |s: [u8; 32]| {
        let mut bytes = valid;
        bytes[32..].copy_from_slice(&s);
        Signature::from_bytes(&bytes)
    };
    let with_r8 = |r8: [u8; 32]| {
        let mut bytes = valid;
        bytes[..32].copy_from_slice(&r8);
        Signature::from_bytes(&bytes)
    };
    let jubjub = |e: JubjubError| Err(EddsaJubjubError::Jubjub(e));

    // S at or above l, in range of 256 bits.
    assert_eq!(with_s(le_32(&l)), jubjub(JubjubError::ScalarOutOfRange));
    assert_eq!(
        with_s(le_32(&(&l + 1_u8))),
        jubjub(JubjubError::ScalarOutOfRange)
    );
    assert_eq!(with_s([0xff; 32]), jubjub(JubjubError::ScalarOutOfRange));
    assert!(with_s(le_32(&(&l - 1_u8))).is_ok());
    assert!(with_s([0; 32]).is_ok());

    // R8 with y at or above q, with either sign bit.
    for y in [q.clone(), &q + 1_u8, (BigUint::from(1_u8) << 255) - 1_u8] {
        let mut bytes = le_32(&y);
        assert_eq!(with_r8(bytes), jubjub(JubjubError::NonCanonicalEncoding));
        bytes[31] |= 0x80;
        assert_eq!(with_r8(bytes), jubjub(JubjubError::NonCanonicalEncoding));
    }

    // x = 0 with the sign bit set: the identity and the order-2 point.
    let mut negative_zero = le_32(&BigUint::from(1_u8));
    negative_zero[31] |= 0x80;
    assert_eq!(
        with_r8(negative_zero),
        jubjub(JubjubError::NonCanonicalEncoding)
    );
    let mut order_two = le_32(&(&q - 1_u8));
    assert_eq!(with_r8(order_two), jubjub(JubjubError::PointNotInSubgroup));
    order_two[31] |= 0x80;
    assert_eq!(
        with_r8(order_two),
        jubjub(JubjubError::NonCanonicalEncoding)
    );

    // R8 equal to the identity.
    assert_eq!(
        with_r8(JubjubPoint::identity().to_bytes()),
        jubjub(JubjubError::IdentityPoint)
    );

    // R8 a point of order 2, 4 or 8.
    for point in small_order_points() {
        assert_eq!(
            with_r8(unhex(&point.encoding)),
            jubjub(JubjubError::PointNotInSubgroup),
            "order {}",
            point.order
        );
    }

    // A y with no curve point: y = 2 has no matching x.
    let mut off_curve = None;
    for y in 2_u64..64 {
        if let Err(JubjubError::PointNotOnCurve) =
            JubjubPoint::from_bytes(le_32(&BigUint::from(y))).map(|_| ())
        {
            off_curve = Some(y);
            break;
        }
    }
    let y = off_curve.expect("some small y has no curve point");
    assert_eq!(
        with_r8(le_32(&BigUint::from(y))),
        jubjub(JubjubError::PointNotOnCurve)
    );
}

#[test]
fn non_canonical_signature_decimals_are_refused() {
    let (_, signature, _) = first_vector();
    let [x, y, s] = signature.to_dec();
    let jubjub = |e: JubjubError| Err(EddsaJubjubError::Jubjub(e));
    let l = SUBGROUP_ORDER_DEC;

    assert_eq!(Signature::from_dec(&x, &y, &s).unwrap(), signature);
    assert_eq!(
        Signature::from_dec(&x, &y, l),
        jubjub(JubjubError::ScalarOutOfRange)
    );
    assert_eq!(
        Signature::from_dec(&x, &y, &(order() + 5_u8).to_string()),
        jubjub(JubjubError::ScalarOutOfRange)
    );
    assert_eq!(
        Signature::from_dec(&x, &y, &format!("0{s}")),
        jubjub(JubjubError::NonCanonicalScalarDecimal)
    );
    for bad in ["", " 1", "1 ", "+1", "-1", "1.0", "0x10", "1e3", "٣"] {
        assert_eq!(
            Signature::from_dec(&x, &y, bad),
            jubjub(JubjubError::InvalidScalarDecimal),
            "S = {bad:?}"
        );
    }
    assert_eq!(
        Signature::from_dec("00", "1", &s),
        jubjub(JubjubError::NonCanonicalCoordinateDecimal)
    );
    assert_eq!(
        Signature::from_dec("0", "01", &s),
        jubjub(JubjubError::NonCanonicalCoordinateDecimal)
    );
    assert_eq!(
        Signature::from_dec(&x, BASE_FIELD_MODULUS_DEC, &s),
        jubjub(JubjubError::CoordinateOutOfRange)
    );
    assert_eq!(
        Signature::from_dec(&y, &x, &s),
        jubjub(JubjubError::PointNotOnCurve)
    );
    assert_eq!(
        Signature::from_dec("0", "1", &s),
        jubjub(JubjubError::IdentityPoint)
    );
    for point in small_order_points() {
        assert_eq!(
            Signature::from_dec(&point.x, &point.y, &s),
            jubjub(JubjubError::PointNotInSubgroup)
        );
    }
    assert!(Signature::from_dec(&x, &y, "0").is_ok());
}

#[test]
fn a_signature_cannot_carry_the_identity_commitment() {
    let one = scalar("1");
    assert_eq!(
        Signature::new(JubjubPoint::identity(), one.clone()),
        Err(EddsaJubjubError::Jubjub(JubjubError::IdentityPoint))
    );

    // With R8 = identity the equation holds for S = 8h·s mod l, which discloses
    // the secret scalar. Verification refuses it.
    let seed = [0x11_u8; 32];
    let secret = BigUint::from_bytes_le(&derive_secret_scalar(&seed).unwrap().to_le_32());
    let public_key = derive_public_key(&seed).unwrap();
    let message = Fq::from(5_u64);
    let identity = (Fq::from(0_u64), Fq::from(1_u64));
    let c = challenge(identity, (public_key.x(), public_key.y()), message);
    let s = JubjubScalar::try_from_biguint((&c * secret) % order()).unwrap();
    let c = JubjubScalar::try_from_biguint(c).unwrap();
    assert_eq!(JubjubPoint::generator().mul(&s), public_key.mul(&c));
    assert!(!verify_affine(
        message,
        identity,
        &s,
        (public_key.x(), public_key.y())
    ));
}

#[test]
fn the_identity_key_and_small_order_keys_are_refused() {
    let (message, signature, public_key) = first_vector();
    let identity = (Fq::from(0_u64), Fq::from(1_u64));
    let order_two = (Fq::from(0_u64), -Fq::from(1_u64));

    // For A = identity the equation is S·G = R8, which this pair satisfies.
    let generator = JubjubPoint::generator();
    let one = scalar("1");
    let forged = Signature::new(generator, one.clone()).unwrap();
    assert_eq!(generator.mul(&one), generator);
    assert!(!verify(message, &forged, &JubjubPoint::identity()));
    assert!(!verify_affine(
        message,
        (generator.x(), generator.y()),
        &one,
        identity
    ));
    assert!(!verify_affine(
        message,
        (generator.x(), generator.y()),
        &one,
        order_two
    ));

    assert_eq!(
        public_key_from_bytes(JubjubPoint::identity().to_bytes()),
        Err(EddsaJubjubError::Jubjub(JubjubError::IdentityPoint))
    );
    assert_eq!(
        JubjubPoint::try_from_dec("0", "1"),
        Err(JubjubError::IdentityPoint)
    );
    assert_eq!(
        public_key_from_bytes([0xff; 32]),
        Err(EddsaJubjubError::Jubjub(JubjubError::NonCanonicalEncoding))
    );

    // The control: the same signature verifies on raw coordinates of the real key.
    assert!(verify_affine(
        message,
        (signature.r8().x(), signature.r8().y()),
        signature.s(),
        (public_key.x(), public_key.y())
    ));
}

/// A key shifted by a point `T` of order 2, 4 or 8 satisfies the verification
/// equation for the owner of the unshifted key, since `8·(A + T) = 8·A`.
/// Verification refuses it because it is outside the prime-order subgroup.
#[test]
fn keys_shifted_by_small_order_points_are_refused() {
    let seed = [0x77_u8; 32];
    let secret = BigUint::from_bytes_le(&derive_secret_scalar(&seed).unwrap().to_le_32());
    let public_key = derive_public_key(&seed).unwrap();
    let message = Fq::from(0x1234_5678_u64);
    let nonce = BigUint::from(0x0123_4567_u64);
    let r8 = JubjubPoint::generator().mul(&JubjubScalar::try_from_biguint(nonce.clone()).unwrap());
    let l = order();

    let points = small_order_points();
    let mut orders: Vec<u32> = points.iter().map(|p| p.order).collect();
    orders.sort_unstable();
    assert_eq!(orders, [2, 4, 4, 8, 8, 8, 8]);

    let mul_big =
        |point: EdwardsAffine, k: &BigUint| point.mul_bigint(k.to_u64_digits()).into_affine();
    let generator = EdwardsAffine::generator();
    for t in points {
        let t_point = EdwardsAffine::new_unchecked(fq(&t.x), fq(&t.y));
        assert!(t_point.is_on_curve());
        assert!(!t_point.is_in_correct_subgroup_assuming_on_curve());
        let shifted =
            (EdwardsAffine::new_unchecked(public_key.x(), public_key.y()) + t_point).into_affine();
        assert!(shifted.is_on_curve());
        assert!(!shifted.is_in_correct_subgroup_assuming_on_curve());

        let c = challenge((r8.x(), r8.y()), (shifted.x, shifted.y), message);
        let s = (&nonce + c * &secret) % &l;

        // The circuit equation S·G = R8 + h·(8·A') holds for the shifted key.
        let h = poseidon(&[r8.x(), r8.y(), shifted.x, shifted.y, message]);
        let h = BigUint::from_bytes_le(&h.into_bigint().to_bytes_le());
        let left = mul_big(generator, &s);
        let eight_shifted = mul_big(shifted, &BigUint::from(8_u8));
        let right = (EdwardsAffine::new_unchecked(r8.x(), r8.y()) + mul_big(eight_shifted, &h))
            .into_affine();
        assert_eq!(left, right, "order {}", t.order);

        // Every verification path refuses the shifted key.
        let s = JubjubScalar::try_from_biguint(s).unwrap();
        assert!(!verify_affine(
            message,
            (r8.x(), r8.y()),
            &s,
            (shifted.x, shifted.y)
        ));
        assert_eq!(
            JubjubPoint::try_from_xy(shifted.x, shifted.y),
            Err(JubjubError::PointNotInSubgroup)
        );
        assert_eq!(
            public_key_from_bytes(encode_affine(shifted.x, shifted.y)),
            Err(EddsaJubjubError::Jubjub(JubjubError::PointNotInSubgroup))
        );
        let (x, y) = (
            BigUint::from_bytes_le(&shifted.x.into_bigint().to_bytes_le()).to_string(),
            BigUint::from_bytes_le(&shifted.y.into_bigint().to_bytes_le()).to_string(),
        );
        assert_eq!(
            JubjubPoint::try_from_dec(&x, &y),
            Err(JubjubError::PointNotInSubgroup)
        );
    }
}

#[test]
fn zero_and_out_of_range_scalars_are_refused() {
    let l = order();
    let jubjub = |e: JubjubError| EddsaJubjubError::Jubjub(e);
    let decimal = |s: &str| ScalarSigningKey::from_decimal(s).err();
    let bytes = |b: [u8; 32]| ScalarSigningKey::from_le_bytes(&b).err();

    assert_eq!(decimal("0"), Some(jubjub(JubjubError::ZeroSecretScalar)));
    assert_eq!(
        decimal(SUBGROUP_ORDER_DEC),
        Some(jubjub(JubjubError::ScalarOutOfRange))
    );
    assert_eq!(
        decimal(&(&l + 1_u8).to_string()),
        Some(jubjub(JubjubError::ScalarOutOfRange))
    );
    assert_eq!(
        decimal(&"9".repeat(78)),
        Some(jubjub(JubjubError::ScalarOutOfRange))
    );
    assert_eq!(
        decimal("00"),
        Some(jubjub(JubjubError::NonCanonicalScalarDecimal))
    );
    assert_eq!(
        decimal("01"),
        Some(jubjub(JubjubError::NonCanonicalScalarDecimal))
    );
    assert_eq!(decimal(""), Some(jubjub(JubjubError::InvalidScalarDecimal)));
    assert_eq!(
        decimal("-1"),
        Some(jubjub(JubjubError::InvalidScalarDecimal))
    );
    assert_eq!(
        decimal("1 "),
        Some(jubjub(JubjubError::InvalidScalarDecimal))
    );

    assert_eq!(bytes([0; 32]), Some(jubjub(JubjubError::ZeroSecretScalar)));
    assert_eq!(
        bytes(le_32(&l)),
        Some(jubjub(JubjubError::ScalarOutOfRange))
    );
    assert_eq!(
        bytes([0xff; 32]),
        Some(jubjub(JubjubError::ScalarOutOfRange))
    );
    assert!(ScalarSigningKey::from_decimal("1").is_ok());
    assert!(ScalarSigningKey::from_decimal(&(&l - 1_u8).to_string()).is_ok());
    assert!(ScalarSigningKey::from_le_bytes(&le_32(&(&l - 1_u8))).is_ok());

    // Keys at the ends of the range sign and verify.
    for secret in [BigUint::from(1_u8), &l - 1_u8] {
        let key = ScalarSigningKey::from_decimal(&secret.to_string()).unwrap();
        let message = Fq::from(7_u64);
        let signature = key.sign(message).unwrap();
        assert!(verify(message, &signature, key.verifying_key()));
    }
    // The secret scalar 1 gives the generator as its public key.
    assert_eq!(
        ScalarSigningKey::from_decimal("1").unwrap().verifying_key(),
        &JubjubPoint::generator()
    );
}

#[test]
fn seed_signers_refuse_malformed_seeds() {
    let err = |s: &str| SeedNoteSigner::new(s).err();
    assert_eq!(
        err("ab"),
        Some(EddsaJubjubError::InvalidSeedKey(
            HexDecodeError::WrongLength {
                expected: 32,
                actual: 1
            }
        ))
    );
    assert_eq!(
        err(&format!("0x{}", "ab".repeat(31))),
        Some(EddsaJubjubError::InvalidSeedKey(
            HexDecodeError::InvalidCharacter {
                character: 'x',
                index: 1
            }
        ))
    );
    assert_eq!(
        err(&"a".repeat(63)),
        Some(EddsaJubjubError::InvalidSeedKey(
            HexDecodeError::OddLength { actual: 63 }
        ))
    );
    assert_eq!(
        err(&format!("{}zz", "ab".repeat(31))),
        Some(EddsaJubjubError::InvalidSeedKey(
            HexDecodeError::InvalidCharacter {
                character: 'z',
                index: 62
            }
        ))
    );
    assert_eq!(
        err(&"ab".repeat(33)),
        Some(EddsaJubjubError::InvalidSeedKey(
            HexDecodeError::WrongLength {
                expected: 32,
                actual: 33
            }
        ))
    );
    let seed_hex = "0a".repeat(32);
    let public_key = derive_public_key(&[0x0a; 32]).unwrap();
    assert!(SeedNoteSigner::from_parts(&seed_hex, &public_key).is_ok());
    assert_eq!(
        SeedNoteSigner::from_parts(&seed_hex, &JubjubPoint::generator()).err(),
        Some(EddsaJubjubError::PublicKeyMismatch)
    );
    assert_eq!(
        SeedNoteSigner::from_parts("0a", &public_key).err(),
        Some(EddsaJubjubError::InvalidSeedKey(
            HexDecodeError::WrongLength {
                expected: 32,
                actual: 1
            }
        ))
    );
    assert!(SeedNoteSigner::new(&"00".repeat(32)).is_ok());
    assert!(SeedNoteSigner::new(&"FF".repeat(32)).is_ok());
}

#[test]
fn messages_are_canonical_field_elements() {
    let q = field_modulus();
    let q_minus_one = (&q - 1_u8).to_string();
    assert_eq!(message_from_dec("0").unwrap(), Fq::from(0_u64));
    assert_eq!(message_from_dec(&q_minus_one).unwrap(), -Fq::from(1_u64));
    assert_eq!(message_to_dec(&-Fq::from(1_u64)), q_minus_one);
    assert_eq!(
        message_from_dec(BASE_FIELD_MODULUS_DEC),
        Err(EddsaJubjubError::MessageOutOfRange)
    );
    assert_eq!(
        message_from_dec(&(&q + 1_u8).to_string()),
        Err(EddsaJubjubError::MessageOutOfRange)
    );
    assert_eq!(
        message_from_dec(&"9".repeat(80)),
        Err(EddsaJubjubError::MessageOutOfRange)
    );
    assert_eq!(
        message_from_dec(&"9".repeat(78)),
        Err(EddsaJubjubError::MessageOutOfRange)
    );
    assert_eq!(
        message_from_dec("00"),
        Err(EddsaJubjubError::NonCanonicalMessageDecimal)
    );
    assert_eq!(
        message_from_dec("007"),
        Err(EddsaJubjubError::NonCanonicalMessageDecimal)
    );
    for bad in ["", " 7", "7 ", "+7", "-7", "7.0", "0x7", "7e0"] {
        assert_eq!(
            message_from_dec(bad),
            Err(EddsaJubjubError::InvalidMessageDecimal),
            "{bad:?}"
        );
    }
    assert_eq!(
        message_from_le_bytes(&le_32(&q)),
        Err(EddsaJubjubError::MessageOutOfRange)
    );
    assert_eq!(
        message_from_le_bytes(&[0xff; 32]),
        Err(EddsaJubjubError::MessageOutOfRange)
    );
    assert_eq!(
        message_from_le_bytes(&le_32(&(&q - 1_u8))).unwrap(),
        -Fq::from(1_u64)
    );
}

#[test]
fn signature_encodings_round_trip() {
    let seed = [0x5a_u8; 32];
    let message = message_from_dec("123456789").unwrap();
    let signature = sign(&seed, message).unwrap();
    let bytes = signature.to_bytes();
    assert_eq!(bytes.len(), 64);
    assert_eq!(&bytes[..32], &signature.r8().to_bytes());
    assert_eq!(&bytes[32..], &signature.s().to_le_32());
    assert_eq!(Signature::from_bytes(&bytes).unwrap(), signature);
    let [x, y, s] = signature.to_dec();
    assert_eq!(Signature::from_dec(&x, &y, &s).unwrap(), signature);
    let [ws, wx, wy] = signature.to_witness_dec();
    assert_eq!((ws, wx, wy), (s, x, y));
    assert_eq!(signature.clone(), signature);
}
