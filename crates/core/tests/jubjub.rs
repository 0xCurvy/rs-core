//! Jubjub checks against the pure-Python vectors in `testdata/jubjub_vectors.json`
//! (`python3 -I crates/core/testdata/jubjub_vectors.py` regenerates them) and
//! against `ark_ed_on_bls12_381`.
#![cfg(feature = "jubjub")]

use std::str::FromStr;

use ark_ec::{AffineRepr, CurveGroup};
use ark_ed_on_bls12_381::EdwardsAffine;
use ark_ff::{BigInteger, PrimeField};
use curvy_core::encoding::from_hex_exact;
use curvy_core::jubjub::{
    BASE_FIELD_MODULUS_DEC, Fq, JubjubError, JubjubPoint, JubjubScalar, JubjubSecretScalar,
    SUBGROUP_ORDER, SUBGROUP_ORDER_DEC,
};
use num_bigint::BigUint;
use serde::Deserialize;
use sha2::{Digest, Sha256};

const VECTORS_JSON: &str = include_str!("../testdata/jubjub_vectors.json");

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vectors {
    curve: Curve,
    generator_multiples: Vec<Multiple>,
    scalar_multiplications: Vec<ScalarMultiplication>,
    additions: Vec<Addition>,
    negations: Vec<Negation>,
    valid_encodings: Vec<PointVector>,
    small_order_points: Vec<SmallOrderPoint>,
    invalid_points: Vec<InvalidPoint>,
    invalid_coordinate_decimals: Vec<InvalidCoordinates>,
    invalid_coordinate_bytes: Vec<InvalidCoordinates>,
    invalid_encodings: Vec<InvalidEncoding>,
    scalar_decimals: Vec<ScalarCase>,
    scalar_bytes: Vec<ScalarCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Curve {
    base_field_modulus: String,
    subgroup_order: String,
    cofactor: u64,
    d: String,
    generator: PointVector,
    identity: PointVector,
}

#[derive(Deserialize)]
struct PointVector {
    x: String,
    y: String,
    encoding: String,
}

#[derive(Deserialize)]
struct Multiple {
    scalar: String,
    #[serde(flatten)]
    point: PointVector,
}

#[derive(Deserialize)]
struct ScalarMultiplication {
    base: PointVector,
    scalar: String,
    result: PointVector,
}

#[derive(Deserialize)]
struct Addition {
    p1: PointVector,
    p2: PointVector,
    sum: PointVector,
}

#[derive(Deserialize)]
struct Negation {
    point: PointVector,
    negation: PointVector,
}

#[derive(Deserialize)]
struct SmallOrderPoint {
    x: String,
    y: String,
    order: u64,
    encoding: String,
}

#[derive(Deserialize)]
struct InvalidPoint {
    x: String,
    y: String,
    reason: String,
    description: String,
}

#[derive(Deserialize)]
struct InvalidCoordinates {
    x: String,
    y: String,
    reason: String,
}

#[derive(Deserialize)]
struct InvalidEncoding {
    encoding: String,
    reason: String,
    description: String,
}

#[derive(Deserialize)]
struct ScalarCase {
    decimal: Option<String>,
    le: Option<String>,
    public: Option<String>,
    secret: Option<String>,
}

fn load() -> Vectors {
    serde_json::from_str(VECTORS_JSON).expect("jubjub_vectors.json parses")
}

fn big(s: &str) -> BigUint {
    BigUint::from_str(s).expect("decimal")
}

fn fq(s: &str) -> Fq {
    let value = big(s);
    assert!(value < big(BASE_FIELD_MODULUS_DEC));
    Fq::from_le_bytes_mod_order(&value.to_bytes_le())
}

fn hex32(s: &str) -> [u8; 32] {
    from_hex_exact::<32>(s).expect("32-byte hex")
}

fn le32(value: &BigUint) -> [u8; 32] {
    let bytes = value.to_bytes_le();
    let mut out = [0_u8; 32];
    out[..bytes.len()].copy_from_slice(&bytes);
    out
}

fn point(v: &PointVector) -> JubjubPoint {
    JubjubPoint::try_from_xy(fq(&v.x), fq(&v.y)).expect("vector point is valid")
}

/// Checks coordinates, decimal and byte forms and the encoding of `p`.
fn assert_point(p: JubjubPoint, v: &PointVector) {
    assert_eq!(p.to_dec(), (v.x.clone(), v.y.clone()));
    assert_eq!(p.x(), fq(&v.x));
    assert_eq!(p.y(), fq(&v.y));
    assert_eq!(hex_string(p.to_bytes()), v.encoding);
}

fn hex_string(bytes: [u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn point_error(reason: &str) -> JubjubError {
    match reason {
        "notOnCurve" => JubjubError::PointNotOnCurve,
        "notInSubgroup" => JubjubError::PointNotInSubgroup,
        "nonCanonical" => JubjubError::NonCanonicalEncoding,
        other => panic!("unknown point reason {other}"),
    }
}

fn coordinate_error(reason: &str) -> JubjubError {
    match reason {
        "invalidDecimal" => JubjubError::InvalidCoordinateDecimal,
        "nonCanonicalDecimal" => JubjubError::NonCanonicalCoordinateDecimal,
        "outOfRange" => JubjubError::CoordinateOutOfRange,
        other => panic!("unknown coordinate reason {other}"),
    }
}

fn scalar_error(reason: &str) -> JubjubError {
    match reason {
        "invalidDecimal" => JubjubError::InvalidScalarDecimal,
        "nonCanonicalDecimal" => JubjubError::NonCanonicalScalarDecimal,
        "outOfRange" => JubjubError::ScalarOutOfRange,
        "zero" => JubjubError::ZeroSecretScalar,
        other => panic!("unknown scalar reason {other}"),
    }
}

fn ark(p: JubjubPoint) -> EdwardsAffine {
    EdwardsAffine::new_unchecked(p.x(), p.y())
}

fn ark_mul(p: JubjubPoint, scalar: &BigUint) -> (Fq, Fq) {
    let bytes = le32(scalar);
    let limbs: [u64; 4] =
        std::array::from_fn(|i| u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap()));
    let result = ark(p).mul_bigint(limbs).into_affine();
    (result.x, result.y)
}

fn xy(p: JubjubPoint) -> (Fq, Fq) {
    (p.x(), p.y())
}

fn public(s: &BigUint) -> JubjubScalar {
    JubjubScalar::try_from_biguint(s.clone()).unwrap()
}

fn secret(s: &BigUint) -> JubjubSecretScalar {
    JubjubSecretScalar::try_from_biguint(s.clone()).unwrap()
}

/// Deterministic scalars in `[1, l)` from SHA-256.
fn hashed_scalars(label: &str, count: u32) -> Vec<BigUint> {
    (0..count)
        .map(|i| {
            let digest = Sha256::digest(format!("{label} {i}").as_bytes());
            BigUint::from_bytes_le(&digest) % &*SUBGROUP_ORDER
        })
        .filter(|s| *s != BigUint::from(0_u8))
        .collect()
}

#[test]
fn curve_constants_match_vectors_and_arkworks() {
    let v = load();
    assert_eq!(v.curve.base_field_modulus, BASE_FIELD_MODULUS_DEC);
    assert_eq!(v.curve.subgroup_order, SUBGROUP_ORDER_DEC);
    assert_eq!(SUBGROUP_ORDER.to_string(), SUBGROUP_ORDER_DEC);
    assert_eq!(v.curve.cofactor, 8);
    assert_eq!(
        BigUint::from_bytes_le(&Fq::MODULUS.to_bytes_le()),
        big(BASE_FIELD_MODULUS_DEC)
    );
    assert_eq!(
        BigUint::from_bytes_le(&ark_ed_on_bls12_381::Fr::MODULUS.to_bytes_le()),
        *SUBGROUP_ORDER
    );
    use ark_ec::twisted_edwards::TECurveConfig;
    assert_eq!(ark_ed_on_bls12_381::JubjubConfig::COEFF_D, fq(&v.curve.d));

    let generator = JubjubPoint::generator();
    assert_point(generator, &v.curve.generator);
    assert_eq!(ark(generator), EdwardsAffine::generator());
    assert_eq!(
        generator.to_dec(),
        (
            "8076246640662884909881801758704306714034609987455869804520522091855516602923"
                .to_owned(),
            "13262374693698910701929044844600465831413122818447359594527400194675274060458"
                .to_owned(),
        )
    );
    assert!(!generator.is_identity());
    assert_point(JubjubPoint::identity(), &v.curve.identity);
    assert!(JubjubPoint::identity().is_identity());
}

#[test]
fn generator_multiples_match_vectors() {
    let v = load();
    let generator = JubjubPoint::generator();
    for m in &v.generator_multiples {
        let k = big(&m.scalar);
        let expected = point(&m.point);
        let product = generator.mul(&JubjubScalar::try_from_dec(&m.scalar).unwrap());
        assert_eq!(product, expected, "{}·G", m.scalar);
        assert_point(product, &m.point);
        assert_eq!(xy(product), ark_mul(generator, &k));
        assert_eq!(
            JubjubPoint::from_bytes(hex32(&m.point.encoding)),
            Ok(expected)
        );
        if k != BigUint::from(0_u8) {
            let key = JubjubSecretScalar::try_from_dec(&m.scalar).unwrap();
            assert_eq!(key.public_key(), expected, "public key {}", m.scalar);
            assert_eq!(generator.mul_secret(&key), expected);
            assert_eq!(key.to_dec(), m.scalar);
        }
    }
}

#[test]
fn scalar_multiplications_match_vectors() {
    let v = load();
    for m in &v.scalar_multiplications {
        let base = JubjubPoint::try_from_dec(&m.base.x, &m.base.y).unwrap();
        assert_point(base, &m.base);
        let k = big(&m.scalar);
        let expected = point(&m.result);
        assert_point(expected, &m.result);
        assert_eq!(base.mul(&public(&k)), expected);
        assert_eq!(xy(expected), ark_mul(base, &k));
        if k != BigUint::from(0_u8) {
            assert_eq!(base.mul_secret(&secret(&k)), expected, "{}·base", m.scalar);
        }
    }
}

#[test]
fn additions_and_negations_match_vectors() {
    let v = load();
    for a in &v.additions {
        let (p1, p2) = (point(&a.p1), point(&a.p2));
        assert_eq!(p1.add(&p2), point(&a.sum));
        assert_eq!(p2.add(&p1), point(&a.sum));
        let sum = (ark(p1) + ark(p2)).into_affine();
        assert_eq!(xy(point(&a.sum)), (sum.x, sum.y));
    }
    for n in &v.negations {
        let p = point(&n.point);
        assert_eq!(p.neg(), point(&n.negation));
        assert_eq!(p.neg().neg(), p);
        assert!(p.add(&p.neg()).is_identity());
    }
    let generator = JubjubPoint::generator();
    let order_minus_one = &*SUBGROUP_ORDER - BigUint::from(1_u8);
    assert_eq!(generator.mul(&public(&order_minus_one)), generator.neg());
}

#[test]
fn encodings_round_trip() {
    let v = load();
    for e in &v.valid_encodings {
        let p = point(e);
        assert_eq!(hex_string(p.to_bytes()), e.encoding);
        assert_eq!(JubjubPoint::from_bytes(hex32(&e.encoding)), Ok(p));
        let (x, y) = p.to_le_32();
        if p.is_identity() {
            assert_eq!(
                JubjubPoint::try_from_le_bytes(x, y),
                Err(JubjubError::IdentityPoint)
            );
        } else {
            assert_eq!(JubjubPoint::try_from_le_bytes(x, y), Ok(p));
            let (x, y) = p.to_dec();
            assert_eq!(JubjubPoint::try_from_dec(&x, &y), Ok(p));
            assert_eq!(JubjubPoint::try_from_xy_non_identity(p.x(), p.y()), Ok(p));
        }
    }
    let mut identity = [0_u8; 32];
    identity[0] = 1;
    assert_eq!(JubjubPoint::identity().to_bytes(), identity);
    assert_eq!(
        JubjubPoint::from_bytes(identity),
        Ok(JubjubPoint::identity())
    );
}

#[test]
fn identity_is_refused_only_where_documented() {
    let identity = JubjubPoint::identity();
    assert_eq!(
        JubjubPoint::try_from_xy(identity.x(), identity.y()),
        Ok(identity)
    );
    assert_eq!(
        JubjubPoint::try_from_xy_non_identity(identity.x(), identity.y()),
        Err(JubjubError::IdentityPoint)
    );
    assert_eq!(
        JubjubPoint::try_from_dec("0", "1"),
        Err(JubjubError::IdentityPoint)
    );
    let (x, y) = identity.to_le_32();
    assert_eq!(
        JubjubPoint::try_from_le_bytes(x, y),
        Err(JubjubError::IdentityPoint)
    );
    let zero = JubjubScalar::try_from_dec("0").unwrap();
    assert!(JubjubPoint::generator().mul(&zero).is_identity());
    let one = JubjubSecretScalar::try_from_dec("1").unwrap();
    assert!(identity.mul_secret(&one).is_identity());
    let key = JubjubSecretScalar::try_from_dec("123456789").unwrap();
    assert!(identity.mul_secret(&key).is_identity());
}

#[test]
fn small_order_points_are_refused() {
    let v = load();
    assert_eq!(v.small_order_points.len(), 8);
    for p in &v.small_order_points {
        let (x, y) = (fq(&p.x), fq(&p.y));
        assert!(EdwardsAffine::new_unchecked(x, y).is_on_curve());
        if p.order == 1 {
            assert!(JubjubPoint::try_from_xy(x, y).unwrap().is_identity());
            assert_eq!(
                JubjubPoint::try_from_xy_non_identity(x, y),
                Err(JubjubError::IdentityPoint)
            );
            continue;
        }
        assert!(!EdwardsAffine::new_unchecked(x, y).is_in_correct_subgroup_assuming_on_curve());
        assert_eq!(
            JubjubPoint::try_from_xy(x, y),
            Err(JubjubError::PointNotInSubgroup)
        );
        assert_eq!(
            JubjubPoint::try_from_xy_non_identity(x, y),
            Err(JubjubError::PointNotInSubgroup)
        );
        assert_eq!(
            JubjubPoint::try_from_dec(&p.x, &p.y),
            Err(JubjubError::PointNotInSubgroup)
        );
        assert_eq!(
            JubjubPoint::from_bytes(hex32(&p.encoding)),
            Err(JubjubError::PointNotInSubgroup)
        );
    }
}

#[test]
fn invalid_points_are_refused() {
    let v = load();
    let reasons: Vec<_> = v.invalid_points.iter().map(|p| p.reason.as_str()).collect();
    assert!(reasons.contains(&"notOnCurve") && reasons.contains(&"notInSubgroup"));
    for p in &v.invalid_points {
        let expected = Err(point_error(&p.reason));
        let (x, y) = (fq(&p.x), fq(&p.y));
        let on_curve = EdwardsAffine::new_unchecked(x, y).is_on_curve();
        assert_eq!(on_curve, p.reason != "notOnCurve", "{}", p.description);
        assert_eq!(
            JubjubPoint::try_from_xy(x, y),
            expected,
            "{}",
            p.description
        );
        assert_eq!(
            JubjubPoint::try_from_xy_non_identity(x, y),
            expected,
            "{}",
            p.description
        );
        assert_eq!(
            JubjubPoint::try_from_dec(&p.x, &p.y),
            expected,
            "{}",
            p.description
        );
        assert_eq!(
            JubjubPoint::try_from_le_bytes(le32(&big(&p.x)), le32(&big(&p.y))),
            expected,
            "{}",
            p.description
        );
    }
}

#[test]
fn non_canonical_coordinates_are_refused() {
    let v = load();
    for c in &v.invalid_coordinate_decimals {
        assert_eq!(
            JubjubPoint::try_from_dec(&c.x, &c.y),
            Err(coordinate_error(&c.reason)),
            "{:?} {:?}",
            c.x,
            c.y
        );
    }
    for c in &v.invalid_coordinate_bytes {
        assert_eq!(
            JubjubPoint::try_from_le_bytes(hex32(&c.x), hex32(&c.y)),
            Err(coordinate_error(&c.reason)),
            "{} {}",
            c.x,
            c.y
        );
    }
}

#[test]
fn invalid_encodings_are_refused() {
    let v = load();
    let reasons: Vec<_> = v
        .invalid_encodings
        .iter()
        .map(|e| e.reason.as_str())
        .collect();
    for reason in ["nonCanonical", "notOnCurve", "notInSubgroup"] {
        assert!(reasons.contains(&reason));
    }
    for e in &v.invalid_encodings {
        assert_eq!(
            JubjubPoint::from_bytes(hex32(&e.encoding)),
            Err(point_error(&e.reason)),
            "{}",
            e.description
        );
    }
}

#[test]
fn scalar_parsing_matches_vectors() {
    let v = load();
    for c in &v.scalar_decimals {
        let s = c.decimal.as_deref().unwrap();
        match &c.public {
            None => assert_eq!(JubjubScalar::try_from_dec(s).unwrap().to_dec(), s),
            Some(reason) => assert_eq!(
                JubjubScalar::try_from_dec(s),
                Err(scalar_error(reason)),
                "{s:?}"
            ),
        }
        match &c.secret {
            None => assert_eq!(JubjubSecretScalar::try_from_dec(s).unwrap().to_dec(), s),
            Some(reason) => assert_eq!(
                JubjubSecretScalar::try_from_dec(s).err(),
                Some(scalar_error(reason)),
                "{s:?}"
            ),
        }
    }
    for c in &v.scalar_bytes {
        let bytes = hex32(c.le.as_deref().unwrap());
        let value = BigUint::from_bytes_le(&bytes);
        match &c.public {
            None => {
                let scalar = JubjubScalar::try_from_le_bytes(bytes).unwrap();
                assert_eq!(scalar.to_le_32(), bytes);
                assert_eq!(scalar.as_biguint(), &value);
                assert_eq!(JubjubScalar::try_from_biguint(value.clone()), Ok(scalar));
            }
            Some(reason) => {
                assert_eq!(
                    JubjubScalar::try_from_le_bytes(bytes),
                    Err(scalar_error(reason))
                );
                assert_eq!(
                    JubjubScalar::try_from_biguint(value.clone()),
                    Err(scalar_error(reason))
                );
            }
        }
        match &c.secret {
            None => {
                assert_eq!(
                    JubjubSecretScalar::try_from_le_bytes(&bytes)
                        .unwrap()
                        .to_le_32(),
                    bytes
                );
                assert_eq!(
                    JubjubSecretScalar::try_from_biguint(value.clone())
                        .unwrap()
                        .to_le_32(),
                    bytes
                );
            }
            Some(reason) => {
                assert_eq!(
                    JubjubSecretScalar::try_from_le_bytes(&bytes).err(),
                    Some(scalar_error(reason))
                );
                assert_eq!(
                    JubjubSecretScalar::try_from_biguint(value.clone()).err(),
                    Some(scalar_error(reason))
                );
            }
        }
    }
}

#[test]
fn constant_time_multiplication_matches_arkworks() {
    let v = load();
    let order = &*SUBGROUP_ORDER;
    let one = BigUint::from(1_u8);
    let mut scalars = vec![
        one.clone(),
        BigUint::from(2_u8),
        BigUint::from(15_u8),
        BigUint::from(16_u8),
        order - &one,
        order - BigUint::from(2_u8),
        (order - &one) >> 1,
        one.clone() << 251,
        (one.clone() << 251) - &one,
    ];
    scalars.extend(hashed_scalars("jubjub constant-time scalar", 24));

    let generator = JubjubPoint::generator();
    let mut bases = vec![generator, generator.neg()];
    bases.extend(
        hashed_scalars("jubjub constant-time base", 3)
            .iter()
            .map(|k| generator.mul(&public(k))),
    );
    bases.extend(v.scalar_multiplications.iter().map(|m| point(&m.base)));
    bases.dedup();

    for k in &scalars {
        let key = secret(k);
        let expected = ark_mul(generator, k);
        assert_eq!(xy(key.public_key()), expected, "public key {k}");
        for &base in &bases {
            let expected = ark_mul(base, k);
            assert_eq!(xy(base.mul_secret(&key)), expected, "{k}·base");
            assert_eq!(xy(base.mul(&public(k))), expected, "{k}·base public");
        }
    }
    let minus_one = secret(&(order - &one));
    assert_eq!(minus_one.public_key(), generator.neg());
    for &base in &bases {
        assert_eq!(base.mul_secret(&minus_one), base.neg());
        assert_eq!(base.mul_secret(&secret(&one)), base);
        assert_eq!(
            base.mul_secret(&secret(&BigUint::from(2_u8))),
            base.add(&base)
        );
    }
}

#[test]
fn secret_scalar_boundaries() {
    let order = SUBGROUP_ORDER.clone();
    let one = BigUint::from(1_u8);
    assert_eq!(
        JubjubSecretScalar::try_from_le_bytes(&[0; 32]).err(),
        Some(JubjubError::ZeroSecretScalar)
    );
    assert_eq!(
        JubjubSecretScalar::try_from_biguint(BigUint::from(0_u8)).err(),
        Some(JubjubError::ZeroSecretScalar)
    );
    assert_eq!(
        JubjubSecretScalar::try_from_le_bytes(&le32(&order)).err(),
        Some(JubjubError::ScalarOutOfRange)
    );
    assert_eq!(
        JubjubSecretScalar::try_from_dec(&order.to_string()).err(),
        Some(JubjubError::ScalarOutOfRange)
    );
    let largest = JubjubSecretScalar::try_from_le_bytes(&le32(&(&order - &one))).unwrap();
    assert_eq!(largest.to_dec(), (&order - &one).to_string());
    assert_eq!(
        JubjubSecretScalar::try_from_dec("1").unwrap().public_key(),
        JubjubPoint::generator()
    );
    fn zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    zeroize_on_drop::<JubjubSecretScalar>();

    // Parsing borrows the caller's array.
    let bytes = le32(&BigUint::from(123_456_789_u64));
    let key = JubjubSecretScalar::try_from_le_bytes(&bytes).unwrap();
    assert_eq!(bytes, le32(&BigUint::from(123_456_789_u64)));
    assert_eq!(key.to_le_32(), bytes);
    for refused in [[0_u8; 32], [0xff_u8; 32], le32(&order)] {
        let copy = refused;
        assert!(JubjubSecretScalar::try_from_le_bytes(&refused).is_err());
        assert_eq!(refused, copy);
    }
}

#[test]
fn errors_display_and_implement_error() {
    let errors = [
        JubjubError::InvalidScalarDecimal,
        JubjubError::NonCanonicalScalarDecimal,
        JubjubError::ScalarOutOfRange,
        JubjubError::ZeroSecretScalar,
        JubjubError::InvalidCoordinateDecimal,
        JubjubError::NonCanonicalCoordinateDecimal,
        JubjubError::CoordinateOutOfRange,
        JubjubError::NonCanonicalEncoding,
        JubjubError::PointNotOnCurve,
        JubjubError::PointNotInSubgroup,
        JubjubError::IdentityPoint,
    ];
    let messages: Vec<String> = errors
        .iter()
        .map(|e| {
            let boxed: Box<dyn std::error::Error> = Box::new(e.clone());
            boxed.to_string()
        })
        .collect();
    for (i, message) in messages.iter().enumerate() {
        assert!(message.contains("Jubjub"), "{message}");
        assert!(!messages[..i].contains(message), "{message}");
    }
}
