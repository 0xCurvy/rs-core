//! Jubjub: the twisted Edwards curve `-x² + y² = 1 + d·x²·y²` with
//! `d = -(10240/10241)` over the BLS12-381 scalar field [`Fq`].
//!
//! | Parameter | Value |
//! |---|---|
//! | `r` (base field) | `52435875175126190479447740508185965837690552500527637822603658699938581184513` |
//! | `l` (subgroup order) | `6554484396890773809930967563523245729705921265872317281365359162392183254199` |
//! | Cofactor | 8 |
//! | Generator | [`JubjubPoint::generator`] |
//!
//! - [`JubjubPoint`]: an affine point of the order-`l` subgroup. Parsing
//!   checks the curve equation and subgroup membership.
//! - [`JubjubScalar`]: a public scalar in `[0, l)`.
//! - [`JubjubSecretScalar`]: a secret scalar in `[1, l)`, zeroized on drop.
//!
//! [`JubjubSecretScalar::public_key`] and [`JubjubPoint::mul_secret`] use
//! fixed-width constant-time field arithmetic and a schedule that does not
//! depend on the scalar. Parsing, encoding, [`JubjubPoint::add`],
//! [`JubjubPoint::neg`], [`JubjubPoint::mul`] and the subgroup checks are
//! variable-time and take public values.
//!
//! ## Encoding
//!
//! [`JubjubPoint::to_bytes`] and [`JubjubPoint::from_bytes`] use the Zcash
//! encoding with the ZIP 216 rule: 32 bytes holding `y` little-endian, with
//! the low bit of `x` in bit 255. [`JubjubPoint::from_bytes`] refuses
//! `y ≥ r`, a `y` with no curve point, `x = 0` with bit 255 set, and points
//! outside the subgroup.
//!
//! ```
//! use curvy_core::jubjub::{JubjubPoint, JubjubScalar, JubjubSecretScalar};
//!
//! let secret = JubjubSecretScalar::try_from_dec("42")?;
//! let public_key = secret.public_key();
//! assert_eq!(
//!     public_key,
//!     JubjubPoint::generator().mul(&JubjubScalar::try_from_dec("42")?)
//! );
//! assert_eq!(JubjubPoint::from_bytes(public_key.to_bytes())?, public_key);
//! # Ok::<(), curvy_core::jubjub::JubjubError>(())
//! ```

use std::{fmt, sync::LazyLock};

use ark_ec::{AffineRepr, CurveGroup, twisted_edwards::TECurveConfig};
use ark_ed_on_bls12_381::{EdwardsAffine, JubjubConfig};
use ark_ff::{AdditiveGroup, BigInt, BigInteger, Field, PrimeField};
use num_bigint::BigUint;
use zeroize::{Zeroize, Zeroizing};

/// The Jubjub base field: the BLS12-381 scalar field.
pub use ark_ed_on_bls12_381::Fq;

pub(crate) mod secret;

/// Decimal string of the base field modulus `r`.
pub const BASE_FIELD_MODULUS_DEC: &str =
    "52435875175126190479447740508185965837690552500527637822603658699938581184513";

/// Decimal string of the prime subgroup order `l`.
pub const SUBGROUP_ORDER_DEC: &str =
    "6554484396890773809930967563523245729705921265872317281365359162392183254199";

/// The prime subgroup order `l`.
pub static SUBGROUP_ORDER: LazyLock<BigUint> =
    LazyLock::new(|| BigUint::parse_bytes(SUBGROUP_ORDER_DEC.as_bytes(), 10).unwrap());

/// Failure to construct a Jubjub point or scalar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JubjubError {
    InvalidScalarDecimal,
    NonCanonicalScalarDecimal,
    ScalarOutOfRange,
    ZeroSecretScalar,
    InvalidCoordinateDecimal,
    NonCanonicalCoordinateDecimal,
    CoordinateOutOfRange,
    NonCanonicalEncoding,
    PointNotOnCurve,
    PointNotInSubgroup,
    IdentityPoint,
}

impl fmt::Display for JubjubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidScalarDecimal => "invalid unsigned decimal Jubjub scalar",
            Self::NonCanonicalScalarDecimal => "non-canonical decimal Jubjub scalar",
            Self::ScalarOutOfRange => {
                "Jubjub scalar is greater than or equal to the subgroup order"
            }
            Self::ZeroSecretScalar => "Jubjub secret scalar must be non-zero",
            Self::InvalidCoordinateDecimal => "invalid unsigned decimal Jubjub coordinate",
            Self::NonCanonicalCoordinateDecimal => "non-canonical decimal Jubjub coordinate",
            Self::CoordinateOutOfRange => {
                "Jubjub coordinate is greater than or equal to the field modulus"
            }
            Self::NonCanonicalEncoding => "non-canonical Jubjub point encoding",
            Self::PointNotOnCurve => "point is not on Jubjub",
            Self::PointNotInSubgroup => "point is not in the Jubjub prime-order subgroup",
            Self::IdentityPoint => "Jubjub point is the identity",
        })
    }
}

impl std::error::Error for JubjubError {}

fn fq_from_le_bytes(bytes: &[u8; 32]) -> Option<Fq> {
    let mut limbs = [0_u64; 4];
    for (limb, chunk) in limbs.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *limb = u64::from_le_bytes(*chunk);
    }
    Fq::from_bigint(BigInt::new(limbs))
}

fn fq_to_le_bytes(value: &Fq) -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    bytes.copy_from_slice(&value.into_bigint().to_bytes_le());
    bytes
}

fn fq_to_dec(value: &Fq) -> String {
    BigUint::from_bytes_le(&fq_to_le_bytes(value)).to_str_radix(10)
}

fn fq_from_dec(s: &str) -> Result<Fq, JubjubError> {
    use crate::encoding::{DecimalU256Error, try_dec_to_le_32};
    if s.len() > BASE_FIELD_MODULUS_DEC.len() {
        return Err(JubjubError::CoordinateOutOfRange);
    }
    let bytes = try_dec_to_le_32(s).map_err(|error| match error {
        DecimalU256Error::InvalidDecimal => JubjubError::InvalidCoordinateDecimal,
        DecimalU256Error::OutOfRange => JubjubError::CoordinateOutOfRange,
    })?;
    if s.len() > 1 && s.starts_with('0') {
        return Err(JubjubError::NonCanonicalCoordinateDecimal);
    }
    fq_from_le_bytes(&bytes).ok_or(JubjubError::CoordinateOutOfRange)
}

fn is_odd(value: &Fq) -> bool {
    value.into_bigint().is_odd()
}

fn parse_scalar_decimal(s: &str) -> Result<BigUint, JubjubError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(JubjubError::InvalidScalarDecimal);
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err(JubjubError::NonCanonicalScalarDecimal);
    }
    if s.len() > SUBGROUP_ORDER_DEC.len() {
        return Err(JubjubError::ScalarOutOfRange);
    }
    BigUint::parse_bytes(s.as_bytes(), 10).ok_or(JubjubError::InvalidScalarDecimal)
}

/// A canonical public scalar in `[0, l)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JubjubScalar(BigUint);

impl JubjubScalar {
    /// Construct a canonical scalar without reducing it.
    pub fn try_from_biguint(value: BigUint) -> Result<Self, JubjubError> {
        if value >= *SUBGROUP_ORDER {
            return Err(JubjubError::ScalarOutOfRange);
        }
        Ok(Self(value))
    }

    /// Parse a canonical unsigned decimal in `[0, l)`: ASCII digits only and
    /// no leading zero.
    pub fn try_from_dec(s: &str) -> Result<Self, JubjubError> {
        Self::try_from_biguint(parse_scalar_decimal(s)?)
    }

    /// Parse a little-endian integer in `[0, l)`.
    pub fn try_from_le_bytes(bytes: [u8; 32]) -> Result<Self, JubjubError> {
        Self::try_from_biguint(BigUint::from_bytes_le(&bytes))
    }

    #[inline]
    pub fn as_biguint(&self) -> &BigUint {
        &self.0
    }

    pub fn to_le_32(&self) -> [u8; 32] {
        let bytes = self.0.to_bytes_le();
        let mut out = [0u8; 32];
        out[..bytes.len()].copy_from_slice(&bytes);
        out
    }

    pub fn to_dec(&self) -> String {
        self.0.to_str_radix(10)
    }
}

/// A canonical non-zero secret scalar in `[1, l)`, stored as fixed-width
/// little-endian bytes in its own heap allocation and cleared on drop. Moving
/// the value moves the allocation, not the bytes.
///
/// [`Self::public_key`] and [`JubjubPoint::mul_secret`] run in constant time.
/// [`Self::try_from_le_bytes`] and [`Self::try_from_dec`] check the range in
/// constant time; whether the input is valid, and the length of a decimal
/// input, remain observable. [`Self::try_from_biguint`] and [`Self::to_dec`]
/// are variable-time. Copies returned by [`Self::to_le_32`] are not cleared.
pub struct JubjubSecretScalar(Box<[u8; 32]>);

/// A heap allocation that holds a copy of `bytes`, written in place.
pub(crate) fn secret_box(bytes: &[u8; 32]) -> Box<[u8; 32]> {
    let mut boxed: Box<[u8; 32]> = vec![0_u8; 32]
        .into_boxed_slice()
        .try_into()
        .expect("32 bytes");
    boxed.copy_from_slice(bytes);
    boxed
}

impl JubjubSecretScalar {
    pub fn try_from_biguint(value: BigUint) -> Result<Self, JubjubError> {
        let scalar = JubjubScalar::try_from_biguint(value)?;
        if scalar.0 == BigUint::from(0u8) {
            return Err(JubjubError::ZeroSecretScalar);
        }
        Ok(Self(secret_box(&Zeroizing::new(scalar.to_le_32()))))
    }

    /// Parse a canonical unsigned decimal in `[1, l)`: ASCII digits only and
    /// no leading zero.
    pub fn try_from_dec(s: &str) -> Result<Self, JubjubError> {
        use crate::encoding::{DecimalU256Error, try_dec_into_le_32};
        let mut bytes = Zeroizing::new([0_u8; 32]);
        try_dec_into_le_32(s, &mut bytes).map_err(|error| match error {
            DecimalU256Error::InvalidDecimal => JubjubError::InvalidScalarDecimal,
            DecimalU256Error::OutOfRange => JubjubError::ScalarOutOfRange,
        })?;
        if s.len() > 1 && s.starts_with('0') {
            return Err(JubjubError::NonCanonicalScalarDecimal);
        }
        if !secret::valid_secret(&bytes) {
            return Err(if *bytes == [0; 32] {
                JubjubError::ZeroSecretScalar
            } else {
                JubjubError::ScalarOutOfRange
            });
        }
        Ok(Self(secret_box(&bytes)))
    }

    /// Parse a little-endian integer in `[1, l)`. The scalar keeps its own
    /// copy; the caller's array is not changed, so the caller clears it.
    pub fn try_from_le_bytes(bytes: &[u8; 32]) -> Result<Self, JubjubError> {
        if !secret::valid_secret(bytes) {
            let zero = bytes.iter().fold(0u8, |acc, byte| acc | byte) == 0;
            #[cfg(feature = "leakage")]
            let zero = crate::leakage::public_flag(zero);
            return Err(if zero {
                JubjubError::ZeroSecretScalar
            } else {
                JubjubError::ScalarOutOfRange
            });
        }
        Ok(Self(secret_box(bytes)))
    }

    /// A copy of the scalar's bytes. The copy is not cleared.
    #[inline]
    pub fn to_le_32(&self) -> [u8; 32] {
        *self.0
    }

    /// The scalar's bytes, in place.
    #[cfg(feature = "bls12-381")]
    #[inline]
    pub(crate) fn as_le_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_dec(&self) -> String {
        BigUint::from_bytes_le(&self.0[..]).to_str_radix(10)
    }

    /// `self · G` for the generator [`JubjubPoint::generator`], in constant
    /// time. The result is never the identity.
    pub fn public_key(&self) -> JubjubPoint {
        let generator = JubjubPoint::generator();
        let (x, y) = secret::public_key((generator.x, generator.y), &self.0);
        JubjubPoint::from_subgroup_unchecked(x, y)
    }
}

impl Drop for JubjubSecretScalar {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl zeroize::ZeroizeOnDrop for JubjubSecretScalar {}

/// A checked affine point of the prime-order Jubjub subgroup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JubjubPoint {
    x: Fq,
    y: Fq,
}

impl JubjubPoint {
    /// Check the curve equation and subgroup membership. The identity is
    /// accepted; [`Self::try_from_xy_non_identity`] refuses it.
    pub fn try_from_xy(x: Fq, y: Fq) -> Result<Self, JubjubError> {
        let point = EdwardsAffine::new_unchecked(x, y);
        if !point.is_on_curve() {
            return Err(JubjubError::PointNotOnCurve);
        }
        if !point.is_in_correct_subgroup_assuming_on_curve() {
            return Err(JubjubError::PointNotInSubgroup);
        }
        Ok(Self { x, y })
    }

    /// [`Self::try_from_xy`], also refusing the identity.
    pub fn try_from_xy_non_identity(x: Fq, y: Fq) -> Result<Self, JubjubError> {
        let point = Self::try_from_xy(x, y)?;
        if point.is_identity() {
            return Err(JubjubError::IdentityPoint);
        }
        Ok(point)
    }

    /// Parse canonical decimal coordinates (ASCII digits, no leading zero,
    /// below `r`), then check the curve, the subgroup and that the point is
    /// not the identity.
    pub fn try_from_dec(x: &str, y: &str) -> Result<Self, JubjubError> {
        let x = fq_from_dec(x)?;
        let y = fq_from_dec(y)?;
        Self::try_from_xy_non_identity(x, y)
    }

    /// Parse little-endian coordinates below `r`, then check the curve, the
    /// subgroup and that the point is not the identity.
    pub fn try_from_le_bytes(x: [u8; 32], y: [u8; 32]) -> Result<Self, JubjubError> {
        let x = fq_from_le_bytes(&x).ok_or(JubjubError::CoordinateOutOfRange)?;
        let y = fq_from_le_bytes(&y).ok_or(JubjubError::CoordinateOutOfRange)?;
        Self::try_from_xy_non_identity(x, y)
    }

    /// Decode the 32-byte Zcash/ZIP 216 encoding: `y` little-endian in bits
    /// 0..255 and the low bit of `x` in bit 255. Refuses `y ≥ r`, a `y` with
    /// no curve point, `x = 0` with bit 255 set, and points outside the
    /// subgroup. The identity is accepted.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, JubjubError> {
        let sign = bytes[31] >> 7 == 1;
        let mut y = bytes;
        y[31] &= 0x7f;
        let y = fq_from_le_bytes(&y).ok_or(JubjubError::NonCanonicalEncoding)?;
        let y2 = y.square();
        // `d·y² + 1` is non-zero for every `y`: `d` is a non-square and `-1` a square.
        let x2 = (y2 - Fq::ONE)
            * (JubjubConfig::COEFF_D * y2 + Fq::ONE)
                .inverse()
                .expect("jubjub: d·y² + 1 is non-zero");
        let mut x = x2.sqrt().ok_or(JubjubError::PointNotOnCurve)?;
        if x == Fq::ZERO && sign {
            return Err(JubjubError::NonCanonicalEncoding);
        }
        if is_odd(&x) != sign {
            x = -x;
        }
        Self::try_from_xy(x, y)
    }

    /// The 32-byte Zcash/ZIP 216 encoding: `y` little-endian with the low bit
    /// of `x` in bit 255.
    pub fn to_bytes(self) -> [u8; 32] {
        let mut bytes = fq_to_le_bytes(&self.y);
        bytes[31] |= u8::from(is_odd(&self.x)) << 7;
        bytes
    }

    /// The neutral element `(0, 1)`.
    pub fn identity() -> Self {
        Self {
            x: Fq::ZERO,
            y: Fq::ONE,
        }
    }

    /// The prime-order generator of `ark_ed_on_bls12_381`:
    ///
    /// ```text
    /// x = 8076246640662884909881801758704306714034609987455869804520522091855516602923
    /// y = 13262374693698910701929044844600465831413122818447359594527400194675274060458
    /// ```
    pub fn generator() -> Self {
        let generator = EdwardsAffine::generator();
        Self {
            x: generator.x,
            y: generator.y,
        }
    }

    #[inline]
    pub(crate) fn from_subgroup_unchecked(x: Fq, y: Fq) -> Self {
        debug_assert!(Self::try_from_xy(x, y).is_ok());
        Self { x, y }
    }

    #[inline]
    pub fn x(&self) -> Fq {
        self.x
    }

    #[inline]
    pub fn y(&self) -> Fq {
        self.y
    }

    /// Canonical decimal `(x, y)`.
    pub fn to_dec(self) -> (String, String) {
        (fq_to_dec(&self.x), fq_to_dec(&self.y))
    }

    /// Canonical little-endian `(x, y)`.
    pub fn to_le_32(self) -> ([u8; 32], [u8; 32]) {
        (fq_to_le_bytes(&self.x), fq_to_le_bytes(&self.y))
    }

    #[inline]
    pub fn is_identity(&self) -> bool {
        *self == Self::identity()
    }

    fn to_ark(self) -> EdwardsAffine {
        EdwardsAffine::new_unchecked(self.x, self.y)
    }

    fn from_ark(point: EdwardsAffine) -> Self {
        Self::from_subgroup_unchecked(point.x, point.y)
    }

    /// `self + other`. Variable-time.
    pub fn add(&self, other: &Self) -> Self {
        Self::from_ark((self.to_ark() + other.to_ark()).into_affine())
    }

    /// `-self = (-x, y)`.
    pub fn neg(&self) -> Self {
        Self {
            x: -self.x,
            y: self.y,
        }
    }

    /// `scalar · self` for a public scalar. Variable-time.
    pub fn mul(&self, scalar: &JubjubScalar) -> Self {
        let bytes = scalar.to_le_32();
        let limbs: [u64; 4] = std::array::from_fn(|i| {
            u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap())
        });
        Self::from_ark(self.to_ark().mul_bigint(limbs).into_affine())
    }

    /// `scalar · self` in constant time with respect to `scalar`. The result
    /// is not cleared on drop.
    pub fn mul_secret(&self, scalar: &JubjubSecretScalar) -> Self {
        let (x, y) = secret::mul((self.x, self.y), &scalar.0);
        Self { x, y }
    }
}
