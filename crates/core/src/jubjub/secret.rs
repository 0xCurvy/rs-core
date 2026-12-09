//! Fixed-schedule Jubjub arithmetic for secret scalars, in fixed-width
//! Montgomery arithmetic modulo the BLS12-381 scalar field.
//!
//! Scalar multiplication runs 64 four-bit windows over all 256 scalar bits:
//! four point doublings, a constant-time scan of a 16-entry table and one
//! point addition per window. Every doubling and addition uses the complete
//! projective twisted Edwards addition law. Validity of the scalar is the only
//! observable status.

use ark_ed_on_bls12_381::Fq;
use ark_ff::BigInt;
use crypto_bigint::{
    Choice, U256, const_monty_params,
    ctutils::{CtEq, CtLt, CtSelect},
    modular::ConstMontyForm,
};
use zeroize::{Zeroize, Zeroizing};

const_monty_params!(
    BaseModulus,
    U256,
    "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001"
);
type F = ConstMontyForm<BaseModulus, { U256::LIMBS }>;

/// The prime subgroup order `r`.
const ORDER: U256 =
    U256::from_be_hex("0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7");

/// `d = -(10240/10241) mod q`.
const COEFF_D: F = F::new(&U256::from_be_hex(
    "2a9318e74bfa2b48f5fd9207e6bd7fd4292d7f6d37579d2601065fd6d6343eb1",
));

/// Whether 32 little-endian bytes encode an integer in `[1, r)`.
pub(super) fn valid_secret(bytes: &[u8; 32]) -> bool {
    let n = Zeroizing::new(U256::from_le_slice(bytes));
    let valid = bool::from(n.ct_lt(&ORDER) & !n.ct_eq(&U256::ZERO));
    #[cfg(feature = "leakage")]
    let valid = crate::leakage::public_flag(valid);
    valid
}

/// Both representations use Montgomery radix `2^256`, including wasm32.
/// Copying the residue keeps the conversion free of value-dependent branches.
fn from_ark(value: Fq) -> F {
    let mut bytes = Zeroizing::new([0_u8; 32]);
    for (chunk, limb) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(value.0.0) {
        *chunk = limb.to_le_bytes();
    }
    F::from_montgomery(U256::from_le_slice(&bytes[..]))
}

/// The reduced Montgomery residue of `value` as an arkworks element.
#[cfg(test)]
fn into_ark(value: F) -> Fq {
    montgomery_bytes_into_ark(&value.as_montgomery().to_le_bytes().into())
}

fn montgomery_bytes_into_ark(bytes: &[u8; 32]) -> Fq {
    let mut limbs = Zeroizing::new([0_u64; 4]);
    for (limb, chunk) in limbs.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *limb = u64::from_le_bytes(*chunk);
    }
    Fq::new_unchecked(BigInt::new(*limbs))
}

/// Canonical little-endian bytes of `value`, without value-dependent branches.
#[cfg(any(test, feature = "leakage"))]
pub(crate) fn ct_fq_to_le_bytes(value: Fq) -> [u8; 32] {
    let value = Zeroizing::new(from_ark(value));
    value.retrieve().to_le_bytes().into()
}

/// A projective point `(X : Y : Z)` with `x = X/Z` and `y = Y/Z`.
struct Projective {
    x: F,
    y: F,
    z: F,
}

impl Drop for Projective {
    fn drop(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
    }
}

impl Projective {
    fn identity() -> Self {
        Self {
            x: F::ZERO,
            y: F::ONE,
            z: F::ONE,
        }
    }

    fn from_affine(x: Fq, y: Fq) -> Self {
        Self {
            x: from_ark(x),
            y: from_ark(y),
            z: F::ONE,
        }
    }

    /// EFD add-2008-bbjlp with `a = -1`, also valid for doubling and the
    /// identity. With `a` a square and `d` a non-square, `F·G` is non-zero for
    /// every pair of curve points.
    /// <https://www.hyperelliptic.org/EFD/g1p/auto-twisted-projective.html>
    fn add(&self, rhs: &Self) -> Self {
        let a = Zeroizing::new(self.z * rhs.z);
        let b = Zeroizing::new(a.square());
        let c = Zeroizing::new(self.x * rhs.x);
        let d = Zeroizing::new(self.y * rhs.y);
        let e = Zeroizing::new(COEFF_D * *c * *d);
        let f = Zeroizing::new(*b - *e);
        let g = Zeroizing::new(*b + *e);
        let h = Zeroizing::new((self.x + self.y) * (rhs.x + rhs.y) - *c - *d);
        Self {
            x: *a * *f * *h,
            y: *a * *g * (*d + *c),
            z: *f * *g,
        }
    }

    /// `rhs` when `choice` is set, otherwise `self`.
    fn select(&self, rhs: &Self, choice: Choice) -> Self {
        Self {
            x: self.x.ct_select(&rhs.x, choice),
            y: self.y.ct_select(&rhs.y, choice),
            z: self.z.ct_select(&rhs.z, choice),
        }
    }
}

/// `scalar · base` over all 256 bits of `scalar`, as Montgomery-form `x || y`.
fn mul_montgomery(base: &Projective, scalar: &[u8; 32]) -> Zeroizing<[u8; 64]> {
    #[cfg(feature = "leakage")]
    let _arithmetic = crate::leakage::phase(crate::leakage::Phase::PointArithmetic);
    let mut table: [Projective; 16] = std::array::from_fn(|_| Projective::identity());
    for i in 1..16 {
        table[i] = table[i - 1].add(base);
    }
    let mut point = Projective::identity();
    for window in (0..64).rev() {
        for _ in 0..4 {
            point = point.add(&point);
        }
        let digit = Zeroizing::new((scalar[window / 2] >> ((window % 2) * 4)) & 0x0f);
        let mut entry = Projective::identity();
        for (index, candidate) in (0_u8..).zip(&table) {
            entry = entry.select(candidate, digit.ct_eq(&index));
        }
        point = point.add(&entry);
    }
    // Constant-time safegcd inverse. Completeness guarantees non-zero Z.
    let inverse = point.z.invert();
    let invertible = bool::from(inverse.is_some());
    #[cfg(feature = "leakage")]
    let invertible = crate::leakage::public_flag(invertible);
    assert!(invertible, "complete Jubjub projective formula");
    let inverse = Zeroizing::new(F::from_montgomery(
        inverse
            .map(|value| *value.as_montgomery())
            .unwrap_or(U256::ZERO),
    ));
    let x = Zeroizing::new(point.x * *inverse);
    let y = Zeroizing::new(point.y * *inverse);
    let mut coordinates = Zeroizing::new([0_u8; 64]);
    coordinates[..32].copy_from_slice(&x.as_montgomery().to_le_bytes());
    coordinates[32..].copy_from_slice(&y.as_montgomery().to_le_bytes());
    coordinates
}

fn split(coordinates: &[u8; 64]) -> (Fq, Fq) {
    let (x, y) = coordinates.split_at(32);
    (
        montgomery_bytes_into_ark(x.try_into().unwrap()),
        montgomery_bytes_into_ark(y.try_into().unwrap()),
    )
}

/// `scalar · (x, y)` in affine coordinates. The result is not declassified.
pub(super) fn mul(base: (Fq, Fq), scalar: &[u8; 32]) -> (Fq, Fq) {
    let coordinates = mul_montgomery(&Projective::from_affine(base.0, base.1), scalar);
    split(&coordinates)
}

/// `scalar · generator` in affine coordinates, declassified as public output.
pub(super) fn public_key(generator: (Fq, Fq), scalar: &[u8; 32]) -> (Fq, Fq) {
    #[cfg_attr(not(feature = "leakage"), allow(unused_mut))]
    let mut coordinates =
        mul_montgomery(&Projective::from_affine(generator.0, generator.1), scalar);
    #[cfg(feature = "leakage")]
    let _encoding = crate::leakage::phase(crate::leakage::Phase::PointEncoding);
    #[cfg(feature = "leakage")]
    crate::leakage::public_bytes(&mut coordinates[..]);
    split(&coordinates)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ec::{AffineRepr, CurveGroup, twisted_edwards::TECurveConfig};
    use ark_ed_on_bls12_381::{EdwardsAffine, JubjubConfig};
    use ark_ff::{AdditiveGroup, BigInteger, Field, PrimeField};
    use crypto_bigint::modular::ConstMontyParams;

    fn ark_mul(base: EdwardsAffine, scalar: &[u8; 32]) -> (Fq, Fq) {
        let limbs: [u64; 4] = std::array::from_fn(|i| {
            u64::from_le_bytes(scalar[i * 8..i * 8 + 8].try_into().unwrap())
        });
        let point = base.mul_bigint(limbs).into_affine();
        (point.x, point.y)
    }

    #[test]
    fn constants_match_arkworks() {
        assert_eq!(
            BaseModulus::PARAMS
                .modulus()
                .as_ref()
                .to_le_bytes()
                .as_slice(),
            Fq::MODULUS.to_bytes_le(),
        );
        assert_eq!(
            ORDER.to_le_bytes().as_slice(),
            ark_ed_on_bls12_381::Fr::MODULUS.to_bytes_le()
        );
        assert_eq!(into_ark(COEFF_D), JubjubConfig::COEFF_D);
        assert_eq!(JubjubConfig::COEFF_A, -Fq::ONE);
        assert!(JubjubConfig::COEFF_A.legendre().is_qr());
        assert!(JubjubConfig::COEFF_D.legendre().is_qnr());
    }

    #[test]
    fn montgomery_bridge_matches_canonical_arkworks_conversion() {
        let mut cases = vec![Fq::ZERO, Fq::ONE, -Fq::ONE, JubjubConfig::COEFF_D];
        for bit in 0..256 {
            let mut bytes = [0_u8; 32];
            bytes[bit / 8] = 1 << (bit % 8);
            cases.push(Fq::from_le_bytes_mod_order(&bytes));
        }
        for value in cases {
            assert_eq!(
                ct_fq_to_le_bytes(value).as_slice(),
                value.into_bigint().to_bytes_le()
            );
            assert_eq!(into_ark(from_ark(value)), value);
            assert_eq!(into_ark(from_ark(value).square()), value.square());
            assert_eq!(into_ark(-from_ark(value)), -value);
            assert_eq!(
                into_ark(from_ark(value) * COEFF_D),
                value * JubjubConfig::COEFF_D
            );
        }
    }

    #[test]
    fn complete_formula_matches_arkworks_for_scalar_boundaries() {
        let order: [u8; 32] = ORDER.to_le_bytes().into();
        let order_minus_one: [u8; 32] = ORDER.wrapping_sub(&U256::ONE).to_le_bytes().into();
        let mut cases = vec![[0_u8; 32], [0xff_u8; 32], order, order_minus_one];
        for bit in [
            0, 1, 3, 4, 7, 63, 64, 127, 128, 191, 192, 250, 251, 252, 254, 255,
        ] {
            let mut bytes = [0_u8; 32];
            bytes[bit / 8] = 1 << (bit % 8);
            cases.push(bytes);
        }
        for i in 0..16_u8 {
            cases.push(std::array::from_fn(|j| {
                i.wrapping_mul(37).wrapping_add((j as u8).wrapping_mul(11))
            }));
        }
        for nibble in 0..16_u8 {
            cases.push([nibble | (nibble << 4); 32]);
        }
        let generator = EdwardsAffine::generator();
        let other = (generator * ark_ed_on_bls12_381::Fr::from(5_u64)).into_affine();
        for scalar in cases {
            assert_eq!(
                public_key((generator.x, generator.y), &scalar),
                ark_mul(generator, &scalar)
            );
            assert_eq!(mul((other.x, other.y), &scalar), ark_mul(other, &scalar));
        }
    }

    #[test]
    fn secret_range_is_one_to_order_minus_one() {
        let one = U256::ONE.to_le_bytes().into();
        let order: [u8; 32] = ORDER.to_le_bytes().into();
        let below: [u8; 32] = ORDER.wrapping_sub(&U256::ONE).to_le_bytes().into();
        assert!(!valid_secret(&[0; 32]));
        assert!(valid_secret(&one));
        assert!(valid_secret(&below));
        assert!(!valid_secret(&order));
        assert!(!valid_secret(&[0xff; 32]));
    }
}
