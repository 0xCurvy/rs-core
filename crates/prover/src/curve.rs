//! Pairing curves the prover reads from snarkjs artifacts.
//!
//! [`CircomCurve`] names, for one pairing, the short-Weierstrass group
//! configurations and the encoding snarkjs uses for them: little-endian
//! Montgomery-form base-field elements of [`CircomCurve::FQ_BYTES`] bytes and
//! 32-byte scalars. The scalar field is a [`curvy_witness::GraphField`], so
//! witness graphs over it drive the resident prover. Both supported curves have a 255-bit or smaller scalar
//! field held in four 64-bit limbs, which the MSM and proof assembly rely on.
//!
//! The trait is sealed: the zkey parser constructs points without validating
//! them, so only the curves this crate implements and tests may use it.

use ark_ec::pairing::Pairing;
use ark_ec::short_weierstrass::{Affine, Projective, SWCurveConfig};
use ark_ff::{BigInt, Field, PrimeField};
use ark_poly::EvaluationDomain;

mod sealed {
    pub trait Sealed {}
}

/// A pairing whose Groth16 artifacts snarkjs writes and this crate proves.
///
/// Implemented for `ark_bn254::Bn254` and, with the `bls12-381` feature,
/// `ark_bls12_381::Bls12_381`.
pub trait CircomCurve:
    Pairing<
        ScalarField: curvy_witness::GraphField,
        G1 = Projective<Self::G1Config>,
        G1Affine = Affine<Self::G1Config>,
        G2 = Projective<Self::G2Config>,
        G2Affine = Affine<Self::G2Config>,
    > + sealed::Sealed
{
    /// The G1 curve over the base field.
    type G1Config: SWCurveConfig<BaseField = Self::BaseField, ScalarField = Self::ScalarField>;
    /// The G2 curve over the quadratic extension of the base field.
    type G2Config: SWCurveConfig<
            BaseField: Field<BasePrimeField = Self::BaseField>,
            ScalarField = Self::ScalarField,
        >;
    /// The QAP evaluation domain, on the roots of unity snarkjs uses for this
    /// scalar field.
    #[doc(hidden)]
    type QapDomain: EvaluationDomain<Self::ScalarField> + Send + Sync;
    /// SPARROW's persistent G1 query buckets.
    #[cfg(feature = "sparrow")]
    #[doc(hidden)]
    type SparrowG1: crate::msm::WindowBuckets<Curve = Self::G1Config>;
    /// SPARROW's persistent G2 query buckets.
    #[cfg(feature = "sparrow")]
    #[doc(hidden)]
    type SparrowG2: crate::msm::WindowBuckets<Curve = Self::G2Config>;

    /// Bytes per base-field element in snarkjs artifacts (the zkey's `n8q`).
    const FQ_BYTES: usize;
    /// Bytes of one encoded G1 point: `x` then `y`.
    const G1_BYTES: usize = 2 * Self::FQ_BYTES;
    /// Bytes of one encoded G2 point: `x.c0, x.c1, y.c0, y.c1`.
    const G2_BYTES: usize = 4 * Self::FQ_BYTES;
    /// The curve's name in errors.
    const CURVE_NAME: &'static str;
    /// The `curve` value snarkjs writes in proof and verification-key JSON.
    const SNARKJS_NAME: &'static str;
    /// Domain tag and format version of `crate::Prover::verifying_key_digest`
    /// for this curve.
    const VK_DIGEST_TAG: [u8; 8];

    /// A base-field element from its Montgomery representation, which must be
    /// below the modulus.
    fn base_from_montgomery(repr: <Self::BaseField as PrimeField>::BigInt) -> Self::BaseField;
    /// A scalar from its Montgomery representation, which must be below the
    /// modulus.
    fn scalar_from_montgomery(repr: BigInt<4>) -> Self::ScalarField;
    /// The G2 coordinate `c0 + c1 * u`.
    fn g2_coordinate(
        c0: Self::BaseField,
        c1: Self::BaseField,
    ) -> <Self::G2Config as ark_ec::CurveConfig>::BaseField;
    /// The two base-field components of a G2 coordinate, `c0` first.
    fn g2_components(
        value: &<Self::G2Config as ark_ec::CurveConfig>::BaseField,
    ) -> [Self::BaseField; 2];
}

#[cfg(feature = "bn254")]
impl sealed::Sealed for ark_bn254::Bn254 {}

#[cfg(feature = "bn254")]
impl CircomCurve for ark_bn254::Bn254 {
    type G1Config = ark_bn254::g1::Config;
    type G2Config = ark_bn254::g2::Config;
    // snarkjs's BN254 roots of unity are arkworks' (both from 5).
    type QapDomain = ark_poly::GeneralEvaluationDomain<ark_bn254::Fr>;
    // The SIMD kernel's buckets on wasm32 with simd128 under `wasm-simd-msm`,
    // arkworks' batch-affine buckets everywhere else.
    #[cfg(all(
        feature = "sparrow",
        feature = "wasm-simd-msm",
        target_arch = "wasm32",
        target_feature = "simd128"
    ))]
    type SparrowG1 = crate::msm_simd::SparrowG1;
    #[cfg(all(
        feature = "sparrow",
        feature = "wasm-simd-msm",
        target_arch = "wasm32",
        target_feature = "simd128"
    ))]
    type SparrowG2 = crate::msm_simd::SparrowG2;
    #[cfg(all(
        feature = "sparrow",
        not(all(
            feature = "wasm-simd-msm",
            target_arch = "wasm32",
            target_feature = "simd128"
        ))
    ))]
    type SparrowG1 = crate::msm::AffineBuckets<ark_bn254::g1::Config>;
    #[cfg(all(
        feature = "sparrow",
        not(all(
            feature = "wasm-simd-msm",
            target_arch = "wasm32",
            target_feature = "simd128"
        ))
    ))]
    type SparrowG2 = crate::msm::AffineBuckets<ark_bn254::g2::Config>;

    const FQ_BYTES: usize = 32;
    const CURVE_NAME: &'static str = "BN254";
    const SNARKJS_NAME: &'static str = "bn128";
    const VK_DIGEST_TAG: [u8; 8] = *b"CVYVK\0\0\0";

    #[inline(always)]
    fn base_from_montgomery(repr: BigInt<4>) -> ark_bn254::Fq {
        ark_bn254::Fq::new_unchecked(repr)
    }

    #[inline(always)]
    fn scalar_from_montgomery(repr: BigInt<4>) -> ark_bn254::Fr {
        ark_bn254::Fr::new_unchecked(repr)
    }

    #[inline(always)]
    fn g2_coordinate(c0: ark_bn254::Fq, c1: ark_bn254::Fq) -> ark_bn254::Fq2 {
        ark_bn254::Fq2::new(c0, c1)
    }

    #[inline(always)]
    fn g2_components(value: &ark_bn254::Fq2) -> [ark_bn254::Fq; 2] {
        [value.c0, value.c1]
    }
}

#[cfg(feature = "bls12-381")]
impl sealed::Sealed for ark_bls12_381::Bls12_381 {}

#[cfg(feature = "bls12-381")]
impl CircomCurve for ark_bls12_381::Bls12_381 {
    type G1Config = ark_bls12_381::g1::Config;
    type G2Config = ark_bls12_381::g2::Config;
    type QapDomain = crate::qap::SnarkjsDomain<ark_bls12_381::Fr>;
    // The SIMD kernel's buckets on wasm32 with simd128 under `wasm-simd-msm`,
    // arkworks' batch-affine buckets everywhere else.
    #[cfg(all(
        feature = "sparrow",
        feature = "wasm-simd-msm",
        target_arch = "wasm32",
        target_feature = "simd128"
    ))]
    type SparrowG1 = crate::msm_simd::SparrowBlsG1;
    #[cfg(all(
        feature = "sparrow",
        feature = "wasm-simd-msm",
        target_arch = "wasm32",
        target_feature = "simd128"
    ))]
    type SparrowG2 = crate::msm_simd::SparrowBlsG2;
    #[cfg(all(
        feature = "sparrow",
        not(all(
            feature = "wasm-simd-msm",
            target_arch = "wasm32",
            target_feature = "simd128"
        ))
    ))]
    type SparrowG1 = crate::msm::AffineBuckets<ark_bls12_381::g1::Config>;
    #[cfg(all(
        feature = "sparrow",
        not(all(
            feature = "wasm-simd-msm",
            target_arch = "wasm32",
            target_feature = "simd128"
        ))
    ))]
    type SparrowG2 = crate::msm::AffineBuckets<ark_bls12_381::g2::Config>;

    const FQ_BYTES: usize = 48;
    const CURVE_NAME: &'static str = "BLS12-381";
    const SNARKJS_NAME: &'static str = "bls12381";
    const VK_DIGEST_TAG: [u8; 8] = *b"CVYVK381";

    #[inline(always)]
    fn base_from_montgomery(repr: BigInt<6>) -> ark_bls12_381::Fq {
        ark_bls12_381::Fq::new_unchecked(repr)
    }

    #[inline(always)]
    fn scalar_from_montgomery(repr: BigInt<4>) -> ark_bls12_381::Fr {
        ark_bls12_381::Fr::new_unchecked(repr)
    }

    #[inline(always)]
    fn g2_coordinate(c0: ark_bls12_381::Fq, c1: ark_bls12_381::Fq) -> ark_bls12_381::Fq2 {
        ark_bls12_381::Fq2::new(c0, c1)
    }

    #[inline(always)]
    fn g2_components(value: &ark_bls12_381::Fq2) -> [ark_bls12_381::Fq; 2] {
        [value.c0, value.c1]
    }
}
