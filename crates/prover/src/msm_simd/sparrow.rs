//! SPARROW's persistent query buckets in the SIMD kernel's representation
//! (`wasm-simd-msm` with `sparrow`), for BN254 and, with `bls12-381`,
//! BLS12-381.
//!
//! Each signed window is a [`kernel::AffineBuckets`] with the 4-lane batch
//! application: the schedule of `msm::AffineBuckets` (signed windows,
//! batches of pairwise distinct buckets, deferral, XYZZ overflow for hot
//! buckets) over 29-bit limbs. Buckets and overflow buckets stay in that form
//! across chunks, the chunk buffer holds bases already converted (once, as
//! each point is decoded), and only the window sums return to arkworks
//! (`simd_reduce`).

use ark_ec::short_weierstrass::{Affine, Projective, SWCurveConfig};
use ark_ff::{BigInt, PrimeField};

#[cfg(feature = "bn254")]
use super::bn254::{Fq2Simd9, U29x9};
use super::kernel::{self, Aff};
use super::lanes::Lanes4;
use super::simd_msm::SimdApply;
use crate::msm::WindowBuckets;

#[cfg(feature = "bn254")]
/// A BN254 G1 query window: `U29x9` coordinates.
pub type SparrowG1 = kernel::AffineBuckets<ark_bn254::g1::Config, U29x9, SimdApply<U29x9>>;
#[cfg(feature = "bn254")]
/// A BN254 G2 query window: `Fq2Simd9` coordinates (pairs of `U29x9`).
pub type SparrowG2 = kernel::AffineBuckets<ark_bn254::g2::Config, Fq2Simd9, SimdApply<Fq2Simd9>>;

/// A BLS12-381 G1 query window: `U29x14` coordinates.
#[cfg(feature = "bls12-381")]
pub type SparrowBlsG1 = kernel::AffineBuckets<
    ark_bls12_381::g1::Config,
    super::bls12_381::U29x14,
    SimdApply<super::bls12_381::U29x14>,
>;
/// A BLS12-381 G2 query window: `Fq2Simd14` coordinates.
#[cfg(feature = "bls12-381")]
pub type SparrowBlsG2 = kernel::AffineBuckets<
    ark_bls12_381::g2::Config,
    super::bls12_381::Fq2Simd14,
    SimdApply<super::bls12_381::Fq2Simd14>,
>;

impl<C, F> WindowBuckets for kernel::AffineBuckets<C, F, SimdApply<F>>
where
    C: SWCurveConfig<BaseField = F::Ark, ScalarField: PrimeField<BigInt = BigInt<4>>>,
    F: Lanes4,
{
    type Curve = C;
    type Base = Aff<F>;

    fn try_new(width: usize) -> Option<Self> {
        kernel::AffineBuckets::try_new(width)
    }

    #[inline]
    fn base(point: &Affine<C>) -> Aff<F> {
        Aff::from_ark(point)
    }

    #[inline]
    fn add_digit(&mut self, digit: i16, base: &Aff<F>) {
        kernel::AffineBuckets::add_digit(self, digit, base);
    }

    fn finish(&mut self) {
        kernel::AffineBuckets::finish(self);
    }

    fn release_scratch(&mut self) {
        kernel::AffineBuckets::release_scratch(self);
    }

    fn window_sum(&self) -> Projective<C> {
        kernel::AffineBuckets::window_sum(self)
    }
}
