//! Opt-in (`wasm-simd-msm`) batch-affine MSM for portable WASM builds with
//! simd128. The representation and its bounds are documented in `u29`.
//!
//! BN254 Fq uses nine unsaturated 29-bit limbs and BLS12-381 Fq (with the
//! `bls12-381` feature) fourteen; four independent bucket additions run in
//! simd128 lanes (`i64x2.extmul_{low,high}_i32x4_u`), so each batch keeps four
//! Montgomery-trick chains that share one inversion. G2 uses Fq2 over the same
//! base (three 4-lane products per four Fq2 products). Scheduling (distinct
//! buckets per batch, deferral, XYZZ overflow for hot buckets) is the same
//! algorithm as `msm::AffineBuckets`, and the running-sum reduction runs four
//! bucket segments in lanes. Bases are converted from arkworks per call;
//! scalars and results stay arkworks types. Under `sparrow`, SPARROW's
//! persistent query buckets use the same kernel (`sparrow.rs`): they stay in
//! this representation across chunks, and each base is converted once, as it
//! is decoded.
//!
//! The kernel code (`kernel`, `simd_msm`, `simd_reduce`, `lanes`, `fq2`,
//! `simd`, `u29`) is generic over the limb count and the field; `bn254` and
//! `bls12_381` hold each field's constants and arkworks conversions, and
//! `gen_u29` / `gen_u29_bls` its generated Montgomery kernels.
//!
//! Only compiled for `wasm32` with `simd128`; every other build uses `msm.rs`
//! unchanged. Under `parallel` (threaded WASM) windows run on the host's
//! Rayon pool, as in `msm.rs`.

// Limb code indexes several arrays in lockstep.
#![allow(clippy::needless_range_loop, clippy::wrong_self_convention)]

use std::any::{Any, TypeId};

use ark_ec::VariableBaseMSM;
use ark_ec::short_weierstrass::{Affine, Projective, SWCurveConfig};
use ark_ff::BigInt;

#[cfg(feature = "bls12-381")]
mod bls12_381;
#[cfg(feature = "bn254")]
mod bn254;
mod field;
mod fq2;
#[cfg(feature = "bn254")]
#[rustfmt::skip]
mod gen_u29;
#[cfg(feature = "bls12-381")]
#[rustfmt::skip]
mod gen_u29_bls;
mod kernel;
mod lanes;
mod simd;
mod simd_msm;
mod simd_reduce;
mod u29;

#[cfg(feature = "wasm-simd-selftest")]
pub(crate) mod self_test;
#[cfg(feature = "sparrow")]
mod sparrow;

#[cfg(feature = "bn254")]
use bn254::{Fq2Simd9, U29x9};
use kernel::Stats;
use lanes::Lanes4;
use simd_msm::SimdApply;

#[cfg(all(feature = "sparrow", feature = "bls12-381"))]
pub(crate) use sparrow::{SparrowBlsG1, SparrowBlsG2};
#[cfg(all(feature = "bn254", feature = "sparrow"))]
pub(crate) use sparrow::{SparrowG1, SparrowG2};

/// Run the SIMD kernel when `V` is a G1 or G2 group of BN254 or (with
/// `bls12-381`) BLS12-381; `None` otherwise.
pub(crate) fn try_msm<V>(
    bases: &[V::MulBase],
    scalars: &[BigInt<4>],
    width: usize,
    batch: usize,
) -> Option<V>
where
    V: VariableBaseMSM,
{
    let size = bases.len().min(scalars.len());
    let (bases, scalars) = (&bases[..size], &scalars[..size]);
    #[cfg(feature = "bn254")]
    if TypeId::of::<V>() == TypeId::of::<Projective<ark_bn254::g1::Config>>() {
        return Some(msm_with::<V, ark_bn254::g1::Config, U29x9>(
            bases, scalars, width, batch,
        ));
    }
    #[cfg(feature = "bn254")]
    if TypeId::of::<V>() == TypeId::of::<Projective<ark_bn254::g2::Config>>() {
        return Some(msm_with::<V, ark_bn254::g2::Config, Fq2Simd9>(
            bases, scalars, width, batch,
        ));
    }
    #[cfg(feature = "bls12-381")]
    {
        if TypeId::of::<V>() == TypeId::of::<Projective<ark_bls12_381::g1::Config>>() {
            return Some(msm_with::<V, ark_bls12_381::g1::Config, bls12_381::U29x14>(
                bases, scalars, width, batch,
            ));
        }
        if TypeId::of::<V>() == TypeId::of::<Projective<ark_bls12_381::g2::Config>>() {
            return Some(
                msm_with::<V, ark_bls12_381::g2::Config, bls12_381::Fq2Simd14>(
                    bases, scalars, width, batch,
                ),
            );
        }
    }
    None
}

/// The kernel MSM of `V = Projective<C>` over base-field representation `F`.
fn msm_with<V, C, F>(bases: &[V::MulBase], scalars: &[BigInt<4>], width: usize, batch: usize) -> V
where
    V: VariableBaseMSM,
    C: SWCurveConfig<BaseField = F::Ark>,
    F: Lanes4,
{
    let converted: Vec<kernel::Aff<F>> = bases
        .iter()
        .map(|b| kernel::Aff::from_ark(downcast::<_, Affine<C>>(b)))
        .collect();
    let sum =
        kernel::msm::<C, F, SimdApply<F>>(&converted, scalars, width, batch, &mut Stats::default());
    *downcast::<_, V>(&sum)
}

/// Bucket count and batch size of [`try_sum`]'s window: round-robin digits
/// over 512 buckets keep every batch of 128 on distinct buckets.
const SUM_WIDTH: usize = 10;
const SUM_BATCH: usize = 128;
/// Points per Rayon task in [`try_sum`].
#[cfg(feature = "parallel")]
const SUM_TASK_POINTS: usize = 16_384;

/// Sum of the bases whose scalar is one, when `V` is a G1 or G2 group of
/// BN254 or (with `bls12-381`) BLS12-381; `None` otherwise. The bases are
/// converted as they are read and spread round-robin over one window's
/// buckets, so the additions are batch-affine with one inversion per batch
/// (instead of all landing in one hot bucket), and the buckets are then added
/// up.
pub(crate) fn try_sum<V>(bases: &[V::MulBase], scalars: &[BigInt<4>]) -> Option<V>
where
    V: VariableBaseMSM,
{
    #[cfg(feature = "bn254")]
    if TypeId::of::<V>() == TypeId::of::<Projective<ark_bn254::g1::Config>>() {
        return Some(sum_with::<V, ark_bn254::g1::Config, U29x9>(bases, scalars));
    }
    #[cfg(feature = "bn254")]
    if TypeId::of::<V>() == TypeId::of::<Projective<ark_bn254::g2::Config>>() {
        return Some(sum_with::<V, ark_bn254::g2::Config, Fq2Simd9>(
            bases, scalars,
        ));
    }
    #[cfg(feature = "bls12-381")]
    {
        if TypeId::of::<V>() == TypeId::of::<Projective<ark_bls12_381::g1::Config>>() {
            return Some(sum_with::<V, ark_bls12_381::g1::Config, bls12_381::U29x14>(
                bases, scalars,
            ));
        }
        if TypeId::of::<V>() == TypeId::of::<Projective<ark_bls12_381::g2::Config>>() {
            return Some(
                sum_with::<V, ark_bls12_381::g2::Config, bls12_381::Fq2Simd14>(bases, scalars),
            );
        }
    }
    None
}

fn sum_with<V, C, F>(bases: &[V::MulBase], scalars: &[BigInt<4>]) -> V
where
    V: VariableBaseMSM,
    C: SWCurveConfig<BaseField = F::Ark>,
    F: Lanes4,
{
    let sum = sum_ones::<C, F, _>(bases, scalars, |b| downcast::<_, Affine<C>>(b));
    *downcast::<_, V>(&sum)
}

fn sum_ones<C, F, B>(
    bases: &[B],
    scalars: &[BigInt<4>],
    affine: impl Fn(&B) -> &Affine<C> + Sync,
) -> Projective<C>
where
    C: SWCurveConfig<BaseField = F::Ark>,
    F: Lanes4,
    B: Sync,
{
    const ONE: BigInt<4> = BigInt([1, 0, 0, 0]);
    let part = |bases: &[B], scalars: &[BigInt<4>]| {
        let mut window =
            kernel::AffineBuckets::<C, F, SimdApply<F>>::with_batch_size(SUM_WIDTH, SUM_BATCH);
        let buckets = 1_usize << (SUM_WIDTH - 1);
        let mut next = 0;
        for (base, scalar) in bases.iter().zip(scalars) {
            if *scalar == ONE {
                window.add_digit(
                    (next % buckets) as i16 + 1,
                    &kernel::Aff::from_ark(affine(base)),
                );
                next += 1;
            }
        }
        window.finish();
        window.bucket_total()
    };
    #[cfg(feature = "parallel")]
    {
        use rayon::prelude::*;
        bases
            .par_chunks(SUM_TASK_POINTS)
            .zip(scalars.par_chunks(SUM_TASK_POINTS))
            .map(|(bases, scalars)| part(bases, scalars))
            .reduce(Projective::<C>::default, |a, b| a + b)
    }
    #[cfg(not(feature = "parallel"))]
    part(bases, scalars)
}

fn downcast<T: 'static, U: 'static>(value: &T) -> &U {
    (value as &dyn Any)
        .downcast_ref::<U>()
        .expect("SIMD MSM dispatch matched the concrete curve type")
}
