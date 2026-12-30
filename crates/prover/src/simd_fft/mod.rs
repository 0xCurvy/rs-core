//! Opt-in (`wasm-simd-fft`, wasm32 + simd128 only): the witness map's Fr
//! transforms on a 4-lane simd128 9x29-bit Montgomery multiply, for BN254
//! and, with `bls12-381`, BLS12-381. Results are bit-identical to ark-poly's
//! on the same domain: `simdFftSelfTest` and `simdFftStress` check
//! `qap::finish_evaluations` and the NTTs in a `wasm-simd-selftest` build.
//! BLS12-381 runs over the domain's own roots of unity (`qap::SnarkjsDomain`:
//! snarkjs's generator, not arkworks'): the transforms take their root from
//! `EvaluationDomain::group_gen`, so any generator works.
//!
//! The inverse transform, coset scaling and forward transform run fused,
//! depth-first over the packed data (see ntt.rs). With `parallel`, each
//! transform is parallel inside on the host's Rayon pool, so the step scales
//! with the pool: 0.32-0.36x of ark-poly's parallel time on 2, 4, 8 and 13
//! workers (2^18 and 2^19, Chromium 143, Apple M4 Pro), 0.36-0.38x serially;
//! BLS12-381 serially (2^14 and 2^16, Node 26, Apple M4 Pro): 0.35x.
//! A, B and C are transformed in turn, so only one packed copy (36 bytes per
//! element) is live: running the three concurrently was within 5% on 2-8
//! workers but held three copies (+38 MB WASM heap at 2^19).
//!
//! Files: `fr29` (the field trait and limb helpers), `bn254` and
//! `bls12_381` (each field's constants and arkworks conversions), `gen_u29`
//! and `gen_u29_bls` (their generated Montgomery kernels), `ntt`.
#![allow(clippy::needless_range_loop)]

#[cfg(feature = "bls12-381")]
mod bls12_381;
#[cfg(feature = "bn254")]
mod bn254;
mod fr29;
#[cfg(feature = "bn254")]
#[rustfmt::skip]
#[allow(unused_mut, unused_assignments, clippy::all)]
mod gen_u29;
#[cfg(feature = "bls12-381")]
#[rustfmt::skip]
#[allow(unused_mut, unused_assignments, clippy::all)]
mod gen_u29_bls;
mod ntt;
#[cfg(feature = "wasm-simd-selftest")]
mod self_test;

use ark_ff::PrimeField;
use ark_poly::EvaluationDomain;
use core::any::{Any, TypeId};

#[cfg(feature = "bls12-381")]
use bls12_381::Bls12381Fr;
#[cfg(feature = "bn254")]
use bn254::Bn254Fr;

/// `ifft`, `distribute_powers(g)`, `fft` over one domain, fused: the n^-1 of
/// the inverse transform is folded into the coset scaling.
pub(crate) enum WitnessStep {
    #[cfg(feature = "bn254")]
    Bn254(ntt::Step<Bn254Fr>),
    #[cfg(feature = "bls12-381")]
    Bls12381(ntt::Step<Bls12381Fr>),
}

impl WitnessStep {
    /// The step for a power-of-two `domain` of at least 8 points with no
    /// coset offset over BN254 or (with `bls12-381`) BLS12-381 Fr; `None`
    /// for any other field or domain.
    pub(crate) fn new<F: PrimeField, D: EvaluationDomain<F>>(domain: &D, g: F) -> Option<Self> {
        Self::with_leaf(domain, g, ntt::LEAF)
    }

    /// [`Self::new`] with an explicit leaf block size (self-test only).
    pub(crate) fn with_leaf<F: PrimeField, D: EvaluationDomain<F>>(
        domain: &D,
        g: F,
        leaf: usize,
    ) -> Option<Self> {
        if domain.size() < 8 || !domain.size().is_power_of_two() || !domain.coset_offset().is_one()
        {
            return None;
        }
        #[cfg(feature = "bn254")]
        if TypeId::of::<F>() == TypeId::of::<ark_bn254::Fr>() {
            return Some(WitnessStep::Bn254(step::<Bn254Fr, F, D>(domain, g, leaf)));
        }
        #[cfg(feature = "bls12-381")]
        if TypeId::of::<F>() == TypeId::of::<ark_bls12_381::Fr>() {
            return Some(WitnessStep::Bls12381(step::<Bls12381Fr, F, D>(
                domain, g, leaf,
            )));
        }
        None
    }

    /// Applies the step to A, B and C in turn; each transform is parallel
    /// under `parallel`.
    pub(crate) fn apply3<F: 'static>(&self, a: &mut Vec<F>, b: &mut Vec<F>, c: &mut Vec<F>) {
        match self {
            #[cfg(feature = "bn254")]
            WitnessStep::Bn254(step) => {
                for v in [a, b, c] {
                    step.apply(fr_vec::<ark_bn254::Fr, F>(v));
                }
            }
            #[cfg(feature = "bls12-381")]
            WitnessStep::Bls12381(step) => {
                for v in [a, b, c] {
                    step.apply(fr_vec::<ark_bls12_381::Fr, F>(v));
                }
            }
        }
    }
}

fn step<P, F, D>(domain: &D, g: F, leaf: usize) -> ntt::Step<P>
where
    P: fr29::Fr29,
    F: PrimeField,
    D: EvaluationDomain<F>,
{
    let cast = |x: F| -> P::Fr { *(&x as &dyn Any).downcast_ref::<P::Fr>().expect("Fr") };
    ntt::Step::with_leaf(
        domain.size(),
        cast(domain.group_gen()),
        cast(domain.group_gen_inv()),
        cast(g),
        cast(domain.size_inv()),
        leaf,
    )
}

// `&mut Vec`, not `&mut [F]`: `Any` downcasts only sized types, and the
// caller's buffers are `Vec`s.
#[allow(clippy::ptr_arg)]
fn fr_vec<Fr: 'static, F: 'static>(v: &mut Vec<F>) -> &mut Vec<Fr> {
    (v as &mut dyn Any).downcast_mut::<Vec<Fr>>().expect("Fr")
}
