//! Development checks of the SIMD kernel, run inside a `wasm-simd-selftest`
//! WASM build by `scripts/check.sh simd`, for BN254 and, with `bls12-381`,
//! BLS12-381 (each curve checked the same way, against arkworks):
//!
//! - [`self_test`] (`simdMsmSelfTest`): the kernel against arkworks'
//!   `VariableBaseMSM` on random inputs at every width 3..=16, and on
//!   production's adversarial inputs (repeated bases, P and -P, identities,
//!   all-equal / zero / one / complementary / edge scalars) with batch sizes
//!   1, 3 and default, and the resident MSM's zero/one split with its
//!   batch-affine ones-sum;
//! - [`field_stress`] and [`msm_stress`] (`simdFieldStress`,
//!   `simdMsmStress`): one randomized differential round per seed, for the
//!   runner's time-bounded stress mode;
//! - [`MsmBench`] (`SimdMsmBench`): the kernel and the arkworks batch-affine
//!   path on the same input, for the runner's relative performance gate.

use ark_ec::short_weierstrass::{Affine, Projective, SWCurveConfig};
use ark_ec::{CurveGroup, PrimeGroup, VariableBaseMSM};
use ark_ff::{AdditiveGroup, BigInt, BigInteger, Field, One, PrimeField, UniformRand, Zero};
use ark_std::rand::{Rng, SeedableRng, rngs::StdRng};

#[cfg(feature = "bn254")]
use super::bn254::{Bn254Fq, Fq2Simd9, U29x9};
use super::field::PocField;
use super::fq2::Fq2Simd;
use super::kernel::{self, BatchApply, Stats};
use super::lanes::Lanes4;
use super::simd_msm::SimdApply;
use super::u29::{MASK, Prime29, U29, W};

#[cfg(feature = "bls12-381")]
use super::bls12_381::{Bls12381Fq, Fq2Simd14, U29x14};

/// A curve's scalar field: canonical four-limb integers, as the MSM takes.
pub(crate) trait Scalar: PrimeField<BigInt = BigInt<4>> {}
impl<F: PrimeField<BigInt = BigInt<4>>> Scalar for F {}

fn run<C, F, A>(bases: &[Affine<C>], scalars: &[BigInt<4>], width: usize, batch: usize)
where
    C: SWCurveConfig<BaseField = F::Ark, ScalarField: Scalar>,
    F: PocField,
    A: BatchApply<C, F>,
{
    let expected = Projective::<C>::msm_bigint(bases, scalars);
    let converted = kernel::convert_bases::<C, F>(bases);
    let got = kernel::msm::<C, F, A>(&converted, scalars, width, batch, &mut Stats::default());
    assert_eq!(
        got,
        expected,
        "SIMD MSM {} width={width} batch={batch} size={}",
        core::any::type_name::<C>(),
        bases.len()
    );
}

fn random_bases<C: SWCurveConfig<ScalarField: Scalar>>(
    size: usize,
    rng: &mut impl Rng,
) -> Vec<Affine<C>> {
    let step = Projective::<C>::generator() * C::ScalarField::rand(rng);
    let mut point = Projective::<C>::generator() * C::ScalarField::rand(rng);
    let mut points = Vec::with_capacity(size);
    for _ in 0..size {
        points.push(point);
        point += step;
    }
    Projective::<C>::normalize_batch(&points)
}

/// `r - 1` as a canonical integer.
fn modulus_minus_one<S: Scalar>() -> BigInt<4> {
    let mut v = S::MODULUS;
    v.sub_with_borrow(&BigInt::from(1_u64));
    v
}

fn cases<C, F, A>(rng: &mut StdRng, size: usize) -> u32
where
    C: SWCurveConfig<BaseField = F::Ark, ScalarField: Scalar>,
    F: PocField,
    A: BatchApply<C, F>,
{
    type S<C> = <C as ark_ec::CurveConfig>::ScalarField;
    let mut n = 0;
    let random: Vec<BigInt<4>> = (0..size).map(|_| S::<C>::rand(rng).into_bigint()).collect();
    // Every width on random inputs.
    let sweep = random_bases::<C>(size * 30, rng);
    let sweep_scalars: Vec<BigInt<4>> = (0..size * 30)
        .map(|_| S::<C>::rand(rng).into_bigint())
        .collect();
    for width in 3..=16 {
        run::<C, F, A>(&sweep, &sweep_scalars, width, kernel::batch_size(width));
        n += 1;
    }
    // Scalars near the modulus and digit carry chains at every width: the
    // top window absorbs the final carry (`msm::signed_windows`, which adds a
    // window when the width divides the scalar's bit size, as 3, 5 and 15 do
    // for BLS12-381).
    let modulus_minus_one = modulus_minus_one::<S<C>>();
    for width in 3..=16 {
        let half = 1_u64 << (width - 1);
        let top: Vec<BigInt<4>> = (0..size)
            .map(|i| match i % 5 {
                0 => modulus_minus_one,
                1 => (-S::<C>::from(2_u64)).into_bigint(),
                2 => repeated_digit::<S<C>>(half - 1, width),
                3 => repeated_digit::<S<C>>(half, width),
                _ => (-S::<C>::from(rng.r#gen::<u64>())).into_bigint(),
            })
            .collect();
        run::<C, F, A>(&sweep[..size], &top, width, kernel::batch_size(width));
        n += 1;
    }
    // Adversarial inputs.
    let p = Projective::<C>::rand(rng).into_affine();
    let q = Projective::<C>::rand(rng).into_affine();
    let mut pairs = random.clone();
    let mut complements = random.clone();
    for i in (1..size).step_by(2) {
        pairs[i] = pairs[i - 1];
        complements[i] = (-S::<C>::from_bigint(random[i - 1]).unwrap()).into_bigint();
    }
    let edges: Vec<BigInt<4>> = (0..size)
        .map(|i| match i % 4 {
            0 => modulus_minus_one,
            1 => BigInt::from(0_u64),
            2 => BigInt::from(1_u64),
            _ => random[i],
        })
        .collect();
    let scalar_sets = [
        random.clone(),
        vec![random[0]; size],
        vec![BigInt::from(1_u64); size],
        vec![BigInt::from(0_u64); size],
        pairs,
        complements,
        edges,
    ];
    let base_sets = [
        vec![p; size],
        (0..size).map(|i| if i % 2 == 0 { p } else { -p }).collect(),
        (0..size)
            .map(|i| [p, p, -p, -p, q, Affine::<C>::identity()][i % 6])
            .collect(),
        vec![Affine::<C>::identity(); size],
        random_bases::<C>(size, rng),
    ];
    for scalars in &scalar_sets {
        for bases in &base_sets {
            for width in [4, 9] {
                for batch in [1, 3, kernel::batch_size(width)] {
                    run::<C, F, A>(bases, scalars, width, batch);
                    n += 1;
                }
            }
        }
    }
    n
}

/// The zero/one split of `msm::msm_bigint` (from 4,096 points) and its
/// batch-affine ones-sum (`try_sum`, any size): witness-like and boundary
/// scalars (0, 1, 2, 2^64 - 1, 2^64, r - 1), all ones on one base (bucket
/// doublings) and on P / -P (cancellations), identity bases.
fn split_cases<C>(rng: &mut StdRng, size: usize) -> u32
where
    C: SWCurveConfig<ScalarField: Scalar>,
    Projective<C>: VariableBaseMSM<MulBase = Affine<C>, ScalarField = C::ScalarField>,
{
    type S<C> = <C as ark_ec::CurveConfig>::ScalarField;
    let p = Projective::<C>::rand(rng).into_affine();
    let mut bases = random_bases::<C>(size, rng);
    for i in (0..size).step_by(61) {
        bases[i] = Affine::<C>::identity();
    }
    let boundary = [
        BigInt::from(0_u64),
        BigInt::from(1_u64),
        BigInt::from(2_u64),
        BigInt::from(u64::MAX),
        BigInt([0, 1, 0, 0]),
        modulus_minus_one::<S<C>>(),
    ];
    let witness: Vec<BigInt<4>> = (0..size)
        .map(|i| match rng.gen_range(0..10) {
            0..=3 => BigInt::from(0_u64),
            4..=6 => BigInt::from(1_u64),
            7 => boundary[i % boundary.len()],
            _ => S::<C>::rand(rng).into_bigint(),
        })
        .collect();
    let ones = vec![BigInt::from(1_u64); size];
    let base_sets = [
        bases,
        vec![p; size],
        (0..size).map(|i| if i % 2 == 0 { p } else { -p }).collect(),
    ];
    let mut n = 0;
    for bases in &base_sets {
        for scalars in [&witness, &ones] {
            let expected = Projective::<C>::msm_bigint(bases, scalars);
            let got: Projective<C> = crate::msm::msm_bigint(bases, scalars);
            assert_eq!(got, expected, "split MSM, size={size}");
            for len in [0, 1, 3, 513, size].map(|len: usize| len.min(size)) {
                let ones_only: Vec<BigInt<4>> = scalars[..len]
                    .iter()
                    .map(|s| {
                        if *s == BigInt::from(1_u64) {
                            *s
                        } else {
                            BigInt::from(0_u64)
                        }
                    })
                    .collect();
                let expected = Projective::<C>::msm_bigint(&bases[..len], &ones_only);
                let got = super::try_sum::<Projective<C>>(&bases[..len], &scalars[..len])
                    .expect("a SIMD curve");
                assert_eq!(got, expected, "ones sum, len={len}");
            }
            n += 6;
        }
    }
    n
}

/// The MSM checks of one curve: G1 with `size` points, G2 with half as many.
fn curve_suite<C1, F1, C2, F2>(rng: &mut StdRng, size: usize) -> u32
where
    C1: SWCurveConfig<BaseField = F1::Ark, ScalarField: Scalar>,
    F1: Lanes4,
    C2: SWCurveConfig<BaseField = F2::Ark, ScalarField: Scalar>,
    F2: Lanes4,
    Projective<C1>: VariableBaseMSM<MulBase = Affine<C1>, ScalarField = C1::ScalarField>,
    Projective<C2>: VariableBaseMSM<MulBase = Affine<C2>, ScalarField = C2::ScalarField>,
{
    let g1 = cases::<C1, F1, SimdApply<F1>>(rng, size);
    let g2 = cases::<C2, F2, SimdApply<F2>>(rng, size.div_ceil(2));
    // Sizes around the zero/one split's threshold, and the empty and unit MSMs.
    let mut split = split_cases::<C1>(rng, 4_200) + split_cases::<C2>(rng, 4_200);
    for size in [0, 1, 4_095, 4_096, 4_097] {
        split += split_cases::<C1>(rng, size);
    }
    g1 + g2 + split
}

/// Returns the number of MSMs compared; panics on the first mismatch.
pub(crate) fn self_test(size: usize, seed: u64) -> u32 {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut n = 0;
    #[cfg(feature = "bn254")]
    {
        n += curve_suite::<ark_bn254::g1::Config, U29x9, ark_bn254::g2::Config, Fq2Simd9>(
            &mut rng, size,
        );
    }
    #[cfg(feature = "bls12-381")]
    {
        n += curve_suite::<ark_bls12_381::g1::Config, U29x14, ark_bls12_381::g2::Config, Fq2Simd14>(
            &mut rng, size,
        );
    }
    n
}

/// An arkworks base-field element: uniform, or an edge value (0, +-1, +-2,
/// small, 2^k).
fn fq_sample<F: PrimeField>(rng: &mut StdRng) -> F {
    match rng.gen_range(0..10) {
        0 => F::zero(),
        1 => F::one(),
        2 => -F::one(),
        3 => F::from(2_u64),
        4 => -F::from(2_u64),
        5 => F::from(rng.r#gen::<u32>()),
        6 => F::from(2_u64).pow([rng.gen_range(0..u64::from(F::MODULUS_BIT_SIZE) + 46)]),
        _ => F::rand(rng),
    }
}

/// `x`, or its other weakly reduced representative (`x + p < 2p`): every
/// operation must accept both.
fn weak<const N: usize, M: Prime29<N>>(x: U29<N, M>, rng: &mut StdRng) -> U29<N, M> {
    let c = x.canonical();
    if rng.gen_bool(0.5) {
        return U29::new(c);
    }
    let mut out = [0_u32; N];
    let mut carry = 0;
    for i in 0..N {
        let v = c[i] + M::P[i] + carry;
        out[i] = v & MASK;
        carry = v >> W;
    }
    U29::new(out)
}

/// The limb-wise sum of two normalized values without carry propagation:
/// limbs up to 2^30 - 1, value below 4p. Multiplication accepts it as one
/// operand (the relaxation documented in u29.rs).
fn unnormalized_sum<const N: usize, M: Prime29<N>>(a: &U29<N, M>, b: &U29<N, M>) -> U29<N, M> {
    U29::new(core::array::from_fn(|i| a.0[i] + b.0[i]))
}

fn expect<T: PartialEq + core::fmt::Debug>(got: T, want: T, what: &str) -> Result<(), String> {
    if got == want {
        Ok(())
    } else {
        Err(format!("{what}: got {got:?}, want {want:?}"))
    }
}

/// One randomized differential round of the kernel's field arithmetic
/// against arkworks, for BN254 and, with `bls12-381`, BLS12-381: `U29`
/// (Fq) and `Fq2Simd` (Fq2) operations on both weakly reduced
/// representatives and on edge values, chains of operations that keep values
/// lazily reduced, unnormalized multiplication inputs, and every 4-lane
/// operation (`mul4`, `sqr4`, `add4`, `sub4`, `zero_lanes`, `select`) lane by
/// lane. Returns the number of operations compared.
pub(crate) fn field_stress(seed: u64, rounds: usize) -> Result<u32, String> {
    let mut n = 0;
    #[cfg(feature = "bn254")]
    {
        n += field_stress_for::<9, Bn254Fq>("BN254", seed, rounds)?;
    }
    #[cfg(feature = "bls12-381")]
    {
        n += field_stress_for::<14, Bls12381Fq>("BLS12-381", seed, rounds)?;
    }
    Ok(n)
}

fn field_stress_for<const N: usize, M: Prime29<N>>(
    curve: &str,
    seed: u64,
    rounds: usize,
) -> Result<u32, String> {
    type Fq<M, const N: usize> = <M as Prime29<N>>::Fq;
    let mut rng = StdRng::seed_from_u64(seed);
    let mut n = 0;
    for _ in 0..rounds {
        let (a, b, c) = (
            fq_sample::<Fq<M, N>>(&mut rng),
            fq_sample::<Fq<M, N>>(&mut rng),
            fq_sample::<Fq<M, N>>(&mut rng),
        );
        let ua = weak(U29::<N, M>::from_ark(&a), &mut rng);
        let ub = weak(U29::<N, M>::from_ark(&b), &mut rng);
        let uc = weak(U29::<N, M>::from_ark(&c), &mut rng);
        let label = |op: &str| format!("{curve} Fq {op} (seed {seed}): a={a}, b={b}");
        expect(ua.to_ark(), a, &label("round trip"))?;
        expect(ua.mul(&ub).to_ark(), a * b, &label("mul"))?;
        expect(ua.square().to_ark(), a.square(), &label("square"))?;
        expect(ua.add(&ub).to_ark(), a + b, &label("add"))?;
        expect(ua.sub(&ub).to_ark(), a - b, &label("sub"))?;
        expect(ua.double().to_ark(), a.double(), &label("double"))?;
        expect(ua.neg().to_ark(), -a, &label("neg"))?;
        expect(ua.is_zero(), a.is_zero(), &label("is_zero"))?;
        expect(ua.equals(&ub), a == b, &label("equals"))?;
        expect(ua.equals(&weak(ua, &mut rng)), true, &label("equals self"))?;
        let sum = unnormalized_sum(&ua, &ub);
        expect(
            sum.mul(&uc).to_ark(),
            (a + b) * c,
            &label("mul unnormalized"),
        )?;
        n += 11;
        if M::SQUARE_RELAXED {
            expect(
                sum.square().to_ark(),
                (a + b).square(),
                &label("sqr unnormalized"),
            )?;
            n += 1;
        }
        if !a.is_zero() {
            expect(
                ua.inverse().to_ark(),
                a.inverse().unwrap(),
                &label("inverse"),
            )?;
            n += 1;
        }

        // A chain of operations on lazily reduced values.
        let (mut x, mut ax) = (ua, a);
        for _ in 0..16 {
            let (y, ay) = {
                let ay = fq_sample::<Fq<M, N>>(&mut rng);
                (weak(U29::<N, M>::from_ark(&ay), &mut rng), ay)
            };
            match rng.gen_range(0..5) {
                0 => (x, ax) = (x.mul(&y), ax * ay),
                1 => (x, ax) = (x.square(), ax.square()),
                2 => (x, ax) = (x.add(&y), ax + ay),
                3 => (x, ax) = (x.sub(&y), ax - ay),
                _ => (x, ax) = (x.add(&x.double()).mul(&y), (ax + ax.double()) * ay),
            }
        }
        expect(x.to_ark(), ax, &format!("{curve} Fq chain (seed {seed})"))?;
        n += 1;

        // Four lanes against the scalar results.
        let e: [Fq<M, N>; 4] = core::array::from_fn(|_| fq_sample(&mut rng));
        let f: [Fq<M, N>; 4] = core::array::from_fn(|_| fq_sample(&mut rng));
        let ue: [U29<N, M>; 4] = core::array::from_fn(|l| weak(U29::from_ark(&e[l]), &mut rng));
        let uf: [U29<N, M>; 4] = core::array::from_fn(|l| weak(U29::from_ark(&f[l]), &mut rng));
        let (ve, vf) = (U29::pack(&ue), U29::pack(&uf));
        let lanes = |v: &<U29<N, M> as Lanes4>::V| U29::unpack(v).map(|x| x.to_ark());
        let what = |op: &str| format!("{curve} Fq {op}");
        expect(
            lanes(&U29::mul4(&ve, &vf)),
            core::array::from_fn(|l| e[l] * f[l]),
            &what("mul4"),
        )?;
        expect(lanes(&U29::sqr4(&ve)), e.map(|x| x.square()), &what("sqr4"))?;
        expect(
            lanes(&U29::add4(&ve, &vf)),
            core::array::from_fn(|l| e[l] + f[l]),
            &what("add4"),
        )?;
        expect(
            lanes(&U29::sub4(&ve, &vf)),
            core::array::from_fn(|l| e[l] - f[l]),
            &what("sub4"),
        )?;
        let sums: [U29<N, M>; 4] = core::array::from_fn(|l| unnormalized_sum(&ue[l], &uf[l]));
        expect(
            lanes(&U29::mul4(&U29::pack(&sums), &vf)),
            core::array::from_fn(|l| (e[l] + f[l]) * f[l]),
            &what("mul4 unnormalized"),
        )?;
        let zeros = lane_set(U29::<N, M>::zero_lanes(&ve));
        expect(zeros, e.map(|x| x.is_zero()), &what("zero_lanes"))?;
        let pick: [bool; 4] = core::array::from_fn(|_| rng.r#gen());
        let mask = lane_mask(pick);
        expect(
            lanes(&U29::select(&ve, &vf, mask)),
            core::array::from_fn(|l| if pick[l] { e[l] } else { f[l] }),
            &what("select"),
        )?;
        n += 7;

        // Fq2 over the same base, scalar and four lanes.
        let a2 = M::fq2(a, c);
        let b2 = M::fq2(b, fq_sample(&mut rng));
        let (ua2, ub2) = (
            Fq2Simd::<N, M>::from_ark(&a2),
            Fq2Simd::<N, M>::from_ark(&b2),
        );
        let what2 = |op: &str| format!("{curve} Fq2 {op}");
        expect(ua2.mul(&ub2).to_ark(), a2 * b2, &what2("mul"))?;
        expect(ua2.square().to_ark(), a2.square(), &what2("square"))?;
        expect(ua2.sub(&ub2).to_ark(), a2 - b2, &what2("sub"))?;
        expect(ua2.equals(&ub2), a2 == b2, &what2("equals"))?;
        n += 4;
        if !a2.is_zero() {
            expect(
                ua2.inverse().to_ark(),
                a2.inverse().unwrap(),
                &what2("inverse"),
            )?;
            n += 1;
        }
        let rand2 = |rng: &mut StdRng| M::fq2(fq_sample(rng), fq_sample(rng));
        let e2: [M::Fq2; 4] = core::array::from_fn(|_| rand2(&mut rng));
        let f2: [M::Fq2; 4] = core::array::from_fn(|_| rand2(&mut rng));
        let (ve2, vf2) = (
            Fq2Simd::<N, M>::pack(&e2.map(|x| Fq2Simd::from_ark(&x))),
            Fq2Simd::<N, M>::pack(&f2.map(|x| Fq2Simd::from_ark(&x))),
        );
        let lanes2 =
            |v: &<Fq2Simd<N, M> as Lanes4>::V| Fq2Simd::<N, M>::unpack(v).map(|x| x.to_ark());
        expect(
            lanes2(&Fq2Simd::mul4(&ve2, &vf2)),
            core::array::from_fn(|l| e2[l] * f2[l]),
            &what2("mul4"),
        )?;
        expect(
            lanes2(&Fq2Simd::sqr4(&ve2)),
            e2.map(|x| x.square()),
            &what2("sqr4"),
        )?;
        expect(
            lanes2(&Fq2Simd::add4(&ve2, &vf2)),
            core::array::from_fn(|l| e2[l] + f2[l]),
            &what2("add4"),
        )?;
        expect(
            lanes2(&Fq2Simd::sub4(&ve2, &vf2)),
            core::array::from_fn(|l| e2[l] - f2[l]),
            &what2("sub4"),
        )?;
        expect(
            lane_set(Fq2Simd::<N, M>::zero_lanes(&ve2)),
            e2.map(|x| x.is_zero()),
            &what2("zero_lanes"),
        )?;
        n += 5;
    }
    Ok(n)
}

fn lane_mask(lanes: [bool; 4]) -> core::arch::wasm32::v128 {
    let m = |b: bool| if b { u32::MAX } else { 0 };
    core::arch::wasm32::u32x4(m(lanes[0]), m(lanes[1]), m(lanes[2]), m(lanes[3]))
}

fn lane_set(mask: core::arch::wasm32::v128) -> [bool; 4] {
    use core::arch::wasm32::u32x4_extract_lane as lane;
    [
        lane::<0>(mask) != 0,
        lane::<1>(mask) != 0,
        lane::<2>(mask) != 0,
        lane::<3>(mask) != 0,
    ]
}

/// A scalar whose every `width`-bit digit is `digit` (reduced mod r): the
/// signed recoding's carry chains.
fn repeated_digit<S: Scalar>(digit: u64, width: usize) -> BigInt<4> {
    let mut bytes = [0_u8; 32];
    for bit in 0..256 {
        if (digit >> (bit % width)) & 1 == 1 {
            bytes[bit / 8] |= 1 << (bit % 8);
        }
    }
    S::from_le_bytes_mod_order(&bytes).into_bigint()
}

/// One randomized MSM through the production entry (`try_msm`) against
/// arkworks' `VariableBaseMSM`: a random curve (BN254, and with
/// `bls12-381` BLS12-381), group, size (log-uniform up to `max_size`, G2
/// half), width 3..=16, batch size, and base and scalar mix (distinct, few
/// repeated points with negatives and identities; uniform, small, zero/one-
/// heavy, all equal, complementary, edge and carry-chain scalars). Returns the
/// number of MSMs compared.
pub(crate) fn msm_stress(seed: u64, max_size: usize) -> Result<u32, String> {
    let mut rng = StdRng::seed_from_u64(seed);
    // Groups 0 and 1 are BN254's, 2 and 3 BLS12-381's.
    let first = if cfg!(feature = "bn254") { 0 } else { 2 };
    let end = if cfg!(feature = "bls12-381") { 4 } else { 2 };
    let choice = rng.gen_range(first..end);
    let (g2_size, size) = (max_size.div_ceil(2).max(1), max_size.max(1));
    match choice {
        #[cfg(feature = "bn254")]
        0 => msm_case::<ark_bn254::g1::Config>(&mut rng, size, seed),
        #[cfg(feature = "bn254")]
        1 => msm_case::<ark_bn254::g2::Config>(&mut rng, g2_size, seed),
        #[cfg(feature = "bls12-381")]
        2 => msm_case::<ark_bls12_381::g1::Config>(&mut rng, size, seed),
        #[cfg(feature = "bls12-381")]
        3 => msm_case::<ark_bls12_381::g2::Config>(&mut rng, g2_size, seed),
        _ => unreachable!("the range holds the built curves"),
    }
}

fn msm_case<C>(rng: &mut StdRng, max_size: usize, seed: u64) -> Result<u32, String>
where
    C: SWCurveConfig<ScalarField: Scalar>,
{
    type S<C> = <C as ark_ec::CurveConfig>::ScalarField;
    let bits = rng.gen_range(0..=max_size.ilog2());
    let size = rng.gen_range(1..=(1_usize << bits).min(max_size));
    let width = rng.gen_range(3..=16);
    let batch = match rng.gen_range(0..4) {
        0 => 1,
        1 => rng.gen_range(2..=8),
        2 => rng.gen_range(9..=64),
        _ => kernel::batch_size(width),
    };
    let base_kind = rng.gen_range(0..4);
    let bases: Vec<Affine<C>> = match base_kind {
        0 => random_bases::<C>(size, rng),
        1 => {
            let pool: Vec<Affine<C>> = (0..rng.gen_range(1..=3))
                .map(|_| Projective::<C>::rand(rng).into_affine())
                .flat_map(|p| [p, -p, (p + p).into_affine()])
                .chain([Affine::<C>::identity()])
                .collect();
            (0..size)
                .map(|_| pool[rng.gen_range(0..pool.len())])
                .collect()
        }
        2 => {
            let mut bases = random_bases::<C>(size, rng);
            for i in 0..size {
                match rng.gen_range(0..8) {
                    0 => bases[i] = Affine::<C>::identity(),
                    1 if i > 0 => bases[i] = bases[rng.gen_range(0..i)],
                    2 if i > 0 => bases[i] = -bases[rng.gen_range(0..i)],
                    _ => {}
                }
            }
            bases
        }
        _ => {
            let p = Projective::<C>::rand(rng).into_affine();
            (0..size).map(|i| if i % 2 == 0 { p } else { -p }).collect()
        }
    };
    let scalar_kind = rng.gen_range(0..6);
    let half = 1_u64 << (width - 1);
    let scalars: Vec<BigInt<4>> = match scalar_kind {
        0 => (0..size).map(|_| S::<C>::rand(rng).into_bigint()).collect(),
        1 => (0..size)
            .map(|_| BigInt::from(rng.r#gen::<u64>() >> rng.gen_range(0..64)))
            .collect(),
        2 => (0..size)
            .map(|_| BigInt::from(rng.gen_range(0..3_u64).saturating_sub(1)))
            .collect(),
        3 => vec![S::<C>::rand(rng).into_bigint(); size],
        4 => {
            let mut s: Vec<S<C>> = (0..size).map(|_| S::<C>::rand(rng)).collect();
            for i in (1..size).step_by(2) {
                s[i] = -s[i - 1];
            }
            s.into_iter().map(|x| x.into_bigint()).collect()
        }
        _ => (0..size)
            .map(|_| match rng.gen_range(0..6) {
                0 => (-S::<C>::one()).into_bigint(),
                1 => BigInt::from(0_u64),
                2 => BigInt::from(1_u64),
                3 => repeated_digit::<S<C>>(half - 1, width),
                4 => repeated_digit::<S<C>>(half, width),
                _ => S::<C>::from(2_u64)
                    .pow([rng.gen_range(0..u64::from(S::<C>::MODULUS_BIT_SIZE))])
                    .into_bigint(),
            })
            .collect(),
    };
    let expected = Projective::<C>::msm_bigint(&bases, &scalars);
    let got = super::try_msm::<Projective<C>>(&bases, &scalars, width, batch)
        .ok_or("the SIMD dispatch did not take the curve")?;
    if got != expected {
        return Err(format!(
            "SIMD MSM mismatch (seed {seed}): {} size={size} width={width} batch={batch} bases={base_kind} scalars={scalar_kind}",
            core::any::type_name::<C>()
        ));
    }
    Ok(1)
}

/// One curve group's benchmark input.
pub(crate) struct BenchInput<C: SWCurveConfig> {
    bases: Vec<Affine<C>>,
    scalars: Vec<BigInt<4>>,
}

impl<C> BenchInput<C>
where
    C: SWCurveConfig<ScalarField: Scalar>,
    Projective<C>: VariableBaseMSM<MulBase = Affine<C>, ScalarField = C::ScalarField>,
{
    fn new(size: usize, rng: &mut StdRng) -> Self {
        BenchInput {
            scalars: (0..size)
                .map(|_| C::ScalarField::rand(rng).into_bigint())
                .collect(),
            bases: random_bases::<C>(size, rng),
        }
    }

    /// The SIMD kernel through the production entry; a checksum of the sum.
    fn simd(&self, width: usize) -> u32 {
        let batch = crate::msm::batch_size(width);
        let sum = super::try_msm::<Projective<C>>(&self.bases, &self.scalars, width, batch);
        checksum(&sum.expect("SIMD dispatch"))
    }

    /// The arkworks batch-affine path; a checksum of the sum.
    fn ark(&self, width: usize) -> u32 {
        checksum(&ark_batch_affine(&self.bases, &self.scalars, width))
    }

    /// Both paths against arkworks' `VariableBaseMSM`.
    fn check(&self, width: usize) -> bool {
        let batch = crate::msm::batch_size(width);
        let want = Projective::<C>::msm_bigint(&self.bases, &self.scalars);
        super::try_msm::<Projective<C>>(&self.bases, &self.scalars, width, batch) == Some(want)
            && ark_batch_affine(&self.bases, &self.scalars, width) == want
    }
}

/// The SIMD kernel and the arkworks batch-affine path (`msm::AffineBuckets`,
/// what production runs without `wasm-simd-msm`) on one input, at the
/// production window width and batch size for its size. The caller times
/// [`Self::simd`] and [`Self::ark`] alternately in one process; the ratio is
/// independent of the machine's speed.
pub(crate) enum MsmBench {
    #[cfg(feature = "bn254")]
    Bn254G1(BenchInput<ark_bn254::g1::Config>, usize),
    #[cfg(feature = "bn254")]
    Bn254G2(BenchInput<ark_bn254::g2::Config>, usize),
    #[cfg(feature = "bls12-381")]
    BlsG1(BenchInput<ark_bls12_381::g1::Config>, usize),
    #[cfg(feature = "bls12-381")]
    BlsG2(BenchInput<ark_bls12_381::g2::Config>, usize),
}

/// The window width production picks for `size` points of `curve`.
fn production_width<C>(input: &BenchInput<C>) -> usize
where
    C: SWCurveConfig<ScalarField: Scalar>,
{
    crate::msm::resident_window_bits::<C::ScalarField>(&input.scalars)
}

impl MsmBench {
    /// `curve` 1 is BN254 G1, 2 BN254 G2 and, with `bls12-381`, 3 BLS12-381
    /// G1 and 4 BLS12-381 G2; `2^log_size` random bases and scalars.
    pub(crate) fn new(curve: u32, log_size: u32, seed: u64) -> Result<Self, String> {
        if !(4..=16).contains(&log_size) {
            return Err("log_size must be in 4..=16".into());
        }
        let mut rng = StdRng::seed_from_u64(seed);
        let size = 1_usize << log_size;
        macro_rules! input {
            ($variant:ident, $config:ty) => {{
                let input = BenchInput::<$config>::new(size, &mut rng);
                let width = production_width(&input);
                MsmBench::$variant(input, width)
            }};
        }
        Ok(match curve {
            #[cfg(feature = "bn254")]
            1 => input!(Bn254G1, ark_bn254::g1::Config),
            #[cfg(feature = "bn254")]
            2 => input!(Bn254G2, ark_bn254::g2::Config),
            #[cfg(feature = "bls12-381")]
            3 => input!(BlsG1, ark_bls12_381::g1::Config),
            #[cfg(feature = "bls12-381")]
            4 => input!(BlsG2, ark_bls12_381::g2::Config),
            _ => {
                return Err(if cfg!(feature = "bls12-381") {
                    "curve must be 1 (BN254 G1), 2 (BN254 G2), 3 (BLS12-381 G1) or 4 (BLS12-381 G2)"
                } else {
                    "curve must be 1 (BN254 G1) or 2 (BN254 G2)"
                }
                .into());
            }
        })
    }

    pub(crate) fn width(&self) -> usize {
        match self {
            #[cfg(feature = "bn254")]
            MsmBench::Bn254G1(_, w) | MsmBench::Bn254G2(_, w) => *w,
            #[cfg(feature = "bls12-381")]
            MsmBench::BlsG1(_, w) | MsmBench::BlsG2(_, w) => *w,
        }
    }

    /// The SIMD kernel through the production entry; a checksum of the sum.
    pub(crate) fn simd(&self) -> u32 {
        match self {
            #[cfg(feature = "bn254")]
            MsmBench::Bn254G1(input, w) => input.simd(*w),
            #[cfg(feature = "bn254")]
            MsmBench::Bn254G2(input, w) => input.simd(*w),
            #[cfg(feature = "bls12-381")]
            MsmBench::BlsG1(input, w) => input.simd(*w),
            #[cfg(feature = "bls12-381")]
            MsmBench::BlsG2(input, w) => input.simd(*w),
        }
    }

    /// The arkworks batch-affine path; a checksum of the sum.
    pub(crate) fn ark(&self) -> u32 {
        match self {
            #[cfg(feature = "bn254")]
            MsmBench::Bn254G1(input, w) => input.ark(*w),
            #[cfg(feature = "bn254")]
            MsmBench::Bn254G2(input, w) => input.ark(*w),
            #[cfg(feature = "bls12-381")]
            MsmBench::BlsG1(input, w) => input.ark(*w),
            #[cfg(feature = "bls12-381")]
            MsmBench::BlsG2(input, w) => input.ark(*w),
        }
    }

    /// Both paths against arkworks' `VariableBaseMSM`.
    pub(crate) fn check(&self) -> Result<(), String> {
        let ok = match self {
            #[cfg(feature = "bn254")]
            MsmBench::Bn254G1(input, w) => input.check(*w),
            #[cfg(feature = "bn254")]
            MsmBench::Bn254G2(input, w) => input.check(*w),
            #[cfg(feature = "bls12-381")]
            MsmBench::BlsG1(input, w) => input.check(*w),
            #[cfg(feature = "bls12-381")]
            MsmBench::BlsG2(input, w) => input.check(*w),
        };
        if ok {
            Ok(())
        } else {
            Err("benchmark MSMs disagree with arkworks".into())
        }
    }
}

fn checksum<C: SWCurveConfig>(sum: &Projective<C>) -> u32 {
    let affine = sum.into_affine();
    let mut bytes = Vec::new();
    use ark_serialize::CanonicalSerialize;
    affine
        .serialize_compressed(&mut bytes)
        .expect("serialize a point");
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// `msm::batch_affine_msm`, the arkworks path: the same windows, recoding and
/// batch-affine scheduling with arkworks field arithmetic, its windows on the
/// pool under `parallel`.
fn ark_batch_affine<C: SWCurveConfig<ScalarField: Scalar>>(
    bases: &[Affine<C>],
    scalars: &[BigInt<4>],
    width: usize,
) -> Projective<C> {
    let window_sum = |window: usize| {
        let mut buckets =
            crate::msm::AffineBuckets::<C>::with_batch_size(width, crate::msm::batch_size(width));
        for (base, scalar) in bases.iter().zip(scalars) {
            buckets.add_digit(crate::msm::signed_window_digit(scalar, width, window), base);
        }
        buckets.finish();
        buckets.window_sum()
    };
    let windows = crate::msm::signed_windows::<C::ScalarField>(width);
    #[cfg(feature = "parallel")]
    let sums: Vec<Projective<C>> = {
        use rayon::prelude::*;
        (0..windows).into_par_iter().map(window_sum).collect()
    };
    #[cfg(not(feature = "parallel"))]
    let sums: Vec<Projective<C>> = (0..windows).map(window_sum).collect();
    let mut total = Projective::<C>::zero();
    for sum in sums.iter().rev() {
        for _ in 0..width {
            total.double_in_place();
        }
        total += sum;
    }
    total
}
