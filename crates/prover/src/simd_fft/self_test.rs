//! Development check for `wasm-simd-fft`, run inside the WASM build
//! (`simdFftSelfTest`): `qap::finish_evaluations` (SIMD transforms, parallel
//! under `parallel`) against the ark-poly witness-map step, on random and edge
//! inputs (zero, one, r-1, a delta; full, partial and empty constraint rows)
//! for every domain size 2^min_log..2^max_log. Up to 2^16 it also runs the
//! step alone with leaf blocks of 2, 8 and 64 vectors, so the recursive and
//! parallel levels are reached on small domains too. Run it on several pool
//! sizes: the schedule (not the result) depends on the worker count.
//! `simdFftStress` is one randomized round per seed for the runner's
//! time-bounded stress mode. Both check BN254 over arkworks' domain and, with
//! `bls12-381`, BLS12-381 over `qap::SnarkjsDomain` (snarkjs's roots of
//! unity), the domain production proves with. `SimdFftBench` times the SIMD
//! witness-map step against ark-poly's on one input. All are
//! `wasm-simd-selftest` only.

use ark_ff::{One, PrimeField, UniformRand, Zero};
use ark_poly::EvaluationDomain;
#[cfg(feature = "bn254")]
use ark_poly::GeneralEvaluationDomain;
use ark_std::rand::{Rng, SeedableRng, rngs::StdRng};
use core::arch::wasm32::{u32x4, u32x4_extract_lane};
use wasm_bindgen::prelude::{JsError, wasm_bindgen};

#[cfg(feature = "bn254")]
use super::bn254::Bn254Fr;
use super::fr29::Fr29;
use super::ntt;

#[cfg(feature = "bls12-381")]
use super::bls12_381::Bls12381Fr;

/// BN254's domain, arkworks' (its roots are snarkjs's).
#[cfg(feature = "bn254")]
type Bn254Domain = GeneralEvaluationDomain<ark_bn254::Fr>;
/// BLS12-381's domain, on snarkjs's roots of unity.
#[cfg(feature = "bls12-381")]
type BlsDomain = crate::qap::SnarkjsDomain<ark_bls12_381::Fr>;

/// A field preset with the domain the witness map uses over it.
trait Kit {
    type P: Fr29;
    type D: EvaluationDomain<<Self::P as Fr29>::Fr> + Copy;
    const NAME: &'static str;
    /// Whether the domain's roots of unity differ from arkworks' own.
    const OWN_ROOTS: bool;
}

#[cfg(feature = "bn254")]
struct Bn254;
#[cfg(feature = "bn254")]
impl Kit for Bn254 {
    type P = Bn254Fr;
    type D = Bn254Domain;
    const NAME: &'static str = "BN254";
    const OWN_ROOTS: bool = false;
}

#[cfg(feature = "bls12-381")]
struct Bls12381;
#[cfg(feature = "bls12-381")]
impl Kit for Bls12381 {
    type P = Bls12381Fr;
    type D = BlsDomain;
    const NAME: &'static str = "BLS12-381";
    const OWN_ROOTS: bool = true;
}

type Fr<K> = <<K as Kit>::P as Fr29>::Fr;

/// Returns the number of witness maps and steps compared; throws on the
/// first mismatch. Above 2^16 only the random full-row case runs (each case
/// is three transforms per path).
#[wasm_bindgen(js_name = simdFftSelfTest)]
pub fn simd_fft_self_test(min_log: u32, max_log: u32, seed: u32) -> u32 {
    assert!((3..=24).contains(&min_log) && min_log <= max_log && max_log <= 24);
    let mut checks = 0;
    #[cfg(feature = "bn254")]
    {
        checks += self_test::<Bn254>(min_log, max_log, seed);
    }
    #[cfg(feature = "bls12-381")]
    {
        checks += self_test::<Bls12381>(min_log, max_log, seed);
    }
    checks
}

fn self_test<K: Kit>(min_log: u32, max_log: u32, seed: u32) -> u32 {
    let mut rng = StdRng::seed_from_u64(u64::from(seed));
    let mut checks = 0;
    for log in min_log..=max_log {
        let n = 1usize << log;
        let domain = K::D::new(n).expect("domain");
        let g = K::D::new(2 * n).expect("double domain").element(1);
        let arkworks = ark_poly::Radix2EvaluationDomain::<Fr<K>>::new(n).expect("domain");
        assert_eq!(
            domain.group_gen() != arkworks.group_gen(),
            K::OWN_ROOTS,
            "{} roots of unity at 2^{log}",
            K::NAME
        );
        assert!(
            super::WitnessStep::new(&domain, g).is_some(),
            "{} SIMD step unavailable at 2^{log}",
            K::NAME
        );
        let random = |rng: &mut StdRng| (0..n).map(|_| Fr::<K>::rand(rng)).collect::<Vec<_>>();
        let (a, b) = (random(&mut rng), random(&mut rng));
        let mut cases = vec![(a.clone(), b.clone(), n - 1)];
        if log <= 16 {
            let mut delta = vec![Fr::<K>::zero(); n];
            delta[1] = Fr::<K>::one();
            let mut edge = vec![-Fr::<K>::one(); n];
            edge[n - 1] = Fr::<K>::one();
            cases.extend([
                (a.clone(), b.clone(), n),
                (a.clone(), b.clone(), n / 2),
                (a, b, 0),
                (vec![Fr::<K>::zero(); n], vec![Fr::<K>::zero(); n], n),
                (vec![Fr::<K>::one(); n], vec![Fr::<K>::one(); n], n),
                (vec![-Fr::<K>::one(); n], edge.clone(), n),
                (delta, edge, n - 3),
            ]);
        }
        if log <= 16 {
            let (a, b) = (&cases[0].0, &cases[0].1);
            let c: Vec<Fr<K>> = a.iter().zip(b).map(|(a, b)| *a * b).collect();
            let want = [a, b, &c].map(|v| reference_step(domain, g, v));
            for leaf in [2, 8, 64] {
                let step = super::WitnessStep::with_leaf(&domain, g, leaf).expect("step");
                let (mut a, mut b, mut c) = (a.clone(), b.clone(), c.clone());
                step.apply3(&mut a, &mut b, &mut c);
                assert!(
                    [a, b, c] == want,
                    "{} step differs at 2^{log}, leaf {leaf}",
                    K::NAME
                );
                checks += 1;
            }
        }
        for (a, b, rows) in cases {
            let want = reference(domain, g, &a, &b, rows);
            let (mut a, mut b, mut c) = (a, b, Vec::new());
            crate::qap::finish_evaluations(domain, &mut a, &mut b, &mut c, rows)
                .expect("finish_evaluations");
            assert!(
                a == want,
                "{} witness map differs at 2^{log}, {rows} rows",
                K::NAME
            );
            checks += 1;
        }
    }
    checks
}

/// The witness-map step for one vector on ark-poly alone.
fn reference_step<F: PrimeField, D: EvaluationDomain<F>>(domain: D, g: F, v: &[F]) -> Vec<F> {
    let mut v = v.to_vec();
    domain.ifft_in_place(&mut v);
    D::distribute_powers_and_mul_by_const(&mut v, g, F::one());
    domain.fft_in_place(&mut v);
    v
}

/// `finish_evaluations` on ark-poly alone.
fn reference<F: PrimeField, D: EvaluationDomain<F>>(
    domain: D,
    g: F,
    a: &[F],
    b: &[F],
    rows: usize,
) -> Vec<F> {
    let (mut a, mut b) = (a.to_vec(), b.to_vec());
    let mut c = vec![F::zero(); a.len()];
    for i in 0..rows {
        c[i] = a[i] * b[i];
    }
    for v in [&mut a, &mut b, &mut c] {
        domain.ifft_in_place(v);
        D::distribute_powers_and_mul_by_const(v, g, F::one());
        domain.fft_in_place(v);
    }
    a.iter()
        .zip(&b)
        .zip(&c)
        .map(|((a, b), c)| *a * b - c)
        .collect()
}

/// An arkworks Fr: uniform, or an edge value (0, +-1, small, 2^k).
fn fr_sample<F: PrimeField>(rng: &mut StdRng) -> F {
    match rng.gen_range(0..8) {
        0 => F::zero(),
        1 => F::one(),
        2 => -F::one(),
        3 => F::from(rng.r#gen::<u32>()),
        4 => F::from(2_u64).pow([rng.gen_range(0..u64::from(F::MODULUS_BIT_SIZE))]),
        _ => F::rand(rng),
    }
}

fn fr_vector<F: PrimeField>(n: usize, rng: &mut StdRng) -> Vec<F> {
    match rng.gen_range(0..4) {
        0 => vec![fr_sample(rng); n],
        1 => (0..n)
            .map(|_| {
                if rng.gen_range(0..4) == 0 {
                    fr_sample(rng)
                } else {
                    F::zero()
                }
            })
            .collect(),
        _ => (0..n).map(|_| fr_sample(rng)).collect(),
    }
}

fn check(ok: bool, what: impl FnOnce() -> String) -> Result<(), JsError> {
    if ok {
        Ok(())
    } else {
        Err(JsError::new(&what()))
    }
}

/// Stress round: randomized differential checks of the FFT's Fr arithmetic
/// (fr29's Montgomery data trick, scalar and 4-lane, chained), of the fused
/// witness-map step against ark-poly (random size, coset offset and leaf
/// block size), and of one witness map, each at a random size up to
/// 2^max_log, for BN254 and, with `bls12-381`, BLS12-381. Returns the number
/// of comparisons; throws on a mismatch.
#[wasm_bindgen(js_name = simdFftStress)]
pub fn simd_fft_stress(seed: u32, max_log: u32) -> Result<u32, JsError> {
    if !(3..=20).contains(&max_log) {
        return Err(JsError::new("max_log must be in 3..=20"));
    }
    let mut checks = 0;
    #[cfg(feature = "bn254")]
    {
        checks += stress::<Bn254>(seed, max_log)?;
    }
    #[cfg(feature = "bls12-381")]
    {
        checks += stress::<Bls12381>(seed, max_log)?;
    }
    Ok(checks)
}

fn stress<K: Kit>(seed: u32, max_log: u32) -> Result<u32, JsError> {
    type P<K> = <K as Kit>::P;
    let name = K::NAME;
    let mut rng = StdRng::seed_from_u64(u64::from(seed));
    let mut checks = 0;

    // Field: x * c on raw (arkworks Montgomery) data, scalar and 4 lanes.
    for _ in 0..16 {
        let (x, c) = (fr_sample::<Fr<K>>(&mut rng), fr_sample::<Fr<K>>(&mut rng));
        let got = P::<K>::raw_to_ark(&P::<K>::mont_mul(
            &P::<K>::raw_from_ark(&x),
            &P::<K>::const_from_ark(&c),
        ));
        check(got == x * c, || {
            format!("{name} Fr mont_mul (seed {seed}): {x} * {c}")
        })?;
        let xs: [Fr<K>; 4] = core::array::from_fn(|_| fr_sample(&mut rng));
        let cs: [Fr<K>; 4] = core::array::from_fn(|_| fr_sample(&mut rng));
        let pack =
            |e: [[u32; 9]; 4]| core::array::from_fn(|i| u32x4(e[0][i], e[1][i], e[2][i], e[3][i]));
        let raw = pack(xs.map(|x| P::<K>::raw_from_ark(&x)));
        let consts = pack(cs.map(|c| P::<K>::const_from_ark(&c)));
        // Twice: the first product (< 2r) is a valid input to the second.
        let product = P::<K>::mul4(&P::<K>::mul4(&raw, &consts), &consts);
        for lane in 0..4 {
            let limbs: [u32; 9] = core::array::from_fn(|i| match lane {
                0 => u32x4_extract_lane::<0>(product[i]),
                1 => u32x4_extract_lane::<1>(product[i]),
                2 => u32x4_extract_lane::<2>(product[i]),
                _ => u32x4_extract_lane::<3>(product[i]),
            });
            let want = xs[lane] * cs[lane] * cs[lane];
            check(P::<K>::raw_to_ark(&limbs) == want, || {
                format!("{name} Fr mul4 lane {lane} (seed {seed})")
            })?;
        }
        checks += 5;
    }

    // The fused step (inverse NTT, coset scaling by a random g, forward NTT)
    // against ark-poly, at a random size and leaf block size.
    let log = rng.gen_range(3..=max_log);
    let n = 1_usize << log;
    let domain = K::D::new(n).expect("domain");
    let g = fr_sample::<Fr<K>>(&mut rng);
    let leaf = [2, 8, 64, ntt::LEAF][rng.gen_range(0..4)];
    let step = ntt::Step::<P<K>>::with_leaf(
        n,
        domain.group_gen(),
        domain.group_gen_inv(),
        g,
        domain.size_inv(),
        leaf,
    );
    let mut got = fr_vector::<Fr<K>>(n, &mut rng);
    let want = reference_step(domain, g, &got);
    step.apply(&mut got);
    check(got == want, || {
        format!("{name} fused step 2^{log}, leaf {leaf}, g={g} (seed {seed})")
    })?;
    checks += 1;

    // One witness map through `qap::finish_evaluations`.
    let log = rng.gen_range(3..=max_log);
    let n = 1_usize << log;
    let domain = K::D::new(n).expect("domain");
    let g = K::D::new(2 * n).expect("double domain").element(1);
    let rows = match rng.gen_range(0..4) {
        0 => n,
        1 => 0,
        _ => rng.gen_range(0..=n),
    };
    let (a, b) = (
        fr_vector::<Fr<K>>(n, &mut rng),
        fr_vector::<Fr<K>>(n, &mut rng),
    );
    let want = reference(domain, g, &a, &b, rows);
    let (mut a, mut b, mut c) = (a, b, Vec::new());
    crate::qap::finish_evaluations(domain, &mut a, &mut b, &mut c, rows)
        .map_err(|error| JsError::new(&format!("{name} finish_evaluations: {error}")))?;
    check(a == want, || {
        format!("{name} witness map 2^{log}, {rows} rows (seed {seed})")
    })?;
    Ok(checks + 1)
}

/// One curve's witness-map step input: the SIMD step and ark-poly on three
/// vectors of one domain.
struct FftBench<K: Kit> {
    domain: K::D,
    g: Fr<K>,
    vectors: [Vec<Fr<K>>; 3],
}

impl<K: Kit> FftBench<K> {
    fn new(log_size: u32, seed: u64) -> Self {
        let mut rng = StdRng::seed_from_u64(seed);
        let n = 1_usize << log_size;
        let domain = K::D::new(n).expect("domain");
        let g = K::D::new(2 * n).expect("double domain").element(1);
        let vectors = core::array::from_fn(|_| (0..n).map(|_| Fr::<K>::rand(&mut rng)).collect());
        FftBench { domain, g, vectors }
    }

    /// `WitnessStep::new` and `apply3`, as `qap::finish_evaluations` runs
    /// them.
    fn simd(&self) -> Vec<Vec<Fr<K>>> {
        let [mut a, mut b, mut c] = self.vectors.clone();
        super::WitnessStep::new(&self.domain, self.g)
            .expect("SIMD step")
            .apply3(&mut a, &mut b, &mut c);
        vec![a, b, c]
    }

    /// The same three transforms on ark-poly.
    fn ark(&self) -> Vec<Vec<Fr<K>>> {
        self.vectors
            .iter()
            .map(|v| reference_step(self.domain, self.g, v))
            .collect()
    }
}

enum Bench {
    #[cfg(feature = "bn254")]
    Bn254(FftBench<Bn254>),
    #[cfg(feature = "bls12-381")]
    Bls12381(FftBench<Bls12381>),
}

fn checksum<F: PrimeField>(out: &[Vec<F>]) -> u32 {
    let word = out[0][1].into_bigint().as_ref()[0];
    (word ^ (word >> 32)) as u32
}

/// Relative benchmark (`wasm-simd-selftest`): the SIMD witness-map step
/// (`WitnessStep::new` and `apply3`: three inverse transforms, coset scalings
/// and forward transforms) against ark-poly's, on one random input. Time
/// `simd()` and `ark()` alternately; both return a checksum.
#[wasm_bindgen(js_name = SimdFftBench)]
pub struct SimdFftBench(Bench);

#[wasm_bindgen(js_class = SimdFftBench)]
impl SimdFftBench {
    /// `curve` 1 is BN254 and, with `bls12-381`, 2 is BLS12-381; `2^log_size`
    /// points (3..=20).
    #[wasm_bindgen(constructor)]
    pub fn new(curve: u32, log_size: u32, seed: u32) -> Result<SimdFftBench, JsError> {
        if !(3..=20).contains(&log_size) {
            return Err(JsError::new("log_size must be in 3..=20"));
        }
        let seed = u64::from(seed);
        match curve {
            #[cfg(feature = "bn254")]
            1 => Ok(SimdFftBench(Bench::Bn254(FftBench::new(log_size, seed)))),
            #[cfg(feature = "bls12-381")]
            2 => Ok(SimdFftBench(Bench::Bls12381(FftBench::new(log_size, seed)))),
            _ => Err(JsError::new("curve must be 1 (BN254) or 2 (BLS12-381)")),
        }
    }

    pub fn simd(&self) -> u32 {
        match &self.0 {
            #[cfg(feature = "bn254")]
            Bench::Bn254(bench) => checksum(&bench.simd()),
            #[cfg(feature = "bls12-381")]
            Bench::Bls12381(bench) => checksum(&bench.simd()),
        }
    }

    pub fn ark(&self) -> u32 {
        match &self.0 {
            #[cfg(feature = "bn254")]
            Bench::Bn254(bench) => checksum(&bench.ark()),
            #[cfg(feature = "bls12-381")]
            Bench::Bls12381(bench) => checksum(&bench.ark()),
        }
    }

    /// Both paths against each other; throws on a mismatch.
    pub fn check(&self) -> Result<(), JsError> {
        let same = match &self.0 {
            #[cfg(feature = "bn254")]
            Bench::Bn254(bench) => bench.simd() == bench.ark(),
            #[cfg(feature = "bls12-381")]
            Bench::Bls12381(bench) => bench.simd() == bench.ark(),
        };
        if same {
            Ok(())
        } else {
            Err(JsError::new("benchmark transforms disagree with ark-poly"))
        }
    }
}
