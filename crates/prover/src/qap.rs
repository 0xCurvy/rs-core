// Migrated from the ark-circom 0.6.0 implementation
// (https://github.com/arkworks-rs/circom-compat), licensed MIT OR Apache-2.0.
// The cfg iterator macros retain our portable single-threaded WASM build.
use ark_ff::PrimeField;
use ark_groth16::r1cs_to_qap::{LibsnarkReduction, R1CSToQAP};
use ark_poly::EvaluationDomain;
#[cfg(feature = "bls12-381")]
use ark_poly::Radix2EvaluationDomain;
use ark_relations::{
    gr1cs::{ConstraintSystemRef, SynthesisError},
    utils::matrix::Matrix,
};
use ark_std::{cfg_into_iter, cfg_iter, cfg_iter_mut, vec};
#[cfg(feature = "parallel")]
use rayon::prelude::*;
use zeroize::Zeroize;

use crate::phase_timing::phase;

/// A witness-derived buffer whose elements are wiped when it is dropped,
/// including on error and unwinding paths.
///
/// `Zeroizing<Vec<_>>` would also clear the whole capacity a byte at a time,
/// which measured about 18x slower than this single pass over the elements.
/// Every buffer wrapped here is allocated at its final length, so that pass
/// covers the allocation. This is best effort: copies made inside arkworks
/// (FFT and MSM temporaries) and the caller's assignment are out of reach.
pub(crate) struct WipeOnDrop<T: Zeroize>(pub(crate) Vec<T>);

impl<T: Zeroize> WipeOnDrop<T> {
    /// Hand the buffer to a caller that takes over responsibility for it.
    pub(crate) fn into_inner(mut self) -> Vec<T> {
        std::mem::take(&mut self.0)
    }
}

impl<T: Zeroize> std::ops::Deref for WipeOnDrop<T> {
    type Target = Vec<T>;

    fn deref(&self) -> &Vec<T> {
        &self.0
    }
}

impl<T: Zeroize> std::ops::DerefMut for WipeOnDrop<T> {
    fn deref_mut(&mut self) -> &mut Vec<T> {
        &mut self.0
    }
}

impl<T: Zeroize> Drop for WipeOnDrop<T> {
    fn drop(&mut self) {
        self.0.iter_mut().zeroize();
    }
}

/// A constraint matrix in compressed sparse row (CSR) form.
///
/// The zkey format already bounds row and signal indices to `u32`. Keeping
/// those indices split from field coefficients avoids the padding and one
/// allocation/header per row required by arkworks' nested matrix type.
#[cfg(feature = "compact-matrix")]
pub(crate) struct CompactMatrix<F> {
    row_offsets: Box<[u32]>,
    coefficients: Box<[F]>,
    signals: Box<[u32]>,
}

#[cfg(feature = "compact-matrix")]
impl<F: PrimeField> CompactMatrix<F> {
    pub(crate) fn from_parts(
        row_offsets: Vec<u32>,
        coefficients: Vec<F>,
        signals: Vec<u32>,
    ) -> Self {
        debug_assert_eq!(coefficients.len(), signals.len());
        debug_assert_eq!(
            row_offsets.last().copied().unwrap_or_default() as usize,
            coefficients.len()
        );
        Self {
            row_offsets: row_offsets.into_boxed_slice(),
            coefficients: coefficients.into_boxed_slice(),
            signals: signals.into_boxed_slice(),
        }
    }

    pub(crate) fn num_rows(&self) -> usize {
        self.row_offsets.len().saturating_sub(1)
    }

    #[cfg(feature = "bench")]
    pub(crate) fn storage_bytes(&self) -> usize {
        self.row_offsets.len() * size_of::<u32>()
            + self.coefficients.len() * size_of::<F>()
            + self.signals.len() * size_of::<u32>()
    }

    #[inline]
    pub(crate) fn evaluate_row(&self, row: usize, assignment: &[F]) -> F {
        let start = self.row_offsets[row] as usize;
        let end = self.row_offsets[row + 1] as usize;
        self.coefficients[start..end]
            .iter()
            .zip(&self.signals[start..end])
            .fold(F::zero(), |acc, (&coefficient, &signal)| {
                acc + coefficient * assignment[signal as usize]
            })
    }

    #[cfg(test)]
    pub(crate) fn to_arkworks(&self) -> Matrix<F> {
        (0..self.num_rows())
            .map(|row| {
                let start = self.row_offsets[row] as usize;
                let end = self.row_offsets[row + 1] as usize;
                self.coefficients[start..end]
                    .iter()
                    .zip(&self.signals[start..end])
                    .map(|(&coefficient, &signal)| (coefficient, signal as usize))
                    .collect()
            })
            .collect()
    }
}

/// A radix-2 domain on the roots of unity snarkjs uses.
///
/// snarkjs (through ffjavascript) takes its `2^s`-th root of unity as
/// `nqr^t`, where `nqr` is the smallest quadratic non-residue from 2 upward
/// and `r - 1 = 2^s * t`; each smaller domain's generator is a square of it.
/// arkworks uses the field's multiplicative generator instead. The two agree
/// for BN254 (both 5) but not for BLS12-381 (5 against 7). The QAP of a
/// snarkjs zkey places constraint `i` at the `i`-th power of snarkjs's
/// generator, so a BLS12-381 witness map over arkworks' domain yields an H
/// that does not match the zkey's H query, and proofs that do not verify.
#[cfg(feature = "bls12-381")]
#[derive(
    Copy,
    Clone,
    Debug,
    Hash,
    PartialEq,
    Eq,
    ark_serialize::CanonicalSerialize,
    ark_serialize::CanonicalDeserialize,
)]
pub struct SnarkjsDomain<F: PrimeField>(Radix2EvaluationDomain<F>);

#[cfg(feature = "bls12-381")]
impl<F: PrimeField> SnarkjsDomain<F> {
    /// The `2^TWO_ADICITY`-th root of unity snarkjs uses for `F`.
    pub fn two_adic_root_of_unity() -> F {
        let mut nqr = F::from(2_u64);
        while nqr.legendre() != ark_ff::LegendreSymbol::QuadraticNonResidue {
            nqr += F::one();
        }
        nqr.pow(F::TRACE)
    }
}

#[cfg(feature = "bls12-381")]
impl<F: PrimeField> EvaluationDomain<F> for SnarkjsDomain<F> {
    type Elements = <Radix2EvaluationDomain<F> as EvaluationDomain<F>>::Elements;

    fn new(num_coeffs: usize) -> Option<Self> {
        let mut domain = Radix2EvaluationDomain::<F>::new(num_coeffs)?;
        let mut generator = Self::two_adic_root_of_unity();
        for _ in domain.log_size_of_group..F::TWO_ADICITY {
            generator.square_in_place();
        }
        domain.group_gen = generator;
        domain.group_gen_inv = generator.inverse()?;
        Some(Self(domain))
    }

    fn get_coset(&self, offset: F) -> Option<Self> {
        self.0.get_coset(offset).map(Self)
    }

    fn compute_size_of_domain(num_coeffs: usize) -> Option<usize> {
        Radix2EvaluationDomain::<F>::compute_size_of_domain(num_coeffs)
    }

    fn size(&self) -> usize {
        self.0.size()
    }

    fn log_size_of_group(&self) -> u64 {
        self.0.log_size_of_group()
    }

    fn size_inv(&self) -> F {
        self.0.size_inv()
    }

    fn group_gen(&self) -> F {
        self.0.group_gen()
    }

    fn group_gen_inv(&self) -> F {
        self.0.group_gen_inv()
    }

    fn coset_offset(&self) -> F {
        self.0.coset_offset()
    }

    fn coset_offset_inv(&self) -> F {
        self.0.coset_offset_inv()
    }

    fn coset_offset_pow_size(&self) -> F {
        self.0.coset_offset_pow_size()
    }

    fn fft_in_place<T: ark_poly::domain::DomainCoeff<F>>(&self, coeffs: &mut Vec<T>) {
        self.0.fft_in_place(coeffs);
    }

    fn ifft_in_place<T: ark_poly::domain::DomainCoeff<F>>(&self, evals: &mut Vec<T>) {
        self.0.ifft_in_place(evals);
    }

    fn elements(&self) -> Self::Elements {
        self.0.elements()
    }
}

/// Implements the witness map used by snarkjs. The arkworks witness map calculates the
/// coefficients of H through computing (AB-C)/Z in the evaluation domain and going back to the
/// coefficients domain. snarkjs instead precomputes the Lagrange form of the powers of tau bases
/// in a domain twice as large and the witness map is computed as the odd coefficients of (AB-C)
/// in that domain. This serves as HZ when computing the C proof element.
pub struct CircomReduction;

fn witness_domain<F: PrimeField, D: EvaluationDomain<F>>(
    num_inputs: usize,
    num_constraints: usize,
    assignment: &[F],
) -> Result<D, SynthesisError> {
    if num_inputs == 0 || num_inputs > assignment.len() {
        return Err(SynthesisError::Unsatisfiable);
    }
    let size = num_constraints
        .checked_add(num_inputs)
        .ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
    size.checked_next_power_of_two()
        .ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
    let domain = D::new(size).ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
    let double_size = domain
        .size()
        .checked_mul(2)
        .ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
    double_size
        .checked_next_power_of_two()
        .ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
    let double = D::new(double_size).ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
    if double.size() != double_size || double.element(1).square() != domain.element(1) {
        return Err(SynthesisError::PolynomialDegreeTooLarge);
    }
    Ok(domain)
}

fn evaluate_checked<F: PrimeField>(
    row: &[(F, usize)],
    assignment: &[F],
) -> Result<F, SynthesisError> {
    row.iter()
        .try_fold(F::zero(), |sum, (coefficient, signal)| {
            assignment
                .get(*signal)
                .map(|value| sum + *coefficient * value)
                .ok_or(SynthesisError::Unsatisfiable)
        })
}

impl R1CSToQAP for CircomReduction {
    #[allow(clippy::type_complexity)]
    fn instance_map_with_evaluation<F: PrimeField, D: EvaluationDomain<F>>(
        cs: ConstraintSystemRef<F>,
        t: &F,
    ) -> Result<(Vec<F>, Vec<F>, Vec<F>, F, usize, usize), SynthesisError> {
        LibsnarkReduction::instance_map_with_evaluation::<F, D>(cs, t)
    }

    fn witness_map_from_matrices<F: PrimeField, D: EvaluationDomain<F>>(
        matrices: &[Matrix<F>],
        num_inputs: usize,
        num_constraints: usize,
        full_assignment: &[F],
    ) -> Result<Vec<F>, SynthesisError> {
        let zero = F::zero();
        let domain = witness_domain::<F, D>(num_inputs, num_constraints, full_assignment)?;
        let domain_size = domain.size();

        if matrices.len() < 2 || matrices[..2].iter().any(|m| m.len() != num_constraints) {
            return Err(SynthesisError::Unsatisfiable);
        }

        let mut a = WipeOnDrop(vec![zero; domain_size]);
        let mut b = WipeOnDrop(vec![zero; domain_size]);

        phase!(
            "proof.qap.evaluate",
            cfg_iter_mut!(a[..num_constraints])
                .zip(cfg_iter_mut!(b[..num_constraints]))
                .zip(cfg_iter!(&matrices[0]))
                .zip(cfg_iter!(&matrices[1]))
                .try_for_each(|(((a, b), at_i), bt_i)| {
                    *a = evaluate_checked(at_i, full_assignment)?;
                    *b = evaluate_checked(bt_i, full_assignment)?;
                    Ok::<_, SynthesisError>(())
                })
        )?;

        finish_witness_map::<F, D>(a, b, num_inputs, num_constraints, full_assignment)
    }

    fn h_query_scalars<F: PrimeField, D: EvaluationDomain<F>>(
        max_power: usize,
        t: F,
        _: F,
        delta_inverse: F,
    ) -> Result<Vec<F>, SynthesisError> {
        // the usual H query has domain-1 powers. Z has domain powers. So HZ has 2*domain-1 powers.
        let count = max_power
            .checked_mul(2)
            .and_then(|n| n.checked_add(1))
            .ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
        count
            .checked_next_power_of_two()
            .ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
        // A constant-size circuit still uses the odd point of a two-point
        // domain; D::new(1) would otherwise produce an empty H query.
        let domain = D::new(count.max(2)).ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
        let mut scalars = cfg_into_iter!(0..count)
            .map(|i| delta_inverse * t.pow([i as u64]))
            .collect::<Vec<_>>();
        // generate the lagrange coefficients
        domain.ifft_in_place(&mut scalars);
        Ok(cfg_into_iter!(scalars).skip(1).step_by(2).collect())
    }
}

#[cfg(feature = "compact-matrix")]
pub(crate) fn witness_map_from_compact_matrices<F: PrimeField, D: EvaluationDomain<F>>(
    matrices: &[CompactMatrix<F>; 2],
    num_inputs: usize,
    num_constraints: usize,
    full_assignment: &[F],
) -> Result<Vec<F>, SynthesisError> {
    let zero = F::zero();
    let domain = witness_domain::<F, D>(num_inputs, num_constraints, full_assignment)?;
    let domain_size = domain.size();
    if matrices
        .iter()
        .any(|matrix| matrix.num_rows() != num_constraints)
    {
        return Err(SynthesisError::Unsatisfiable);
    }

    let mut a = WipeOnDrop(vec![zero; domain_size]);
    let mut b = WipeOnDrop(vec![zero; domain_size]);
    phase!(
        "proof.qap.evaluate",
        cfg_iter_mut!(a[..num_constraints])
            .zip(cfg_iter_mut!(b[..num_constraints]))
            .enumerate()
            .for_each(|(row, (a, b))| {
                *a = matrices[0].evaluate_row(row, full_assignment);
                *b = matrices[1].evaluate_row(row, full_assignment);
            })
    );

    finish_witness_map::<F, D>(a, b, num_inputs, num_constraints, full_assignment)
}

/// B and C are wiped here. A is too on failure; on success it becomes H and
/// the caller takes over the buffer.
fn finish_witness_map<F: PrimeField, D: EvaluationDomain<F>>(
    mut a: WipeOnDrop<F>,
    mut b: WipeOnDrop<F>,
    num_inputs: usize,
    num_constraints: usize,
    full_assignment: &[F],
) -> Result<Vec<F>, SynthesisError> {
    let mut c = WipeOnDrop(Vec::new());
    finish_witness_map_in_place::<F, D>(
        &mut a,
        &mut b,
        &mut c,
        num_inputs,
        num_constraints,
        full_assignment,
    )?;
    Ok(a.into_inner())
}

fn finish_witness_map_in_place<F: PrimeField, D: EvaluationDomain<F>>(
    a: &mut Vec<F>,
    b: &mut Vec<F>,
    c: &mut Vec<F>,
    num_inputs: usize,
    num_constraints: usize,
    full_assignment: &[F],
) -> Result<(), SynthesisError> {
    let domain = witness_domain::<F, D>(num_inputs, num_constraints, full_assignment)?;
    let start = num_constraints;
    let end = start + num_inputs;
    a[start..end].clone_from_slice(&full_assignment[..num_inputs]);

    finish_evaluations(domain, a, b, c, num_constraints)
}

/// Shared resident/streaming FFT kernel. Callers supply base-domain A/B
/// evaluations, including public-input padding; output replaces A.
pub(crate) fn finish_evaluations<F: PrimeField, D: EvaluationDomain<F>>(
    domain: D,
    a: &mut Vec<F>,
    b: &mut Vec<F>,
    c: &mut Vec<F>,
    num_constraints: usize,
) -> Result<(), SynthesisError> {
    let domain_size = domain.size();
    if a.len() != domain_size || b.len() != domain_size || num_constraints > domain_size {
        return Err(SynthesisError::Unsatisfiable);
    }
    let double_size = domain_size
        .checked_mul(2)
        .and_then(usize::checked_next_power_of_two)
        .ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
    let double = D::new(double_size).ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
    if double.size() != 2 * domain_size || double.element(1).square() != domain.element(1) {
        return Err(SynthesisError::PolynomialDegreeTooLarge);
    }

    c.resize(domain_size, F::zero());
    c[num_constraints..].fill(F::zero());
    cfg_iter_mut!(c[..num_constraints])
        .zip(cfg_iter!(a))
        .zip(cfg_iter!(b))
        .for_each(|((c_i, &a), &b)| {
            *c_i = a * b;
        });

    // Move A, B and C to the coset: ifft, distribute_powers(omega_2n), fft.
    #[cfg(feature = "bench")]
    let transforms = crate::phase_timing::Span::new("proof.qap.fft");
    let root_of_unity = double.element(1);
    // Opt-in SIMD transforms, bit-identical to ark-poly's; parallel under
    // `parallel` (see `simd_fft`).
    #[cfg(all(
        feature = "wasm-simd-fft",
        target_arch = "wasm32",
        target_feature = "simd128"
    ))]
    let transformed = crate::simd_fft::WitnessStep::new(&domain, root_of_unity)
        .map(|simd| simd.apply3(a, b, c))
        .is_some();
    #[cfg(not(all(
        feature = "wasm-simd-fft",
        target_arch = "wasm32",
        target_feature = "simd128"
    )))]
    let transformed = false;
    if !transformed {
        for v in [&mut *a, &mut *b, &mut *c] {
            domain.ifft_in_place(v);
            D::distribute_powers_and_mul_by_const(v, root_of_unity, F::one());
            domain.fft_in_place(v);
        }
    }
    #[cfg(feature = "bench")]
    drop(transforms);

    // `a` is no longer needed after this product. Reuse its domain-sized
    // allocation instead of asking `mul_polynomials_in_evaluation_domain`
    // for a fourth working vector while `a`, `b`, and `c` are still live.
    // For a 2^24 domain this removes a 512 MiB peak allocation.
    cfg_iter_mut!(a[..])
        .zip(cfg_iter!(b))
        .for_each(|(a_i, b_i)| *a_i *= b_i);

    cfg_iter_mut!(a[..])
        .zip(cfg_iter!(c))
        .for_each(|(ab_i, c_i)| *ab_i -= c_i);

    Ok(())
}

#[cfg(all(feature = "bn254", feature = "scratch"))]
#[allow(deprecated)]
pub(crate) fn witness_map_with_workspace(
    matrices: &[CompactMatrix<ark_bn254::Fr>; 2],
    num_inputs: usize,
    num_constraints: usize,
    assignment: &[ark_bn254::Fr],
    workspace: &mut crate::ProofWorkspace,
) -> Result<(), SynthesisError> {
    use ark_bn254::Fr;
    use ark_poly::GeneralEvaluationDomain;
    let domain =
        witness_domain::<Fr, GeneralEvaluationDomain<Fr>>(num_inputs, num_constraints, assignment)?;
    if matrices.iter().any(|m| m.num_rows() != num_constraints) {
        return Err(SynthesisError::Unsatisfiable);
    }
    workspace.a.resize(domain.size(), Fr::from(0));
    workspace.b.resize(domain.size(), Fr::from(0));
    cfg_iter_mut!(workspace.a[..num_constraints])
        .zip(cfg_iter_mut!(workspace.b[..num_constraints]))
        .enumerate()
        .for_each(|(row, (a, b))| {
            *a = matrices[0].evaluate_row(row, assignment);
            *b = matrices[1].evaluate_row(row, assignment);
        });
    finish_witness_map_in_place::<Fr, GeneralEvaluationDomain<Fr>>(
        &mut workspace.a,
        &mut workspace.b,
        &mut workspace.c,
        num_inputs,
        num_constraints,
        assignment,
    )
}

#[cfg(all(test, feature = "bls12-381"))]
mod snarkjs_domain_tests {
    use ark_ff::{BigInteger, FftField, Field, PrimeField};
    use ark_poly::{EvaluationDomain, GeneralEvaluationDomain};

    use super::SnarkjsDomain;

    /// BN254's snarkjs root is arkworks' own, so the BN254 prover keeps
    /// arkworks' domain. BLS12-381's is `5^t`, computed independently.
    #[test]
    fn snarkjs_roots_of_unity() {
        #[cfg(feature = "bn254")]
        {
            use ark_bn254::Fr as Bn254Fr;
            assert_eq!(
                SnarkjsDomain::<Bn254Fr>::two_adic_root_of_unity(),
                Bn254Fr::TWO_ADIC_ROOT_OF_UNITY
            );
        }

        use ark_bls12_381::Fr;
        let root = SnarkjsDomain::<Fr>::two_adic_root_of_unity();
        assert_eq!(
            root.into_bigint().to_bytes_be(),
            [
                0x02, 0x12, 0xd7, 0x9e, 0x5b, 0x41, 0x6b, 0x6f, 0x0f, 0xd5, 0x6d, 0xc8, 0xd1, 0x68,
                0xd6, 0xc0, 0xc4, 0x02, 0x4f, 0xf2, 0x70, 0xb3, 0xe0, 0x94, 0x1b, 0x78, 0x8f, 0x50,
                0x0b, 0x91, 0x2f, 0x1f,
            ]
        );
        assert_ne!(root, Fr::TWO_ADIC_ROOT_OF_UNITY);
        assert_eq!(root.pow([1_u64 << 31]), -Fr::ONE);

        for size in [1, 2, 8, 1 << 10] {
            let domain = SnarkjsDomain::<Fr>::new(size).unwrap();
            let arkworks = GeneralEvaluationDomain::<Fr>::new(size).unwrap();
            assert_eq!(domain.size(), arkworks.size());
            let generator = domain.group_gen();
            assert_eq!(generator.pow([domain.size() as u64]), Fr::ONE);
            if size > 1 {
                assert_eq!(generator.pow([domain.size() as u64 / 2]), -Fr::ONE);
            }
            assert_eq!(generator * domain.group_gen_inv(), Fr::ONE);
            let double = SnarkjsDomain::<Fr>::new(2 * domain.size()).unwrap();
            assert_eq!(double.group_gen().square(), generator);

            let values = (0..domain.size() as u64).map(Fr::from).collect::<Vec<_>>();
            let mut transformed = values.clone();
            domain.ifft_in_place(&mut transformed);
            domain.fft_in_place(&mut transformed);
            assert_eq!(transformed, values);
        }
    }
}

#[cfg(test)]
mod arithmetic_tests {
    use super::*;
    use crate::test_curves::TestCurve;
    use ark_ff::{FftField, Field, UniformRand};
    use ark_poly::GeneralEvaluationDomain as Domain;

    // Independent quadratic interpolation: no ark-poly FFT, witness map,
    // distribute_powers, or production matrix-evaluation helper is used.
    fn interpolate<F: FftField>(values: &[F], omega: F) -> Vec<F> {
        let n_inverse = F::from(values.len() as u64).inverse().unwrap();
        let omega_inverse = omega.inverse().unwrap();
        (0..values.len())
            .map(|power| {
                let step = omega_inverse.pow([power as u64]);
                let mut factor = F::from(1);
                let mut sum = F::from(0);
                for value in values {
                    sum += *value * factor;
                    factor *= step;
                }
                sum * n_inverse
            })
            .collect()
    }

    fn horner<F: FftField>(coefficients: &[F], point: F) -> F {
        coefficients
            .iter()
            .rev()
            .fold(F::from(0), |sum, coefficient| sum * point + coefficient)
    }

    fn qap_matches_independent_interpolation_on_domain_boundaries<E: TestCurve>() {
        let mut rng = ark_std::test_rng();
        let assignment = (0..16)
            .map(|_| E::ScalarField::rand(&mut rng))
            .collect::<Vec<_>>();
        for m in [0_usize, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63] {
            for inputs in [1, 2, 4] {
                let n = (m + inputs).next_power_of_two();
                let omega = E::ScalarField::get_root_of_unity(n as u64).unwrap();
                let eta = E::ScalarField::get_root_of_unity(2 * n as u64).unwrap();
                let matrices: [Matrix<E::ScalarField>; 2] = std::array::from_fn(|_| {
                    (0..m)
                        .map(|row| {
                            let signal = row % assignment.len();
                            // Empty rows, duplicate terms, cancellations, and zero coefficients.
                            let coefficient = E::ScalarField::rand(&mut rng);
                            if row % 5 == 0 {
                                vec![]
                            } else {
                                vec![
                                    (coefficient, signal),
                                    (-coefficient, signal),
                                    (E::ScalarField::from(0), 0),
                                    (
                                        E::ScalarField::rand(&mut rng),
                                        (signal + 1) % assignment.len(),
                                    ),
                                ]
                            }
                        })
                        .collect()
                });
                let mut a = vec![E::ScalarField::from(0); n];
                let mut b = a.clone();
                let mut c = a.clone();
                for row in 0..m {
                    for (coefficient, signal) in &matrices[0][row] {
                        a[row] += *coefficient * assignment[*signal];
                    }
                    for (coefficient, signal) in &matrices[1][row] {
                        b[row] += *coefficient * assignment[*signal];
                    }
                    c[row] = a[row] * b[row];
                }
                a[m..m + inputs].copy_from_slice(&assignment[..inputs]);
                let (a, b, c) = (
                    interpolate(&a, omega),
                    interpolate(&b, omega),
                    interpolate(&c, omega),
                );
                let expected = (0..n)
                    .map(|i| {
                        let point = eta * omega.pow([i as u64]);
                        horner(&a, point) * horner(&b, point) - horner(&c, point)
                    })
                    .collect::<Vec<_>>();
                let t = E::ScalarField::rand(&mut rng);
                let delta_inverse = E::ScalarField::rand(&mut rng);
                let query = CircomReduction::h_query_scalars::<
                    E::ScalarField,
                    Domain<E::ScalarField>,
                >(n - 1, t, E::ScalarField::from(0), delta_inverse)
                .unwrap();
                assert_eq!(query.len(), n);
                let hz: E::ScalarField = expected.iter().zip(query).map(|(h, q)| *h * q).sum();
                assert_eq!(
                    hz,
                    (horner(&a, t) * horner(&b, t) - horner(&c, t)) * delta_inverse
                );
                let actual = CircomReduction::witness_map_from_matrices::<
                    E::ScalarField,
                    Domain<E::ScalarField>,
                >(&matrices, inputs, m, &assignment)
                .unwrap();
                assert_eq!(actual, expected, "m={m}, inputs={inputs}, n={n}");
                #[cfg(feature = "compact-matrix")]
                {
                    let compact = [
                        super::tests::compact::<E::ScalarField>(&matrices[0]),
                        super::tests::compact::<E::ScalarField>(&matrices[1]),
                    ];
                    assert_eq!(
                        witness_map_from_compact_matrices::<E::ScalarField, Domain<E::ScalarField>>(
                            &compact,
                            inputs,
                            m,
                            &assignment
                        )
                        .unwrap(),
                        expected
                    );
                }
            }
        }
    }

    fn invalid_qap_dimensions_return_errors_without_panicking<E: TestCurve>() {
        let one = [E::ScalarField::from(1)];
        for (matrices, inputs, constraints) in [
            (vec![], 1, 0),
            (vec![vec![], vec![]], 0, 0),
            (vec![vec![], vec![]], 2, 0),
            (vec![vec![], vec![]], 1, 1),
            (
                vec![vec![vec![(E::ScalarField::from(1), 1)]], vec![vec![]]],
                1,
                1,
            ),
            (vec![vec![], vec![]], 1, usize::MAX),
            (vec![vec![], vec![]], 1, usize::MAX - 1),
        ] {
            assert!(
                CircomReduction::witness_map_from_matrices::<E::ScalarField, Domain<E::ScalarField>>(
                    &matrices,
                    inputs,
                    constraints,
                    &one
                )
                .is_err()
            );
        }
        assert!(
            CircomReduction::h_query_scalars::<E::ScalarField, Domain<E::ScalarField>>(
                usize::MAX,
                one[0],
                one[0],
                one[0]
            )
            .is_err()
        );
    }

    for_each_curve!(
        qap_matches_independent_interpolation_on_domain_boundaries,
        invalid_qap_dimensions_return_errors_without_panicking,
    );
}

#[cfg(all(test, feature = "compact-matrix"))]
mod tests {
    use crate::test_curves::TestCurve;
    use ark_ff::PrimeField;
    use ark_groth16::r1cs_to_qap::{R1CSToQAP, evaluate_constraint};
    use ark_poly::GeneralEvaluationDomain;
    use ark_relations::utils::matrix::Matrix;

    use super::{CircomReduction, CompactMatrix, witness_map_from_compact_matrices};

    pub(super) fn compact<F: PrimeField>(matrix: &Matrix<F>) -> CompactMatrix<F> {
        let mut offsets = Vec::with_capacity(matrix.len() + 1);
        let mut coefficients = Vec::new();
        let mut signals = Vec::new();
        offsets.push(0);
        for row in matrix {
            for &(coefficient, signal) in row {
                coefficients.push(coefficient);
                signals.push(signal as u32);
            }
            offsets.push(coefficients.len() as u32);
        }
        CompactMatrix::from_parts(offsets, coefficients, signals)
    }

    fn compact_rows_and_h_match_nested<E: TestCurve>() {
        let assignment = (0_u64..16)
            .map(|i| E::ScalarField::from(i * i + 3))
            .collect::<Vec<_>>();
        let mut seed = 0x9e37_79b9_u64;
        let mut next = || {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            seed
        };
        let mut dense: [Matrix<E::ScalarField>; 2] = [Vec::new(), Vec::new()];
        for matrix in &mut dense {
            for row in 0..64 {
                let mut entries = Vec::new();
                for entry in 0..(row % 6) {
                    // Repeated signal indices deliberately exercise duplicate terms.
                    let signal = (next() as usize + entry / 2) % assignment.len();
                    entries.push((E::ScalarField::from(next() | 1), signal));
                }
                matrix.push(entries);
            }
        }
        let compact = [compact(&dense[0]), compact(&dense[1])];

        for matrix in 0..2 {
            assert_eq!(compact[matrix].to_arkworks(), dense[matrix]);
            for (row, dense_row) in dense[matrix].iter().enumerate() {
                assert_eq!(
                    compact[matrix].evaluate_row(row, &assignment),
                    evaluate_constraint(dense_row, &assignment),
                    "matrix {matrix}, row {row}",
                );
            }
        }

        let dense_with_c = [dense[0].clone(), dense[1].clone(), vec![]];
        let expected = CircomReduction::witness_map_from_matrices::<
            E::ScalarField,
            GeneralEvaluationDomain<E::ScalarField>,
        >(&dense_with_c, 2, 64, &assignment)
        .expect("arkworks-compatible witness map");
        let actual = witness_map_from_compact_matrices::<
            E::ScalarField,
            GeneralEvaluationDomain<E::ScalarField>,
        >(&compact, 2, 64, &assignment)
        .expect("compact witness map");
        assert_eq!(actual, expected);
    }

    for_each_curve!(compact_rows_and_h_match_nested,);
}
