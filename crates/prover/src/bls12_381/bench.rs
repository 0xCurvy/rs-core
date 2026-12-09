//! Benchmark support for BLS12-381 (feature `bench`): Curvy's and arkworks'
//! MSMs and Groth16 proofs on identical deterministic inputs.
//!
//! The proof inputs are a synthetic Circom-shaped circuit, not a trusted
//! setup: every base is a distinct multiple of its group's generator, so the
//! proofs do not verify, but each side performs exactly the work a real key of
//! that size costs. [`ProofInputs::curvy`] is the production path, on
//! snarkjs's roots of unity. [`ProofInputs::curvy_on_arkworks_domain`] runs the
//! same code on arkworks' domain, so its proof must equal
//! [`ProofInputs::arkworks`] exactly.

use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec::{CurveGroup, PrimeGroup, VariableBaseMSM};
use ark_ff::{BigInt, PrimeField};
#[cfg(not(feature = "compact-matrix"))]
use ark_groth16::r1cs_to_qap::R1CSToQAP;
use ark_groth16::{Groth16, Proof, ProvingKey, VerifyingKey};
use ark_poly::GeneralEvaluationDomain;
use ark_relations::utils::matrix::Matrix;

use crate::qap::CircomReduction;

/// Scalar distributions for MSM inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scalars {
    /// Uniform scalars.
    Uniform,
    /// A Circom-witness-like mix: a quarter each of zeros, ones, 64-bit
    /// values and uniform scalars.
    Witness,
}

/// Distinct G1 and G2 bases with one shared scalar vector.
pub struct MsmInputs {
    g1: Vec<G1Affine>,
    g2: Vec<G2Affine>,
    scalars: Vec<BigInt<4>>,
}

impl MsmInputs {
    /// `2^log_size` points; `with_g2 = false` skips the slower G2 bases.
    pub fn new(log_size: u32, scalars: Scalars, with_g2: bool) -> Self {
        let size = 1_usize << log_size;
        Self {
            g1: distinct_bases::<G1Projective>(1, size),
            g2: if with_g2 {
                distinct_bases::<G2Projective>(1, size)
            } else {
                Vec::new()
            },
            scalars: scalar_values(size, scalars, 0x626c_7331_3233_3831)
                .iter()
                .map(|scalar| scalar.into_bigint())
                .collect(),
        }
    }

    pub fn points(&self) -> usize {
        self.scalars.len()
    }

    /// Curvy's production MSM.
    pub fn curvy_g1(&self) -> G1Projective {
        crate::msm::msm_bigint::<G1Projective>(&self.g1, &self.scalars)
    }

    /// Curvy's MSM with an explicit window width (3 to 16).
    pub fn curvy_g1_with_window(&self, width: usize) -> G1Projective {
        crate::msm::msm_bigint_with_window::<G1Projective>(&self.g1, &self.scalars, width)
    }

    /// Panics if the inputs were built without G2 bases.
    pub fn curvy_g2_with_window(&self, width: usize) -> G2Projective {
        assert_eq!(self.g2.len(), self.scalars.len(), "no G2 bases");
        crate::msm::msm_bigint_with_window::<G2Projective>(&self.g2, &self.scalars, width)
    }

    /// arkworks' `VariableBaseMSM::msm_bigint`.
    pub fn arkworks_g1(&self) -> G1Projective {
        G1Projective::msm_bigint(&self.g1, &self.scalars)
    }

    /// Panics if the inputs were built without G2 bases.
    pub fn curvy_g2(&self) -> G2Projective {
        assert_eq!(self.g2.len(), self.scalars.len(), "no G2 bases");
        crate::msm::msm_bigint::<G2Projective>(&self.g2, &self.scalars)
    }

    /// Panics if the inputs were built without G2 bases.
    pub fn arkworks_g2(&self) -> G2Projective {
        assert_eq!(self.g2.len(), self.scalars.len(), "no G2 bases");
        G2Projective::msm_bigint(&self.g2, &self.scalars)
    }
}

/// A synthetic Circom-shaped circuit, its proving key and a witness.
pub struct ProofInputs {
    pk: ProvingKey<Bls12_381>,
    arkworks_matrices: Vec<Matrix<Fr>>,
    matrices: crate::zkey::ZkeyMatrices<Fr>,
    assignment: Vec<Fr>,
}

/// Public inputs, including the constant one.
const INSTANCE_VARIABLES: usize = 4;

impl ProofInputs {
    /// A circuit filling a `2^log_domain` QAP domain: `2^log_domain - 4`
    /// constraints over as many variables, with two A terms and one or two B
    /// terms per constraint.
    pub fn new(log_domain: u32) -> Self {
        let domain = 1_usize << log_domain;
        assert!(domain > 2 * INSTANCE_VARIABLES, "domain too small");
        let constraints = domain - INSTANCE_VARIABLES;
        let variables = constraints + INSTANCE_VARIABLES;
        let coefficient = |seed: usize| match seed % 5 {
            0 => -Fr::from(1_u64),
            value => Fr::from(value as u64),
        };
        let a = (0..constraints)
            .map(|row| {
                vec![
                    (coefficient(row), (row + 1) % variables),
                    (coefficient(row / 3), (7 * row + 3) % variables),
                ]
            })
            .collect::<Matrix<Fr>>();
        let b = (0..constraints)
            .map(|row| {
                let mut terms = vec![(Fr::from(1_u64), (row + 2) % variables)];
                if row % 2 == 0 {
                    terms.push((coefficient(row + 1), (5 * row + 1) % variables));
                }
                terms
            })
            .collect::<Matrix<Fr>>();

        let mut assignment = scalar_values(variables, Scalars::Witness, 0x7769_746e_6573_7331);
        assignment[0] = Fr::from(1_u64);

        let generator = |k: u64| (G1Projective::generator() * Fr::from(k)).into_affine();
        let vk = VerifyingKey::<Bls12_381> {
            alpha_g1: generator(2),
            beta_g2: (G2Projective::generator() * Fr::from(3_u64)).into_affine(),
            gamma_g2: (G2Projective::generator() * Fr::from(5_u64)).into_affine(),
            delta_g2: (G2Projective::generator() * Fr::from(7_u64)).into_affine(),
            gamma_abc_g1: distinct_bases::<G1Projective>(11, INSTANCE_VARIABLES),
        };
        let start = |query: usize| (query * domain + 100) as u64;
        let pk = ProvingKey {
            vk,
            beta_g1: generator(3),
            delta_g1: generator(7),
            a_query: distinct_bases::<G1Projective>(start(1), variables),
            b_g1_query: distinct_bases::<G1Projective>(start(2), variables),
            b_g2_query: distinct_bases::<G2Projective>(start(3), variables),
            h_query: distinct_bases::<G1Projective>(start(4), domain),
            l_query: distinct_bases::<G1Projective>(start(5), variables - INSTANCE_VARIABLES),
        };

        #[cfg(feature = "compact-matrix")]
        let ours = [compact(&a), compact(&b)];
        #[cfg(not(feature = "compact-matrix"))]
        let ours = [a.clone(), b.clone(), Vec::new()];
        Self {
            pk,
            matrices: crate::zkey::ZkeyMatrices {
                num_instance_variables: INSTANCE_VARIABLES,
                num_constraints: constraints,
                matrices: ours,
            },
            arkworks_matrices: vec![a, b, Vec::new()],
            assignment,
        }
    }

    pub fn constraints(&self) -> usize {
        self.matrices.num_constraints
    }

    /// Curvy's production proof, on snarkjs's roots of unity.
    pub fn curvy(&self, r: Fr, s: Fr) -> Proof<Bls12_381> {
        self.curvy_on::<<Bls12_381 as crate::CircomCurve>::QapDomain>(r, s)
    }

    /// Curvy's proof code on arkworks' domain, for comparison with
    /// [`Self::arkworks`].
    pub fn curvy_on_arkworks_domain(&self, r: Fr, s: Fr) -> Proof<Bls12_381> {
        self.curvy_on::<GeneralEvaluationDomain<Fr>>(r, s)
    }

    /// `ark-groth16` with this crate's Circom reduction, as `ark-circom`
    /// proves.
    pub fn arkworks(&self, r: Fr, s: Fr) -> Proof<Bls12_381> {
        Groth16::<Bls12_381, CircomReduction>::create_proof_with_reduction_and_matrices(
            &self.pk,
            r,
            s,
            &self.arkworks_matrices,
            self.matrices.num_instance_variables,
            self.matrices.num_constraints,
            &self.assignment,
        )
        .expect("arkworks proof")
    }

    fn curvy_on<D: ark_poly::EvaluationDomain<Fr>>(&self, r: Fr, s: Fr) -> Proof<Bls12_381> {
        let matrices = &self.matrices;
        #[cfg(feature = "compact-matrix")]
        let h = crate::qap::witness_map_from_compact_matrices::<Fr, D>(
            &matrices.matrices,
            matrices.num_instance_variables,
            matrices.num_constraints,
            &self.assignment,
        );
        #[cfg(not(feature = "compact-matrix"))]
        let h = CircomReduction::witness_map_from_matrices::<Fr, D>(
            &matrices.matrices,
            matrices.num_instance_variables,
            matrices.num_constraints,
            &self.assignment,
        );
        crate::groth16_prover::create_proof_from_h(
            &self.pk,
            r,
            s,
            h.expect("witness map"),
            matrices.num_instance_variables,
            &self.assignment,
        )
        .expect("Curvy proof")
    }
}

#[cfg(feature = "compact-matrix")]
fn compact(matrix: &Matrix<Fr>) -> crate::qap::CompactMatrix<Fr> {
    let mut offsets = vec![0_u32];
    let mut coefficients = Vec::new();
    let mut signals = Vec::new();
    for row in matrix {
        for &(coefficient, signal) in row {
            coefficients.push(coefficient);
            signals.push(signal as u32);
        }
        offsets.push(coefficients.len() as u32);
    }
    crate::qap::CompactMatrix::from_parts(offsets, coefficients, signals)
}

/// `(start + i) * G` for `i in 0..size`.
fn distinct_bases<G: CurveGroup>(start: u64, size: usize) -> Vec<G::Affine> {
    let generator = G::generator();
    let mut point = generator.mul_bigint([start]);
    let mut points = Vec::with_capacity(size);
    for _ in 0..size {
        points.push(point);
        point += generator;
    }
    G::normalize_batch(&points)
}

fn scalar_values(size: usize, distribution: Scalars, seed: u64) -> Vec<Fr> {
    let mut state = seed;
    (0..size)
        .map(|index| {
            let mut bytes = [0_u8; 32];
            for word in bytes.as_chunks_mut::<8>().0 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                word.copy_from_slice(&state.to_le_bytes());
            }
            let uniform = Fr::from_le_bytes_mod_order(&bytes);
            match (distribution, index % 4) {
                (Scalars::Uniform, _) | (Scalars::Witness, 3) => uniform,
                (Scalars::Witness, 0) => Fr::from(0_u64),
                (Scalars::Witness, 1) => Fr::from(1_u64),
                (Scalars::Witness, _) => Fr::from(state),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use ark_bls12_381::Fr;

    #[test]
    fn curvy_and_arkworks_agree_on_the_same_domain() {
        let inputs = super::ProofInputs::new(6);
        let (r, s) = (Fr::from(17_u64), Fr::from(29_u64));
        assert_eq!(inputs.curvy_on_arkworks_domain(r, s), inputs.arkworks(r, s));
        assert_ne!(inputs.curvy(r, s), inputs.arkworks(r, s));

        let msm = super::MsmInputs::new(6, super::Scalars::Witness, true);
        assert_eq!(msm.curvy_g1(), msm.arkworks_g1());
        assert_eq!(msm.curvy_g2(), msm.arkworks_g2());
    }
}
