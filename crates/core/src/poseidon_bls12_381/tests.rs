//! Unit tests for the BLS12-381 Poseidon schedules. The direct schedule is the
//! oracle for the optimized one: both are checked against the golden vectors
//! and against each other on edge and pseudorandom inputs at every arity.

use std::str::FromStr;

use ark_ff::{AdditiveGroup, Field, PrimeField};
use serde::Deserialize;

use super::{Fr, constants, poseidon, poseidon_reference, poseidon_tagged};
#[cfg(feature = "poseidon-optimized")]
use super::{optimized_constants, poseidon_optimized};

#[derive(Deserialize)]
struct Vector {
    arity: usize,
    inputs: Vec<String>,
    output: String,
}

const VECTORS_JSON: &str = include_str!("../../testdata/poseidon_bls12_381_vectors.json");

fn dec(value: &str) -> Fr {
    Fr::from_str(value).expect("vector values must be field decimals")
}

fn vectors() -> Vec<Vector> {
    serde_json::from_str(VECTORS_JSON).expect("poseidon_bls12_381_vectors.json must parse")
}

fn direct(inputs: &[Fr]) -> Fr {
    poseidon_reference(Fr::ZERO, inputs, constants::params(inputs.len()))
}

#[cfg(feature = "poseidon-optimized")]
fn optimized(inputs: &[Fr]) -> Fr {
    poseidon_optimized(Fr::ZERO, inputs, optimized_constants::params(inputs.len()))
}

/// Deterministic xorshift64 stream of canonical field elements.
struct Stream(u64);

impl Stream {
    fn new() -> Self {
        Self(0x243f_6a88_85a3_08d3)
    }

    fn element(&mut self) -> Fr {
        let mut bytes = [0_u8; 32];
        for chunk in bytes.as_chunks_mut::<8>().0 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            chunk.copy_from_slice(&self.0.to_le_bytes());
        }
        Fr::from_le_bytes_mod_order(&bytes)
    }

    fn elements(&mut self, count: usize) -> Vec<Fr> {
        (0..count).map(|_| self.element()).collect()
    }
}

/// Field elements at the boundaries of the representation: the modulus `r`, the
/// 64-bit limb edges, and the powers `2^254` and `2^255` (`2^254 < r < 2^255`,
/// so the values around `2^255` and `2^256` are reduced modulo `r`).
fn edge_values() -> Vec<Fr> {
    let one = Fr::ONE;
    let power = |bit: u64| Fr::from(2_u64).pow([bit]);
    let half = (-one) * Fr::from(2_u64).inverse().expect("2 is invertible");
    let mut values = vec![
        Fr::ZERO,
        one,
        Fr::from(2_u64),
        -one,
        -Fr::from(2_u64),
        half,
        half + one,
    ];
    for bit in [64, 128, 192, 254, 255, 256] {
        values.extend([power(bit) - one, power(bit), power(bit) + one]);
    }
    values.push(-power(254));
    values.push(-power(255));
    values
}

/// Every edge value as a constant vector and as a rotation through all edge
/// values, plus the single non-zero entry at every position for each key value
/// (or for every edge value when `exhaustive`).
fn edge_inputs(arity: usize, exhaustive: bool) -> Vec<Vec<Fr>> {
    let edges = edge_values();
    let key = [
        Fr::ONE,
        -Fr::ONE,
        Fr::from(2_u64).pow([254]),
        -Fr::from(2_u64).pow([255]),
    ];
    let mut cases = Vec::new();
    for &edge in &edges {
        cases.push(vec![edge; arity]);
        if exhaustive || key.contains(&edge) {
            for position in 0..arity {
                let mut inputs = vec![Fr::ZERO; arity];
                inputs[position] = edge;
                cases.push(inputs);
            }
        }
    }
    for offset in 0..edges.len() {
        cases.push(
            (0..arity)
                .map(|index| edges[(offset + index) % edges.len()])
                .collect(),
        );
    }
    cases
}

#[test]
fn direct_schedule_matches_golden_vectors_at_every_arity() {
    let vectors = vectors();
    let mut seen = [false; 17];
    for (index, vector) in vectors.iter().enumerate() {
        let inputs: Vec<Fr> = vector.inputs.iter().map(|value| dec(value)).collect();
        assert_eq!(inputs.len(), vector.arity);
        seen[vector.arity] = true;
        assert_eq!(
            direct(&inputs),
            dec(&vector.output),
            "direct schedule, vector {index} (arity {})",
            vector.arity,
        );
    }
    assert!(seen[1..].iter().all(|&arity| arity), "every arity 1..=16");
}

#[test]
fn public_function_matches_the_direct_schedule() {
    let mut stream = Stream::new();
    for arity in 1..=16 {
        for inputs in edge_inputs(arity, false)
            .into_iter()
            .step_by(7)
            .chain((0..4).map(|_| stream.elements(arity)))
        {
            assert_eq!(poseidon(&inputs), direct(&inputs), "arity {arity}");
        }
    }
}

#[cfg(feature = "poseidon-optimized")]
mod optimized_tests {
    use super::*;

    #[test]
    fn optimized_schedule_matches_golden_vectors_at_every_arity() {
        let vectors = vectors();
        let mut seen = [false; 17];
        for (index, vector) in vectors.iter().enumerate() {
            let inputs: Vec<Fr> = vector.inputs.iter().map(|value| dec(value)).collect();
            seen[vector.arity] = true;
            assert_eq!(
                optimized(&inputs),
                dec(&vector.output),
                "optimized schedule, vector {index} (arity {})",
                vector.arity,
            );
            assert_eq!(poseidon(&inputs), dec(&vector.output));
        }
        assert!(seen[1..].iter().all(|&arity| arity), "every arity 1..=16");
    }

    #[test]
    fn optimized_schedule_matches_reference_on_edge_inputs() {
        for arity in 1..=16 {
            for inputs in edge_inputs(arity, false) {
                check(&inputs);
            }
        }
    }

    #[test]
    fn optimized_schedule_matches_reference_for_all_arities() {
        differential_cases(256);
    }

    #[test]
    #[ignore = "full release gate: 10,000 deterministic random inputs per arity"]
    fn optimized_schedule_matches_160k_reference_cases() {
        differential_cases(10_000);
        for arity in 1..=16 {
            for inputs in edge_inputs(arity, true) {
                check(&inputs);
            }
        }
    }

    /// Constant, unit-vector and `random_cases` pseudorandom inputs per arity.
    fn differential_cases(random_cases: usize) {
        let mut stream = Stream::new();
        for arity in 1..=16 {
            check(&vec![Fr::ZERO; arity]);
            check(&vec![Fr::ONE; arity]);
            check(&vec![-Fr::ONE; arity]);
            for basis in 0..arity {
                let mut inputs = vec![Fr::ZERO; arity];
                inputs[basis] = Fr::ONE;
                check(&inputs);
            }
            for _ in 0..random_cases {
                check(&stream.elements(arity));
            }
        }
    }

    fn check(inputs: &[Fr]) {
        assert_eq!(
            optimized(inputs),
            direct(inputs),
            "optimized Poseidon mismatch at arity {}",
            inputs.len(),
        );
    }
}

#[test]
fn a_tag_is_the_first_element_of_the_initial_state() {
    let mut stream = Stream::new();
    for arity in 1..=16 {
        let inputs = stream.elements(arity);
        assert_eq!(poseidon_tagged(Fr::ZERO, &inputs), poseidon(&inputs));
        for tag in [Fr::ONE, -Fr::ONE, stream.element()] {
            let expected = poseidon_reference(tag, &inputs, constants::params(arity));
            assert_eq!(poseidon_tagged(tag, &inputs), expected, "arity {arity}");
            assert_ne!(expected, poseidon(&inputs));
        }
    }
}
