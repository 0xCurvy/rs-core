//! Poseidon over the BLS12-381 scalar field (feature `poseidon-bls12-381`): the
//! reference script's test vectors, golden-vector parity with
//! curvy-monorepo `packages/zk-circuits/src/bls12-381/poseidon.ts` for every
//! arity 1..=16 (`testdata/poseidon_bls12_381_vectors.json`, written by that
//! package's `scripts/bls12-381/emit-poseidon-vectors.ts`), and agreement with
//! an independent arkworks implementation of the direct schedule on edge and
//! pseudorandom inputs. The tests exercise the schedule the build selects:
//! optimized by default, direct with `--no-default-features`.
#![cfg(feature = "poseidon-bls12-381")]

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::LazyLock;

use ark_ff::{AdditiveGroup, BigInteger, Field, PrimeField};
use curvy_core::poseidon_bls12_381::{Fr, poseidon};
use serde::Deserialize;

#[derive(Deserialize)]
struct Vector {
    arity: usize,
    inputs: Vec<String>,
    output: String,
}

const VECTORS_JSON: &str = include_str!("../testdata/poseidon_bls12_381_vectors.json");

fn dec(s: &str) -> Fr {
    Fr::from_str(s).expect("vector values must be field decimals")
}

fn hex(value: Fr) -> String {
    hex_bytes(&value.into_bigint().to_bytes_be())
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// hadeshash `code/test_vectors.txt`, `poseidonperm_x5_255_3` and
/// `poseidonperm_x5_255_5`: the first word of the permutation of
/// `[0, 1, .., t - 1]`, which is the hash of `[1, .., t - 1]`.
#[test]
fn reference_vectors() {
    let three = poseidon(&[Fr::from(1u64), Fr::from(2u64)]);
    assert_eq!(
        hex(three),
        "28ce19420fc246a05553ad1e8c98f5c9d67166be2c18e9e4cb4b4e317dd2a78a"
    );
    let five = poseidon(&[1u64, 2, 3, 4].map(Fr::from));
    assert_eq!(
        hex(five),
        "2a918b9c9f9bd7bb509331c81e297b5707f6fc7393dcee1b13901a0b22202e18"
    );
}

#[test]
fn matches_zk_circuits() {
    let vectors: Vec<Vector> =
        serde_json::from_str(VECTORS_JSON).expect("poseidon_bls12_381_vectors.json must parse");
    let mut seen = [false; 17];
    for (i, v) in vectors.iter().enumerate() {
        assert_eq!(v.inputs.len(), v.arity, "vector {i}: arity/inputs mismatch");
        seen[v.arity] = true;
        let inputs: Vec<Fr> = v.inputs.iter().map(|s| dec(s)).collect();
        assert_eq!(
            poseidon(&inputs),
            dec(&v.output),
            "vector {i} (arity {})",
            v.arity
        );
    }
    assert!(
        seen[1..].iter().all(|&s| s),
        "every arity 1..=16 must have vectors"
    );
}

#[test]
#[should_panic(expected = "at least 1 input")]
fn rejects_no_inputs() {
    poseidon(&[]);
}

#[test]
#[should_panic(expected = "at most 16 inputs")]
fn rejects_seventeen_inputs() {
    poseidon(&[Fr::from(0u64); 17]);
}

#[derive(Deserialize)]
struct ConstantsFile {
    arities: BTreeMap<String, ArityConstants>,
}

#[derive(Deserialize)]
struct ArityConstants {
    t: usize,
    #[serde(rename = "nRoundsP")]
    n_rounds_p: usize,
    #[serde(rename = "C")]
    c: Vec<String>,
    #[serde(rename = "M")]
    m: Vec<Vec<String>>,
}

struct Arity {
    t: usize,
    n_rounds_p: usize,
    c: Vec<Fr>,
    m: Vec<Vec<Fr>>,
}

static CONSTANTS: LazyLock<Vec<Arity>> = LazyLock::new(|| {
    let file: ConstantsFile = serde_json::from_str(include_str!(
        "../testdata/poseidon_bls12_381_constants.json"
    ))
    .expect("poseidon_bls12_381_constants.json must parse");
    (1..=16)
        .map(|arity| {
            let raw = &file.arities[&arity.to_string()];
            Arity {
                t: raw.t,
                n_rounds_p: raw.n_rounds_p,
                c: raw.c.iter().map(|value| dec(value)).collect(),
                m: raw
                    .m
                    .iter()
                    .map(|row| row.iter().map(|value| dec(value)).collect())
                    .collect(),
            }
        })
        .collect()
});

/// The direct schedule in plain arkworks arithmetic: for each round, add the
/// round constants, apply `x^5` to the whole state (full rounds) or its first
/// element (partial rounds), then multiply by the MDS matrix.
fn reference(inputs: &[Fr]) -> Fr {
    let arity = &CONSTANTS[inputs.len() - 1];
    let t = arity.t;
    let mut state = vec![Fr::ZERO; t];
    state[1..].copy_from_slice(inputs);
    for round in 0..8 + arity.n_rounds_p {
        let full = round < 4 || round >= 4 + arity.n_rounds_p;
        for (index, value) in state.iter_mut().enumerate() {
            *value += arity.c[round * t + index];
            if full || index == 0 {
                *value = value.pow([5]);
            }
        }
        state = (0..t)
            .map(|row| {
                (0..t)
                    .map(|column| arity.m[row][column] * state[column])
                    .sum()
            })
            .collect();
    }
    state[0]
}

/// Deterministic xorshift64 stream of canonical field elements.
struct Stream(u64);

impl Stream {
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
}

/// Elements at the boundaries of the representation: the modulus `r`, the
/// 64-bit limb edges, and `2^254` and `2^255` (`2^254 < r < 2^255`, so the
/// values around `2^255` and `2^256` are reduced modulo `r`).
fn edge_values() -> Vec<Fr> {
    let power = |bit: u64| Fr::from(2_u64).pow([bit]);
    let half = -Fr::ONE * Fr::from(2_u64).inverse().expect("2 is invertible");
    let mut values = vec![
        Fr::ZERO,
        Fr::ONE,
        Fr::from(2_u64),
        -Fr::ONE,
        -Fr::from(2_u64),
        half,
        half + Fr::ONE,
    ];
    for bit in [64, 128, 192, 254, 255, 256] {
        values.extend([power(bit) - Fr::ONE, power(bit), power(bit) + Fr::ONE]);
    }
    values.push(-power(254));
    values.push(-power(255));
    values
}

fn assert_canonical(value: Fr) {
    assert!(
        value.into_bigint() < Fr::MODULUS,
        "output must be a reduced residue"
    );
}

#[test]
fn matches_independent_arithmetic_on_edge_inputs() {
    let edges = edge_values();
    let key = [
        Fr::ONE,
        -Fr::ONE,
        Fr::from(2_u64).pow([254]),
        -Fr::from(2_u64).pow([255]),
    ];
    for arity in 1..=16 {
        let mut cases = Vec::new();
        for &edge in &edges {
            cases.push(vec![edge; arity]);
            if key.contains(&edge) {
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
        for inputs in cases {
            let output = poseidon(&inputs);
            assert_canonical(output);
            assert_eq!(output, reference(&inputs), "arity {arity}, {inputs:?}");
        }
    }
}

#[test]
fn matches_independent_arithmetic_on_random_inputs() {
    let mut stream = Stream(0x243f_6a88_85a3_08d3);
    for arity in 1..=16 {
        for _ in 0..32 {
            let inputs = (0..arity).map(|_| stream.element()).collect::<Vec<_>>();
            let output = poseidon(&inputs);
            assert_canonical(output);
            assert_eq!(output, reference(&inputs), "arity {arity}");
        }
    }
}

#[test]
fn input_order_and_arity_change_the_hash() {
    assert_ne!(
        poseidon(&[Fr::from(1_u64), Fr::from(2_u64)]),
        poseidon(&[Fr::from(2_u64), Fr::from(1_u64)])
    );
    assert_ne!(
        poseidon(&[Fr::ZERO]),
        poseidon(&[Fr::ZERO, Fr::ZERO]),
        "the arity separates otherwise equal inputs"
    );
}
