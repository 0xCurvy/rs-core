//! Poseidon over the BLS12-381 scalar field (feature `poseidon-bls12-381`): the
//! reference script's test vectors, and golden-vector parity with
//! curvy-monorepo `packages/zk-circuits/src/bls12-381/poseidon.ts` for every
//! arity 1..=16 (`testdata/poseidon_bls12_381_vectors.json`, written by that
//! package's `scripts/bls12-381/emit-poseidon-vectors.ts`).
#![cfg(feature = "poseidon-bls12-381")]

use std::str::FromStr;

use ark_ff::{BigInteger, PrimeField};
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
