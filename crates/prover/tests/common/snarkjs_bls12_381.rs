//! snarkjs's BLS12-381 JSON artifacts as arkworks values: the verification key,
//! proofs and public signals that `snarkjs zkey export verificationkey` and
//! `snarkjs groth16 prove` write.
#![allow(dead_code)]

use std::str::FromStr;

use ark_bls12_381::{Bls12_381, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_groth16::{Proof, VerifyingKey};
use serde_json::Value;

pub fn json(text: &str) -> Value {
    serde_json::from_str(text).expect("fixture JSON")
}

fn fq(value: &Value) -> Fq {
    Fq::from_str(value.as_str().expect("decimal string")).expect("canonical Fq")
}

fn fr(value: &Value) -> Fr {
    Fr::from_str(value.as_str().expect("decimal string")).expect("canonical Fr")
}

/// A projective snarkjs G1 point with `z = 1`, checked on the curve and in the
/// subgroup.
fn g1(value: &Value) -> G1Affine {
    assert_eq!(value[2], "1");
    G1Affine::new(fq(&value[0]), fq(&value[1]))
}

fn g2(value: &Value) -> G2Affine {
    assert_eq!(value[2], serde_json::json!(["1", "0"]));
    let coordinate = |pair: &Value| Fq2::new(fq(&pair[0]), fq(&pair[1]));
    G2Affine::new(coordinate(&value[0]), coordinate(&value[1]))
}

/// The verification key in `text`, a `snarkjs zkey export verificationkey` file.
pub fn verifying_key(text: &str) -> VerifyingKey<Bls12_381> {
    let vk = json(text);
    assert_eq!(vk["curve"], "bls12381");
    VerifyingKey {
        alpha_g1: g1(&vk["vk_alpha_1"]),
        beta_g2: g2(&vk["vk_beta_2"]),
        gamma_g2: g2(&vk["vk_gamma_2"]),
        delta_g2: g2(&vk["vk_delta_2"]),
        gamma_abc_g1: vk["IC"].as_array().expect("IC").iter().map(g1).collect(),
    }
}

/// A snarkjs Groth16 proof, which is also what the prover's `proof_json` holds.
pub fn proof(value: &Value) -> Proof<Bls12_381> {
    assert_eq!(value["protocol"], "groth16");
    assert_eq!(value["curve"], "bls12381");
    Proof {
        a: g1(&value["pi_a"]),
        b: g2(&value["pi_b"]),
        c: g1(&value["pi_c"]),
    }
}

/// A snarkjs public-signals array.
pub fn publics(value: &Value) -> Vec<Fr> {
    value.as_array().expect("signals").iter().map(fr).collect()
}
