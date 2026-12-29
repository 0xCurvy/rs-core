//! A BLS12-381 proof at the size of a real circuit: `testdata/bls12-381/large.circom`
//! has 4264 constraints, a QAP domain of 8192 and A, B, C and H queries of more
//! than 4096 points, so the proof runs the batch-affine MSM, and on WASM the SIMD
//! MSM and FFT, which the nine-constraint fixture never reaches.
//!
//! The key is the compact zkey `large.czkey`, the witness comes from the SIGNET
//! graph `large.graph.v1.bin`, and the verification key and the reference proof
//! are snarkjs 0.7.6's.
#![cfg(all(feature = "bls12-381", feature = "compact-zkey"))]

use std::sync::LazyLock;

use ark_bls12_381::{Bls12_381, Fr};
use ark_groth16::{Groth16, prepare_verifying_key};
use curvy_prover::{bls12_381, compact_zkey};

mod common;
use common::snarkjs_bls12_381::{json, proof, publics, verifying_key};

const COMPACT_ZKEY: &[u8] = include_bytes!("../testdata/bls12-381/large.czkey");
const COMPACT_ZKEY_SHA256: &str =
    "5f640f025c1803d9cbde98595e8543f676e06250ef5fb2f370bdc9cb35919724";
const ZKEY_SHA256: &str = "628a4b5792704171ede4d7ff255a351b1101f2764ed5cc00ffc8509d5f4353ea";
const GRAPH: &[u8] = include_bytes!("../testdata/bls12-381/large.graph.v1.bin");
const GRAPH_SHA256: &str = "0e8cd912a3419a0cb62c35b00977ec5a684105d3ac4cc5e2eb943884a2d4895a";
const WTNS: &[u8] = include_bytes!("../testdata/bls12-381/large.wtns");
const INPUT: &str = include_str!("../testdata/bls12-381/large.input.json");
const VK_JSON: &str = include_str!("../testdata/bls12-381/large.vk.json");
const SNARKJS_PROOF: &str = include_str!("../testdata/bls12-381/large.snarkjs-proof.json");
const SNARKJS_PUBLIC: &str = include_str!("../testdata/bls12-381/large.snarkjs-public.json");

/// The batch-affine and SIMD MSM threshold, in points.
const MSM_POINTS: usize = 4096;

static PROVER: LazyLock<bls12_381::ResidentProver> = LazyLock::new(|| {
    bls12_381::ResidentProver::from_compact_artifacts(
        COMPACT_ZKEY,
        COMPACT_ZKEY_SHA256,
        GRAPH,
        GRAPH_SHA256,
    )
    .expect("compact zkey and graph")
});

#[test]
fn the_compact_key_decodes_to_the_snarkjs_zkey_and_every_query_reaches_the_msm_threshold() {
    let header = compact_zkey::describe(COMPACT_ZKEY).expect("describe");
    assert_eq!(header.curve, "bls12-381");

    let zkey = compact_zkey::inflate(COMPACT_ZKEY, header.zkey_bytes).expect("inflate");
    assert_eq!(common::digest(&zkey), ZKEY_SHA256);
    let (key, _) = bls12_381::read_zkey(&mut std::io::Cursor::new(&zkey)).expect("parse");
    assert_eq!(key.vk, verifying_key(VK_JSON));
    for (name, points) in [
        ("A", key.a_query.len()),
        ("B (G1)", key.b_g1_query.len()),
        ("B (G2)", key.b_g2_query.len()),
        ("C", key.l_query.len()),
        ("H", key.h_query.len()),
    ] {
        assert!(points > MSM_POINTS, "the {name} query has {points} points");
    }
    assert!(key.h_query.len().is_power_of_two());
}

/// The graph computes snarkjs's witness, the resident prover's proof verifies
/// under snarkjs's verifying key, and snarkjs's own proof of the same input
/// verifies under the parsed key.
#[test]
fn the_resident_prover_proves_the_large_circuit_and_agrees_with_snarkjs() {
    let prover = &*PROVER;
    assert_eq!(prover.num_constraints(), 4264);
    assert_eq!(prover.num_public(), 2);

    let assignment = bls12_381::read_wtns(WTNS).expect("snarkjs witness");
    assert_eq!(assignment.len(), 4266);
    assert_eq!(prover.calculate_witness_json(INPUT).unwrap(), assignment);

    let signals = publics(&json(SNARKJS_PUBLIC));
    assert_eq!(&assignment[1..3], signals.as_slice());
    assert_eq!(signals[1], Fr::from(11_u64));

    let bundle = prover.prove_json(INPUT).expect("prove and self-verify");
    assert_eq!(json(&bundle.public_signals_json), json(SNARKJS_PUBLIC));
    let pvk = prepare_verifying_key(&verifying_key(VK_JSON));
    let ours = proof(&json(&bundle.proof_json));
    assert!(Groth16::<Bls12_381>::verify_proof(&pvk, &ours, &signals).unwrap());

    let mut altered = signals.clone();
    altered[0] += Fr::from(1_u64);
    assert!(!Groth16::<Bls12_381>::verify_proof(&pvk, &ours, &altered).unwrap());

    let theirs = proof(&json(SNARKJS_PROOF));
    assert!(Groth16::<Bls12_381>::verify_proof(&pvk, &theirs, &signals).unwrap());
}
