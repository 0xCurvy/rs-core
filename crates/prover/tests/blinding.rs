//! Every proof is blinded with fresh scalars: proving one witness again changes
//! `A`, `B` and `C`, on every path that makes a proof.
//!
//! `A` depends on the blinding scalar `r` and not on `s`, and `B` on `s` and
//! not on `r`, so distinct `A`s and distinct `B`s show both drawn anew.
//!
//! Two proofs of one witness differ by `A - A' = (r - r') delta_1` and
//! `B - B' = (s - s') delta_2`, so `e(A - A', delta_2) = e(delta_1, B - B')`
//! exactly when `r - r' = s - s'`, as when one scalar serves as both.
#![allow(deprecated)]
#![cfg(any(feature = "bn254", feature = "bls12-381"))]
use std::collections::HashSet;
use std::io::Cursor;

use ark_ec::pairing::Pairing;
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::PrimeField;
use curvy_prover::{CircomCurve, Groth16Prover, ResidentGroth16Prover, proof_to_snarkjs_json};

mod common;

const PROOFS: usize = 4;

/// `A` and `B` of a proof in snarkjs JSON, and `delta` of the key in both groups.
struct Key<E: Pairing> {
    delta_g1: E::G1Affine,
    delta_g2: E::G2Affine,
    points: fn(&serde_json::Value) -> (E::G1Affine, E::G2Affine),
}

macro_rules! points {
    ($name:ident, $curve:ident) => {
        fn $name(proof: &serde_json::Value) -> ($curve::G1Affine, $curve::G2Affine) {
            let number =
                |value: &serde_json::Value| value.as_str().unwrap().parse::<$curve::Fq>().unwrap();
            let pair =
                |value: &serde_json::Value| $curve::Fq2::new(number(&value[0]), number(&value[1]));
            (
                $curve::G1Affine::new(number(&proof["pi_a"][0]), number(&proof["pi_a"][1])),
                $curve::G2Affine::new(pair(&proof["pi_b"][0]), pair(&proof["pi_b"][1])),
            )
        }
    };
}

#[cfg(feature = "bn254")]
points!(bn254_points, ark_bn254);
#[cfg(feature = "bls12-381")]
points!(bls12_381_points, ark_bls12_381);

fn distinct<E: Pairing>(key: &Key<E>, path: &str, mut prove: impl FnMut() -> String) {
    let mut points = ["pi_a", "pi_b", "pi_c"].map(|name| (name, HashSet::new()));
    let mut previous = None;
    for _ in 0..PROOFS {
        let proof: serde_json::Value = serde_json::from_str(&prove()).unwrap();
        for (name, seen) in &mut points {
            assert!(
                seen.insert(proof[*name].to_string()),
                "{path}: {name} repeats"
            );
        }
        let (a, b) = (key.points)(&proof);
        if let Some((last_a, last_b)) = previous.replace((a, b)) {
            let last_a: E::G1Affine = last_a;
            let delta_a = (last_a.into_group() - a).into_affine();
            let delta_b = (last_b.into_group() - b).into_affine();
            assert!(
                E::pairing(delta_a, key.delta_g2) != E::pairing(key.delta_g1, delta_b),
                "{path}: r and s are one scalar"
            );
        }
    }
}

struct Circuit {
    zkey: &'static [u8],
    graph: Vec<u8>,
    input: &'static str,
}

fn check<E: CircomCurve>(circuit: &Circuit, key: &Key<E>) {
    let zkey_sha256 = common::digest(circuit.zkey);
    let graph_sha256 = common::digest(&circuit.graph);
    let prover = Groth16Prover::<E>::from_zkey_bytes(circuit.zkey, &zkey_sha256).unwrap();
    let resident = ResidentGroth16Prover::<E>::from_artifacts(
        circuit.zkey,
        &zkey_sha256,
        &circuit.graph,
        &graph_sha256,
    )
    .unwrap();
    let assignment = resident.calculate_witness_json(circuit.input).unwrap();
    let wtns = wtns(&assignment);

    distinct(key, "prove", || {
        proof_to_snarkjs_json::<E>(&prover.prove(&assignment).unwrap())
    });
    distinct(key, "prove_assignment", || {
        prover.prove_assignment(&assignment).unwrap().proof_json
    });
    distinct(key, "prove_wtns", || {
        prover.prove_wtns(&wtns).unwrap().proof_json
    });
    distinct(key, "resident prove_json", || {
        resident.prove_json(circuit.input).unwrap().proof_json
    });

    #[cfg(feature = "sparrow")]
    {
        use curvy_prover::sparrow::StreamingGroth16Prover;
        use curvy_prover::sparrow::manifest::ZkeyChunkManifest;

        let streaming = StreamingGroth16Prover::<E>::from_signet_bytes(
            &circuit.graph,
            &graph_sha256,
            &zkey_sha256,
            curvy_witness::Limits::client(),
            Default::default(),
        )
        .unwrap();
        distinct(key, "streaming prove_json", || {
            streaming
                .prove_json(circuit.input, &mut Cursor::new(circuit.zkey))
                .unwrap()
                .proof_json
        });
        distinct(key, "streaming prove_assignment", || {
            streaming
                .prove_assignment(&assignment, &mut Cursor::new(circuit.zkey))
                .unwrap()
                .proof_json
        });
        let (manifest, pin) =
            ZkeyChunkManifest::generate(&mut Cursor::new(circuit.zkey), 64 * 1024).unwrap();
        distinct(key, "streaming with manifest", || {
            streaming
                .prove_json_with_manifest(
                    circuit.input,
                    &mut Cursor::new(circuit.zkey),
                    &manifest,
                    &pin,
                )
                .unwrap()
                .proof_json
        });
    }
}

/// The assignment as a snarkjs witness file.
fn wtns<F: PrimeField>(assignment: &[F]) -> Vec<u8> {
    use ark_ff::BigInteger;

    let count = assignment.len() as u32;
    let mut bytes = b"wtns".to_vec();
    bytes.extend_from_slice(&2_u32.to_le_bytes());
    bytes.extend_from_slice(&2_u32.to_le_bytes());
    bytes.extend_from_slice(&1_u32.to_le_bytes());
    bytes.extend_from_slice(&40_u64.to_le_bytes());
    bytes.extend_from_slice(&32_u32.to_le_bytes());
    bytes.extend_from_slice(&F::MODULUS.to_bytes_le());
    bytes.extend_from_slice(&count.to_le_bytes());
    bytes.extend_from_slice(&2_u32.to_le_bytes());
    bytes.extend_from_slice(&(u64::from(count) * 32).to_le_bytes());
    for value in assignment {
        bytes.extend_from_slice(&value.into_bigint().to_bytes_le());
    }
    bytes
}

#[cfg(feature = "bn254")]
fn multiplier() -> Circuit {
    Circuit {
        zkey: include_bytes!("../testdata/multiplier.zkey"),
        graph: common::multiplier_graph(),
        input: r#"{"a":"3","b":"11"}"#,
    }
}

#[cfg(feature = "bn254")]
fn multiplier_key() -> Key<ark_bn254::Bn254> {
    let zkey = multiplier().zkey;
    let (key, _) = curvy_prover::zkey::read_zkey(&mut Cursor::new(zkey)).unwrap();
    Key {
        delta_g1: key.delta_g1,
        delta_g2: key.vk.delta_g2,
        points: bn254_points,
    }
}

#[cfg(feature = "bn254")]
#[test]
fn bn254_proofs_are_blinded_on_every_path() {
    check::<ark_bn254::Bn254>(&multiplier(), &multiplier_key());
}

#[cfg(all(feature = "bn254", feature = "scratch"))]
#[test]
fn bn254_workspace_proofs_are_blinded() {
    let circuit = multiplier();
    let zkey_sha256 = common::digest(circuit.zkey);
    let graph_sha256 = common::digest(&circuit.graph);
    let resident = curvy_prover::ResidentProver::from_artifacts(
        circuit.zkey,
        &zkey_sha256,
        &circuit.graph,
        &graph_sha256,
    )
    .unwrap();
    let prover = curvy_prover::Prover::from_zkey_bytes(circuit.zkey, &zkey_sha256).unwrap();
    let assignment = resident.calculate_witness_json(circuit.input).unwrap();
    let key = multiplier_key();
    let mut workspace = curvy_prover::ProofWorkspace::new(1 << 20);
    let mut witness = curvy_witness::WitnessWorkspace::new(1 << 20);

    distinct(&key, "prove_with_workspace", || {
        proof_to_snarkjs_json::<ark_bn254::Bn254>(
            &prover
                .prove_with_workspace(&assignment, &mut workspace)
                .unwrap(),
        )
    });
    distinct(&key, "prove_json_with_workspace", || {
        resident
            .prove_json_with_workspace(circuit.input, &mut witness, &mut workspace)
            .unwrap()
            .proof_json
    });
}

#[cfg(feature = "bls12-381")]
#[test]
fn bls12_381_proofs_are_blinded_on_every_path() {
    let zkey = include_bytes!("../testdata/bls12-381/fixture.zkey");
    let (key, _) = curvy_prover::bls12_381::read_zkey(&mut Cursor::new(zkey)).unwrap();
    check::<ark_bls12_381::Bls12_381>(
        &Circuit {
            zkey,
            graph: common::bls12_381_fixture_graph(),
            input: r#"{"x":"3","y":"11"}"#,
        },
        &Key {
            delta_g1: key.delta_g1,
            delta_g2: key.vk.delta_g2,
            points: bls12_381_points,
        },
    );
}
