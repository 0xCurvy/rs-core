//! No proving path frees a heap block that still holds a private witness value,
//! in Montgomery or canonical form.
//!
//! Keep this binary to one `#[test]`: the allocator watches every thread.
#![allow(deprecated)]
#![cfg(any(feature = "bn254", feature = "bls12-381"))]
use std::io::Cursor;

use ark_ff::{BigInteger, Field, PrimeField};
use curvy_prover::{CircomCurve, Groth16Prover, ResidentGroth16Prover};

mod common;
#[path = "common/heap.rs"]
mod heap;

#[global_allocator]
static ALLOCATOR: heap::Scanning = heap::Scanning;

/// A private input wide enough not to appear by chance.
const SECRET: &str = "987654321098765432109876543210987654321";

struct Circuit {
    zkey: &'static [u8],
    graph: Vec<u8>,
    input: String,
}

fn patterns<E: CircomCurve>() -> [[u8; 32]; 2] {
    let secret = SECRET
        .parse::<num_bigint::BigUint>()
        .map(|value| E::ScalarField::from_le_bytes_mod_order(&value.to_bytes_le()))
        .unwrap();
    // The in-memory form of a field element is its Montgomery representation,
    // which is the canonical form of `secret * 2^256`.
    let montgomery = secret * E::ScalarField::from(2_u64).pow([256_u64]);
    [secret, montgomery].map(|value| value.into_bigint().to_bytes_le().try_into().unwrap())
}

fn check<E: CircomCurve>(circuit: &Circuit) {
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
    let assignment = resident.calculate_witness_json(&circuit.input).unwrap();
    let wtns = wtns(&assignment);

    let none = |path: &str, work: &mut dyn FnMut()| {
        assert_eq!(heap::freed_with_secret(work), 0, "{path}");
    };
    none("the scan itself", &mut || drop(Vec::<u8>::new()));
    assert_eq!(
        heap::freed_with_secret(|| drop(std::hint::black_box(assignment.clone()))),
        1,
        "the scan must find an unwiped copy"
    );
    none("resident json", &mut || {
        resident.prove_json(&circuit.input).unwrap();
    });
    none("assignment", &mut || {
        prover.prove_assignment(&assignment).unwrap();
    });
    none("wtns", &mut || {
        prover.prove_wtns(&wtns).unwrap();
    });

    #[cfg(feature = "sparrow")]
    {
        use curvy_prover::sparrow::StreamingGroth16Prover;
        use curvy_prover::sparrow::manifest::ZkeyChunkManifest;

        for (window_bits, msm_chunk_points) in [(13, 65_536), (5, 3)] {
            let streaming = StreamingGroth16Prover::<E>::from_signet_bytes(
                &circuit.graph,
                &graph_sha256,
                &zkey_sha256,
                curvy_witness::Limits::client(),
                curvy_prover::StreamingConfig {
                    window_bits,
                    msm_chunk_points,
                    ..Default::default()
                },
            )
            .unwrap();
            none("streaming json", &mut || {
                streaming
                    .prove_json(&circuit.input, &mut Cursor::new(circuit.zkey))
                    .unwrap();
            });
            none("streaming assignment", &mut || {
                streaming
                    .prove_assignment(&assignment, &mut Cursor::new(circuit.zkey))
                    .unwrap();
            });
            let (manifest, pin) =
                ZkeyChunkManifest::generate(&mut Cursor::new(circuit.zkey), 64 * 1024).unwrap();
            none("streaming manifest", &mut || {
                streaming
                    .prove_json_with_manifest(
                        &circuit.input,
                        &mut Cursor::new(circuit.zkey),
                        &manifest,
                        &pin,
                    )
                    .unwrap();
            });
            // An abandoned stream wipes what it holds.
            none("streaming abort", &mut || {
                let mut builder = curvy_prover::sparrow::StreamingGroth16ProofBuilder::<E>::new(
                    assignment.clone(),
                    &zkey_sha256,
                    Default::default(),
                )
                .unwrap();
                builder.begin_zkey(&circuit.zkey[..12]).unwrap();
            });
        }
    }
    let _ = Cursor::new(());
}

/// The assignment as a snarkjs witness file.
fn wtns<F: PrimeField>(assignment: &[F]) -> Vec<u8> {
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

#[test]
fn proving_frees_no_private_witness_value() {
    #[allow(unused_mut)]
    let mut patterns: Vec<[u8; 32]> = Vec::new();
    #[cfg(feature = "bn254")]
    patterns.extend(self::patterns::<ark_bn254::Bn254>());
    #[cfg(feature = "bls12-381")]
    patterns.extend(self::patterns::<ark_bls12_381::Bls12_381>());
    heap::set_patterns(patterns);

    #[cfg(feature = "bn254")]
    check::<ark_bn254::Bn254>(&Circuit {
        zkey: include_bytes!("../testdata/multiplier.zkey"),
        graph: common::multiplier_graph(),
        input: format!(r#"{{"a":"{SECRET}","b":"11"}}"#),
    });
    #[cfg(feature = "bls12-381")]
    check::<ark_bls12_381::Bls12_381>(&Circuit {
        zkey: include_bytes!("../testdata/bls12-381/fixture.zkey"),
        graph: common::bls12_381_fixture_graph(),
        input: format!(r#"{{"x":"{SECRET}","y":"11"}}"#),
    });
}
