#![no_main]
//! Graphs built from the fuzz input over BLS12-381, encoded as SIGNET versions 1
//! and 2.
//!
//! The encoder takes a constant exactly when it is below the graph's field
//! modulus, so constants between BN254's modulus and BLS12-381's go into a
//! BLS12-381 graph only; where both fields take a graph, the two artifacts differ
//! in the header's field identifier alone. The two body versions must transcode
//! into each other byte for byte, be accepted or refused together with the same
//! error, and evaluate to the same assignment - or fail at the same node - in
//! both BLS12-381 evaluators, raw and zstd-compressed. The BN254 evaluators
//! refuse every one of them.
#![allow(deprecated)]
use curvy_signet::postcard::{ALL_OPERATIONS, Graph, InputMapping, Node};
use curvy_signet::{Envelope, Field, FormatVersion, encode_for, transcode};
use curvy_witness::Limits;
use curvy_witness::bls12_381::{SageGraph, WitnessGraph};
use libfuzzer_sys::arbitrary::{Result, Unstructured};
use libfuzzer_sys::fuzz_target;
use ruint::aliases::U256;
use sha2::{Digest, Sha256};

const MAX_NODES: usize = 96;
const MAX_SIGNALS: usize = 48;

fn fnv1a(value: &str) -> u64 {
    value.bytes().fold(0xCBF2_9CE4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01B3)
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn modulus(field: Field) -> U256 {
    U256::from_le_bytes(field.modulus_le())
}

fn limits() -> Limits {
    let mut limits = Limits::client();
    limits.graph_bytes = 65536;
    limits.compressed_graph_bytes = 65536;
    // ruzstd's fastest level declares a 128 KiB window.
    limits.zstd_window_bytes = 128 * 1024;
    limits.nodes = MAX_NODES + 1;
    limits.signals = MAX_SIGNALS + 1;
    limits.input_mappings = 4;
    limits.input_values = 64;
    limits
}

/// A scalar: small, at either modulus, at the BLS12-381 field's top, or any 32
/// bytes - so the encoder also meets constants at or above a modulus, which it
/// must refuse alike.
fn scalar(u: &mut Unstructured) -> Result<U256> {
    let (bls, bn254) = (modulus(Field::Bls12_381), modulus(Field::Bn254));
    Ok(match u.int_in_range(0..=5)? {
        0 => U256::from(u.int_in_range(0..=300_u64)?),
        1 => bls - U256::from(u.int_in_range(0..=300_u64)?),
        2 => bn254 - U256::from(u.int_in_range(0..=300_u64)?),
        3 => bn254 + U256::from(u.int_in_range(0..=300_u64)?),
        4 => U256::from_le_bytes(u.arbitrary::<[u8; 32]>()?),
        _ => U256::from_le_bytes(u.arbitrary::<[u8; 32]>()?) % bls,
    })
}

fn graph_and_input(u: &mut Unstructured) -> Result<(Graph, String)> {
    let width = u.int_in_range(1..=4_usize)?;
    let buffer = 1 + width + usize::from(u.arbitrary::<bool>()?);
    let mut nodes = vec![Node::Constant(U256::from(1_u64))];
    for index in 1..=u.int_in_range(0..=MAX_NODES - 1)? {
        nodes.push(match u.int_in_range(0..=9)? {
            0 | 1 => Node::Input(u.choose_index(buffer)?),
            2 => Node::Constant(scalar(u)?),
            3 => Node::Bbf(format!("bbf_inv_{index}"), vec![u.choose_index(index)?]),
            _ => Node::Op(
                *u.choose(&ALL_OPERATIONS)?,
                u.choose_index(index)?,
                u.choose_index(index)?,
            ),
        });
    }
    let mut signals = Vec::new();
    for _ in 0..u.int_in_range(1..=MAX_SIGNALS)? {
        signals.push(u.choose_index(nodes.len())?);
    }
    let graph = Graph {
        nodes,
        signals,
        input_mapping: vec![InputMapping {
            hash: fnv1a("x"),
            signal_id: 1,
            signal_size: width as u64,
        }],
    };
    let mut values = Vec::new();
    for _ in 0..width {
        values.push(if u.ratio(1, 8)? {
            format!("\"-{}\"", u.int_in_range(0..=1000_u32)?)
        } else {
            format!("\"{}\"", scalar(u)? % modulus(Field::Bls12_381))
        });
    }
    Ok((graph, format!("{{\"x\":[{}]}}", values.join(","))))
}

/// Acceptance and every BLS12-381 evaluator's outcome, as comparable strings.
fn outcome(bytes: &[u8], input: &str) -> std::result::Result<String, String> {
    let pin = hex(&Sha256::digest(bytes));
    let graph = WitnessGraph::from_bytes_with_limits(bytes, &pin, limits());
    let sage = SageGraph::from_bytes_with_limits(bytes, &pin, limits());
    assert_eq!(
        graph.as_ref().map(|_| ()).map_err(|e| e.to_string()),
        sage.as_ref().map(|_| ()).map_err(|e| e.to_string()),
        "the evaluators disagree on acceptance"
    );
    // A BLS12-381 artifact is no BN254 artifact, whatever its body.
    assert!(
        curvy_witness::WitnessGraph::from_bytes_with_limits(bytes, &pin, limits()).is_err(),
        "the BN254 evaluator accepted a BLS12-381 artifact"
    );
    assert!(
        curvy_witness::sage::SageGraph::from_bytes_with_limits(bytes, &pin, limits()).is_err(),
        "the BN254 SAGE evaluator accepted a BLS12-381 artifact"
    );
    let (graph, sage) = (graph.map_err(|e| e.to_string())?, sage.expect("accepted"));
    let assignment = graph.calculate_json(input).map_err(|e| e.to_string());
    assert_eq!(
        sage.calculate_json(input).map_err(|e| e.to_string()),
        assignment,
        "SAGE evaluates differently"
    );
    Ok(format!("{assignment:?}"))
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let Ok((graph, input)) = graph_and_input(&mut u) else {
        return;
    };
    let envelope = if data.first().is_some_and(|b| b & 1 == 1) {
        Envelope::Cvywit
    } else {
        Envelope::Signet
    };
    let encode = |version, field| encode_for(&graph, [0x5E; 32], envelope, version, field);
    let below = |field: Field| {
        graph
            .nodes
            .iter()
            .all(|node| !matches!(node, Node::Constant(value) if *value >= modulus(field)))
    };

    // A constant at or above the field's modulus is refused, in either version.
    for field in [Field::Bls12_381, Field::Bn254] {
        for version in [FormatVersion::V1, FormatVersion::V2] {
            assert_eq!(
                encode(version, field).is_ok(),
                below(field),
                "the encoder's bound is not {field:?}'s modulus"
            );
        }
    }
    if let (Ok(bls), Ok(bn254)) = (
        encode(FormatVersion::V1, Field::Bls12_381),
        encode(FormatVersion::V1, Field::Bn254),
    ) {
        assert_eq!(bls[..10], bn254[..10]);
        assert_eq!(
            bls[12..],
            bn254[12..],
            "the fields' artifacts differ beyond the header's field"
        );
        assert_ne!(bls[10..12], bn254[10..12]);
    }

    let (v1, v2) = match (
        encode(FormatVersion::V1, Field::Bls12_381),
        encode(FormatVersion::V2, Field::Bls12_381),
    ) {
        (Ok(v1), Ok(v2)) => (v1, v2),
        (Err(v1), Err(v2)) => {
            assert_eq!(
                v1.to_string(),
                v2.to_string(),
                "the encoder refused differently"
            );
            return;
        }
        (v1, v2) => panic!(
            "the encoder refused one version only: {:?} / {:?}",
            v1.err(),
            v2.err()
        ),
    };

    assert_eq!(transcode(&v1, FormatVersion::V2).expect("transcode v1"), v2);
    assert_eq!(transcode(&v2, FormatVersion::V1).expect("transcode v2"), v1);

    let expected = outcome(&v1, &input);
    assert_eq!(
        outcome(&v2, &input),
        expected,
        "version 2 differs from version 1"
    );
    if data.last().is_some_and(|b| b & 1 == 1) {
        let compressed = ruzstd::encoding::compress_to_vec(
            v2.as_slice(),
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        assert_eq!(
            outcome(&compressed, &input),
            expected,
            "compressed version 2 differs"
        );
    }
});
