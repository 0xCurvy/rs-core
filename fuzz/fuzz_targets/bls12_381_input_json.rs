#![no_main]
//! The streaming JSON and decimal boundary against BLS12-381 graphs: the
//! authenticated fixture graph (`x`, `y`) and a built-in graph with scalar, one-
//! and two-dimensional array inputs.
//!
//! Both evaluators must accept the same inputs and compute the same witness or
//! fail with the same error. Errors never repeat an object input or a planted
//! `PRIVATE` sentinel outside an echoed signal name, and echoed names stay
//! within 128 bytes.
use curvy_witness::bls12_381::{SageGraph, WitnessGraph};
use curvy_witness::{WitnessError, wire};
use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};
use std::sync::LazyLock;

const FIXTURE: &[u8] =
    include_bytes!("../../crates/prover/testdata/bls12-381/fixture.graph.v1.bin");

fn pin(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn fnv1a(value: &str) -> u64 {
    value.bytes().fold(0xCBF29CE484222325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x100000001B3)
    })
}

/// Both evaluators over one artifact.
struct Graphs {
    graph: WitnessGraph,
    sage: SageGraph,
}

fn graphs(bytes: &[u8]) -> Graphs {
    let pin = pin(bytes);
    Graphs {
        graph: WitnessGraph::from_bytes(bytes, &pin).unwrap(),
        sage: SageGraph::from_bytes(bytes, &pin).unwrap(),
    }
}

static FIXTURE_GRAPHS: LazyLock<Graphs> = LazyLock::new(|| graphs(FIXTURE));

// Scalar `a`, one-dimensional `b[3]` and two-dimensional `c[2][2]`, so lengths,
// nesting and flattening are exercised beyond the scalar-only fixture.
static ARRAYS: LazyLock<Graphs> = LazyLock::new(|| {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(wire::MAGIC);
    bytes.extend_from_slice(&wire::FORMAT_VERSION_V1.to_le_bytes());
    bytes.extend_from_slice(&wire::FIELD_BLS12_381_FR.to_le_bytes());
    bytes.extend_from_slice(&wire::HEADER_SIZE.to_le_bytes());
    bytes.extend_from_slice(&[0; 32]);
    for count in [10_u32, 10, 3, 9] {
        bytes.extend_from_slice(&count.to_le_bytes());
    }
    for input in 0_u32..9 {
        bytes.push(0);
        bytes.extend_from_slice(&input.to_le_bytes());
    }
    bytes.extend_from_slice(&[2, wire::MUL]);
    bytes.extend_from_slice(&1_u32.to_le_bytes());
    bytes.extend_from_slice(&8_u32.to_le_bytes());
    for output in [0_u32, 9, 1, 2, 3, 4, 5, 6, 7, 8] {
        bytes.extend_from_slice(&output.to_le_bytes());
    }
    for (name, signal, size) in [("a", 1_u32, 1_u32), ("b", 2, 3), ("c", 5, 4)] {
        bytes.extend_from_slice(&fnv1a(name).to_le_bytes());
        bytes.extend_from_slice(&signal.to_le_bytes());
        bytes.extend_from_slice(&size.to_le_bytes());
    }
    graphs(&bytes)
});

/// Errors never repeat input values. Signal names (keys) are the one thing they
/// may echo, and only up to 128 bytes.
fn check_redaction(json: &str, error: &WitnessError) {
    let message = error.to_string();
    // Only an echoed key can contain `{`, and never followed by the rest of an
    // object, so an object input can never appear whole in an error.
    if json.starts_with('{') {
        assert!(
            !message.contains(json),
            "error repeats the input: {message:?}"
        );
    }
    let echoed = match error {
        WitnessError::UnknownInput(name)
        | WitnessError::InputLength { name, .. }
        | WitnessError::InvalidInputValue { name }
        | WitnessError::DuplicateInput { name } => Some(name),
        _ => None,
    };
    let unechoed = match echoed {
        Some(name) => {
            assert!(name.len() <= 128, "error echoes an oversized key");
            message.replacen(&format!("{name:?}"), "", 1)
        }
        None => message,
    };
    // Seeds plant this sentinel in values; mutations keep it in many positions.
    assert!(
        !unechoed.contains("PRIVATE"),
        "error repeats an input value: {unechoed:?}"
    );
}

fuzz_target!(|data: &[u8]| {
    if data.len() <= 65536 {
        if let Ok(json) = std::str::from_utf8(data) {
            for graphs in [&*FIXTURE_GRAPHS, &*ARRAYS] {
                let evaluated = graphs.graph.calculate_json(json);
                let compiled = graphs.sage.calculate_json(json);
                assert_eq!(
                    evaluated.as_ref().map_err(ToString::to_string),
                    compiled.as_ref().map_err(ToString::to_string),
                    "the evaluators disagree"
                );
                match evaluated {
                    Ok(assignment) => assert_eq!(assignment.len(), graphs.graph.assignment_size()),
                    Err(error) => check_redaction(json, &error),
                }
            }
        }
    }
});
