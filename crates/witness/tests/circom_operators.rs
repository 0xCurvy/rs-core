//! Every graph operation against circom 2.2.3's WASM witness calculator on edge
//! values. The expected results are in `circom_operators/`, written by its
//! `generate.mjs`.
#![allow(deprecated)]
#![cfg(any(feature = "bn254", feature = "bls12-381"))]
use curvy_witness::{FieldGraph, GraphField, WitnessError, wire};
use sha2::{Digest, Sha256};

/// Outputs `op(a, b)` as signal 1, or the inverse-or-zero node of `a`.
fn graph<F: GraphField>(operation: Option<u8>) -> Vec<u8> {
    let mut bytes = b"SIGNET01".to_vec();
    bytes.extend_from_slice(&1_u16.to_le_bytes());
    bytes.extend_from_slice(&F::FIELD_ID.to_le_bytes());
    bytes.extend_from_slice(&64_u32.to_le_bytes());
    bytes.extend_from_slice(&[0; 32]);
    for count in [4_u32, 2, 2, 3] {
        bytes.extend_from_slice(&count.to_le_bytes());
    }
    for input in 0_u32..3 {
        bytes.push(0);
        bytes.extend_from_slice(&input.to_le_bytes());
    }
    match operation {
        Some(tag) => {
            bytes.extend_from_slice(&[2, tag]);
            bytes.extend_from_slice(&1_u32.to_le_bytes());
            bytes.extend_from_slice(&2_u32.to_le_bytes());
        }
        None => {
            bytes.push(3);
            bytes.extend_from_slice(&1_u32.to_le_bytes());
        }
    }
    for signal in [0_u32, 3] {
        bytes.extend_from_slice(&signal.to_le_bytes());
    }
    for (name, slot) in [("a", 1_u32), ("b", 2)] {
        let hash = name.bytes().fold(0xCBF29CE484222325_u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x100000001B3)
        });
        bytes.extend_from_slice(&hash.to_le_bytes());
        bytes.extend_from_slice(&slot.to_le_bytes());
        bytes.extend_from_slice(&1_u32.to_le_bytes());
    }
    bytes
}

fn operation_tags(name: &str) -> Vec<Option<u8>> {
    let tag = match name {
        "mul" => return vec![Some(wire::MUL), Some(wire::MONTGOMERY_MUL)],
        "inv" => return vec![Some(wire::INV), None],
        "add" => wire::ADD,
        "sub" => wire::SUB,
        "eq" => wire::EQ,
        "neq" => wire::NEQ,
        "lt" => wire::LT,
        "gt" => wire::GT,
        "leq" => wire::LEQ,
        "geq" => wire::GEQ,
        "lor" => wire::LOGICAL_OR,
        "shl" => wire::SHL,
        "shr" => wire::SHR,
        "band" => wire::BIT_AND,
        "neg" => wire::NEG,
        "div" => wire::DIV,
        "mod" => wire::MOD,
        "pow" => wire::POW,
        "land" => wire::LOGICAL_AND,
        "idiv" => wire::INTEGER_DIV,
        "bxor" => wire::BIT_XOR,
        "bor" => wire::BIT_OR,
        other => panic!("unknown operation {other}"),
    };
    vec![Some(tag)]
}

/// A field element as lowercase hexadecimal without leading zeros.
fn hex<F: GraphField>(value: F) -> String {
    let limbs = value.into_bigint().0;
    let full = limbs
        .iter()
        .rev()
        .map(|limb| format!("{limb:016x}"))
        .collect::<String>();
    let trimmed = full.trim_start_matches('0');
    if trimmed.is_empty() {
        "0".into()
    } else {
        trimmed.into()
    }
}

/// The decimal string of a hexadecimal operand, as circuit input.
fn decimal(hex: &str) -> String {
    num_bigint::BigUint::parse_bytes(hex.as_bytes(), 16)
        .unwrap()
        .to_string()
}

fn matches_circom<F: GraphField>(vectors: &str) {
    let mut lines = vectors.lines();
    let operands: Vec<String> = lines.next().unwrap().split(' ').map(decimal).collect();
    let mut checked = 0;
    for line in lines {
        let mut fields = line.split(' ');
        let name = fields.next().unwrap();
        let expected: Vec<&str> = fields.collect();
        assert_eq!(expected.len(), operands.len() * operands.len(), "{name}");
        for tag in operation_tags(name) {
            let bytes = graph::<F>(tag);
            let digest: String = Sha256::digest(&bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            let graph = FieldGraph::<F>::from_bytes(&bytes, &digest).unwrap();
            #[cfg(feature = "sage")]
            let sage =
                curvy_witness::sage::FieldSageGraph::<F>::from_bytes(&bytes, &digest).unwrap();
            let pairs = operands
                .iter()
                .flat_map(|a| operands.iter().map(move |b| (a, b)));
            for ((a, b), expected) in pairs.zip(&expected) {
                let input = format!(r#"{{"a":"{a}","b":"{b}"}}"#);
                let results = [
                    graph.calculate_json(&input),
                    #[cfg(feature = "sage")]
                    sage.calculate_json(&input),
                ];
                for result in results {
                    let actual = match result {
                        Ok(assignment) => hex(assignment[1]),
                        Err(WitnessError::DivisionByZero(_)) => "trap".into(),
                        Err(error) => error.to_string(),
                    };
                    assert_eq!(actual, *expected, "{name} {tag:?}: a = {a}, b = {b}");
                    checked += 1;
                }
            }
        }
    }
    assert!(checked >= 22 * 256);
}

#[cfg(feature = "bn254")]
#[test]
fn bn254_operations_match_circom() {
    matches_circom::<ark_bn254::Fr>(include_str!("circom_operators/bn254.txt"));
}

#[cfg(feature = "bls12-381")]
#[test]
fn bls12_381_operations_match_circom() {
    matches_circom::<ark_bls12_381::Fr>(include_str!("circom_operators/bls12-381.txt"));
}
