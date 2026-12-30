//! BLS12-381 graphs: the header names the field, constants are bounded by its
//! modulus, and each field's evaluators refuse the other field's graphs and
//! compiled SAGE programs.
#![allow(deprecated)]

use curvy_signet::postcard::{Graph, InputMapping, Node, Operation};
use curvy_signet::reseal::describe;
use curvy_signet::{Envelope, Field, FormatVersion, SignetError, encode_for, hex};
#[cfg(feature = "bn254")]
use curvy_witness::sage::SageGraph;
#[cfg(feature = "bn254")]
use curvy_witness::{WitnessError, WitnessGraph};
use curvy_witness::{bls12_381, wire};
use num_bigint::BigUint;
use ruint::aliases::U256;
use sha2::{Digest, Sha256};

fn fnv1a(value: &str) -> u64 {
    value.bytes().fold(0xCBF2_9CE4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01B3)
    })
}

fn modulus(field: Field) -> U256 {
    U256::from_le_bytes(field.modulus_le())
}

/// `out = x * c`, with `c` a constant node.
fn graph(constant: U256) -> Graph {
    Graph {
        nodes: vec![
            Node::Constant(U256::from(1_u64)),
            Node::Input(1),
            Node::Constant(constant),
            Node::Op(Operation::Mul, 1, 2),
        ],
        signals: vec![0, 3, 1],
        input_mapping: vec![InputMapping {
            hash: fnv1a("x"),
            signal_id: 1,
            signal_size: 1,
        }],
    }
}

fn pin(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Every field the build has.
const FIELDS: &[Field] = &[
    #[cfg(feature = "bn254")]
    Field::Bn254,
    Field::Bls12_381,
];

#[test]
fn the_header_names_the_field_and_describe_reads_it() {
    for version in [FormatVersion::V1, FormatVersion::V2] {
        for &field in FIELDS {
            let bytes = encode_for(
                &graph(U256::from(5_u64)),
                [1; 32],
                Envelope::Signet,
                version,
                field,
            )
            .expect("encode");
            assert_eq!(u16::from_le_bytes([bytes[10], bytes[11]]), field.tag());
            assert_eq!(describe(&bytes).expect("describe").field, field);
        }
    }
    assert_eq!(Field::Bls12_381.tag(), wire::FIELD_BLS12_381_FR);
    assert_eq!(Field::from_tag(3), None);
    assert!(matches!(
        Field::parse("bls12381"),
        Err(SignetError::UnknownField(_))
    ));
}

/// A constant between the two moduli is a BLS12-381 scalar but not a BN254
/// one; each field's modulus itself is refused.
#[cfg(feature = "bn254")]
#[test]
fn constants_are_bounded_by_the_graphs_field() {
    let between = modulus(Field::Bn254) + U256::from(7_u64);
    assert!(between < modulus(Field::Bls12_381));
    for (field, constant, accepted) in [
        (Field::Bn254, between, false),
        (Field::Bls12_381, between, true),
        (Field::Bls12_381, modulus(Field::Bls12_381), false),
        (
            Field::Bls12_381,
            modulus(Field::Bls12_381) - U256::from(1_u64),
            true,
        ),
    ] {
        let result = encode_for(
            &graph(constant),
            [1; 32],
            Envelope::Signet,
            FormatVersion::V1,
            field,
        );
        assert_eq!(result.is_ok(), accepted, "{field:?} constant {constant}");
        if !accepted {
            assert!(matches!(
                result,
                Err(SignetError::NonCanonicalConstant { index: 2 })
            ));
        }
    }
}

#[test]
fn a_bls12_381_graph_evaluates_over_its_field() {
    // Above BN254's modulus.
    let between = modulus(Field::Bls12_381) - U256::from(7_u64);
    let bytes = encode_for(
        &graph(between),
        [1; 32],
        Envelope::Signet,
        FormatVersion::V2,
        Field::Bls12_381,
    )
    .expect("encode");
    let graph = bls12_381::WitnessGraph::from_bytes(&bytes, &pin(&bytes)).expect("BLS12-381 graph");
    assert_eq!(graph.metadata().field_identifier, wire::FIELD_BLS12_381_FR);
    let assignment = graph.calculate_json(r#"{"x":"3"}"#).expect("evaluate");

    let p = BigUint::from_bytes_le(&Field::Bls12_381.modulus_le());
    let c = BigUint::from_bytes_le(&between.to_le_bytes::<32>());
    let expected = (c * 3_u32) % p;
    use ark_ff::{BigInteger, PrimeField};
    assert_eq!(
        BigUint::from_bytes_le(&assignment[1].into_bigint().to_bytes_le()),
        expected
    );
    assert_eq!(assignment[2], ark_bls12_381::Fr::from(3_u64));

    let sage = bls12_381::SageGraph::from_bytes(&bytes, &pin(&bytes)).expect("SAGE");
    assert_eq!(
        sage.calculate_json(r#"{"x":"3"}"#).expect("SAGE evaluates"),
        assignment
    );
}

#[cfg(feature = "bn254")]
#[test]
fn each_fields_evaluators_refuse_the_other_fields_graphs() {
    let bn254 = encode_for(
        &graph(U256::from(5_u64)),
        [1; 32],
        Envelope::Signet,
        FormatVersion::V1,
        Field::Bn254,
    )
    .expect("encode");
    let bls = encode_for(
        &graph(U256::from(5_u64)),
        [1; 32],
        Envelope::Signet,
        FormatVersion::V1,
        Field::Bls12_381,
    )
    .expect("encode");
    assert!(matches!(
        WitnessGraph::from_bytes(&bls, &pin(&bls)),
        Err(WitnessError::UnsupportedField(wire::FIELD_BLS12_381_FR))
    ));
    assert!(matches!(
        SageGraph::from_bytes(&bls, &pin(&bls)),
        Err(WitnessError::UnsupportedField(wire::FIELD_BLS12_381_FR))
    ));
    assert!(matches!(
        bls12_381::WitnessGraph::from_bytes(&bn254, &pin(&bn254)),
        Err(WitnessError::UnsupportedField(wire::FIELD_BN254_FR))
    ));
    assert!(matches!(
        bls12_381::SageGraph::from_bytes(&bn254, &pin(&bn254)),
        Err(WitnessError::UnsupportedField(wire::FIELD_BN254_FR))
    ));
}

/// A compiled SAGE program names its field in its magic, `SAGEPC01` for
/// BN254 and `SAGEPB01` for BLS12-381.
#[cfg(feature = "bn254")]
#[test]
fn compiled_sage_programs_load_only_as_their_field() {
    for (field, magic) in [(Field::Bn254, b"SAGEPC01"), (Field::Bls12_381, b"SAGEPB01")] {
        let bytes = encode_for(
            &graph(U256::from(5_u64)),
            [1; 32],
            Envelope::Signet,
            FormatVersion::V1,
            field,
        )
        .expect("encode");
        let graph_pin = pin(&bytes);
        let program = match field {
            Field::Bn254 => SageGraph::from_bytes(&bytes, &graph_pin)
                .unwrap()
                .to_compiled_bytes(),
            Field::Bls12_381 => bls12_381::SageGraph::from_bytes(&bytes, &graph_pin)
                .unwrap()
                .to_compiled_bytes(),
        }
        .expect("compile");
        assert_eq!(&program[..8], magic);
        let program_pin = pin(&program);
        let as_bn254 = SageGraph::from_compiled_bytes(&program, &program_pin, &graph_pin);
        let as_bls = bls12_381::SageGraph::from_compiled_bytes(&program, &program_pin, &graph_pin);
        assert_eq!(as_bn254.is_ok(), field == Field::Bn254);
        assert_eq!(as_bls.is_ok(), field == Field::Bls12_381);
    }
}
