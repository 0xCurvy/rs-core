//! The decoder's limits at their boundaries, in both body versions and both
//! evaluators: the evaluation-cost budget, the input-range rule, the client node
//! count, and the encoder's refusal of constants it could only write unloadably.

#[macro_use]
mod common;

use ark_ff::BigInteger;
use common::TestField;
use curvy_signet::postcard::{Graph, InputMapping, Node, Operation};
use curvy_signet::{Envelope, FormatVersion, SignetError, encode_for, hex};
use curvy_witness::sage::FieldSageGraph;
use curvy_witness::{FieldGraph, Limits, WitnessError};
use ruint::aliases::U256;
use sha2::{Digest, Sha256};

const VERSIONS: [FormatVersion; 2] = [FormatVersion::V1, FormatVersion::V2];

fn fnv1a(value: &str) -> u64 {
    value.bytes().fold(0xCBF2_9CE4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01B3)
    })
}

fn modulus<F: TestField>() -> U256 {
    U256::from_le_slice(&F::MODULUS.to_bytes_le())
}

fn input(name: &str, signal_id: u64, signal_size: u64) -> InputMapping {
    InputMapping {
        hash: fnv1a(name),
        signal_id,
        signal_size,
    }
}

fn graph(nodes: Vec<Node>, input_mapping: Vec<InputMapping>) -> Graph {
    Graph {
        nodes,
        signals: vec![0],
        input_mapping,
    }
}

fn artifact<F: TestField>(graph: &Graph, version: FormatVersion) -> (Vec<u8>, String) {
    let bytes = encode_for(graph, [3; 32], Envelope::Signet, version, F::FIELD).expect("encode");
    let pin = hex(&Sha256::digest(&bytes));
    (bytes, pin)
}

/// Both evaluators' verdicts, which must agree.
fn load<F: TestField>(bytes: &[u8], pin: &str, limits: Limits) -> Result<(), String> {
    let graph = FieldGraph::<F>::from_bytes_with_limits(bytes, pin, limits).map(|_| ());
    let sage = FieldSageGraph::<F>::from_bytes_with_limits(bytes, pin, limits).map(|_| ());
    let (graph, sage) = (
        graph.map_err(|e| format!("{e:?}")),
        sage.map_err(|e| format!("{e:?}")),
    );
    assert_eq!(graph, sage, "the evaluators disagree");
    graph
}

/// `count` exponentiations of two near-modulus constants: 3 + 768 * count units.
fn exponentiations<F: TestField>(count: usize) -> Graph {
    let mut nodes = vec![
        Node::Constant(U256::from(1_u64)),
        Node::Constant(modulus::<F>() - U256::from(12_345_u64)),
        Node::Constant((modulus::<F>() >> 1) + U256::from(987_654_321_u64)),
    ];
    nodes.extend((0..count).map(|_| Node::Op(Operation::Pow, 1, 2)));
    graph(nodes, vec![input("a", 1, 1)])
}

fn the_evaluation_cost_budget_is_exact_and_checked_before_evaluating<F: TestField>() {
    let client = Limits::client();
    assert_eq!(client.evaluation_cost, 32_000_000);
    // 3 + 768 * 41,666 = 31,999,491 fits; one more exponentiation does not.
    let within = exponentiations::<F>(41_666);
    let beyond = exponentiations::<F>(41_667);
    let refused = format!(
        "EvaluationCostLimit {{ maximum: {} }}",
        client.evaluation_cost
    );
    for version in VERSIONS {
        let (bytes, pin) = artifact::<F>(&within, version);
        assert_eq!(
            load::<F>(&bytes, &pin, client),
            Ok(()),
            "{version:?}: within the budget"
        );
        let (bytes, pin) = artifact::<F>(&beyond, version);
        assert_eq!(
            load::<F>(&bytes, &pin, client),
            Err(refused.clone()),
            "{version:?}: beyond it"
        );
        assert_eq!(
            load::<F>(&bytes, &pin, Limits::batch_prover()),
            Ok(()),
            "{version:?}: batch prover"
        );
    }
}

fn a_compiled_sage_program_is_held_to_the_same_budget<F: TestField>() {
    let (bytes, pin) = artifact::<F>(&exponentiations::<F>(1_000), FormatVersion::V2);
    let program = FieldSageGraph::<F>::from_bytes(&bytes, &pin)
        .expect("compile")
        .to_compiled_bytes()
        .expect("encode the program");
    let program_pin = hex(&Sha256::digest(&program));
    let mut limits = Limits::client();
    limits.evaluation_cost = 3 + 768 * 1_000;
    FieldSageGraph::<F>::from_compiled_bytes_with_limits(&program, &program_pin, &pin, limits)
        .expect("the program fits its own cost");
    limits.evaluation_cost -= 1;
    let error =
        FieldSageGraph::<F>::from_compiled_bytes_with_limits(&program, &program_pin, &pin, limits)
            .err()
            .expect("one unit short");
    assert!(
        matches!(error, WitnessError::EvaluationCostLimit { .. }),
        "{error:?}"
    );
}

fn the_client_node_limit_holds_for_version_2<F: TestField>() {
    let client = Limits::client();
    let at = |count: usize| {
        let mut nodes = vec![Node::Constant(U256::from(1_u64))];
        nodes.extend((1..count).map(|_| Node::Input(1)));
        artifact::<F>(&graph(nodes, vec![input("a", 1, 1)]), FormatVersion::V2)
    };
    let (bytes, pin) = at(client.nodes);
    assert_eq!(load::<F>(&bytes, &pin, client), Ok(()), "at the limit");
    let (bytes, pin) = at(client.nodes + 1);
    assert_eq!(
        load::<F>(&bytes, &pin, client),
        Err(format!(
            "CountLimit {{ section: \"node\", actual: {}, maximum: {} }}",
            client.nodes + 1,
            client.nodes
        )),
        "one past it"
    );
    assert_eq!(
        load::<F>(&bytes, &pin, Limits::batch_prover()),
        Ok(()),
        "batch prover"
    );
}

fn input_ranges_may_nest_but_not_partially_overlap<F: TestField>() {
    let one = vec![Node::Constant(U256::from(1_u64))];
    // A bus input and its fields, as the shipped graphs map them: the whole, each
    // field inside it, and a field mapped under two names.
    let nested = vec![
        input("note", 1, 4),
        input("note.amount", 1, 1),
        input("note.owner", 2, 2),
        input("note.owner.x", 2, 1),
        input("alias", 2, 1),
        input("other", 5, 2),
    ];
    for version in VERSIONS {
        let (bytes, pin) = artifact::<F>(&graph(one.clone(), nested.clone()), version);
        assert_eq!(
            load::<F>(&bytes, &pin, Limits::client()),
            Ok(()),
            "{version:?}: nested"
        );
    }
    for (label, mappings, offender) in [
        ("straddling", vec![input("a", 1, 2), input("b", 2, 2)], 1),
        (
            "listed outer last",
            vec![input("b", 2, 3), input("a", 1, 2)],
            0,
        ),
        (
            "inside one, across another",
            vec![
                input("outer", 1, 6),
                input("left", 1, 3),
                input("right", 3, 2),
            ],
            2,
        ),
    ] {
        for version in VERSIONS {
            let (bytes, pin) = artifact::<F>(&graph(one.clone(), mappings.clone()), version);
            assert_eq!(
                load::<F>(&bytes, &pin, Limits::client()),
                Err(format!("InputMappingOverlap {{ index: {offender} }}")),
                "{version:?}: {label}"
            );
        }
    }
}

fn the_encoder_refuses_a_constant_at_or_above_the_modulus<F: TestField>() {
    for (value, accepted) in [
        (modulus::<F>() - U256::from(1_u64), true),
        (modulus::<F>(), false),
        (U256::MAX, false),
    ] {
        let nodes = vec![Node::Constant(U256::from(1_u64)), Node::Constant(value)];
        let graph = graph(nodes, vec![input("a", 1, 1)]);
        for version in VERSIONS {
            let result = encode_for(&graph, [3; 32], Envelope::Signet, version, F::FIELD);
            if accepted {
                assert!(result.is_ok(), "{version:?}: p - 1");
            } else {
                assert!(
                    matches!(result, Err(SignetError::NonCanonicalConstant { index: 1 })),
                    "{version:?}: {value}"
                );
            }
        }
    }
}

for_each_field!(
    the_evaluation_cost_budget_is_exact_and_checked_before_evaluating,
    a_compiled_sage_program_is_held_to_the_same_budget,
    the_client_node_limit_holds_for_version_2,
    input_ranges_may_nest_but_not_partially_overlap,
    the_encoder_refuses_a_constant_at_or_above_the_modulus,
);
