use sha2::{Digest, Sha256};

#[cfg(feature = "bls12-381")]
pub mod snarkjs_bls12_381;

#[allow(dead_code)]
pub fn multiplier_graph() -> Vec<u8> {
    let mut graph = Vec::new();

    graph.extend_from_slice(b"CVYWIT01");
    graph.extend_from_slice(&1_u16.to_le_bytes());
    graph.extend_from_slice(&1_u16.to_le_bytes());
    graph.extend_from_slice(&64_u32.to_le_bytes());
    graph.extend_from_slice(&[0_u8; 32]);
    graph.extend_from_slice(&4_u32.to_le_bytes());
    graph.extend_from_slice(&4_u32.to_le_bytes());
    graph.extend_from_slice(&2_u32.to_le_bytes());
    graph.extend_from_slice(&3_u32.to_le_bytes());

    for input in 0_u32..=2 {
        graph.push(0);
        graph.extend_from_slice(&input.to_le_bytes());
    }
    graph.push(2);
    graph.push(0);
    graph.extend_from_slice(&1_u32.to_le_bytes());
    graph.extend_from_slice(&2_u32.to_le_bytes());

    for signal in [0_u32, 3, 1, 2] {
        graph.extend_from_slice(&signal.to_le_bytes());
    }
    for (name, signal) in [("a", 1_u32), ("b", 2_u32)] {
        graph.extend_from_slice(&fnv1a(name).to_le_bytes());
        graph.extend_from_slice(&signal.to_le_bytes());
        graph.extend_from_slice(&1_u32.to_le_bytes());
    }

    graph
}

/// `testdata/bls12-381/fixture.circom` as a SIGNET version-1 graph over
/// BLS12-381: inputs `x` and `y`, `acc[i + 1] = acc[i]^2 + y` for eight rounds
/// from `acc[0] = x`, `out = acc[8]` and `sum = x * y + 7`, with circom's
/// witness order `1, out, sum, y, x, acc[1..8]`.
#[allow(dead_code)]
pub fn bls12_381_fixture_graph() -> Vec<u8> {
    const INPUT: u8 = 0;
    const CONSTANT: u8 = 1;
    const OPERATION: u8 = 2;
    const MUL: u8 = 0;
    const ADD: u8 = 2;

    let mut nodes = Vec::new();
    let input = |nodes: &mut Vec<u8>, index: u32| {
        nodes.push(INPUT);
        nodes.extend_from_slice(&index.to_le_bytes());
    };
    let operation = |nodes: &mut Vec<u8>, tag: u8, left: u32, right: u32| {
        nodes.push(OPERATION);
        nodes.push(tag);
        nodes.extend_from_slice(&left.to_le_bytes());
        nodes.extend_from_slice(&right.to_le_bytes());
    };
    input(&mut nodes, 3); // 0: y
    input(&mut nodes, 4); // 1: x
    input(&mut nodes, 0); // 2: the constant one
    let mut acc = 1;
    let mut rounds = Vec::new();
    for round in 0..8_u32 {
        operation(&mut nodes, MUL, acc, acc); // 3 + 2 * round: acc^2
        operation(&mut nodes, ADD, 3 + 2 * round, 0); // 4 + 2 * round: acc^2 + y
        acc = 4 + 2 * round;
        rounds.push(acc);
    }
    operation(&mut nodes, MUL, 1, 0); // 19: x * y
    nodes.push(CONSTANT); // 20: 7
    let mut seven = [0_u8; 32];
    seven[0] = 7;
    nodes.extend_from_slice(&seven);
    operation(&mut nodes, ADD, 19, 20); // 21: sum
    let node_count = 22_u32;

    let mut signals = vec![2, acc, 21, 0, 1];
    signals.extend_from_slice(&rounds[..7]);

    let mut graph = Vec::new();
    graph.extend_from_slice(b"SIGNET01");
    graph.extend_from_slice(&1_u16.to_le_bytes());
    graph.extend_from_slice(&2_u16.to_le_bytes());
    graph.extend_from_slice(&64_u32.to_le_bytes());
    graph.extend_from_slice(&[0_u8; 32]);
    graph.extend_from_slice(&node_count.to_le_bytes());
    graph.extend_from_slice(&(signals.len() as u32).to_le_bytes());
    graph.extend_from_slice(&2_u32.to_le_bytes());
    graph.extend_from_slice(&5_u32.to_le_bytes());
    graph.extend_from_slice(&nodes);
    for signal in signals {
        graph.extend_from_slice(&signal.to_le_bytes());
    }
    for (name, signal) in [("y", 3_u32), ("x", 4_u32)] {
        graph.extend_from_slice(&fnv1a(name).to_le_bytes());
        graph.extend_from_slice(&signal.to_le_bytes());
        graph.extend_from_slice(&1_u32.to_le_bytes());
    }
    graph
}

fn fnv1a(value: &str) -> u64 {
    value.bytes().fold(0xCBF29CE484222325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x100000001B3)
    })
}

pub fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
