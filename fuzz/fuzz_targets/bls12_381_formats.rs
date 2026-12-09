#![no_main]
use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};

const WTNS: &[u8] = include_bytes!("../../crates/prover/testdata/bls12-381/fixture.wtns");

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 65536 { return; }
    let Some((&format, data)) = data.split_first() else { return; };
    match format % 4 {
        0 => { let _ = curvy_prover::bls12_381::read_wtns(data); }
        1 => { let _ = curvy_prover::bls12_381::read_zkey(&mut Cursor::new(data)); }
        // A BLS12-381 witness graph under its own pin: both evaluators must accept
        // the same artifacts and compute the same witness for the fixture's input.
        3 => {
            let pin = hex(&Sha256::digest(data));
            let limits = curvy_witness::Limits::client();
            let graph = curvy_witness::bls12_381::WitnessGraph::from_bytes_with_limits(data, &pin, limits);
            let sage = curvy_witness::bls12_381::SageGraph::from_bytes_with_limits(data, &pin, limits);
            assert_eq!(graph.is_ok(), sage.is_ok(), "the evaluators disagree on acceptance");
            if let (Ok(graph), Ok(sage)) = (graph, sage) {
                let input = r#"{"x":"3","y":"11"}"#;
                let (left, right) = (graph.calculate_json(input), sage.calculate_json(input));
                assert_eq!(left.is_ok(), right.is_ok(), "the evaluators disagree on evaluation");
                if let (Ok(left), Ok(right)) = (left, right) {
                    assert_eq!(left, right, "the evaluators compute different witnesses");
                }
            }
        }
        // The mutated key under its own pin through both whole-key loaders (the
        // second is the forward walk with `zkey-single-pass`), then a proof of the
        // fixture's witness and its self-verification.
        _ => {
            let pin = hex(&Sha256::digest(data));
            if let Ok(prover) = curvy_prover::bls12_381::Prover::from_zkey_bytes(data, &pin) {
                let _ = prover.prove_wtns(WTNS);
            }
            if let Ok(prover) = curvy_prover::bls12_381::Prover::from_zkey_reader(&mut Cursor::new(data), &pin) {
                let _ = prover.prove_wtns(WTNS);
            }
        }
    }
});
