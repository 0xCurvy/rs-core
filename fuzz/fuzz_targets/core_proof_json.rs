#![no_main]
//! Proof JSON a prover or a relayer hands back, on its way into calldata.
use curvy_core::bls12_381::spend::proof_points;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(json) = std::str::from_utf8(data) else { return };
    if let Some(points) = proof_points(json) {
        // Every coordinate is 48 bytes, left-padded to the precompile's 64.
        assert!(points.chunks_exact(64).all(|coordinate| coordinate[..16] == [0; 16]));
    }
});
