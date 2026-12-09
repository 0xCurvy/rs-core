//! Prove a snarkjs BLS12-381 witness and write snarkjs proof and public-signal
//! JSON, which `snarkjs groth16 verify` accepts.
//!
//! ```text
//! cargo run --release -p curvy-prover --features bls12-381,parallel --example bls12_381_prove -- \
//!   circuit.zkey <zkey-sha256> witness.wtns proof.json public.json
//! ```
//!
//! The proof is verified before it is written. Load and proof times go to
//! stderr.

use std::fs::{self, File};
use std::io::BufReader;
use std::time::Instant;

use curvy_prover::bls12_381::Prover;

const USAGE: &str =
    "usage: bls12_381_prove <zkey> <zkey-sha256> <witness.wtns> <proof.json> <public.json>";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
    let [zkey, zkey_sha256, wtns, proof_path, public_path] = arguments.as_slice() else {
        return Err(USAGE.into());
    };
    let zkey_sha256 = zkey_sha256.to_str().ok_or("zkey SHA-256 must be UTF-8")?;

    let started = Instant::now();
    let prover = Prover::from_zkey_reader(&mut BufReader::new(File::open(zkey)?), zkey_sha256)?;
    let loaded = started.elapsed();

    let witness = fs::read(wtns)?;
    let started = Instant::now();
    let proof = prover.prove_wtns(&witness)?;
    let proved = started.elapsed();

    fs::write(proof_path, &proof.proof_json)?;
    fs::write(public_path, &proof.public_signals_json)?;
    eprintln!(
        "constraints={} load_ms={:.1} prove_ms={:.1}",
        prover.num_constraints(),
        loaded.as_secs_f64() * 1e3,
        proved.as_secs_f64() * 1e3,
    );
    Ok(())
}
