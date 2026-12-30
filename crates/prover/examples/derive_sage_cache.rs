//! Derive and validate a local SAGE cache entry from a pinned SIGNET graph.
//!
//! ```text
//! derive_sage_cache <signet> <signet-sha256> <program-out> <client|batch> [bn254|bls12-381]
//! ```
//!
//! The scalar field defaults to `bn254`; `bls12-381` needs the `bls12-381`
//! feature and a graph exported with `signet export --field bls12-381`.

use std::{env, fs};

use curvy_witness::{GraphField, Limits, sage::FieldSageGraph};
use sha2::{Digest, Sha256};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = env::args().collect::<Vec<_>>();
    if !(5..=6).contains(&args.len()) {
        return Err(
            "usage: derive_sage_cache <signet> <signet-sha256> <program-out> <client|batch> [bn254|bls12-381]"
                .into(),
        );
    }
    let limits = match args[4].as_str() {
        "client" => Limits::client(),
        "batch" => Limits::batch_prover(),
        _ => return Err("limits must be client or batch".into()),
    };
    match args.get(5).map_or("bn254", String::as_str) {
        #[cfg(feature = "bn254")]
        "bn254" => derive::<ark_bn254::Fr>(&args, limits),
        #[cfg(feature = "bls12-381")]
        "bls12-381" => derive::<ark_bls12_381::Fr>(&args, limits),
        #[cfg(not(feature = "bls12-381"))]
        "bls12-381" => Err("built without the bls12-381 feature".into()),
        _ => Err("field must be bn254 or bls12-381".into()),
    }
}

fn derive<F: GraphField>(
    args: &[String],
    limits: Limits,
) -> Result<(), Box<dyn std::error::Error>> {
    let graph_bytes = curvy_prover::artifacts::read_graph_file_bounded(&args[1], limits)?;
    let graph = FieldSageGraph::<F>::from_bytes_with_limits(&graph_bytes, &args[2], limits)?;
    let program = graph.to_compiled_bytes()?;
    let program_sha256 = hex(Sha256::digest(&program));
    FieldSageGraph::<F>::from_compiled_bytes_with_limits(
        &program,
        &program_sha256,
        &args[2],
        limits,
    )?;
    fs::write(&args[3], &program)?;
    println!("source_graph_sha256={}", args[2].to_ascii_lowercase());
    println!("program_bytes={}", program.len());
    println!("program_sha256={program_sha256}");
    println!("assignment_size={}", graph.assignment_size());
    println!("sage_slots={}", graph.slot_count());
    Ok(())
}

fn hex(bytes: impl AsRef<[u8]>) -> String {
    bytes
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
