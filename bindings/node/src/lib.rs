//! Node-API bindings for the Curvy core and Groth16 prover.
//!
//! The BLS12-381 classes and functions are in `bls12_381`. The BN254 ones are in
//! `bn254`. Both are thin `#[napi]` wrappers over the curve-generic code in
//! `resident` (the resident prover), `trees` (the notes trees) and `bound` (the
//! calldata-bound circuits). The plain data objects below are shared by both
//! curves.

use std::time::Instant;

use napi::{Error, Status};
use napi_derive::napi;

mod bls12_381;
mod bn254;
mod bound;
mod queue;
mod resident;
mod trees;

// Test builds omit the Node-API registration, which is what makes the
// functions reachable.
pub use bls12_381::{bls12_381_bind_calldata, bls12_381_bind_calldata_packed};
#[allow(deprecated)]
pub use bn254::{bind_calldata, bind_calldata_packed};

const DEFAULT_PROVER_THREADS: u32 = 1;
const MAX_PROVER_THREADS: u32 = 64;

#[napi(object)]
pub struct ResidentProverOptions {
    pub zkey_path: String,
    pub zkey_sha256: String,
    pub witness_graph_path: Option<String>,
    pub witness_graph_sha256: String,
    /// Compile SIGNET to SAGE on initialization. Defaults to false.
    pub use_sage: Option<bool>,
    /// An authenticated precompiled SAGE program. Both path and digest are
    /// required; witnessGraphSha256 still pins the original SIGNET source.
    pub sage_program_path: Option<String>,
    pub sage_program_sha256: Option<String>,
    /// Independently pinned chunk manifest for one-pass resident key loading.
    pub zkey_manifest_path: Option<String>,
    pub zkey_manifest_sha256: Option<String>,
    /// Number of Rayon workers used by this prover. Defaults to one so a
    /// backend cannot accidentally consume every host core.
    pub threads: Option<u32>,
    /// Maximum accepted proofs, including the running proof. Defaults to 8;
    /// excess requests reject immediately. Must be between 1 and 64.
    pub max_pending_proofs: Option<u32>,
    /// Accept artifacts up to the batch-prover budget (8,000,000 graph nodes,
    /// a 96 MiB graph) instead of the client budget (2,000,000 nodes, 64 MiB).
    /// The 20- and 50-note pending-commitment circuits need it. Defaults to
    /// false, so a process that never loads those circuits does not widen what
    /// it will allocate for an artifact.
    pub batch_profile: Option<bool>,
}

#[napi(object)]
pub struct ProofResult {
    pub proof_json: String,
    pub public_signals_json: String,
    pub witness_calculation_ms: f64,
    pub proof_generation_ms: f64,
}

#[napi(object)]
pub struct PendingCommitmentInput {
    pub circuit_input_json: String,
    pub input_hash: String,
    pub padded_note_ids: Vec<String>,
    pub new_notes_root: String,
}

#[napi(catch_unwind)]
pub fn rs_core_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

fn elapsed_ms(started: Instant) -> f64 {
    started.elapsed().as_secs_f64() * 1_000.0
}

fn closed_error() -> Error {
    Error::new(Status::Closing, "prover is closed")
}

fn native_error(context: &str, error: impl std::fmt::Display) -> Error {
    Error::new(Status::GenericFailure, format!("{context}: {error}"))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use ark_bn254::Bn254;
    use curvy_prover::bls12_381::Bls12_381;
    use rayon::ThreadPoolBuilder;

    use super::*;
    use crate::resident::Resident;

    fn options(
        zkey: &str,
        zkey_sha256: &str,
        graph: &[u8],
        graph_sha256: &str,
    ) -> ResidentProverOptions {
        let path = std::env::temp_dir().join(format!(
            "curvy-node-pool-{}-{graph_sha256}.graph",
            std::process::id()
        ));
        fs::write(&path, graph).unwrap();
        ResidentProverOptions {
            zkey_path: concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates/prover/testdata/")
                .to_owned()
                + zkey,
            zkey_sha256: zkey_sha256.into(),
            witness_graph_path: Some(path.to_string_lossy().into_owned()),
            witness_graph_sha256: graph_sha256.into(),
            threads: Some(1),
            max_pending_proofs: None,
            batch_profile: None,
            use_sage: None,
            sage_program_path: None,
            sage_program_sha256: None,
            zkey_manifest_path: None,
            zkey_manifest_sha256: None,
        }
    }

    /// A valid BN254 graph with four assignment signals, matching multiplier.zkey.
    fn bn254_graph() -> Vec<u8> {
        let mut graph = b"SIGNET01".to_vec();
        graph.extend(1_u16.to_le_bytes());
        graph.extend(1_u16.to_le_bytes());
        graph.extend(64_u32.to_le_bytes());
        graph.extend([0; 32]);
        for count in [1_u32, 4, 0, 1] {
            graph.extend(count.to_le_bytes());
        }
        graph.extend([0; 5]); // Constant-one input node.
        graph.extend([0; 16]); // Four references to that node.
        graph
    }

    #[test]
    fn initialization_does_not_start_the_global_rayon_pool() {
        let bn254 = options(
            "multiplier.zkey",
            "320819c1761ecd5edc2d0f6978889457ea402e28d984c42b29153d0f7e81b21f",
            &bn254_graph(),
            "ee23155298ce2e491b9031d57fe4b63ce6618f7b4013da89737579abdd019d6f",
        );
        let bn254_graph_path = bn254.witness_graph_path.clone().unwrap();
        let bls12_381 = options(
            "bls12-381/fixture.zkey",
            "d68b16b09429c080600b98c00227476021b6fc1f6fa33d0c16baa1709dd51503",
            include_bytes!("../../../crates/prover/testdata/bls12-381/fixture.graph.v1.bin"),
            "64b3aa3ffdfd48b8010418bdf151ad73d2a26313aa7f4526e03d03642210f6c5",
        );
        let bls12_381_graph_path = bls12_381.witness_graph_path.clone().unwrap();
        let first = Resident::<Bn254>::initialize(bn254);
        let second = Resident::<Bls12_381>::initialize(bls12_381);
        fs::remove_file(bn254_graph_path).unwrap();
        fs::remove_file(bls12_381_graph_path).unwrap();
        assert_eq!(first.expect("BN254 fixture must initialize").threads(), 1);
        assert_eq!(
            second.expect("BLS12-381 fixture must initialize").threads(),
            1
        );
        // Rayon only allows this once. If key parsing escaped the private pool,
        // its parallel iterators would already have initialized the global one.
        ThreadPoolBuilder::new()
            .num_threads(1)
            .build_global()
            .expect("initialization must leave the process-wide Rayon pool untouched");
    }
}
