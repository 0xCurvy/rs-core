//! The deprecated BN254 exports: the resident prover, the two notes-tree forms
//! and the calldata binding.
#![allow(deprecated)]

use ark_bn254::{Bn254, Fr};
use napi::{
    Env, Result,
    bindgen_prelude::{AsyncTask, Buffer, Object, ObjectFinalize},
};
use napi_derive::napi;
use zeroize::Zeroizing;

use crate::{
    PendingCommitmentInput, ResidentProverOptions,
    calldata::{CalldataBinding, calldata_json, calldata_packed},
    input::{Packed, u32_from_js},
    resident::{InitializeTask, Resident, ResidentClass},
};

mod bound;
mod trees;

use bound::BoundPendingCommitmentInput;
use trees::{Frontier, IndexedTree};

/// HAWK resident prover. Circuit identity and dimensions come only from the
/// authenticated witness graph and zkey, so the same API serves every Circom
/// circuit accepted by `curvy-prover`.
///
/// @deprecated BN254 is removed in a future release; use `Bls12381ResidentProver`
#[deprecated(note = "BN254 is removed in a future release; use `Bls12381ResidentProver`")]
#[napi(custom_finalize)]
pub struct ResidentProver {
    resident: Resident<Bn254>,
}

#[napi]
impl ResidentProver {
    #[napi(constructor, catch_unwind)]
    pub fn new(env: Env, options: ResidentProverOptions) -> Result<Self> {
        let mut resident = Resident::initialize(options)?;
        resident.report_external_memory(&env);
        Ok(Self { resident })
    }

    /// Authenticate and parse both artifacts on a native task instead of the
    /// JavaScript event loop. The constructor is available when deliberately
    /// synchronous startup is preferable.
    #[napi(ts_return_type = "Promise<ResidentProver>", catch_unwind)]
    pub fn create(options: ResidentProverOptions) -> AsyncTask<InitializeTask<ResidentProver>> {
        AsyncTask::new(InitializeTask::new(options))
    }

    #[napi(getter)]
    pub fn artifact_load_ms(&self) -> f64 {
        self.resident.info().artifact_load_ms
    }

    #[napi(getter)]
    pub fn artifact_initialization_ms(&self) -> f64 {
        self.resident.info().artifact_initialization_ms
    }

    #[napi(getter)]
    pub fn num_constraints(&self) -> u32 {
        self.resident.info().num_constraints
    }

    #[napi(getter)]
    pub fn num_public(&self) -> u32 {
        self.resident.info().num_public
    }

    #[napi(getter)]
    pub fn threads(&self) -> u32 {
        self.resident.threads()
    }

    #[napi(getter)]
    pub fn mode(&self) -> String {
        self.resident.info().mode.clone()
    }

    #[napi(getter)]
    pub fn profile(&self) -> String {
        self.resident.info().profile.clone()
    }

    #[napi(getter)]
    pub fn witness_backend(&self) -> String {
        self.resident.info().witness_backend.clone()
    }

    /// SHA-256 of the loaded key's verifying key. Compare it against the
    /// deployed verifier before submitting proofs.
    #[napi(getter, js_name = "verifyingKeyDigest")]
    pub fn verifying_key_digest(&self) -> String {
        self.resident.info().verifying_key_digest.clone()
    }

    #[napi(getter, js_name = "r1csSha256")]
    pub fn r1cs_sha256(&self) -> String {
        self.resident.info().r1cs_sha256.clone()
    }

    /// True once `close()` has been called.
    #[napi(getter, catch_unwind)]
    pub fn closed(&self) -> bool {
        self.resident.closed()
    }

    #[napi(ts_return_type = "Promise<ProofResult>", catch_unwind)]
    pub fn prove<'env>(&self, env: &'env Env, input_json: String) -> Result<Object<'env>> {
        self.resident.prove(env, Ok(Zeroizing::new(input_json)))
    }

    /// Stop accepting proofs and release the native key and worker pool.
    /// Proofs accepted before `close()` still settle normally; the promise
    /// resolves once the last of them has finished and both are freed. Later
    /// `prove()` calls reject with `prover is closed`; metadata getters keep
    /// returning the values captured at load. Repeated calls are no-ops that
    /// resolve at the same point.
    #[napi(ts_return_type = "Promise<void>", catch_unwind)]
    pub fn close<'env>(&mut self, env: &'env Env) -> Result<Object<'env>> {
        self.resident.close(env)
    }
}

impl ObjectFinalize for ResidentProver {
    /// Without `close()`, accepted proofs still run to completion; only the
    /// V8 accounting is returned here.
    fn finalize(mut self, env: Env) -> Result<()> {
        self.resident.release_external_memory(&env);
        Ok(())
    }
}

impl ResidentClass for ResidentProver {
    type Curve = Bn254;

    fn from_resident(resident: Resident<Bn254>) -> Self {
        Self { resident }
    }

    fn resident_mut(&mut self) -> &mut Resident<Bn254> {
        &mut self.resident
    }
}

/// Native indexed Poseidon tree used by backend services. The tree itself is a
/// core primitive; `build_bound_pending_commitment` is the adapter for the
/// calldata-bound pending-notes circuit, `build_pending_commitment` for the
/// SHA-256 one it replaces.
///
/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[napi]
pub struct IndexedMerkleTree {
    tree: IndexedTree,
}

#[napi]
impl IndexedMerkleTree {
    /// Append the batch and return the calldata-bound pending-notes circuit's
    /// input for it. Nothing changes unless every id is accepted: `batchSize` an
    /// integer from 1 to 4096, at least one id, at most `batchSize`, none zero,
    /// none repeated, none already in the tree.
    #[napi(js_name = "buildBoundPendingCommitment", catch_unwind)]
    pub fn build_bound_pending_commitment(
        &mut self,
        batch_size: f64,
        pending_note_ids_json: String,
    ) -> Result<BoundPendingCommitmentInput> {
        self.tree
            .build_bound_pending_commitment(batch_size, &pending_note_ids_json)
    }

    /// Packed counterpart to `buildBoundPendingCommitment`. Each pending note id
    /// is a canonical 32-byte big-endian BN254 field element.
    #[napi(js_name = "buildBoundPendingCommitmentPacked", catch_unwind)]
    pub fn build_bound_pending_commitment_packed(
        &mut self,
        batch_size: f64,
        #[napi(ts_arg_type = "Buffer")] pending_note_ids: Packed,
    ) -> Result<BoundPendingCommitmentInput> {
        self.tree
            .build_bound_pending_commitment_packed(batch_size, &pending_note_ids)
    }

    /// The calldata-bound circuit's `frontier` input for the next batch: the
    /// left-hand node at each level where the next free leaf's path turns right,
    /// and zero where it turns left. Decimal strings, bottom to top.
    #[napi(js_name = "nextLeafFrontier", catch_unwind)]
    pub fn next_leaf_frontier(&self) -> Result<Vec<String>> {
        self.tree.next_leaf_frontier()
    }
}

#[napi]
impl IndexedMerkleTree {
    /// A tree of `depth` from 0 to 31 holding the leaves of a JSON array.
    #[napi(constructor, catch_unwind)]
    pub fn new(depth: f64, leaves_json: String) -> Result<Self> {
        let depth = u32_from_js(depth, "depth")?;
        Ok(Self {
            tree: IndexedTree::new(depth, &leaves_json)?,
        })
    }

    /// Construct directly from concatenated canonical 32-byte big-endian
    /// BN254 field elements, avoiding decimal strings and a JSON array.
    #[napi(factory, js_name = "fromPackedLeaves", catch_unwind)]
    pub fn from_packed_leaves(
        depth: f64,
        #[napi(ts_arg_type = "Buffer")] packed_leaves: Packed,
    ) -> Result<Self> {
        let depth = u32_from_js(depth, "depth")?;
        Ok(Self {
            tree: IndexedTree::from_packed_leaves(depth, &packed_leaves)?,
        })
    }

    #[napi(catch_unwind)]
    pub fn root(&self) -> String {
        self.tree.root()
    }

    /// Return the root as one canonical 32-byte big-endian field element.
    #[napi(js_name = "rootPacked", catch_unwind)]
    pub fn root_packed(&self) -> Buffer {
        self.tree.root_packed().into()
    }

    #[napi(getter, catch_unwind)]
    pub fn leaf_count(&self) -> u32 {
        self.tree.leaf_count()
    }

    /// Advance the tree transactionally: the live tree changes only after all
    /// insertions, sibling proofs, and the circuit input hash succeed.
    ///
    /// The input of the SHA-256 pending-notes circuit. The calldata-bound circuit
    /// that replaces it takes `buildBoundPendingCommitment`'s.
    #[napi(catch_unwind)]
    pub fn build_pending_commitment(
        &mut self,
        batch_size: f64,
        pending_note_ids_json: String,
    ) -> Result<PendingCommitmentInput> {
        self.tree
            .build_pending_commitment(batch_size, &pending_note_ids_json)
    }

    /// Packed counterpart to `buildPendingCommitment`. Each pending note id is
    /// a canonical 32-byte big-endian BN254 field element.
    #[napi(js_name = "buildPendingCommitmentPacked", catch_unwind)]
    pub fn build_pending_commitment_packed(
        &mut self,
        batch_size: f64,
        #[napi(ts_arg_type = "Buffer")] pending_note_ids: Packed,
    ) -> Result<PendingCommitmentInput> {
        self.tree
            .build_pending_commitment_packed(batch_size, &pending_note_ids)
    }
}

/// Constant-space frontier of the notes tree: the completed subtrees along its
/// right-hand edge, at most one per level, and the leaf count.
///
/// It appends leaves and builds the pending-notes-commitment circuit input
/// exactly as [`IndexedMerkleTree`] does, but holds no leaf, so its size does
/// not depend on how many notes the tree contains (a depth-30 snapshot is at
/// most 1,015 bytes). A prover that only ever appends needs nothing more.
///
/// Two things it cannot do, because it has forgotten the leaves: prove that an
/// earlier leaf is in the tree, and notice that a note id is already in it.
/// Only a repeat inside one batch is rejected here.
///
/// @deprecated BN254 is removed in a future release
#[deprecated(note = "BN254 is removed in a future release")]
#[napi]
pub struct NotesFrontier {
    frontier: Frontier,
}

#[napi]
impl NotesFrontier {
    /// Append the batch and return the calldata-bound pending-notes circuit's
    /// input for it. Nothing changes unless every id is accepted: `batchSize` an
    /// integer from 1 to 4096, at least one id, at most `batchSize`, none zero,
    /// none repeated. A frontier holds no leaves, so an id already in the tree
    /// goes unnoticed.
    #[napi(js_name = "buildBoundPendingCommitment", catch_unwind)]
    pub fn build_bound_pending_commitment(
        &mut self,
        batch_size: f64,
        pending_note_ids_json: String,
    ) -> Result<BoundPendingCommitmentInput> {
        self.frontier
            .build_bound_pending_commitment(batch_size, &pending_note_ids_json)
    }

    /// Packed counterpart to `buildBoundPendingCommitment`. Each pending note id
    /// is a canonical 32-byte big-endian BN254 field element.
    #[napi(js_name = "buildBoundPendingCommitmentPacked", catch_unwind)]
    pub fn build_bound_pending_commitment_packed(
        &mut self,
        batch_size: f64,
        #[napi(ts_arg_type = "Buffer")] pending_note_ids: Packed,
    ) -> Result<BoundPendingCommitmentInput> {
        self.frontier
            .build_bound_pending_commitment_packed(batch_size, &pending_note_ids)
    }

    /// The calldata-bound circuit's `frontier` input for the next batch: the
    /// left-hand node at each level where the next free leaf's path turns right,
    /// and zero where it turns left. Decimal strings, bottom to top.
    #[napi(js_name = "nextLeafFrontier", catch_unwind)]
    pub fn next_leaf_frontier(&self) -> Result<Vec<String>> {
        self.frontier.next_leaf_frontier()
    }
}

#[napi]
impl NotesFrontier {
    /// An empty frontier, with `1 <= shardHeight < depth <= 31`. `shardHeight`
    /// must match whoever else reads the snapshot; it does not affect roots or
    /// commitment inputs.
    #[napi(constructor, catch_unwind)]
    pub fn new(depth: f64, shard_height: f64) -> Result<Self> {
        let depth = u32_from_js(depth, "depth")?;
        let shard_height = u32_from_js(shard_height, "shardHeight")?;
        Ok(Self {
            frontier: Frontier::new(depth, shard_height)?,
        })
    }

    /// An empty frontier with the production notes-tree geometry.
    #[napi(factory, catch_unwind)]
    pub fn production() -> Self {
        Self {
            frontier: Frontier::production(),
        }
    }

    /// Restore a frontier from `snapshot()` bytes. The indexer stores the same
    /// format with each block, so a prover can start from the block whose root
    /// the chain has instead of replaying every leaf.
    #[napi(factory, js_name = "fromSnapshot", catch_unwind)]
    pub fn from_snapshot(#[napi(ts_arg_type = "Buffer")] snapshot: Packed) -> Result<Self> {
        Ok(Self {
            frontier: Frontier::from_snapshot(&snapshot)?,
        })
    }

    /// The canonical versioned snapshot of this frontier.
    #[napi(catch_unwind)]
    pub fn snapshot(&self) -> Buffer {
        self.frontier.snapshot().into()
    }

    #[napi(catch_unwind)]
    pub fn root(&self) -> String {
        self.frontier.root()
    }

    /// Return the root as one canonical 32-byte big-endian field element.
    #[napi(js_name = "rootPacked", catch_unwind)]
    pub fn root_packed(&self) -> Buffer {
        self.frontier.root_packed().into()
    }

    #[napi(getter, catch_unwind)]
    pub fn leaf_count(&self) -> u32 {
        self.frontier.leaf_count()
    }

    /// Depth of the tree this frontier belongs to. A restored snapshot carries
    /// its own, so check it against the depth the caller expects.
    #[napi(getter, catch_unwind)]
    pub fn depth(&self) -> u32 {
        self.frontier.depth()
    }

    /// Append leaves in order, all or none. This is how a frontier is rebuilt
    /// from the committed notes, a page at a time, when no snapshot is at hand.
    #[napi(catch_unwind)]
    pub fn append(&mut self, leaves_json: String) -> Result<()> {
        self.frontier.append(&leaves_json)
    }

    /// Packed counterpart to `append`. Each leaf is a canonical 32-byte
    /// big-endian BN254 field element.
    #[napi(js_name = "appendPacked", catch_unwind)]
    pub fn append_packed(&mut self, #[napi(ts_arg_type = "Buffer")] leaves: Packed) -> Result<()> {
        self.frontier.append_packed(&leaves)
    }

    /// Advance the frontier transactionally and return the same circuit input
    /// `IndexedMerkleTree.buildPendingCommitment` returns for the same tree
    /// and notes. Take `snapshot()` first to be able to go back if the commit
    /// built from this input does not land.
    ///
    /// The input of the SHA-256 pending-notes circuit. The calldata-bound circuit
    /// that replaces it takes `buildBoundPendingCommitment`'s.
    #[napi(catch_unwind)]
    pub fn build_pending_commitment(
        &mut self,
        batch_size: f64,
        pending_note_ids_json: String,
    ) -> Result<PendingCommitmentInput> {
        self.frontier
            .build_pending_commitment(batch_size, &pending_note_ids_json)
    }

    /// Packed counterpart to `buildPendingCommitment`. Each pending note id is
    /// a canonical 32-byte big-endian BN254 field element.
    #[napi(js_name = "buildPendingCommitmentPacked", catch_unwind)]
    pub fn build_pending_commitment_packed(
        &mut self,
        batch_size: f64,
        #[napi(ts_arg_type = "Buffer")] pending_note_ids: Packed,
    ) -> Result<PendingCommitmentInput> {
        self.frontier
            .build_pending_commitment_packed(batch_size, &pending_note_ids)
    }
}

/// Bind calldata words the way the aggregator's bound circuits and contract do:
/// `commitment` is the Poseidon chain over the words, `x` is
/// `keccak256(words ‖ commitment) mod r` and `y` the words evaluated at `x`.
/// `wordsJson` is a JSON array of at most 8,192 decimal strings, each below the
/// field modulus.
///
/// @deprecated BN254 is removed in a future release; use `bls12381BindCalldata`
#[deprecated(note = "BN254 is removed in a future release; use `bls12381BindCalldata`")]
#[napi(js_name = "bindCalldata", catch_unwind)]
pub fn bind_calldata(words_json: String) -> Result<CalldataBinding> {
    calldata_json::<Fr>(&words_json, "bindCalldataPacked")
}

/// Packed counterpart to `bindCalldata`. Each word is a canonical 32-byte
/// big-endian BN254 field element.
///
/// @deprecated BN254 is removed in a future release; use `bls12381BindCalldataPacked`
#[deprecated(note = "BN254 is removed in a future release; use `bls12381BindCalldataPacked`")]
#[napi(js_name = "bindCalldataPacked", catch_unwind)]
pub fn bind_calldata_packed(
    #[napi(ts_arg_type = "Buffer")] words: Packed,
) -> Result<CalldataBinding> {
    calldata_packed::<Fr>(&words)
}
