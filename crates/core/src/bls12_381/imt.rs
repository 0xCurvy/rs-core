//! Merkle trees over the BLS12-381 scalar field: the generic trees of
//! [`crate::protocol::tree`] at [`Fr`].
//!
//! Every node is `Poseidon(left, right)` of the BLS12-381 Poseidon and the empty
//! leaf is zero, so a tree's root is the root Curvy's BLS12-381 circuits compute.
//! The types are aliases of the generic types; the generic documentation applies.
//! Functions that take no field element are fixed to BLS12-381.
//!
//! Persisted snapshots carry a BLS12-381 marker: [`NotesFrontier`] and
//! [`ShardedNotesTree`] refuse a BN254 snapshot, and the reverse.

use super::field::Fr;
use crate::protocol::tree as generic;

pub use generic::{
    AppendableNotesTree, NOTES_SHARD_HEIGHT, NOTES_SHARD_SIZE, NOTES_TREE_DEPTH,
    NOTES_TREE_VERSION, TreeError,
};

/// A depth-`depth` inclusion proof: `siblings[level]` is the single sibling at
/// each level, `index` is the leaf's global position.
pub type InclusionProof = generic::InclusionProof<Fr>;
/// Incremental Merkle tree, arity 2, `Poseidon(left, right)` node hash.
pub type Imt = generic::Imt<Fr>;
/// A completed fixed-height subtree emitted while appending to [`NotesFrontier`].
pub type CompletedShard = generic::CompletedShard<Fr>;
/// Result of one append to [`NotesFrontier`].
pub type FrontierAppend = generic::FrontierAppend<Fr>;
/// Constant-space append frontier: no leaves, only the completed subtrees.
pub type NotesFrontier = generic::NotesFrontier<Fr>;
/// Incremental Merkle tree with a reverse leaf index; refuses duplicate leaves.
pub type IndexedMerkleTree = generic::IndexedMerkleTree<Fr>;
/// Position-addressed Merkle tree that permits duplicate leaves.
pub type OrderedMerkleTree = generic::OrderedMerkleTree<Fr>;
/// Persisted witness state for one owned note.
pub type OwnedNoteWitness = generic::OwnedNoteWitness<Fr>;
/// Minimal state needed to restore a [`ShardedNotesTree`].
pub type ShardedTreeSnapshot = generic::ShardedTreeSnapshot<Fr>;
/// Stateful depth-`depth` notes tree split into fixed-height shards.
pub type ShardedNotesTree = generic::ShardedNotesTree<Fr>;

/// `Z[h]` = root of an all-empty subtree of height `h` (`Z[0] = 0`), for `h` in
/// `0..=depth`. `Z[depth]` is the empty-tree root.
pub fn zero_roots(depth: usize) -> Vec<Fr> {
    generic::zero_roots(depth)
}

/// Zero roots starting from a caller-supplied leaf-level zero.
pub fn zero_roots_from(depth: usize, zero_leaf: Fr) -> Vec<Fr> {
    generic::zero_roots_from(depth, zero_leaf)
}

/// The global root of the sharded tree: equals `Imt::from_leaves(depth, leaves).root()`.
pub fn sharded_root(leaves: &[Fr], depth: usize, shard_height: usize) -> Fr {
    generic::sharded_root(leaves, depth, shard_height)
}

/// The full depth-`depth` inclusion proof for the leaf at `leaf_index`: the
/// within-shard siblings glued to the shared cap path. Equals the flat tree's proof.
pub fn sharded_witness(
    leaves: &[Fr],
    leaf_index: usize,
    depth: usize,
    shard_height: usize,
) -> InclusionProof {
    generic::sharded_witness(leaves, leaf_index, depth, shard_height)
}

/// Verify an inclusion proof for a depth-`depth` tree: the proof must carry
/// exactly `depth` siblings (one per level), `depth` must be a constructible tree
/// depth, and the path must then hash to `root` with `index` fully consumed.
/// Pinning the depth rejects internal-node and zero-sibling `leaf == root` proofs.
pub fn verify_proof_at_depth(proof: &InclusionProof, depth: usize) -> bool {
    generic::verify_proof_at_depth(proof, depth)
}
