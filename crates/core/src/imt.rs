//! BN254 Merkle trees: the generic trees of [`crate::protocol::tree`] over the
//! BN254 scalar field.
//!
//! Every type here is an alias of the generic type at [`Fr`]; the generic
//! documentation applies. Functions that take no field element are fixed to
//! BN254. For BLS12-381 see `crate::bls12_381::imt` (feature `poseidon-bls12-381`).

use crate::field::Fr;
use crate::protocol::tree as generic;

pub use generic::{
    NOTES_SHARD_HEIGHT, NOTES_SHARD_SIZE, NOTES_TREE_DEPTH, NOTES_TREE_VERSION, TreeError,
};

#[cfg(test)]
use ark_ff::AdditiveGroup;

mod sealed {
    pub trait Sealed {}

    impl Sealed for super::IndexedMerkleTree {}
    impl Sealed for super::NotesFrontier {}
}

/// A notes tree a pending batch is appended to: [`IndexedMerkleTree`] or
/// [`NotesFrontier`]. Sealed, so only those two implement it.
pub trait AppendableNotesTree: sealed::Sealed {
    fn depth(&self) -> usize;
    fn leaf_count(&self) -> usize;
    fn root(&self) -> Fr;
    /// The left-hand node at each level where the next free leaf's path turns
    /// right, and zero where it turns left.
    fn next_leaf_frontier(&self) -> Result<Vec<Fr>, TreeError>;
    /// Append `leaves` in order, all or none.
    fn append_all(&mut self, leaves: &[Fr]) -> Result<(), TreeError>;
}

macro_rules! appendable_notes_tree {
    ($tree:ty) => {
        impl AppendableNotesTree for $tree {
            fn depth(&self) -> usize {
                generic::AppendableNotesTree::depth(self)
            }

            fn leaf_count(&self) -> usize {
                generic::AppendableNotesTree::leaf_count(self)
            }

            fn root(&self) -> Fr {
                generic::AppendableNotesTree::root(self)
            }

            fn next_leaf_frontier(&self) -> Result<Vec<Fr>, TreeError> {
                generic::AppendableNotesTree::next_leaf_frontier(self)
            }

            fn append_all(&mut self, leaves: &[Fr]) -> Result<(), TreeError> {
                generic::AppendableNotesTree::append_all(self, leaves)
            }
        }
    };
}

appendable_notes_tree!(IndexedMerkleTree);
appendable_notes_tree!(NotesFrontier);

/// Lets the generic builders take any BN254 [`AppendableNotesTree`].
pub(crate) struct Bn254Tree<'a, T: ?Sized>(pub(crate) &'a mut T);

impl<T: AppendableNotesTree + ?Sized> crate::protocol::tree::sealed::Sealed for Bn254Tree<'_, T> {}

impl<T: AppendableNotesTree + ?Sized> generic::AppendableNotesTree for Bn254Tree<'_, T> {
    type Field = Fr;

    fn depth(&self) -> usize {
        self.0.depth()
    }

    fn leaf_count(&self) -> usize {
        self.0.leaf_count()
    }

    fn root(&self) -> Fr {
        self.0.root()
    }

    fn next_leaf_frontier(&self) -> Result<Vec<Fr>, TreeError> {
        self.0.next_leaf_frontier()
    }

    fn append_all(&mut self, leaves: &[Fr]) -> Result<(), TreeError> {
        self.0.append_all(leaves)
    }
}

/// A depth-`depth` inclusion proof over BN254. See [`generic::InclusionProof`].
pub type InclusionProof = generic::InclusionProof<Fr>;
/// Incremental Merkle tree over BN254. See [`generic::Imt`].
pub type Imt = generic::Imt<Fr>;
/// A completed fixed-height subtree emitted by [`NotesFrontier`].
pub type CompletedShard = generic::CompletedShard<Fr>;
/// Result of one append to [`NotesFrontier`].
pub type FrontierAppend = generic::FrontierAppend<Fr>;
/// Constant-space append frontier over BN254. See [`generic::NotesFrontier`].
pub type NotesFrontier = generic::NotesFrontier<Fr>;
/// Merkle tree with a reverse leaf index over BN254. See [`generic::IndexedMerkleTree`].
pub type IndexedMerkleTree = generic::IndexedMerkleTree<Fr>;
/// Position-addressed Merkle tree over BN254. See [`generic::OrderedMerkleTree`].
pub type OrderedMerkleTree = generic::OrderedMerkleTree<Fr>;
/// Persisted witness state for one owned note.
pub type OwnedNoteWitness = generic::OwnedNoteWitness<Fr>;
/// Minimal state needed to restore a [`ShardedNotesTree`].
pub type ShardedTreeSnapshot = generic::ShardedTreeSnapshot<Fr>;
/// Stateful sharded notes tree over BN254. See [`generic::ShardedNotesTree`].
pub type ShardedNotesTree = generic::ShardedNotesTree<Fr>;

/// `Z[h]` = root of an all-empty BN254 subtree of height `h` (`Z[0] = 0`), for `h` in
/// `0..=depth`. `Z[depth]` is the empty-tree root.
pub fn zero_roots(depth: usize) -> Vec<Fr> {
    generic::zero_roots(depth)
}

/// Zero roots starting from a caller-supplied leaf-level zero.
pub fn zero_roots_from(depth: usize, zero_leaf: Fr) -> Vec<Fr> {
    generic::zero_roots_from(depth, zero_leaf)
}

/// The global root of the sharded tree - equals `Imt::from_leaves(depth, leaves).root()`.
pub fn sharded_root(leaves: &[Fr], depth: usize, shard_height: usize) -> Fr {
    generic::sharded_root(leaves, depth, shard_height)
}

/// The full depth-`depth` inclusion proof for the leaf at `leaf_index`: the
/// within-shard siblings glued to the shared cap path - equals the flat IMT proof.
pub fn sharded_witness(
    leaves: &[Fr],
    leaf_index: usize,
    depth: usize,
    shard_height: usize,
) -> InclusionProof {
    generic::sharded_witness(leaves, leaf_index, depth, shard_height)
}

/// Verify an inclusion proof for a depth-`depth` tree: the proof must carry
/// exactly `depth` siblings, `depth` must be a constructible tree depth, and the
/// path must hash to `root` with `index` fully consumed.
pub fn verify_proof_at_depth(proof: &InclusionProof, depth: usize) -> bool {
    generic::verify_proof_at_depth(proof, depth)
}

/// Verify an inclusion proof (bottom to top, `index` bit selects sibling side).
///
/// This does NOT pin the tree depth: the proof's own sibling count is trusted,
/// so a truncated proof whose `leaf` is really an internal node, or a
/// zero-sibling proof with `leaf == root`, verifies. Untrusted proofs against a
/// known tree must use [`verify_proof_at_depth`].
#[deprecated(
    since = "0.1.0-rc.7",
    note = "does not pin the tree depth; use verify_proof_at_depth"
)]
pub fn verify_proof(proof: &InclusionProof) -> bool {
    generic::verify_path(proof)
}

#[cfg(test)]
// The unpinned `verify_proof` stays covered until it is removed.
#[allow(deprecated)]
mod tests {
    use super::*;
    use crate::field::{fr_from_dec, fr_to_be_32};
    use crate::poseidon::poseidon;
    use crate::protocol::tree::{MAX_CACHED_ZERO_DEPTH, tree_capacity};

    #[test]
    fn empty_tree_root_depth_30() {
        // The protocol's EMPTY_TREE_ROOT (hash(0,0) folded 30×).
        assert_eq!(
            Imt::new(30).root(),
            fr_from_dec(
                "4114686047564160449611603615418567457008101555090703535405891656262658644463"
            ),
        );
    }

    #[test]
    fn depth_zero_tree_tracks_its_single_leaf() {
        for zero in [Fr::ZERO, Fr::from(42u64)] {
            let mut tree = Imt::new_with_zero(0, zero);
            assert_eq!(tree.capacity(), Ok(1));
            assert_eq!(tree.leaf_count(), 0);
            assert_eq!(tree.root(), zero);
            assert_eq!(tree.root(), Imt::from_leaves_with_zero(0, zero, &[]).root());

            tree.insert(Fr::from(7u64));
            assert_eq!(tree.leaf_count(), 1);
            assert_eq!(tree.root(), Fr::from(7u64));
            let mut proof = tree.create_proof(0);
            assert!(proof.siblings.is_empty());
            assert!(verify_proof(&proof));
            proof.index = 1;
            assert!(!verify_proof(&proof));

            tree.update(0, Fr::from(8u64)).unwrap();
            assert_eq!(tree.root(), Fr::from(8u64));
            tree.truncate(0).unwrap();
            assert_eq!(tree.leaf_count(), 0);
            assert_eq!(tree.root(), zero);
            tree.insert(zero);
            assert_eq!(tree.leaf_count(), 1);
            assert!(verify_proof(&tree.create_proof(0)));
        }
    }

    #[test]
    fn checked_depth_zero_trees_insert_and_truncate() {
        let leaf = Fr::from(7u64);
        let mut indexed = IndexedMerkleTree::new(0).unwrap();
        assert_eq!(indexed.leaves(), &[]);
        assert_eq!(indexed.insert(leaf), Ok(0));
        assert_eq!(indexed.get_index(leaf), Some(0));
        assert!(verify_proof(&indexed.create_proof(leaf).unwrap()));
        assert_eq!(
            indexed.insert(Fr::ZERO),
            Err(TreeError::TreeFull { depth: 0 })
        );
        indexed.truncate(0).unwrap();
        assert_eq!(indexed.get_index(leaf), None);
        assert_eq!(indexed.insert(Fr::ZERO), Ok(0));

        let mut ordered = OrderedMerkleTree::from_leaves(0, &[]).unwrap();
        assert_eq!(ordered.leaf_count(), 0);
        assert_eq!(ordered.insert(leaf), Ok(0));
        assert!(verify_proof(&ordered.create_proof_at(0).unwrap()));
        assert_eq!(ordered.insert(leaf), Err(TreeError::TreeFull { depth: 0 }));
    }

    #[test]
    fn raw_tree_rejects_overcapacity_without_mutation() {
        let leaves = [Fr::from(1u64), Fr::from(2u64), Fr::from(3u64)];
        assert!(std::panic::catch_unwind(|| Imt::from_leaves(1, &leaves)).is_err());
        assert!(
            std::panic::catch_unwind(|| {
                Imt::from_leaves_with_zero(1, Fr::from(42u64), &leaves)
            })
            .is_err()
        );
        for depth in [0, 1] {
            let count = 1 << depth;
            let mut tree = Imt::from_leaves(depth, &leaves[..count]);
            let root = tree.root();
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    tree.insert(leaves[count]);
                }))
                .is_err()
            );
            assert_eq!(tree.leaf_count(), count);
            assert_eq!(tree.root(), root);
            for index in 0..count {
                assert!(verify_proof(&tree.create_proof(index)));
            }
        }
    }

    #[test]
    fn tree_depth_must_have_a_representable_capacity() {
        for depth in [usize::BITS as usize, usize::MAX] {
            assert_eq!(
                tree_capacity(depth),
                Err(TreeError::CapacityOverflow { depth })
            );
            assert!(IndexedMerkleTree::new(depth).is_err());
            assert!(OrderedMerkleTree::new(depth).is_err());
            assert!(std::panic::catch_unwind(|| Imt::new(depth)).is_err());
        }
    }

    #[test]
    fn insert_matches_from_leaves_and_proof_verifies() {
        let leaves: Vec<Fr> = (1u64..=11).map(Fr::from).collect();
        let mut incremental = Imt::new(6);
        for &l in &leaves {
            incremental.insert(l);
        }
        let bulk = Imt::from_leaves(6, &leaves);
        assert_eq!(incremental.root(), bulk.root());
        for i in 0..leaves.len() {
            let p = bulk.create_proof(i);
            assert!(verify_proof(&p));
            assert_eq!(p, incremental.create_proof(i));
        }
    }

    #[test]
    fn sharded_equals_flat() {
        let leaves: Vec<Fr> = (1u64..=20).map(Fr::from).collect();
        let (depth, shard_height) = (6, 2); // shard size 4 -> 5 shards
        let flat = Imt::from_leaves(depth, &leaves);
        assert_eq!(sharded_root(&leaves, depth, shard_height), flat.root());
        for i in 0..leaves.len() {
            assert_eq!(
                sharded_witness(&leaves, i, depth, shard_height),
                flat.create_proof(i)
            );
        }
    }

    #[test]
    fn owned_leaf_index_survives_restore_unmark_and_rewind() {
        let mut tree = ShardedNotesTree::new(12, 4).unwrap();
        for index in 0..1024 {
            tree.mark_owned(Fr::from(index as u64 + 1), index).unwrap();
        }
        let snapshot = tree.snapshot();
        let mut restored = ShardedNotesTree::from_snapshot(snapshot.clone()).unwrap();
        assert!(restored.mark_owned(Fr::from(9000_u64), 500).is_err());
        assert!(restored.unmark_owned(Fr::from(501_u64)));
        restored.mark_owned(Fr::from(9000_u64), 500).unwrap();
        assert!(restored.append(Fr::from(2_u64)).is_err());
        restored.rewind_live_to(0).unwrap();
        assert!(restored.owned_notes.is_empty());
        assert!(restored.owned_leaves.is_empty());
        restored.mark_owned(Fr::from(42_u64), 0).unwrap();
        restored.append(Fr::from(42_u64)).unwrap();
        assert!(verify_proof(&restored.witness(Fr::from(42_u64)).unwrap()));
        let mut duplicate = snapshot;
        duplicate.owned_notes[1].leaf_index = 0;
        assert!(ShardedNotesTree::from_snapshot(duplicate).is_err());
    }

    #[test]
    fn stateful_sharded_tree_matches_flat_across_rollovers() {
        let leaves: Vec<Fr> = (1u64..=21).map(Fr::from).collect();
        let (depth, shard_height) = (8, 3);
        let owned_indices = [2usize, 9, 19];
        let mut sharded = ShardedNotesTree::new(depth, shard_height).unwrap();
        for index in owned_indices {
            sharded.mark_owned(leaves[index], index).unwrap();
        }
        sharded.append_many(&leaves).unwrap();

        let flat = Imt::from_leaves(depth, &leaves);
        assert_eq!(sharded.root(), flat.root());
        assert_eq!(sharded.completed_shard_count(), 2);
        assert_eq!(sharded.live_leaves(), &leaves[16..]);
        for index in owned_indices {
            assert_eq!(
                sharded.witness(leaves[index]).unwrap(),
                flat.create_proof(index)
            );
        }

        let snapshot = sharded.snapshot();
        assert!(snapshot.owned_notes[0].within_shard_siblings.is_some());
        assert!(snapshot.owned_notes[1].within_shard_siblings.is_some());
        assert!(snapshot.owned_notes[2].within_shard_siblings.is_none());
    }

    #[test]
    fn stateful_snapshot_roundtrip_preserves_roots_and_witnesses() {
        let leaves: Vec<Fr> = (1u64..=19).map(Fr::from).collect();
        let mut original = ShardedNotesTree::new(8, 3).unwrap();
        original.mark_owned(leaves[1], 1).unwrap();
        original.mark_owned(leaves[17], 17).unwrap();
        original.append_many(&leaves).unwrap();

        let restored = ShardedNotesTree::from_snapshot(original.snapshot()).unwrap();
        assert_eq!(restored.root(), original.root());
        assert_eq!(restored.snapshot(), original.snapshot());
        assert_eq!(
            restored.witness(leaves[1]).unwrap(),
            original.witness(leaves[1]).unwrap()
        );
        assert_eq!(
            restored.witness(leaves[17]).unwrap(),
            original.witness(leaves[17]).unwrap()
        );

        let encoded = original.encode_snapshot().unwrap();
        let decoded = ShardedNotesTree::from_snapshot_bytes(&encoded).unwrap();
        assert_eq!(decoded.snapshot(), original.snapshot());
        let mut corrupt = encoded;
        corrupt[0] ^= 1;
        assert!(matches!(
            ShardedNotesTree::from_snapshot_bytes(&corrupt),
            Err(TreeError::InvalidSnapshot(_))
        ));
    }

    #[test]
    fn recovered_frozen_witness_is_verified_before_adoption() {
        let leaves: Vec<Fr> = (1u64..=11).map(Fr::from).collect();
        let mut sharded = ShardedNotesTree::new(8, 3).unwrap();
        sharded.append_many(&leaves).unwrap();

        let local = Imt::from_leaves(3, &leaves[..8]).create_proof(3).siblings;
        sharded
            .adopt_frozen_witness(leaves[3], 3, local.clone())
            .unwrap();
        assert_eq!(
            sharded.witness(leaves[3]).unwrap(),
            Imt::from_leaves(8, &leaves).create_proof(3)
        );

        let mut bad = Imt::from_leaves(3, &leaves[..8]).create_proof(2).siblings;
        bad[0] += Fr::from(1u64);
        assert_eq!(
            sharded.adopt_frozen_witness(leaves[2], 2, bad),
            Err(TreeError::WitnessRootMismatch { shard_index: 0 }),
        );
    }

    #[test]
    fn batch_append_and_single_append_are_identical() {
        let leaves: Vec<Fr> = (1u64..=37).map(Fr::from).collect();
        let mut batch = ShardedNotesTree::new(10, 4).unwrap();
        batch.append_many(&leaves).unwrap();

        let mut single = ShardedNotesTree::new(10, 4).unwrap();
        for leaf in &leaves {
            single.append(*leaf).unwrap();
        }
        assert_eq!(batch.snapshot(), single.snapshot());
        assert_eq!(batch.root(), Imt::from_leaves(10, &leaves).root());
    }

    #[test]
    fn rewind_is_bounded_to_the_live_shard() {
        let leaves: Vec<Fr> = (1u64..=19).map(Fr::from).collect();
        let mut sharded = ShardedNotesTree::new(8, 3).unwrap();
        sharded.mark_owned(leaves[17], 17).unwrap();
        sharded.append_many(&leaves).unwrap();

        assert_eq!(sharded.rewind_live_to(16).unwrap(), vec![leaves[17]]);
        assert_eq!(sharded.root(), Imt::from_leaves(8, &leaves[..16]).root());
        assert_eq!(sharded.leaf_count(), 16);
        assert_eq!(
            sharded.rewind_live_to(15),
            Err(TreeError::RewindBeforeCompleted {
                minimum: 16,
                requested: 15
            }),
        );
    }

    #[test]
    fn imt_update_rehashes_only_the_selected_path() {
        let mut leaves: Vec<Fr> = (1u64..=11).map(Fr::from).collect();
        let mut updated = Imt::from_leaves(6, &leaves);
        leaves[7] = Fr::from(99u64);
        updated.update(7, leaves[7]).unwrap();
        assert_eq!(updated.root(), Imt::from_leaves(6, &leaves).root());
        assert_eq!(
            updated.create_proof(7),
            Imt::from_leaves(6, &leaves).create_proof(7)
        );
    }

    #[test]
    fn indexed_tree_covers_the_sdk_merkle_surface() {
        let leaves: Vec<Fr> = (1u64..=11).map(Fr::from).collect();
        let mut tree = IndexedMerkleTree::from_leaves(6, &leaves).unwrap();
        assert_eq!(tree.root(), Imt::from_leaves(6, &leaves).root());
        assert_eq!(tree.get_index(leaves[7]), Some(7));
        assert!(verify_proof(&tree.create_proof(leaves[7]).unwrap()));
        assert_eq!(tree.insert(leaves[0]), Err(TreeError::DuplicateLeaf));

        tree.insert(Fr::from(12u64)).unwrap();
        assert_eq!(tree.leaf_count(), 12);
        tree.truncate(10).unwrap();
        assert_eq!(tree.leaves(), &leaves[..10]);
        assert_eq!(tree.get_index(Fr::from(12u64)), None);
    }

    #[test]
    fn ordered_tree_accepts_duplicate_values_and_proves_by_position() {
        let leaves = [Fr::from(7u64), Fr::from(7u64), Fr::from(9u64)];
        let tree = OrderedMerkleTree::from_leaves(4, &leaves).unwrap();

        assert_eq!(tree.root(), Imt::from_leaves(4, &leaves).root());
        assert_eq!(tree.create_proof_at(0).unwrap().leaf, leaves[0]);
        assert_eq!(tree.create_proof_at(1).unwrap().leaf, leaves[1]);
        assert!(verify_proof(&tree.create_proof_at(1).unwrap()));
    }

    #[test]
    fn notes_frontier_matches_flat_tree_after_every_append() {
        let leaves: Vec<Fr> = (1u64..=64).map(Fr::from).collect();
        let mut frontier = NotesFrontier::new(6, 3).unwrap();
        assert_eq!(frontier.root(), Imt::new(6).root());

        for (index, leaf) in leaves.iter().enumerate() {
            let appended = frontier.append(*leaf).unwrap();
            assert_eq!(appended.leaf_index, index);
            assert_eq!(
                frontier.root(),
                Imt::from_leaves(6, &leaves[..=index]).root(),
                "root mismatch after leaf {index}",
            );
        }
        assert_eq!(frontier.leaf_count(), 64);
        assert_eq!(
            frontier.append(Fr::from(65u64)),
            Err(TreeError::TreeFull { depth: 6 })
        );
    }

    #[test]
    fn notes_frontier_siblings_match_the_flat_tree_proof_of_each_new_leaf() {
        let leaves: Vec<Fr> = (1u64..=64).map(Fr::from).collect();
        let mut frontier = NotesFrontier::new(6, 3).unwrap();
        let mut tree = Imt::new(6);

        for (index, leaf) in leaves.iter().enumerate() {
            let (appended, siblings) = frontier.append_with_siblings(*leaf).unwrap();
            tree.insert(*leaf);
            let proof = tree.create_proof(index);

            assert_eq!(appended.leaf_index, index);
            assert_eq!(
                siblings, proof.siblings,
                "siblings mismatch at leaf {index}"
            );
            assert_eq!(frontier.root(), proof.root);
            assert!(verify_proof(&InclusionProof {
                leaf: *leaf,
                index,
                siblings,
                root: frontier.root(),
            }));
        }

        let full = frontier.clone();
        assert_eq!(
            frontier.append_with_siblings(Fr::from(65u64)),
            Err(TreeError::TreeFull { depth: 6 })
        );
        assert_eq!(frontier, full);
    }

    #[test]
    fn notes_frontier_siblings_match_at_production_depth_from_a_snapshot() {
        // Start in the middle of a tree, as a prover does when it restores the
        // indexer's snapshot, and cross a shard boundary on the way.
        let history: Vec<Fr> = (1u64..=300).map(Fr::from).collect();
        let mut tree = Imt::from_leaves(NOTES_TREE_DEPTH, &history);
        let mut original = NotesFrontier::new(NOTES_TREE_DEPTH, 8).unwrap();
        original.append_many(&history).unwrap();
        let mut frontier = NotesFrontier::from_snapshot_bytes(&original.encode_snapshot()).unwrap();

        for value in 1_000u64..1_300 {
            let leaf = Fr::from(value);
            let (appended, siblings) = frontier.append_with_siblings(leaf).unwrap();
            tree.insert(leaf);
            let proof = tree.create_proof(appended.leaf_index);

            assert_eq!(
                siblings, proof.siblings,
                "siblings mismatch at {}",
                appended.leaf_index
            );
            assert_eq!(frontier.root(), tree.root());
        }
        assert_eq!(frontier.leaf_count(), 600);
    }

    #[test]
    fn notes_frontier_emits_exact_completed_shard_roots() {
        let leaves: Vec<Fr> = (1u64..=21).map(Fr::from).collect();
        let mut frontier = NotesFrontier::new(8, 3).unwrap();
        let completed = frontier.append_many(&leaves).unwrap();

        assert_eq!(completed.len(), 2);
        for (shard_index, shard) in completed.iter().enumerate() {
            let start = shard_index * 8;
            assert_eq!(shard.shard_index, shard_index);
            assert_eq!(
                shard.root,
                Imt::from_leaves(3, &leaves[start..start + 8]).root()
            );
        }
        assert_eq!(frontier.root(), Imt::from_leaves(8, &leaves).root());
    }

    #[test]
    fn notes_frontier_snapshot_is_compact_and_resumes_shard_emission() {
        let leaves: Vec<Fr> = (1u64..=37).map(Fr::from).collect();
        let mut original = NotesFrontier::new(30, 14).unwrap();
        original.append_many(&leaves[..19]).unwrap();

        let snapshot = original.encode_snapshot();
        assert!(snapshot.len() <= 1_024);
        let mut restored = NotesFrontier::from_snapshot_bytes(&snapshot).unwrap();
        assert_eq!(restored, original);

        let expected = original.append_many(&leaves[19..]).unwrap();
        let actual = restored.append_many(&leaves[19..]).unwrap();
        assert_eq!(actual, expected);
        assert_eq!(restored, original);

        let mut corrupt = snapshot;
        corrupt.push(0);
        assert!(matches!(
            NotesFrontier::from_snapshot_bytes(&corrupt),
            Err(TreeError::InvalidSnapshot(_))
        ));
    }

    #[test]
    fn notes_frontier_full_tree_snapshot_roundtrips() {
        let leaves: Vec<Fr> = (1u64..=16).map(Fr::from).collect();
        let mut frontier = NotesFrontier::new(4, 2).unwrap();
        frontier.append_many(&leaves).unwrap();
        assert_eq!(frontier.root(), Imt::from_leaves(4, &leaves).root());

        let restored = NotesFrontier::from_snapshot_bytes(&frontier.encode_snapshot()).unwrap();
        assert_eq!(restored, frontier);
        assert_eq!(restored.root(), Imt::from_leaves(4, &leaves).root());
    }

    // Soundness: `verify_proof` must REJECT any tampered field - otherwise an
    // always-`true` verifier would still pass the round-trip tests above.
    #[test]
    fn verify_proof_rejects_tampering() {
        let leaves: Vec<Fr> = (1u64..=11).map(Fr::from).collect();
        let tree = Imt::from_leaves(6, &leaves);
        let one = Fr::from(1u64);

        for i in 0..leaves.len() {
            let good = tree.create_proof(i);
            assert!(
                verify_proof(&good),
                "valid proof must be accepted (leaf {i})"
            );

            let mut bad_leaf = good.clone();
            bad_leaf.leaf += one;
            assert!(
                !verify_proof(&bad_leaf),
                "tampered leaf must be rejected (leaf {i})"
            );

            let mut bad_sib = good.clone();
            bad_sib.siblings[0] += one;
            assert!(
                !verify_proof(&bad_sib),
                "tampered sibling must be rejected (leaf {i})"
            );

            let mut bad_root = good.clone();
            bad_root.root += one;
            assert!(
                !verify_proof(&bad_root),
                "wrong root must be rejected (leaf {i})"
            );

            // Flipping the index bit selects the sibling on the wrong side; only a
            // leaf whose flipped-index neighbour happens to be its mirror could
            // collide, which does not occur for this leaf set.
            let mut bad_index = good.clone();
            bad_index.index ^= 1;
            assert!(
                !verify_proof(&bad_index),
                "wrong index must be rejected (leaf {i})"
            );

            let mut out_of_range = good.clone();
            out_of_range.index |= 1 << good.siblings.len();
            assert!(
                !verify_proof(&out_of_range),
                "index above the proof's capacity must be rejected (leaf {i})"
            );
        }
    }

    // Depth binding: `verify_proof` trusts the sibling count, so an internal
    // node (or the root itself) can masquerade as a leaf; the depth-pinned
    // verifier must reject both.
    #[test]
    fn verify_proof_at_depth_rejects_truncated_and_root_proofs() {
        let leaves: Vec<Fr> = (1u64..=11).map(Fr::from).collect();
        let depth = 6;
        let tree = Imt::from_leaves(depth, &leaves);
        let root = tree.root();

        for i in 0..leaves.len() {
            let good = tree.create_proof(i);
            assert!(verify_proof_at_depth(&good, depth), "leaf {i}");
            assert!(!verify_proof_at_depth(&good, depth - 1), "leaf {i}");
            assert!(!verify_proof_at_depth(&good, depth + 1), "leaf {i}");
        }

        // Truncated proof: the level-1 node over leaves 2 and 3, proven with the
        // top `depth - 1` siblings of leaf 2's proof.
        let full = tree.create_proof(2);
        let truncated = InclusionProof {
            leaf: poseidon(&[leaves[2], leaves[3]]),
            index: 1,
            siblings: full.siblings[1..].to_vec(),
            root,
        };
        assert!(
            verify_proof(&truncated),
            "the depth-agnostic verifier accepts it"
        );
        assert!(!verify_proof_at_depth(&truncated, depth));

        // Zero-sibling proof that the root is its own leaf.
        let root_as_leaf = InclusionProof {
            leaf: root,
            index: 0,
            siblings: Vec::new(),
            root,
        };
        assert!(
            verify_proof(&root_as_leaf),
            "the depth-agnostic verifier accepts it"
        );
        assert!(!verify_proof_at_depth(&root_as_leaf, depth));
        // ...but a genuine depth-0 tree is exactly that shape.
        assert!(verify_proof_at_depth(&root_as_leaf, 0));

        // Unconstructible depths are rejected outright.
        assert!(!verify_proof_at_depth(&root_as_leaf, usize::BITS as usize));
        assert!(!verify_proof_at_depth(&root_as_leaf, usize::MAX));
    }

    #[test]
    fn rewind_returns_removed_owned_notes_in_leaf_order() {
        let mut tree = ShardedNotesTree::new(8, 4).unwrap();
        let ids: Vec<Fr> = (1u64..=12).map(|n| Fr::from(n * 1_000 + 7)).collect();
        tree.append_many(&ids).unwrap();
        // Mark out of leaf order: the result must be sorted by leaf index,
        // not by marking order or hash-map iteration order.
        for index in [11, 3, 7, 5, 9, 4, 10, 6, 8] {
            tree.mark_owned(ids[index], index).unwrap();
        }
        let mut again = tree.clone();

        let removed = tree.rewind_live_to(4).unwrap();
        assert_eq!(removed, ids[4..].to_vec());
        assert_eq!(again.rewind_live_to(4).unwrap(), removed);
        assert_eq!(tree.owned_note_count(), 1);
        assert_eq!(tree.leaf_count(), 4);
    }

    #[test]
    fn cached_zero_roots_match_freshly_computed() {
        // The cache must be a pure memoisation: identical output for every
        // depth, including past the cached table where it falls through.
        for depth in 0..=MAX_CACHED_ZERO_DEPTH + 2 {
            assert_eq!(
                zero_roots(depth),
                zero_roots_from(depth, Fr::ZERO),
                "cached zero roots diverge at depth {depth}",
            );
        }
    }

    #[test]
    fn cached_zero_roots_are_prefixes_of_one_another() {
        let deep = zero_roots(MAX_CACHED_ZERO_DEPTH);
        for depth in 0..=MAX_CACHED_ZERO_DEPTH {
            assert_eq!(
                zero_roots(depth),
                deep[..=depth],
                "depth {depth} is not a prefix of the full table",
            );
        }
    }

    #[test]
    fn zero_roots_from_is_unaffected_by_the_cache() {
        // A caller-supplied leaf must never be served from the Fr::ZERO table.
        let leaf = Fr::from(7u64);
        let custom = zero_roots_from(8, leaf);
        assert_eq!(custom[0], leaf);
        assert_ne!(custom, zero_roots(8));
    }

    #[test]
    fn production_geometry_is_valid() {
        let frontier = NotesFrontier::production();
        assert_eq!(frontier.depth(), NOTES_TREE_DEPTH);
        assert_eq!(frontier.shard_height(), NOTES_SHARD_HEIGHT);
        assert_eq!(frontier.shard_size(), NOTES_SHARD_SIZE);
        assert_eq!(frontier.leaf_count(), 0);
        assert_eq!(frontier.shard_count(), 0);
        assert_eq!(
            frontier,
            NotesFrontier::new(NOTES_TREE_DEPTH, NOTES_SHARD_HEIGHT).unwrap(),
        );
    }

    #[test]
    fn shard_count_tracks_completed_shards_only() {
        let mut frontier = NotesFrontier::new(6, 3).unwrap();
        assert_eq!(frontier.shard_count(), 0);

        for index in 0..8u64 {
            frontier.append(Fr::from(index + 1)).unwrap();
            // A shard of 2^3 leaves only completes on the eighth append.
            let expected = usize::from(index == 7);
            assert_eq!(
                frontier.shard_count(),
                expected,
                "shard_count wrong after {} leaves",
                index + 1,
            );
        }

        frontier.append(Fr::from(9u64)).unwrap();
        assert_eq!(frontier.shard_count(), 1, "partial shard must not count");
        assert_eq!(frontier.shard_count(), frontier.leaf_count() >> 3);
    }

    #[test]
    fn byte_helpers_match_the_field_api() {
        let leaves: Vec<Fr> = (1u64..=9).map(Fr::from).collect();

        let mut via_field = NotesFrontier::new(6, 3).unwrap();
        let mut via_bytes = NotesFrontier::new(6, 3).unwrap();
        for leaf in &leaves {
            let expected = via_field.append(*leaf).unwrap();
            let actual = via_bytes.append_be_32(&fr_to_be_32(leaf)).unwrap();
            assert_eq!(actual, expected);
        }

        assert_eq!(via_bytes.root_be_32(), fr_to_be_32(&via_field.root()));
        assert_eq!(via_bytes, via_field);
    }

    #[test]
    fn append_be_32_rejects_non_canonical_encodings() {
        let mut frontier = NotesFrontier::new(6, 3).unwrap();
        // 0xff..ff exceeds the BN254 modulus; it must be refused rather than
        // silently reduced into the field.
        assert_eq!(
            frontier.append_be_32(&[0xff; 32]),
            Err(TreeError::NonCanonicalField),
        );
        assert_eq!(frontier.leaf_count(), 0, "rejected leaf must not be stored");
    }
}

#[cfg(test)]
mod batch_insert_tests {
    //! The level-wise batch insert against the per-leaf algorithm it replaced,
    //! compared on the trees' whole internal state.

    use super::*;
    use crate::field::fr_from_be_bytes_mod;

    /// The reference: one full-path [`Imt::insert`] per leaf.
    fn imt_insert_sequential(tree: &mut Imt, leaves: &[Fr]) {
        for leaf in leaves {
            tree.insert(*leaf);
        }
    }

    /// The reference: [`IndexedMerkleTree::insert_many`] before the batch, the
    /// same checks and then one [`IndexedMerkleTree::insert`] per leaf.
    fn indexed_insert_sequential(
        tree: &mut IndexedMerkleTree,
        leaves: &[Fr],
    ) -> Result<(), TreeError> {
        tree.check_insert_many(leaves)?;
        for leaf in leaves {
            tree.insert(*leaf)?;
        }
        Ok(())
    }

    fn assert_same_imt(actual: &Imt, expected: &Imt, context: &str) {
        assert_eq!(actual.depth, expected.depth, "{context}");
        assert_eq!(actual.zero_leaf, expected.zero_leaf, "{context}");
        assert_eq!(actual.zeroes, expected.zeroes, "{context}");
        assert_eq!(actual.nodes, expected.nodes, "{context}");
    }

    fn assert_same_indexed(
        actual: &IndexedMerkleTree,
        expected: &IndexedMerkleTree,
        context: &str,
    ) {
        assert_same_imt(&actual.tree, &expected.tree, context);
        assert_eq!(actual.indices, expected.indices, "{context}");
    }

    /// SplitMix64, so every run sees the same batches.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        /// Uniform enough in `0..bound`; `bound` must not be zero.
        fn below(&mut self, bound: usize) -> usize {
            (self.next() % bound as u64) as usize
        }

        /// A field element from 256 random bits, reduced.
        fn field(&mut self) -> Fr {
            let mut bytes = [0u8; 32];
            for chunk in bytes.chunks_mut(8) {
                chunk.copy_from_slice(&self.next().to_be_bytes());
            }
            fr_from_be_bytes_mod(&bytes)
        }

        fn fields(&mut self, count: usize) -> Vec<Fr> {
            (0..count).map(|_| self.field()).collect()
        }

        /// A batch size for `remaining` free leaves: often one, sometimes all
        /// of them, otherwise anything from zero up.
        fn batch(&mut self, remaining: usize) -> usize {
            match self.below(5) {
                0 => remaining.min(1),
                1 => remaining,
                _ => self.below(remaining + 1),
            }
        }
    }

    /// Every start and every batch size, up to a full tree, from a bulk-built
    /// and from an incrementally built start. Up to depth 3 also with a
    /// leaf-level zero other than the field zero, as the sharded tree's cap has.
    #[test]
    fn imt_batch_equals_sequential_from_every_start_at_small_depths() {
        for depth in 0..=4 {
            let capacity = 1usize << depth;
            let leaves: Vec<Fr> = (0..capacity as u64).map(|i| Fr::from(100 + i)).collect();
            let zero_leaves = if depth <= 3 {
                vec![Fr::ZERO, Fr::from(9u64)]
            } else {
                vec![Fr::ZERO]
            };
            for zero_leaf in zero_leaves {
                let roots: Vec<Fr> = (0..=capacity)
                    .map(|length| {
                        Imt::from_leaves_with_zero(depth, zero_leaf, &leaves[..length]).root()
                    })
                    .collect();
                for start in 0..=capacity {
                    let bulk = Imt::from_leaves_with_zero(depth, zero_leaf, &leaves[..start]);
                    let mut incremental = Imt::new_with_zero(depth, zero_leaf);
                    imt_insert_sequential(&mut incremental, &leaves[..start]);
                    for initial in [bulk, incremental] {
                        for count in 0..=capacity - start {
                            let context = format!("depth {depth}, start {start}, count {count}");
                            let batch_leaves = &leaves[start..start + count];
                            let mut batch = initial.clone();
                            let mut sequential = initial.clone();
                            batch.insert_many(batch_leaves).expect("the batch fits");
                            imt_insert_sequential(&mut sequential, batch_leaves);
                            assert_same_imt(&batch, &sequential, &context);
                            assert_eq!(batch.root(), roots[start + count], "{context}");
                        }
                        // One leaf more than fits is refused before anything changes.
                        let mut refused = initial.clone();
                        let overflow = vec![Fr::from(7u64); capacity - start + 1];
                        assert_eq!(
                            refused.insert_many(&overflow),
                            Err(TreeError::TreeFull { depth })
                        );
                        assert_same_imt(&refused, &initial, "refused");
                    }
                }
            }
        }
    }

    /// Random batches of random leaves until the tree is exactly full, then a
    /// refused leaf; repeated and present leaves are refused without change.
    #[test]
    fn indexed_batch_equals_sequential_on_random_batches() {
        let mut rng = Rng(0x0dd_ba11);
        for depth in [1, 2, 3, 5, 7] {
            let capacity = 1usize << depth;
            for _ in 0..12 {
                let history_length = rng.below(capacity + 1);
                let history = rng.fields(history_length);
                let mut batch = if rng.below(2) == 0 {
                    IndexedMerkleTree::from_leaves(depth, &history).expect("history fits")
                } else {
                    let mut tree = IndexedMerkleTree::new(depth).expect("depth is valid");
                    indexed_insert_sequential(&mut tree, &history).expect("history fits");
                    tree
                };
                let mut sequential = batch.clone();
                let mut batches = 0;
                while batch.leaf_count() < capacity || batches == 0 {
                    let count = rng.batch(capacity - batch.leaf_count());
                    let leaves = rng.fields(count);
                    let context =
                        format!("depth {depth}, start {}, count {count}", batch.leaf_count());
                    batch.insert_many(&leaves).expect("the batch fits");
                    indexed_insert_sequential(&mut sequential, &leaves).expect("the batch fits");
                    assert_same_indexed(&batch, &sequential, &context);
                    batches += 1;
                }

                let full = batch.clone();
                assert_eq!(
                    batch.insert_many(&[rng.field()]),
                    Err(TreeError::TreeFull { depth })
                );
                assert_same_indexed(&batch, &full, "refused when full");
            }

            // Refusals leave the tree as it was, whatever the batch held before them.
            if capacity < 4 {
                continue;
            }
            let mut tree = IndexedMerkleTree::from_leaves(depth, &rng.fields(capacity / 2))
                .expect("half fits");
            let before = tree.clone();
            let present = tree.leaves()[0];
            let fresh = rng.field();
            for leaves in [vec![fresh, present], vec![fresh, fresh]] {
                assert_eq!(tree.insert_many(&leaves), Err(TreeError::DuplicateLeaf));
                assert_same_indexed(&tree, &before, "refused duplicate");
            }
        }
    }

    /// One set of leaves in several orders, each cut into random batches.
    #[test]
    fn indexed_batch_equals_sequential_for_shuffled_orders_of_one_set() {
        let mut rng = Rng(0x0de5);
        let depth = 5;
        let mut leaves = rng.fields(24);
        let history = rng.fields(5);
        for _ in 0..6 {
            for index in (1..leaves.len()).rev() {
                leaves.swap(index, rng.below(index + 1));
            }
            let mut batch = IndexedMerkleTree::from_leaves(depth, &history).expect("fits");
            let mut sequential = batch.clone();
            let mut rest = leaves.as_slice();
            while !rest.is_empty() {
                let (now, later) = rest.split_at(rng.batch(rest.len()));
                batch.insert_many(now).expect("the batch fits");
                indexed_insert_sequential(&mut sequential, now).expect("the batch fits");
                assert_same_indexed(&batch, &sequential, "one set in order");
                rest = later;
            }
            assert_eq!(batch.leaf_count(), history.len() + leaves.len());
        }
    }

    /// The production depth, from the empty tree and from a 2,000-leaf tree:
    /// batches that end exactly at the 2,048-leaf boundary, start right after
    /// it, and cross the next 256-leaf one.
    #[test]
    fn indexed_batch_equals_sequential_at_production_depth() {
        let mut rng = Rng(0x30);
        let empty = IndexedMerkleTree::new(NOTES_TREE_DEPTH).expect("depth is valid");
        let filled =
            IndexedMerkleTree::from_leaves(NOTES_TREE_DEPTH, &rng.fields(2_000)).expect("fits");
        for (initial, counts) in [(empty, vec![1, 0, 37, 1]), (filled, vec![1, 47, 1, 256, 3])] {
            let mut batch = initial.clone();
            let mut sequential = initial;
            for count in counts {
                let leaves = rng.fields(count);
                let context = format!("start {}, count {count}", batch.leaf_count());
                batch.insert_many(&leaves).expect("the batch fits");
                indexed_insert_sequential(&mut sequential, &leaves).expect("the batch fits");
                assert_same_indexed(&batch, &sequential, &context);
            }
        }
    }

    #[test]
    fn ordered_tree_batch_equals_sequential() {
        let leaves = [5u64, 5, 9, 5, 1, 1].map(Fr::from);
        let mut batch = OrderedMerkleTree::new(3).expect("depth is valid");
        batch.insert(Fr::from(2u64)).expect("fits");
        let mut sequential = batch.clone();
        batch.insert_many(&leaves).expect("fits");
        imt_insert_sequential(&mut sequential.tree, &leaves);
        assert_same_imt(&batch.tree, &sequential.tree, "ordered");
        assert_eq!(
            batch.insert_many(&leaves[..2]),
            Err(TreeError::TreeFull { depth: 3 })
        );
    }
}
