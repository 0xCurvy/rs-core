//! Invariants of the Merkle trees over the BLS12-381 scalar field (feature
//! `poseidon-bls12-381`): the flat, indexed, ordered, sharded and frontier trees
//! agree on roots and proofs, proofs verify at their depth, snapshots round-trip
//! and a snapshot of one field is refused by a reader of the other.
//!
//! The expected values are computed by the trees themselves where the invariant
//! is agreement between two forms, and by `bls12_381_vectors.rs` against the
//! reference values.
#![cfg(feature = "poseidon-bls12-381")]
#![allow(deprecated)]

use ark_ff::AdditiveGroup;
use curvy_core::bls12_381::field::{Fr, fr_to_be_32};
use curvy_core::bls12_381::imt::{
    AppendableNotesTree, Imt, IndexedMerkleTree, NOTES_SHARD_HEIGHT, NOTES_SHARD_SIZE,
    NOTES_TREE_DEPTH, NOTES_TREE_VERSION, NotesFrontier, OrderedMerkleTree, ShardedNotesTree,
    ShardedTreeSnapshot, TreeError, sharded_root, sharded_witness, verify_proof_at_depth,
    zero_roots, zero_roots_from,
};

fn leaves(range: std::ops::RangeInclusive<u64>) -> Vec<Fr> {
    range.map(Fr::from).collect()
}

#[test]
fn production_geometry_is_the_protocol_geometry() {
    assert_eq!(NOTES_TREE_DEPTH, 30);
    assert_eq!(NOTES_SHARD_HEIGHT, 14);
    assert_eq!(NOTES_SHARD_SIZE, 1 << 14);
    assert_eq!(NOTES_TREE_VERSION, 1);
    let frontier = NotesFrontier::production();
    assert_eq!(frontier.depth(), NOTES_TREE_DEPTH);
    assert_eq!(frontier.shard_height(), NOTES_SHARD_HEIGHT);
}

#[test]
fn zero_roots_are_a_poseidon_chain_that_depends_only_on_the_leaf_zero() {
    let roots = zero_roots(10);
    assert_eq!(roots.len(), 11);
    assert_eq!(roots[0], Fr::ZERO);
    for level in 1..roots.len() {
        assert_eq!(
            roots[level],
            curvy_core::poseidon_bls12_381::poseidon(&[roots[level - 1], roots[level - 1]])
        );
    }
    assert_eq!(zero_roots(3), roots[..=3]);
    assert_eq!(zero_roots_from(10, Fr::ZERO), roots);
    // Past the cached depths the table is recomputed, not extended.
    assert_eq!(zero_roots(70)[..=10], roots[..]);
    assert_ne!(zero_roots_from(4, Fr::from(7u64))[1], roots[1]);
}

#[test]
fn incremental_bulk_and_batched_trees_agree_and_proofs_verify() {
    for depth in 1..=6usize {
        let capacity = 1usize << depth;
        for count in 0..=capacity.min(40) {
            let values = leaves(1..=count as u64);
            let bulk = Imt::from_leaves(depth, &values);
            let mut incremental = Imt::new(depth);
            for leaf in &values {
                incremental.insert(*leaf);
            }
            let mut batched = Imt::new(depth);
            batched.insert_many(&values).expect("leaves fit");
            let indexed = IndexedMerkleTree::from_leaves(depth, &values).expect("leaves fit");
            let ordered = OrderedMerkleTree::from_leaves(depth, &values).expect("leaves fit");

            for other in [
                incremental.root(),
                batched.root(),
                indexed.root(),
                ordered.root(),
            ] {
                assert_eq!(other, bulk.root(), "depth {depth}, {count} leaves");
            }
            for (index, leaf) in values.iter().enumerate() {
                let proof = bulk.create_proof(index);
                assert!(verify_proof_at_depth(&proof, depth));
                assert_eq!(proof, incremental.create_proof(index));
                assert_eq!(proof, indexed.create_proof_at(index).unwrap());
                assert_eq!(proof, ordered.create_proof_at(index).unwrap());
                assert_eq!(proof, indexed.create_proof(*leaf).unwrap());
            }
        }
    }
}

#[test]
fn depth_zero_tree_tracks_its_single_leaf() {
    let mut tree = Imt::new(0);
    assert_eq!(tree.capacity(), Ok(1));
    assert_eq!(tree.root(), Fr::ZERO);
    tree.insert(Fr::from(7u64));
    assert_eq!(tree.root(), Fr::from(7u64));
    let proof = tree.create_proof(0);
    assert!(proof.siblings.is_empty());
    assert!(verify_proof_at_depth(&proof, 0));
    tree.update(0, Fr::from(8u64)).unwrap();
    assert_eq!(tree.root(), Fr::from(8u64));
    tree.truncate(0).unwrap();
    assert_eq!(tree.root(), Fr::ZERO);

    let mut indexed = IndexedMerkleTree::new(0).unwrap();
    assert_eq!(indexed.insert(Fr::from(7u64)), Ok(0));
    assert_eq!(
        indexed.insert(Fr::ZERO),
        Err(TreeError::TreeFull { depth: 0 })
    );
}

#[test]
fn update_and_truncate_rehash_to_the_tree_of_the_edited_leaves() {
    let mut values = leaves(1..=11);
    let mut tree = Imt::from_leaves(6, &values);
    tree.update(4, Fr::from(99u64)).unwrap();
    values[4] = Fr::from(99u64);
    assert_eq!(tree.root(), Imt::from_leaves(6, &values).root());
    assert_eq!(
        tree.update(11, Fr::ZERO),
        Err(TreeError::LeafIndexOutOfRange {
            index: 11,
            leaf_count: 11
        })
    );
    tree.truncate(7).unwrap();
    assert_eq!(tree.root(), Imt::from_leaves(6, &values[..7]).root());
    assert!(tree.truncate(8).is_err());
}

#[test]
fn indexed_tree_refuses_a_repeat_and_ordered_tree_keeps_it() {
    let values = [Fr::from(7u64), Fr::from(7u64), Fr::from(9u64)];
    assert_eq!(
        IndexedMerkleTree::from_leaves(4, &values).err(),
        Some(TreeError::DuplicateLeaf)
    );
    let ordered = OrderedMerkleTree::from_leaves(4, &values).unwrap();
    assert_eq!(ordered.leaf_count(), 3);
    assert!(verify_proof_at_depth(
        &ordered.create_proof_at(1).unwrap(),
        4
    ));

    let mut indexed = IndexedMerkleTree::from_leaves(4, &values[2..]).unwrap();
    assert_eq!(indexed.insert(values[2]), Err(TreeError::DuplicateLeaf));
    assert_eq!(
        indexed.insert_many(&[Fr::from(1u64), Fr::from(1u64)]),
        Err(TreeError::DuplicateLeaf)
    );
    assert_eq!(indexed.leaf_count(), 1);
    assert_eq!(
        indexed.create_proof(Fr::from(5u64)),
        Err(TreeError::LeafNotFound)
    );
}

#[test]
fn sharded_forms_equal_the_flat_tree() {
    let values = leaves(1..=20);
    let (depth, shard_height) = (6, 2);
    let flat = Imt::from_leaves(depth, &values);
    assert_eq!(sharded_root(&values, depth, shard_height), flat.root());
    for index in 0..values.len() {
        assert_eq!(
            sharded_witness(&values, index, depth, shard_height),
            flat.create_proof(index)
        );
    }
}

#[test]
fn stateful_sharded_tree_matches_the_flat_tree_across_rollovers() {
    let values = leaves(1..=37);
    let (depth, shard_height) = (8, 3);
    let mut tree = ShardedNotesTree::new(depth, shard_height).unwrap();
    let mut frontier = NotesFrontier::new(depth, shard_height).unwrap();
    for (index, leaf) in values.iter().enumerate() {
        tree.mark_owned(*leaf, index).unwrap();
        tree.append(*leaf).unwrap();
        let appended = frontier.append(*leaf).unwrap();
        assert_eq!(appended.leaf_index, index);

        let flat = Imt::from_leaves(depth, &values[..=index]);
        assert_eq!(tree.root(), flat.root(), "{index}");
        assert_eq!(frontier.root(), flat.root(), "{index}");
        assert_eq!(tree.leaf_count(), index + 1);
        assert_eq!(tree.completed_shard_count(), (index + 1) >> shard_height);
        assert_eq!(
            appended.completed_shard.map(|shard| shard.shard_index),
            ((index + 1) % (1 << shard_height) == 0).then_some(index >> shard_height)
        );
        for (owned, note) in values.iter().enumerate().take(index + 1) {
            let proof = tree.witness(*note).unwrap();
            assert_eq!(proof, flat.create_proof(owned), "{index}/{owned}");
            assert!(verify_proof_at_depth(&proof, depth));
        }
    }
}

#[test]
fn batch_append_and_single_append_are_identical() {
    let values = leaves(1..=37);
    let mut batch = ShardedNotesTree::new(10, 4).unwrap();
    batch.append_many(&values).unwrap();
    let mut single = ShardedNotesTree::new(10, 4).unwrap();
    for leaf in &values {
        single.append(*leaf).unwrap();
    }
    assert_eq!(batch.snapshot(), single.snapshot());
    assert_eq!(batch.root(), Imt::from_leaves(10, &values).root());

    let mut frontier = NotesFrontier::new(10, 4).unwrap();
    let completed = frontier.append_many(&values).unwrap();
    assert_eq!(completed.len(), 2);
    assert_eq!(
        completed.iter().map(|shard| shard.root).collect::<Vec<_>>(),
        batch.completed_roots()
    );
}

#[test]
fn snapshots_round_trip_and_reject_corruption() {
    let values = leaves(1..=19);
    let mut original = ShardedNotesTree::new(8, 3).unwrap();
    original.mark_owned(values[1], 1).unwrap();
    original.mark_owned(values[17], 17).unwrap();
    original.append_many(&values).unwrap();

    let restored = ShardedNotesTree::from_snapshot(original.snapshot()).unwrap();
    assert_eq!(restored.root(), original.root());
    assert_eq!(restored.snapshot(), original.snapshot());
    for owned in [values[1], values[17]] {
        assert_eq!(
            restored.witness(owned).unwrap(),
            original.witness(owned).unwrap()
        );
    }

    let encoded = original.encode_snapshot().unwrap();
    let decoded = ShardedNotesTree::from_snapshot_bytes(&encoded).unwrap();
    assert_eq!(decoded.snapshot(), original.snapshot());
    assert_eq!(
        ShardedTreeSnapshot::decode(&encoded).unwrap(),
        original.snapshot()
    );
    assert_eq!(decoded.encode_snapshot().unwrap(), encoded);

    let mut corrupt = encoded.clone();
    corrupt[0] ^= 1;
    assert!(matches!(
        ShardedNotesTree::from_snapshot_bytes(&corrupt),
        Err(TreeError::InvalidSnapshot(_))
    ));
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(ShardedNotesTree::from_snapshot_bytes(&trailing).is_err());
    assert!(ShardedNotesTree::from_snapshot_bytes(&encoded[..encoded.len() - 1]).is_err());

    // A field element at or above the BLS12-381 modulus is not a leaf.
    let mut non_canonical = encoded.clone();
    let first_field = 20;
    non_canonical[first_field..first_field + 32].fill(0xff);
    assert!(ShardedNotesTree::from_snapshot_bytes(&non_canonical).is_err());
}

#[test]
fn frontier_snapshots_round_trip_and_resume() {
    let values = leaves(1..=300);
    let mut frontier = NotesFrontier::new(12, 3).unwrap();
    frontier.append_many(&values[..21]).unwrap();
    let snapshot = frontier.encode_snapshot();
    assert!(snapshot.len() < 500);

    let mut restored = NotesFrontier::from_snapshot_bytes(&snapshot).unwrap();
    assert_eq!(restored, frontier);
    assert_eq!(restored.encode_snapshot(), snapshot);
    let resumed = restored.append_many(&values[21..]).unwrap();
    let uninterrupted = frontier.append_many(&values[21..]).unwrap();
    assert_eq!(resumed, uninterrupted);
    assert_eq!(restored.root(), Imt::from_leaves(12, &values).root());

    for cut in [0, 7, 23, snapshot.len() - 1] {
        assert!(NotesFrontier::from_snapshot_bytes(&snapshot[..cut]).is_err());
    }
    let mut bad_magic = snapshot.clone();
    bad_magic[0] ^= 1;
    assert!(NotesFrontier::from_snapshot_bytes(&bad_magic).is_err());
    let mut trailing = snapshot;
    trailing.push(0);
    assert!(NotesFrontier::from_snapshot_bytes(&trailing).is_err());

    let mut full = NotesFrontier::new(3, 1).unwrap();
    full.append_many(&values[..8]).unwrap();
    assert_eq!(
        NotesFrontier::from_snapshot_bytes(&full.encode_snapshot()).unwrap(),
        full
    );
    assert_eq!(full.root(), Imt::from_leaves(3, &values[..8]).root());
    assert_eq!(
        full.append(Fr::from(1u64)),
        Err(TreeError::TreeFull { depth: 3 })
    );
}

#[test]
fn frontier_agrees_with_the_flat_tree_after_every_append() {
    let values = leaves(1..=64);
    let mut frontier = NotesFrontier::new(7, 3).unwrap();
    let mut flat = Imt::new(7);
    assert_eq!(frontier.root(), flat.root());
    for leaf in &values {
        let before = frontier.next_leaf_frontier().unwrap();
        assert_eq!(before, flat.next_leaf_frontier().unwrap());

        flat.insert(*leaf);
        let (appended, siblings) = frontier.append_with_siblings(*leaf).unwrap();
        assert_eq!(frontier.root(), flat.root());
        assert_eq!(
            siblings,
            flat.create_proof(appended.leaf_index).siblings,
            "{}",
            appended.leaf_index
        );
    }
    assert_eq!(frontier.shard_count(), 8);
}

#[test]
fn every_tree_form_gives_the_same_next_leaf_frontier() {
    let depth = 8;
    for existing in 0..40u64 {
        let tree = IndexedMerkleTree::from_leaves(depth, &leaves(1..=existing)).unwrap();
        let expected = tree.next_leaf_frontier().unwrap();

        let mut appended = tree.clone();
        appended.insert(Fr::from(7_000u64)).unwrap();
        let siblings = appended
            .create_proof_at(existing as usize)
            .unwrap()
            .siblings;
        let from_proof: Vec<Fr> = siblings
            .iter()
            .enumerate()
            .map(|(level, sibling)| {
                if (existing >> level) & 1 == 1 {
                    *sibling
                } else {
                    Fr::ZERO
                }
            })
            .collect();
        assert_eq!(expected, from_proof, "{existing} leaves");

        let mut frontier = NotesFrontier::new(depth, 3).unwrap();
        frontier.append_many(&leaves(1..=existing)).unwrap();
        assert_eq!(
            AppendableNotesTree::next_leaf_frontier(&frontier),
            Ok(expected)
        );
    }
}

#[test]
fn owned_notes_survive_restore_unmark_and_rewind() {
    let mut tree = ShardedNotesTree::new(12, 4).unwrap();
    for index in 0..1024 {
        tree.mark_owned(Fr::from(index as u64 + 1), index).unwrap();
    }
    let snapshot = tree.snapshot();
    let mut restored = ShardedNotesTree::from_snapshot(snapshot.clone()).unwrap();
    assert!(restored.mark_owned(Fr::from(9000u64), 500).is_err());
    assert!(restored.unmark_owned(Fr::from(501u64)));
    restored.mark_owned(Fr::from(9000u64), 500).unwrap();
    assert!(restored.append(Fr::from(2u64)).is_err());
    restored.rewind_live_to(0).unwrap();
    assert_eq!(restored.owned_note_count(), 0);
    restored.mark_owned(Fr::from(42u64), 0).unwrap();
    restored.append(Fr::from(42u64)).unwrap();
    assert!(verify_proof_at_depth(
        &restored.witness(Fr::from(42u64)).unwrap(),
        12
    ));
    let mut duplicate = snapshot;
    duplicate.owned_notes[1].leaf_index = 0;
    assert!(ShardedNotesTree::from_snapshot(duplicate).is_err());
}

#[test]
fn rewind_is_bounded_to_the_live_shard_and_returns_unmarked_notes_in_order() {
    let values = leaves(1..=21);
    let mut tree = ShardedNotesTree::new(8, 3).unwrap();
    for (index, leaf) in values.iter().enumerate() {
        tree.mark_owned(*leaf, index).unwrap();
    }
    tree.append_many(&values).unwrap();
    // Two shards of eight are complete; the live shard holds leaves 16 to 20.
    assert_eq!(
        tree.rewind_live_to(7),
        Err(TreeError::RewindBeforeCompleted {
            minimum: 16,
            requested: 7
        })
    );
    assert_eq!(
        tree.rewind_live_to(22).err(),
        Some(TreeError::LeafIndexOutOfRange {
            index: 22,
            leaf_count: 21
        })
    );
    let removed = tree.rewind_live_to(18).unwrap();
    assert_eq!(removed, values[18..]);
    assert_eq!(tree.root(), Imt::from_leaves(8, &values[..18]).root());
    assert_eq!(tree.leaf_count(), 18);
}

#[test]
fn a_recovered_frozen_witness_is_verified_before_adoption() {
    let values = leaves(1..=11);
    let mut sharded = ShardedNotesTree::new(8, 3).unwrap();
    sharded.append_many(&values).unwrap();

    let local = Imt::from_leaves(3, &values[..8]).create_proof(3).siblings;
    sharded.adopt_frozen_witness(values[3], 3, local).unwrap();
    assert_eq!(
        sharded.witness(values[3]).unwrap(),
        Imt::from_leaves(8, &values).create_proof(3)
    );

    let mut bad = Imt::from_leaves(3, &values[..8]).create_proof(2).siblings;
    bad[0] += Fr::from(1u64);
    assert_eq!(
        sharded.adopt_frozen_witness(values[2], 2, bad),
        Err(TreeError::WitnessRootMismatch { shard_index: 0 })
    );
}

#[test]
fn proofs_are_verified_at_their_depth() {
    let values = leaves(1..=11);
    let tree = Imt::from_leaves(6, &values);
    let proof = tree.create_proof(2);
    assert!(verify_proof_at_depth(&proof, 6));
    assert!(!verify_proof_at_depth(&proof, 5));
    assert!(!verify_proof_at_depth(&proof, 7));

    let mut other_leaf = proof.clone();
    other_leaf.leaf += Fr::from(1u64);
    assert!(!verify_proof_at_depth(&other_leaf, 6));
    let mut other_index = proof.clone();
    other_index.index = 3;
    assert!(!verify_proof_at_depth(&other_index, 6));
    let mut other_sibling = proof.clone();
    other_sibling.siblings[4] += Fr::from(1u64);
    assert!(!verify_proof_at_depth(&other_sibling, 6));
    let mut other_root = proof.clone();
    other_root.root += Fr::from(1u64);
    assert!(!verify_proof_at_depth(&other_root, 6));

    // An internal node does not pass for a leaf of the full-depth tree.
    let internal = curvy_core::bls12_381::imt::InclusionProof {
        leaf: curvy_core::poseidon_bls12_381::poseidon(&[values[2], values[3]]),
        index: 1,
        siblings: proof.siblings[1..].to_vec(),
        root: proof.root,
    };
    assert!(verify_proof_at_depth(&internal, 5));
    assert!(!verify_proof_at_depth(&internal, 6));
    // A zero-sibling proof with leaf == root does not pass either.
    let root_only = curvy_core::bls12_381::imt::InclusionProof {
        leaf: tree.root(),
        index: 0,
        siblings: Vec::new(),
        root: tree.root(),
    };
    assert!(!verify_proof_at_depth(&root_only, 6));
    assert!(verify_proof_at_depth(&root_only, 0));
    assert!(!verify_proof_at_depth(&root_only, usize::MAX));
}

#[test]
fn byte_boundary_takes_canonical_bls12_381_elements_only() {
    let values = leaves(1..=9);
    let mut via_bytes = NotesFrontier::new(6, 2).unwrap();
    let mut via_field = NotesFrontier::new(6, 2).unwrap();
    for leaf in &values {
        assert_eq!(
            via_bytes.append_be_32(&fr_to_be_32(leaf)).unwrap(),
            via_field.append(*leaf).unwrap()
        );
    }
    assert_eq!(via_bytes.root_be_32(), fr_to_be_32(&via_field.root()));

    // The BN254 modulus is below the BLS12-381 modulus, so it is a canonical
    // element here; the BLS12-381 modulus is not.
    let mut bn254_modulus = [0u8; 32];
    bn254_modulus.copy_from_slice(&[
        0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58,
        0x5d, 0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00,
        0x00, 0x01,
    ]);
    assert!(via_bytes.append_be_32(&bn254_modulus).is_ok());
    let mut bls_modulus = [0u8; 32];
    bls_modulus.copy_from_slice(&[
        0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8,
        0x05, 0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00,
        0x00, 0x01,
    ]);
    let (root, count) = (via_bytes.root(), via_bytes.leaf_count());
    assert_eq!(
        via_bytes.append_be_32(&bls_modulus),
        Err(TreeError::NonCanonicalField)
    );
    assert_eq!(
        via_bytes.append_be_32(&[0xff; 32]),
        Err(TreeError::NonCanonicalField)
    );
    assert_eq!((via_bytes.root(), via_bytes.leaf_count()), (root, count));
}

#[test]
fn bls12_381_and_bn254_trees_differ_and_refuse_each_others_snapshots() {
    use curvy_core::field::Fr as Bn254Fr;
    let count = 21u64;
    let mut bls = NotesFrontier::new(8, 3).unwrap();
    bls.append_many(&leaves(1..=count)).unwrap();
    let mut bn254 = curvy_core::imt::NotesFrontier::new(8, 3).unwrap();
    bn254
        .append_many(&(1..=count).map(Bn254Fr::from).collect::<Vec<_>>())
        .unwrap();
    assert_ne!(
        fr_to_be_32(&bls.root()),
        curvy_core::field::fr_to_be_32(&bn254.root())
    );

    let bls_snapshot = bls.encode_snapshot();
    let bn254_snapshot = bn254.encode_snapshot();
    assert_eq!(bls_snapshot.len(), bn254_snapshot.len());
    assert_ne!(bls_snapshot[11], bn254_snapshot[11]);
    assert!(NotesFrontier::from_snapshot_bytes(&bn254_snapshot).is_err());
    assert!(curvy_core::imt::NotesFrontier::from_snapshot_bytes(&bls_snapshot).is_err());

    let mut bls_sharded = ShardedNotesTree::new(8, 3).unwrap();
    bls_sharded.append_many(&leaves(1..=count)).unwrap();
    let mut bn254_sharded = curvy_core::imt::ShardedNotesTree::new(8, 3).unwrap();
    bn254_sharded
        .append_many(&(1..=count).map(Bn254Fr::from).collect::<Vec<_>>())
        .unwrap();
    let bls_bytes = bls_sharded.encode_snapshot().unwrap();
    let bn254_bytes = bn254_sharded.encode_snapshot().unwrap();
    assert!(ShardedNotesTree::from_snapshot_bytes(&bn254_bytes).is_err());
    assert!(curvy_core::imt::ShardedNotesTree::from_snapshot_bytes(&bls_bytes).is_err());
    assert_eq!(
        ShardedNotesTree::from_snapshot_bytes(&bls_bytes)
            .unwrap()
            .root(),
        bls_sharded.root()
    );
}
