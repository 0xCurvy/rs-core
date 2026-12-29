//! The BLS12-381 Merkle, ordered, sharded and frontier trees, their proofs and
//! the bound pending-notes commitment against the committed vectors, and their
//! boundary: rejected calls, handles and out-pointers.

mod common;

use std::ffi::c_char;

use common::*;
use curvy_ffi::*;
use serde_json::Value;

const OK: CurvyStatus = CurvyStatus::Ok;
const INVALID: CurvyStatus = CurvyStatus::InvalidArgument;
const BAD_HANDLE: CurvyStatus = CurvyStatus::InvalidHandle;

// Merkle tree

fn merkle_from(depth: u32, leaves: &[u8]) -> Result<u64, Refusal> {
    handle_call(|out| unsafe {
        curvy_bls12_381_merkle_from_leaves(depth, leaves.as_ptr(), leaves.len(), out)
    })
}

fn merkle_new(depth: u32) -> u64 {
    handle_call(|out| curvy_bls12_381_merkle_new(depth, out)).unwrap()
}

fn merkle_insert(tree: u64, leaf: &[u8]) -> Result<u32, Refusal> {
    u32_call(|out| unsafe { curvy_bls12_381_merkle_insert(tree, leaf.as_ptr(), leaf.len(), out) })
}

fn merkle_insert_many(tree: u64, leaves: &[u8]) -> CurvyStatus {
    unsafe { curvy_bls12_381_merkle_insert_many(tree, leaves.as_ptr(), leaves.len()) }
}

fn merkle_root(tree: u64) -> Result<Vec<u8>, Refusal> {
    bytes_call(|out| curvy_bls12_381_merkle_root(tree, out))
}

fn merkle_leaf_count(tree: u64) -> Result<u32, Refusal> {
    u32_call(|out| curvy_bls12_381_merkle_leaf_count(tree, out))
}

fn merkle_proof_at(tree: u64, index: u32) -> Result<u64, Refusal> {
    handle_call(|out| curvy_bls12_381_merkle_proof_at(tree, index, out))
}

fn merkle_build_bound(tree: u64, batch: u32, ids: &[u8]) -> Result<Vec<String>, Refusal> {
    strings_call(|out| unsafe {
        curvy_bls12_381_merkle_build_bound_pending_commitment(
            tree,
            batch,
            ids.as_ptr(),
            ids.len(),
            out,
        )
    })
}

fn proof_siblings(proof: u64) -> Result<Vec<u8>, Refusal> {
    bytes_call(|out| curvy_bls12_381_proof_siblings(proof, out))
}

fn verify(
    depth: u32,
    leaf: &[u8],
    index: u32,
    siblings: &[u8],
    root: &[u8],
) -> Result<bool, Refusal> {
    flag_call(|out| unsafe {
        curvy_bls12_381_verify_merkle_proof(
            depth,
            leaf.as_ptr(),
            leaf.len(),
            index,
            siblings.as_ptr(),
            siblings.len(),
            root.as_ptr(),
            root.len(),
            out,
        )
    })
}

// Sharded tree

fn sharded_new(depth: u32, height: u32) -> u64 {
    handle_call(|out| curvy_bls12_381_sharded_new(depth, height, out)).unwrap()
}

fn sharded_append_many(tree: u64, leaves: &[u8]) -> CurvyStatus {
    unsafe { curvy_bls12_381_sharded_append_many(tree, leaves.as_ptr(), leaves.len()) }
}

fn sharded_mark(tree: u64, note: &[u8], index: u32) -> CurvyStatus {
    unsafe { curvy_bls12_381_sharded_mark_owned(tree, note.as_ptr(), note.len(), index) }
}

fn sharded_root(tree: u64) -> Result<Vec<u8>, Refusal> {
    bytes_call(|out| curvy_bls12_381_sharded_root(tree, out))
}

fn sharded_witness(tree: u64, note: &[u8]) -> Result<u64, Refusal> {
    handle_call(|out| unsafe {
        curvy_bls12_381_sharded_witness(tree, note.as_ptr(), note.len(), out)
    })
}

fn sharded_snapshot(tree: u64) -> Result<Vec<u8>, Refusal> {
    bytes_call(|out| curvy_bls12_381_sharded_snapshot(tree, out))
}

fn sharded_restore(snapshot: &[u8]) -> Result<u64, Refusal> {
    handle_call(|out| unsafe {
        curvy_bls12_381_sharded_restore(snapshot.as_ptr(), snapshot.len(), out)
    })
}

fn sharded_count(
    tree: u64,
    getter: extern "C" fn(u64, *mut u32) -> CurvyStatus,
) -> Result<u32, Refusal> {
    u32_call(|out| getter(tree, out))
}

// Frontier

fn frontier_new(depth: u32, height: u32) -> u64 {
    handle_call(|out| curvy_bls12_381_frontier_new(depth, height, out)).unwrap()
}

fn frontier_append_many(frontier: u64, leaves: &[u8]) -> Result<Vec<u8>, Refusal> {
    bytes_call(|out| unsafe {
        curvy_bls12_381_frontier_append_many(frontier, leaves.as_ptr(), leaves.len(), out)
    })
}

fn frontier_root(frontier: u64) -> Result<Vec<u8>, Refusal> {
    bytes_call(|out| curvy_bls12_381_frontier_root(frontier, out))
}

fn frontier_leaf_count(frontier: u64) -> Result<u32, Refusal> {
    u32_call(|out| curvy_bls12_381_frontier_leaf_count(frontier, out))
}

fn frontier_build_bound(frontier: u64, batch: u32, ids: &[u8]) -> Result<Vec<String>, Refusal> {
    strings_call(|out| unsafe {
        curvy_bls12_381_frontier_build_bound_pending_commitment(
            frontier,
            batch,
            ids.as_ptr(),
            ids.len(),
            out,
        )
    })
}

fn le_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().unwrap())
}

#[test]
fn trees_match_the_committed_vectors() {
    let vectors = json(PROTOCOL_VECTORS);
    for case in vectors["trees"].as_array().unwrap() {
        let depth = case["depth"].as_u64().unwrap() as u32;
        let leaves = texts(&case["leaves"]);
        let root = field_be(text(&case["root"]));
        let name = format!("depth {depth} with {} leaves", leaves.len());

        let by_insert = merkle_new(depth);
        for leaf in &leaves {
            merkle_insert(by_insert, &field_be(leaf)).unwrap();
        }
        let by_batch = merkle_new(depth);
        assert_eq!(merkle_insert_many(by_batch, &packed(&leaves)), OK);
        let by_leaves = merkle_from(depth, &packed(&leaves)).unwrap();
        let ordered = handle_call(|out| unsafe {
            let packed = packed(&leaves);
            curvy_bls12_381_ordered_from_leaves(depth, packed.as_ptr(), packed.len(), out)
        })
        .unwrap();
        for tree in [by_insert, by_batch, by_leaves] {
            assert_eq!(merkle_root(tree).unwrap(), root, "{name}");
            assert_eq!(
                merkle_leaf_count(tree).unwrap() as usize,
                leaves.len(),
                "{name}"
            );
        }
        assert_eq!(
            bytes_call(|out| curvy_bls12_381_ordered_root(ordered, out)).unwrap(),
            root
        );

        if let Some(frontier) = case
            .get("nextLeafFrontier")
            .filter(|value| !value.is_null())
        {
            let expected = packed(&texts(frontier));
            assert_eq!(
                bytes_call(|out| curvy_bls12_381_merkle_next_leaf_frontier(by_leaves, out))
                    .unwrap(),
                expected,
                "{name}"
            );
        }

        for proof in case["proofs"].as_array().unwrap() {
            let index = proof["index"].as_u64().unwrap() as u32;
            let expected = packed(&texts(&proof["siblings"]));
            let leaf = field_be(leaves[index as usize]);
            let from_index = merkle_proof_at(by_leaves, index).unwrap();
            let from_leaf = handle_call(|out| unsafe {
                curvy_bls12_381_merkle_proof(by_leaves, leaf.as_ptr(), leaf.len(), out)
            })
            .unwrap();
            let from_ordered =
                handle_call(|out| curvy_bls12_381_ordered_proof_at(ordered, index, out)).unwrap();
            for handle in [from_index, from_leaf, from_ordered] {
                assert_eq!(
                    proof_siblings(handle).unwrap(),
                    expected,
                    "{name}, leaf {index}"
                );
                assert_eq!(
                    bytes_call(|out| curvy_bls12_381_proof_root(handle, out)).unwrap(),
                    root
                );
                assert_eq!(
                    bytes_call(|out| curvy_bls12_381_proof_leaf(handle, out)).unwrap(),
                    leaf
                );
                assert_eq!(
                    u32_call(|out| curvy_bls12_381_proof_index(handle, out)).unwrap(),
                    index
                );
                assert!(
                    verify(depth, &leaf, index, &expected, &root).unwrap(),
                    "{name}"
                );
                assert_eq!(curvy_bls12_381_proof_free(handle), OK);
            }
        }
        for tree in [by_insert, by_batch, by_leaves] {
            assert_eq!(curvy_bls12_381_merkle_free(tree), OK);
        }
        assert_eq!(curvy_bls12_381_ordered_free(ordered), OK);
    }
}

#[test]
fn merkle_verification_pins_the_depth_and_rejects_malformed_encodings() {
    let leaves = packed_u64(1..=11);
    let tree = merkle_from(6, &leaves).unwrap();
    let root = merkle_root(tree).unwrap();
    let proof = merkle_proof_at(tree, 2).unwrap();
    let siblings = proof_siblings(proof).unwrap();
    let leaf = field_be("3");
    assert!(verify(6, &leaf, 2, &siblings, &root).unwrap());
    for wrong_depth in [0, 5, 7, u32::MAX] {
        assert!(!verify(wrong_depth, &leaf, 2, &siblings, &root).unwrap());
    }
    assert!(!verify(6, &leaf, 3, &siblings, &root).unwrap());
    assert!(!verify(6, &field_be("4"), 2, &siblings, &root).unwrap());
    // An index at the proof's capacity does not wrap.
    assert!(!verify(6, &leaf, 2 + (1 << 6), &siblings, &root).unwrap());
    // A zero-sibling proof that the root is its own leaf is a depth-0 proof only.
    assert!(!verify(6, &root, 0, &[], &root).unwrap());
    assert!(verify(0, &root, 0, &[], &root).unwrap());

    let noncanonical = [0xff_u8; 32];
    let modulus = field_be_of_decimal_modulus();
    for (leaf, siblings, root) in [
        (&leaf[..31], &siblings[..], &root[..]),
        (&leaf[..], &siblings[..31], &root[..]),
        (&leaf[..], &siblings[..], &root[..31]),
        (&noncanonical[..], &siblings[..], &root[..]),
        (&leaf[..], &siblings[..], &noncanonical[..]),
        (&modulus[..], &siblings[..], &root[..]),
        (&leaf[..], &modulus[..], &root[..]),
    ] {
        assert_refused(verify(6, leaf, 2, siblings, root), INVALID);
    }
    let mut out = -1;
    let status = unsafe {
        curvy_bls12_381_verify_merkle_proof(
            6,
            leaf.as_ptr(),
            32,
            2,
            siblings.as_ptr(),
            siblings.len(),
            root.as_ptr(),
            32,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(status, INVALID);
    assert_eq!(last_error(), "null output pointer");
    assert_eq!(out, -1);
    out = 0;
    let _ = out;
    let null_leaf = unsafe {
        curvy_bls12_381_verify_merkle_proof(
            6,
            std::ptr::null(),
            32,
            2,
            std::ptr::null(),
            0,
            root.as_ptr(),
            32,
            &mut out,
        )
    };
    assert_eq!(null_leaf, INVALID);
}

/// The scalar modulus `r` as a packed value: not a field element.
fn field_be_of_decimal_modulus() -> [u8; 32] {
    let mut bytes = decimal_le(R);
    bytes.reverse();
    bytes
}

fn sharded_vectors() -> Value {
    json(PROTOCOL_VECTORS)["sharded"].clone()
}

#[test]
fn sharded_trees_and_frontiers_match_the_committed_vectors() {
    let vectors = sharded_vectors();
    let depth = vectors["depth"].as_u64().unwrap() as u32;
    let height = vectors["shardHeight"].as_u64().unwrap() as u32;
    for case in vectors["cases"].as_array().unwrap() {
        let leaves = texts(&case["leaves"]);
        let root = field_be(text(&case["root"]));
        let name = format!("{} leaves", leaves.len());
        let tree = sharded_new(depth, height);
        let frontier = frontier_new(depth, height);
        for witness in case["witnesses"].as_array().unwrap() {
            let index = witness["leafIndex"].as_u64().unwrap() as u32;
            assert_eq!(
                sharded_mark(tree, &field_be(leaves[index as usize]), index),
                OK,
                "{name}"
            );
        }
        assert_eq!(sharded_append_many(tree, &packed(&leaves)), OK, "{name}");
        frontier_append_many(frontier, &packed(&leaves)).unwrap();
        assert_eq!(sharded_root(tree).unwrap(), root, "{name}");
        assert_eq!(frontier_root(frontier).unwrap(), root, "{name}");
        assert_eq!(
            sharded_count(tree, curvy_bls12_381_sharded_leaf_count).unwrap() as usize,
            leaves.len()
        );
        assert_eq!(
            frontier_leaf_count(frontier).unwrap() as usize,
            leaves.len()
        );

        for witness in case["witnesses"].as_array().unwrap() {
            let index = witness["leafIndex"].as_u64().unwrap() as usize;
            let expected = packed(&texts(&witness["siblings"]));
            let proof = sharded_witness(tree, &field_be(leaves[index])).unwrap();
            assert_eq!(
                proof_siblings(proof).unwrap(),
                expected,
                "{name}, leaf {index}"
            );
            assert_eq!(
                bytes_call(|out| curvy_bls12_381_proof_root(proof, out)).unwrap(),
                root
            );
            assert!(
                verify(
                    depth,
                    &field_be(leaves[index]),
                    index as u32,
                    &expected,
                    &root
                )
                .unwrap()
            );
            assert_eq!(curvy_bls12_381_proof_free(proof), OK);
        }
        assert_eq!(curvy_bls12_381_sharded_free(tree), OK);
        assert_eq!(curvy_bls12_381_frontier_free(frontier), OK);
    }
}

#[test]
fn a_sharded_tree_round_trips_through_its_snapshot_and_parts() {
    let tree = sharded_new(8, 2);
    let leaves = packed_u64(1..=9);
    // A note is marked before its shard completes.
    assert_eq!(sharded_mark(tree, &field_be("3"), 2), OK);
    assert_eq!(sharded_append_many(tree, &leaves), OK);
    assert_eq!(sharded_mark(tree, &field_be("9"), 8), OK);
    assert_eq!(sharded_mark(tree, &field_be("4"), 3), CurvyStatus::Error);
    assert_eq!(
        sharded_count(tree, curvy_bls12_381_sharded_completed_shard_count).unwrap(),
        2
    );
    assert_eq!(
        sharded_count(tree, curvy_bls12_381_sharded_shard_size).unwrap(),
        4
    );
    assert_eq!(
        sharded_count(tree, curvy_bls12_381_sharded_shard_height).unwrap(),
        2
    );
    assert_eq!(
        sharded_count(tree, curvy_bls12_381_sharded_depth).unwrap(),
        8
    );
    assert_eq!(
        sharded_count(tree, curvy_bls12_381_sharded_owned_note_count).unwrap(),
        2
    );

    let snapshot = sharded_snapshot(tree).unwrap();
    let restored = sharded_restore(&snapshot).unwrap();
    assert_eq!(sharded_root(restored).unwrap(), sharded_root(tree).unwrap());

    let roots = bytes_call(|out| curvy_bls12_381_sharded_completed_shard_roots(tree, out)).unwrap();
    assert_eq!(roots.len(), 64);
    assert_eq!(
        bytes_call(|out| curvy_bls12_381_sharded_completed_shard_root(tree, 1, out)).unwrap(),
        roots[32..]
    );
    let live = bytes_call(|out| curvy_bls12_381_sharded_live_leaves(tree, out)).unwrap();
    assert_eq!(live, field_be("9"));
    let from_parts = handle_call(|out| unsafe {
        curvy_bls12_381_sharded_restore_parts(
            8,
            2,
            roots.as_ptr(),
            roots.len(),
            live.as_ptr(),
            live.len(),
            out,
        )
    })
    .unwrap();
    assert_eq!(
        sharded_root(from_parts).unwrap(),
        sharded_root(tree).unwrap()
    );

    // The owned-note buffer: `[u32 count]` then per note
    // `[u8 frozen][u32 leafIndex][32B noteId][u32 siblingsLen][siblings]`.
    let owned = bytes_call(|out| curvy_bls12_381_sharded_owned_notes(tree, out)).unwrap();
    assert_eq!(le_u32(&owned[..4]), 2);
    let mut offset = 4;
    let mut seen = Vec::new();
    for _ in 0..2 {
        let frozen = owned[offset];
        let index = le_u32(&owned[offset + 1..offset + 5]);
        let id = owned[offset + 5..offset + 37].to_vec();
        let siblings = le_u32(&owned[offset + 37..offset + 41]) as usize;
        offset += 41 + siblings;
        seen.push((frozen, index, id, siblings));
    }
    assert_eq!(offset, owned.len());
    seen.sort_by_key(|note| note.1);
    assert_eq!(seen[0].1, 2);
    assert_eq!(seen[0].2, field_be("3"));
    assert_eq!(seen[0].0, 1, "a note in a completed shard is frozen");
    assert_eq!(seen[0].3, 2 * 32, "two within-shard siblings");
    assert_eq!(seen[1].0, 0);
    assert_eq!(seen[1].3, 0);

    // Rewinding the live leaves returns them and removes them.
    let removed = bytes_call(|out| curvy_bls12_381_sharded_rewind_live_to(tree, 8, out)).unwrap();
    assert_eq!(removed, field_be("9"));
    assert_eq!(
        sharded_count(tree, curvy_bls12_381_sharded_leaf_count).unwrap(),
        8
    );

    for handle in [tree, restored, from_parts] {
        assert_eq!(curvy_bls12_381_sharded_free(handle), OK);
    }
}

#[test]
fn a_frontier_reports_completed_shards_and_restores_from_its_snapshot() {
    let frontier = frontier_new(8, 2);
    let first = bytes_call(|out| unsafe {
        let leaf = field_be("1");
        curvy_bls12_381_frontier_append(frontier, leaf.as_ptr(), 32, out)
    })
    .unwrap();
    assert_eq!(first.len(), 41);
    assert_eq!(le_u32(&first[..4]), 0);
    assert_eq!(first[4], 0, "no shard completed");
    assert!(first[5..].iter().all(|byte| *byte == 0));

    let shards = frontier_append_many(frontier, &packed_u64(2..=9)).unwrap();
    assert_eq!(le_u32(&shards[..4]), 2);
    assert_eq!(shards.len(), 4 + 2 * 36);
    assert_eq!(le_u32(&shards[4..8]), 0);
    assert_eq!(le_u32(&shards[40..44]), 1);
    let snapshot = bytes_call(|out| curvy_bls12_381_frontier_snapshot(frontier, out)).unwrap();
    let restored = handle_call(|out| unsafe {
        curvy_bls12_381_frontier_restore(snapshot.as_ptr(), snapshot.len(), out)
    })
    .unwrap();
    assert_eq!(
        frontier_root(restored).unwrap(),
        frontier_root(frontier).unwrap()
    );
    for getter in [
        curvy_bls12_381_frontier_depth as extern "C" fn(u64, *mut u32) -> CurvyStatus,
        curvy_bls12_381_frontier_shard_height,
        curvy_bls12_381_frontier_shard_size,
        curvy_bls12_381_frontier_shard_count,
        curvy_bls12_381_frontier_leaf_count,
    ] {
        assert_eq!(
            u32_call(|out| getter(restored, out)).unwrap(),
            u32_call(|out| getter(frontier, out)).unwrap()
        );
    }
    let production = handle_call(|out| curvy_bls12_381_frontier_production(out)).unwrap();
    assert_eq!(
        u32_call(|out| curvy_bls12_381_frontier_depth(production, out)).unwrap(),
        curvy_notes_tree_depth()
    );
    assert_eq!(
        u32_call(|out| curvy_bls12_381_frontier_shard_height(production, out)).unwrap(),
        curvy_notes_shard_height()
    );
    for handle in [frontier, restored, production] {
        assert_eq!(curvy_bls12_381_frontier_free(handle), OK);
    }
}

fn bound_pending_cases() -> (u32, u32, Vec<Value>) {
    let vectors = json(PROTOCOL_VECTORS);
    let pending = &vectors["boundPending"];
    (
        pending["batchSize"].as_u64().unwrap() as u32,
        pending["treeDepth"].as_u64().unwrap() as u32,
        pending["cases"].as_array().unwrap().clone(),
    )
}

/// `[circuitInputJson, newNotesRoot, newNoteIndex, commitment, y, x]`.
fn assert_bound_result(result: &[String], case: &Value, name: &str) {
    assert_eq!(result.len(), 6, "{name}");
    let input = json(&result[0]);
    assert_eq!(input["x"], case["x"], "{name}");
    assert_eq!(
        input["currentNotesRoot"], case["currentNotesRoot"],
        "{name}"
    );
    assert_eq!(input["frontier"], case["frontier"], "{name}");
    assert_eq!(result[1], text(&case["newNotesRoot"]), "{name}");
    assert_eq!(result[2], text(&case["newNoteIndex"]), "{name}");
    assert_eq!(result[3], text(&case["commitment"]), "{name}");
    assert_eq!(result[4], text(&case["y"]), "{name}");
    assert_eq!(result[5], text(&case["x"]), "{name}");
}

#[test]
fn bound_pending_commitments_match_the_committed_vectors() {
    let (batch, depth, cases) = bound_pending_cases();
    for (position, case) in cases.iter().enumerate() {
        let existing = packed(&texts(&case["existing"]));
        let ids = packed(&texts(&case["noteIds"]));
        let name = format!("case {position}");

        let tree = merkle_from(depth, &existing).unwrap();
        assert_bound_result(&merkle_build_bound(tree, batch, &ids).unwrap(), case, &name);
        assert_eq!(
            merkle_root(tree).unwrap(),
            field_be(text(&case["newNotesRoot"])),
            "the tree holds the batch"
        );

        let frontier = frontier_new(depth, 2);
        frontier_append_many(frontier, &existing).unwrap();
        assert_bound_result(
            &frontier_build_bound(frontier, batch, &ids).unwrap(),
            case,
            &name,
        );
        assert_eq!(frontier_root(frontier).unwrap(), merkle_root(tree).unwrap());

        // A full tree has no next leaf.
        let full = text(&case["newNoteIndex"]).parse::<u64>().unwrap() == 1 << depth;
        let next = bytes_call(|out| curvy_bls12_381_merkle_next_leaf_frontier(tree, out));
        if full {
            assert_refused(next, CurvyStatus::Error);
        } else {
            assert_eq!(next.unwrap().len(), 32 * depth as usize);
        }
    }
}

/// The notes 11 to 15 already in the production tree and the batch 21, 22, 23 of
/// a 256-note batch.
#[test]
fn bound_pending_commitment_reproduces_the_committed_circuit_input() {
    let expected = json(BOUND_PENDING_256_30);
    let existing = packed_u64(11..=15);
    let ids = packed_u64(21..=23);
    let tree = merkle_from(curvy_notes_tree_depth(), &existing).unwrap();
    let frontier = handle_call(|out| curvy_bls12_381_frontier_production(out)).unwrap();
    frontier_append_many(frontier, &existing).unwrap();
    let from_tree = merkle_build_bound(tree, 256, &ids).unwrap();
    let from_frontier = frontier_build_bound(frontier, 256, &ids).unwrap();
    assert_eq!(from_tree, from_frontier);
    let input = json(&from_tree[0]);
    for key in [
        "currentNoteIndex",
        "currentNotesRoot",
        "pendingNoteIds",
        "frontier",
        "x",
    ] {
        let produced = &input[key];
        let committed = &expected[key];
        // The committed index is a number, the input's a decimal string.
        if key == "currentNoteIndex" {
            assert_eq!(text(produced), committed.as_u64().unwrap().to_string());
        } else {
            assert_eq!(produced, committed, "{key}");
        }
    }
}

#[test]
fn refused_bound_pending_batches_leave_the_tree_unchanged() {
    let valid = packed_u64(1..=2);
    let trees = [(merkle_new(6), true), (frontier_new(6, 2), false)];
    for (tree, indexed) in trees {
        let build = |batch: u32, ids: &[u8]| {
            if indexed {
                merkle_build_bound(tree, batch, ids)
            } else {
                frontier_build_bound(tree, batch, ids)
            }
        };
        let count = || {
            if indexed {
                merkle_leaf_count(tree).unwrap()
            } else {
                frontier_leaf_count(tree).unwrap()
            }
        };
        let root = || {
            if indexed {
                merkle_root(tree).unwrap()
            } else {
                frontier_root(tree).unwrap()
            }
        };
        let before = root();
        let refusals: [(u32, Vec<u8>); 10] = [
            (0, valid.clone()),
            (4097, valid.clone()),
            (u32::MAX, valid.clone()),
            (1, valid.clone()),
            (4, Vec::new()),
            (4, packed_u64([1, 0])),
            (4, packed_u64([1, 1])),
            (4, valid[..40].to_vec()),
            (4, vec![0xff; 32]),
            (4, field_be_of_decimal_modulus().to_vec()),
        ];
        for (batch, ids) in refusals {
            assert_refused(build(batch, &ids), INVALID);
            assert_eq!(count(), 0);
            assert_eq!(root(), before);
        }
        // Nowhere to write the result: nothing is appended.
        let status = unsafe {
            if indexed {
                curvy_bls12_381_merkle_build_bound_pending_commitment(
                    tree,
                    4,
                    valid.as_ptr(),
                    valid.len(),
                    std::ptr::null_mut(),
                )
            } else {
                curvy_bls12_381_frontier_build_bound_pending_commitment(
                    tree,
                    4,
                    valid.as_ptr(),
                    valid.len(),
                    std::ptr::null_mut(),
                )
            }
        };
        assert_eq!(status, INVALID);
        assert_eq!(count(), 0);

        let result = build(4, &valid).unwrap();
        assert_eq!(result[2], "2");
        assert_eq!(count(), 2);
        let input = json(&result[0]);
        assert_eq!(input["x"], result[5].as_str());
    }
    // Only the indexed tree keeps its leaves, so only it refuses a repeat across batches.
    let again = packed_u64([3, 1]);
    let message = assert_refused(merkle_build_bound(trees[0].0, 4, &again), INVALID);
    assert!(message.contains("already exists"), "{message}");
    assert_eq!(merkle_leaf_count(trees[0].0).unwrap(), 2);

    // A batch the tree has no room for is a failure of the call.
    let small = frontier_new(2, 1);
    let ids = packed_u64(1..=5);
    let message = assert_refused(frontier_build_bound(small, 8, &ids), CurvyStatus::Error);
    assert!(message.contains("full"), "{message}");
    assert_eq!(frontier_leaf_count(small).unwrap(), 0);
}

#[test]
fn rejected_leaves_change_no_tree() {
    let valid = packed_u64(1..=3);
    let tree = merkle_from(8, &valid).unwrap();
    let ordered = handle_call(|out| unsafe {
        curvy_bls12_381_ordered_from_leaves(8, valid.as_ptr(), valid.len(), out)
    })
    .unwrap();
    let sharded = sharded_new(8, 2);
    assert_eq!(sharded_append_many(sharded, &valid), OK);
    let frontier = frontier_new(8, 2);
    frontier_append_many(frontier, &valid).unwrap();

    let roots = |tree, ordered, sharded, frontier| {
        (
            merkle_root(tree).unwrap(),
            bytes_call(|out| curvy_bls12_381_ordered_root(ordered, out)).unwrap(),
            sharded_root(sharded).unwrap(),
            frontier_root(frontier).unwrap(),
        )
    };
    let before = roots(tree, ordered, sharded, frontier);

    let modulus = field_be_of_decimal_modulus().to_vec();
    let mut one_bad = packed_u64(4..=5);
    one_bad.extend_from_slice(&modulus);
    one_bad.extend_from_slice(&packed_u64(6..=6));
    let mut short = packed_u64(4..=5);
    short.truncate(63);
    for bad in [&one_bad, &short, &vec![0xff; 32], &modulus] {
        assert_eq!(merkle_insert_many(tree, bad), INVALID);
        assert_eq!(
            unsafe { curvy_bls12_381_ordered_insert_many(ordered, bad.as_ptr(), bad.len()) },
            INVALID
        );
        assert_eq!(sharded_append_many(sharded, bad), INVALID);
        assert_refused(frontier_append_many(frontier, bad), INVALID);
        assert_refused(merkle_insert(tree, bad), INVALID);
        assert_refused(
            u32_call(|out| unsafe {
                curvy_bls12_381_ordered_insert(ordered, bad.as_ptr(), bad.len(), out)
            }),
            INVALID,
        );
        assert_eq!(
            unsafe { curvy_bls12_381_sharded_append(sharded, bad.as_ptr(), bad.len()) },
            INVALID
        );
        assert_refused(
            bytes_call(|out| unsafe {
                curvy_bls12_381_frontier_append(frontier, bad.as_ptr(), bad.len(), out)
            }),
            INVALID,
        );
        assert_refused(merkle_from(8, bad), INVALID);
    }
    assert_eq!(roots(tree, ordered, sharded, frontier), before);
    assert_eq!(merkle_leaf_count(tree).unwrap(), 3);

    // A repeated leaf is a failure of the indexed tree and changes nothing.
    assert_refused(merkle_insert(tree, &field_be("2")), CurvyStatus::Error);
    assert_eq!(
        merkle_insert_many(tree, &packed_u64([7, 3])),
        CurvyStatus::Error
    );
    assert_eq!(merkle_leaf_count(tree).unwrap(), 3);
    // The ordered tree allows repeats.
    assert!(
        u32_call(|out| unsafe {
            curvy_bls12_381_ordered_insert(ordered, field_be("2").as_ptr(), 32, out)
        })
        .is_ok()
    );

    // Truncating past the leaf count is a failure and changes nothing.
    assert_eq!(curvy_bls12_381_merkle_truncate(tree, 4), CurvyStatus::Error);
    assert_eq!(merkle_leaf_count(tree).unwrap(), 3);
    assert_eq!(curvy_bls12_381_merkle_truncate(tree, 1), OK);
    assert_eq!(merkle_leaf_count(tree).unwrap(), 1);

    // Proofs and lookups of absent leaves.
    assert_refused(merkle_proof_at(tree, 5), CurvyStatus::Error);
    let absent = field_be("99");
    assert_eq!(
        {
            let mut index = 0_i64;
            let status =
                unsafe { curvy_bls12_381_merkle_get_index(tree, absent.as_ptr(), 32, &mut index) };
            assert_eq!(status, OK);
            index
        },
        -1
    );
    assert_refused(
        handle_call(|out| unsafe { curvy_bls12_381_merkle_proof(tree, absent.as_ptr(), 32, out) }),
        CurvyStatus::Error,
    );
}

#[test]
fn a_sharded_tree_refuses_inconsistent_owned_notes_and_leaves_state_alone() {
    let tree = sharded_new(8, 2);
    assert_eq!(sharded_append_many(tree, &packed_u64(1..=3)), OK);
    let note = field_be("2");
    // A note that is not at the claimed index, or an index past the tree.
    assert_eq!(sharded_mark(tree, &note, 0), CurvyStatus::Error);
    assert_eq!(sharded_mark(tree, &note, 256), CurvyStatus::Error);
    assert_eq!(
        sharded_count(tree, curvy_bls12_381_sharded_owned_note_count).unwrap(),
        0
    );
    assert_eq!(sharded_mark(tree, &modulus_bytes(), 1), INVALID);
    assert_eq!(sharded_mark(tree, &note[..31], 1), INVALID);
    assert_eq!(sharded_mark(tree, &note, 1), OK);
    assert_eq!(
        sharded_count(tree, curvy_bls12_381_sharded_owned_note_count).unwrap(),
        1
    );

    let mut removed = -1;
    assert_eq!(
        unsafe {
            curvy_bls12_381_sharded_unmark_owned(tree, modulus_bytes().as_ptr(), 32, &mut removed)
        },
        INVALID
    );
    assert_eq!(removed, -1);
    assert_eq!(
        unsafe {
            curvy_bls12_381_sharded_unmark_owned(tree, note.as_ptr(), 32, std::ptr::null_mut())
        },
        INVALID
    );
    assert_eq!(
        sharded_count(tree, curvy_bls12_381_sharded_owned_note_count).unwrap(),
        1
    );
    assert_eq!(
        unsafe { curvy_bls12_381_sharded_unmark_owned(tree, note.as_ptr(), 32, &mut removed) },
        OK
    );
    assert_eq!(removed, 1);
    assert_eq!(
        sharded_count(tree, curvy_bls12_381_sharded_owned_note_count).unwrap(),
        0
    );

    // An unmarked note has no witness; a malformed note id has none either.
    assert_refused(sharded_witness(tree, &note), CurvyStatus::Error);
    assert_refused(sharded_witness(tree, &modulus_bytes()), INVALID);
    // Frozen witnesses with the wrong number of siblings are refused.
    let siblings = field_be("1");
    assert_ne!(
        unsafe {
            curvy_bls12_381_sharded_adopt_frozen_witness(
                tree,
                note.as_ptr(),
                32,
                1,
                siblings.as_ptr(),
                siblings.len(),
            )
        },
        OK
    );
    assert_eq!(
        unsafe {
            curvy_bls12_381_sharded_adopt_frozen_witness(
                tree,
                note.as_ptr(),
                32,
                1,
                siblings.as_ptr(),
                31,
            )
        },
        INVALID
    );
    assert_eq!(
        sharded_count(tree, curvy_bls12_381_sharded_owned_note_count).unwrap(),
        0
    );
}

fn modulus_bytes() -> [u8; 32] {
    field_be_of_decimal_modulus()
}

/// A rejected drain leaves the dirty set for the next call.
#[test]
fn a_null_out_pointer_does_not_consume_the_dirty_set() {
    let tree = sharded_new(10, 2);
    let note = field_be("1");
    assert_eq!(sharded_append_many(tree, &note), OK);
    assert_eq!(sharded_mark(tree, &note, 0), OK);
    assert_eq!(
        curvy_bls12_381_sharded_drain_dirty_owned_notes(tree, std::ptr::null_mut()),
        INVALID
    );
    let drained =
        bytes_call(|out| curvy_bls12_381_sharded_drain_dirty_owned_notes(tree, out)).unwrap();
    assert_eq!(le_u32(&drained[..4]), 1);
    let again =
        bytes_call(|out| curvy_bls12_381_sharded_drain_dirty_owned_notes(tree, out)).unwrap();
    assert_eq!(le_u32(&again[..4]), 0);
}

/// A rewind with nowhere to write its result leaves the live leaves in place.
#[test]
fn a_null_out_pointer_does_not_rewind_the_tree() {
    let tree = sharded_new(8, 2);
    assert_eq!(sharded_append_many(tree, &packed_u64(1..=3)), OK);
    assert_eq!(
        curvy_bls12_381_sharded_rewind_live_to(tree, 1, std::ptr::null_mut()),
        INVALID
    );
    assert_eq!(
        sharded_count(tree, curvy_bls12_381_sharded_leaf_count).unwrap(),
        3
    );
}

#[test]
fn a_null_out_pointer_does_not_strand_a_handle() {
    const REJECTED: u64 = 500;
    const CONCURRENT_NOISE: u64 = 1000;
    let before = merkle_new(8);
    let null = std::ptr::null_mut();
    for _ in 0..REJECTED {
        assert_eq!(curvy_bls12_381_merkle_new(8, null), INVALID);
        assert_eq!(curvy_bls12_381_ordered_new(8, null), INVALID);
        assert_eq!(curvy_bls12_381_sharded_new(8, 2, null), INVALID);
        assert_eq!(curvy_bls12_381_frontier_new(8, 2, null), INVALID);
        assert_eq!(curvy_bls12_381_frontier_production(null), INVALID);
        assert_eq!(merkle_proof_at_null(before), INVALID);
    }
    let after = merkle_new(8);
    assert!(
        after - before < CONCURRENT_NOISE,
        "rejected calls stranded handles: counter moved {} places",
        after - before
    );
}

fn merkle_proof_at_null(tree: u64) -> CurvyStatus {
    curvy_bls12_381_merkle_proof_at(tree, 0, std::ptr::null_mut())
}

#[test]
fn constructors_refuse_bad_geometry_and_bad_buffers() {
    // A tree one level deeper than any can be built.
    assert_refused(
        handle_call(|out| curvy_bls12_381_merkle_new(1000, out)),
        CurvyStatus::Error,
    );
    assert_refused(
        handle_call(|out| curvy_bls12_381_ordered_new(1000, out)),
        CurvyStatus::Error,
    );
    assert_refused(
        handle_call(|out| curvy_bls12_381_sharded_new(8, 9, out)),
        CurvyStatus::Error,
    );
    assert_refused(
        handle_call(|out| curvy_bls12_381_frontier_new(2, 3, out)),
        CurvyStatus::Error,
    );
    // A null buffer of a non-zero length.
    assert_refused(
        handle_call(|out| unsafe {
            curvy_bls12_381_merkle_from_leaves(8, std::ptr::null(), 32, out)
        }),
        INVALID,
    );
    assert_refused(
        handle_call(|out| unsafe { curvy_bls12_381_sharded_restore(std::ptr::null(), 32, out) }),
        INVALID,
    );
    // Garbage and the empty snapshot.
    for garbage in [&[][..], &[0_u8; 3][..], &[0xff_u8; 64][..]] {
        assert_refused(sharded_restore(garbage), CurvyStatus::Error);
        assert_refused(
            handle_call(|out| unsafe {
                curvy_bls12_381_frontier_restore(garbage.as_ptr(), garbage.len(), out)
            }),
            CurvyStatus::Error,
        );
    }
    // A zero length accepts a null buffer: an empty leaf list.
    let empty = handle_call(|out| unsafe {
        curvy_bls12_381_merkle_from_leaves(8, std::ptr::null(), 0, out)
    })
    .unwrap();
    assert_eq!(merkle_leaf_count(empty).unwrap(), 0);
}

#[test]
fn handles_are_released_once_and_never_reused() {
    let first = merkle_new(8);
    assert_eq!(curvy_bls12_381_merkle_free(first), OK);
    let second = merkle_new(8);
    assert!(second > first);
    assert_eq!(curvy_bls12_381_merkle_free(second), OK);

    let freed = merkle_new(8);
    assert_eq!(curvy_bls12_381_merkle_free(freed), OK);
    assert_eq!(curvy_bls12_381_merkle_free(freed), BAD_HANDLE);
    assert!(last_error().contains("unknown, freed, or wrong-type handle"));

    let leaf = field_be("1");
    assert_refused(merkle_root(freed), BAD_HANDLE);
    assert_refused(merkle_leaf_count(freed), BAD_HANDLE);
    assert_refused(merkle_insert(freed, &leaf), BAD_HANDLE);
    assert_eq!(merkle_insert_many(freed, &leaf), BAD_HANDLE);
    assert_refused(merkle_proof_at(freed, 0), BAD_HANDLE);
    assert_refused(merkle_build_bound(freed, 4, &leaf), BAD_HANDLE);
    assert_eq!(curvy_bls12_381_merkle_truncate(freed, 0), BAD_HANDLE);
    assert_refused(
        u32_call(|out| curvy_bls12_381_merkle_depth(freed, out)),
        BAD_HANDLE,
    );
    assert_refused(
        bytes_call(|out| curvy_bls12_381_merkle_next_leaf_frontier(freed, out)),
        BAD_HANDLE,
    );
    assert_refused(
        bytes_call(|out| curvy_bls12_381_proof_root(freed, out)),
        BAD_HANDLE,
    );
    assert_eq!(curvy_bls12_381_proof_free(freed), BAD_HANDLE);
    assert_eq!(curvy_bls12_381_ordered_free(freed), BAD_HANDLE);
    assert_eq!(curvy_bls12_381_sharded_free(freed), BAD_HANDLE);
    assert_eq!(curvy_bls12_381_frontier_free(freed), BAD_HANDLE);
    assert_refused(sharded_root(freed), BAD_HANDLE);
    assert_eq!(sharded_append_many(freed, &leaf), BAD_HANDLE);
    assert_refused(frontier_root(freed), BAD_HANDLE);
    assert_refused(frontier_append_many(freed, &leaf), BAD_HANDLE);
    for unknown in [0_u64, u64::MAX] {
        assert_refused(merkle_root(unknown), BAD_HANDLE);
        assert_refused(sharded_root(unknown), BAD_HANDLE);
    }
}

/// A handle belongs to the object type that made it.
#[test]
fn a_handle_of_one_tree_type_is_unknown_to_the_others() {
    let merkle = merkle_new(8);
    let sharded = sharded_new(8, 2);
    let frontier = frontier_new(8, 2);
    let ordered = handle_call(|out| curvy_bls12_381_ordered_new(8, out)).unwrap();
    let proof = merkle_proof_at_of(&merkle);
    let handles = [merkle, sharded, frontier, ordered, proof];

    let calls: [(&str, extern "C" fn(u64) -> CurvyStatus, usize); 5] = [
        ("merkle", curvy_bls12_381_merkle_free, 0),
        ("sharded", curvy_bls12_381_sharded_free, 1),
        ("frontier", curvy_bls12_381_frontier_free, 2),
        ("ordered", curvy_bls12_381_ordered_free, 3),
        ("proof", curvy_bls12_381_proof_free, 4),
    ];
    for (name, free, owner) in calls {
        for (position, handle) in handles.iter().enumerate() {
            if position != owner {
                assert_eq!(
                    free(*handle),
                    BAD_HANDLE,
                    "{name} free of handle {position}"
                );
            }
        }
    }
    for (name, free, owner) in calls {
        assert_eq!(free(handles[owner]), OK, "{name}");
    }
}

fn merkle_proof_at_of(tree: &u64) -> u64 {
    assert_eq!(merkle_insert(*tree, &field_be("1")).unwrap(), 0);
    merkle_proof_at(*tree, 0).unwrap()
}

/// Out-pointers need valid storage, not alignment.
#[test]
fn every_kind_of_output_supports_unaligned_storage() {
    let mut storage = [0_u8; 64];
    let base = storage.as_mut_ptr();
    let misaligned = |align: usize| {
        let offset = (1..align)
            .find(|offset| !(base as usize + offset).is_multiple_of(align))
            .unwrap_or(1);
        unsafe { base.add(offset) }
    };

    let handle_out = misaligned(8).cast::<u64>();
    assert!(!(handle_out as usize).is_multiple_of(8));
    assert_eq!(curvy_bls12_381_merkle_new(8, handle_out), OK);
    let tree = unsafe { std::ptr::read_unaligned(handle_out) };

    let count_out = misaligned(4).cast::<u32>();
    assert!(!(count_out as usize).is_multiple_of(4));
    assert_eq!(curvy_bls12_381_merkle_leaf_count(tree, count_out), OK);
    assert_eq!(unsafe { std::ptr::read_unaligned(count_out) }, 0);
    let leaf = field_be("5");
    assert_eq!(
        unsafe { curvy_bls12_381_merkle_insert(tree, leaf.as_ptr(), 32, count_out) },
        OK
    );

    let index_out = misaligned(8).cast::<i64>();
    assert_eq!(
        unsafe { curvy_bls12_381_merkle_get_index(tree, leaf.as_ptr(), 32, index_out) },
        OK
    );
    assert_eq!(unsafe { std::ptr::read_unaligned(index_out) }, 0);

    let flag_out = misaligned(4).cast::<i32>();
    let root = merkle_root(tree).unwrap();
    assert_eq!(
        unsafe {
            curvy_bls12_381_verify_merkle_proof(
                0,
                root.as_ptr(),
                32,
                0,
                std::ptr::null(),
                0,
                root.as_ptr(),
                32,
                flag_out,
            )
        },
        OK
    );
    assert_eq!(unsafe { std::ptr::read_unaligned(flag_out) }, 1);

    let bytes_out = misaligned(8).cast::<CurvyBytes>();
    assert!(!(bytes_out as usize).is_multiple_of(8));
    assert_eq!(curvy_bls12_381_merkle_root(tree, bytes_out), OK);
    let bytes = unsafe { std::ptr::read_unaligned(bytes_out) };
    assert_eq!(
        unsafe { std::slice::from_raw_parts(bytes.ptr, bytes.len) },
        &root[..]
    );
    unsafe { curvy_bytes_free(bytes) };

    let string_out = misaligned(8).cast::<*mut c_char>();
    let inputs = json_array(&["1"]);
    assert_eq!(
        unsafe { curvy_bls12_381_poseidon(inputs.as_ptr(), string_out) },
        OK
    );
    unsafe { curvy_string_free(std::ptr::read_unaligned(string_out)) };

    assert_eq!(curvy_bls12_381_merkle_free(tree), OK);
}

/// Every fallible call replaces the previous message, including out-pointer
/// rejections that never reach the call body.
#[test]
fn rejected_out_pointers_replace_the_previous_error() {
    let stale = || {
        let bad = c("0x01");
        assert_refused(
            string_call(|out| unsafe { curvy_bls12_381_pub_from_private_key(bad.as_ptr(), out) }),
            INVALID,
        );
    };
    stale();
    assert_eq!(curvy_bls12_381_merkle_new(8, std::ptr::null_mut()), INVALID);
    assert_eq!(last_error(), "null output pointer");
    let tree = merkle_new(8);
    let leaf = field_be("1");
    stale();
    assert_eq!(
        unsafe { curvy_bls12_381_merkle_insert(tree, leaf.as_ptr(), 32, std::ptr::null_mut()) },
        INVALID
    );
    assert_eq!(last_error(), "null output pointer");
    stale();
    assert_eq!(merkle_proof_at_null(tree), INVALID);
    assert_eq!(last_error(), "null output pointer");
    stale();
    assert_eq!(curvy_bls12_381_merkle_free(tree), OK);
    assert!(curvy_last_error().is_null());
}

#[test]
fn the_notes_tree_constants_are_the_cores() {
    use curvy_core::bls12_381::{
        NOTES_SHARD_HEIGHT, NOTES_SHARD_SIZE, NOTES_TREE_DEPTH, NOTES_TREE_VERSION,
    };
    assert_eq!(curvy_notes_tree_depth() as usize, NOTES_TREE_DEPTH);
    assert_eq!(curvy_notes_shard_height() as usize, NOTES_SHARD_HEIGHT);
    assert_eq!(curvy_notes_shard_size() as usize, NOTES_SHARD_SIZE);
    assert_eq!(curvy_notes_tree_version(), NOTES_TREE_VERSION);
}

// Accessors. Each state below gives every getter of its tree type a different
// value, so a getter that reads another one's field fails.

fn count_of(handle: u64, getter: extern "C" fn(u64, *mut u32) -> CurvyStatus) -> u32 {
    u32_call(|out| getter(handle, out)).unwrap()
}

#[test]
fn a_merkle_tree_reports_its_depth_leaf_count_root_and_leaves() {
    let leaves = packed_u64(1..=11);
    let tree = merkle_from(6, &leaves).unwrap();
    assert_eq!(count_of(tree, curvy_bls12_381_merkle_depth), 6);
    assert_eq!(count_of(tree, curvy_bls12_381_merkle_leaf_count), 11);
    assert_eq!(merkle_root(tree).unwrap().len(), 32);
    let read_leaves = |tree| bytes_call(|out| curvy_bls12_381_merkle_leaves(tree, out)).unwrap();
    assert_eq!(read_leaves(tree), leaves);

    merkle_insert(tree, &field_be("12")).unwrap();
    assert_eq!(read_leaves(tree), packed_u64(1..=12));
    assert_eq!(curvy_bls12_381_merkle_truncate(tree, 5), OK);
    assert_eq!(read_leaves(tree), packed_u64(1..=5));
    assert_eq!(count_of(tree, curvy_bls12_381_merkle_depth), 6);
    assert_eq!(count_of(tree, curvy_bls12_381_merkle_leaf_count), 5);

    let empty = merkle_new(3);
    assert!(read_leaves(empty).is_empty());
    for handle in [tree, empty] {
        assert_eq!(curvy_bls12_381_merkle_free(handle), OK);
    }
}

#[test]
fn an_ordered_tree_reports_its_depth_and_leaf_count() {
    let leaves = packed_u64(1..=11);
    let tree = handle_call(|out| unsafe {
        curvy_bls12_381_ordered_from_leaves(6, leaves.as_ptr(), leaves.len(), out)
    })
    .unwrap();
    assert_eq!(count_of(tree, curvy_bls12_381_ordered_depth), 6);
    assert_eq!(count_of(tree, curvy_bls12_381_ordered_leaf_count), 11);

    let more = packed_u64(12..=14);
    assert_eq!(
        unsafe { curvy_bls12_381_ordered_insert_many(tree, more.as_ptr(), more.len()) },
        OK
    );
    let leaf = field_be("15");
    let index = u32_call(|out| unsafe {
        curvy_bls12_381_ordered_insert(tree, leaf.as_ptr(), leaf.len(), out)
    })
    .unwrap();
    assert_eq!(index, 14);
    assert_eq!(count_of(tree, curvy_bls12_381_ordered_depth), 6);
    assert_eq!(count_of(tree, curvy_bls12_381_ordered_leaf_count), 15);

    let empty = handle_call(|out| curvy_bls12_381_ordered_new(9, out)).unwrap();
    assert_eq!(count_of(empty, curvy_bls12_381_ordered_depth), 9);
    assert_eq!(count_of(empty, curvy_bls12_381_ordered_leaf_count), 0);
    for handle in [tree, empty] {
        assert_eq!(curvy_bls12_381_ordered_free(handle), OK);
    }
    assert_refused(
        u32_call(|out| curvy_bls12_381_ordered_depth(tree, out)),
        BAD_HANDLE,
    );
    assert_refused(
        u32_call(|out| curvy_bls12_381_ordered_leaf_count(tree, out)),
        BAD_HANDLE,
    );
}

#[test]
fn a_frontier_reports_its_geometry_and_the_next_leaf_frontier() {
    let leaves = packed_u64(1..=13);
    let frontier = frontier_new(8, 2);
    frontier_append_many(frontier, &leaves).unwrap();
    assert_eq!(count_of(frontier, curvy_bls12_381_frontier_depth), 8);
    assert_eq!(count_of(frontier, curvy_bls12_381_frontier_shard_height), 2);
    assert_eq!(count_of(frontier, curvy_bls12_381_frontier_shard_size), 4);
    assert_eq!(count_of(frontier, curvy_bls12_381_frontier_shard_count), 3);
    assert_eq!(count_of(frontier, curvy_bls12_381_frontier_leaf_count), 13);

    let tree = merkle_from(8, &leaves).unwrap();
    let expected = bytes_call(|out| curvy_bls12_381_merkle_next_leaf_frontier(tree, out)).unwrap();
    assert_eq!(expected.len(), 8 * 32);
    let next =
        bytes_call(|out| curvy_bls12_381_frontier_next_leaf_frontier(frontier, out)).unwrap();
    assert_eq!(next, expected);
    assert_ne!(next, frontier_root(frontier).unwrap());

    assert_eq!(curvy_bls12_381_frontier_free(frontier), OK);
    assert_refused(
        bytes_call(|out| curvy_bls12_381_frontier_next_leaf_frontier(frontier, out)),
        BAD_HANDLE,
    );
    assert_eq!(curvy_bls12_381_merkle_free(tree), OK);
}

/// The frontier's next-leaf frontier is the committed one for every geometry the
/// vectors cover; a full tree has none.
#[test]
fn a_frontier_next_leaf_frontier_matches_the_committed_vectors() {
    let vectors = json(PROTOCOL_VECTORS);
    let mut checked = 0;
    for case in vectors["trees"].as_array().unwrap() {
        let depth = case["depth"].as_u64().unwrap() as u32;
        if depth < 2 {
            continue;
        }
        let leaves = texts(&case["leaves"]);
        let name = format!("depth {depth} with {} leaves", leaves.len());
        let frontier = frontier_new(depth, 1);
        frontier_append_many(frontier, &packed(&leaves)).unwrap();
        let next = bytes_call(|out| curvy_bls12_381_frontier_next_leaf_frontier(frontier, out));
        match case
            .get("nextLeafFrontier")
            .filter(|value| !value.is_null())
        {
            Some(expected) => {
                assert_eq!(next.unwrap(), packed(&texts(expected)), "{name}");
                checked += 1;
            }
            None => {
                assert_refused(next, CurvyStatus::Error);
            }
        }
        assert_eq!(curvy_bls12_381_frontier_free(frontier), OK);
    }
    assert!(checked >= 4, "the vectors cover several frontiers");
}

#[test]
fn a_sharded_tree_reports_its_counts_and_owned_notes() {
    let tree = sharded_new(8, 2);
    assert_eq!(sharded_append_many(tree, &packed_u64(1..=13)), OK);
    assert_eq!(sharded_mark(tree, &field_be("13"), 12), OK);
    assert_eq!(count_of(tree, curvy_bls12_381_sharded_depth), 8);
    assert_eq!(count_of(tree, curvy_bls12_381_sharded_leaf_count), 13);
    assert_eq!(count_of(tree, curvy_bls12_381_sharded_shard_height), 2);
    assert_eq!(count_of(tree, curvy_bls12_381_sharded_shard_size), 4);
    assert_eq!(
        count_of(tree, curvy_bls12_381_sharded_completed_shard_count),
        3
    );
    assert_eq!(count_of(tree, curvy_bls12_381_sharded_owned_note_count), 1);

    // `owned_notes` lists every owned note and leaves the dirty set alone;
    // `drain_dirty_owned_notes` empties it.
    let owned = |tree| bytes_call(|out| curvy_bls12_381_sharded_owned_notes(tree, out)).unwrap();
    let drain = |tree| {
        bytes_call(|out| curvy_bls12_381_sharded_drain_dirty_owned_notes(tree, out)).unwrap()
    };
    let listed = owned(tree);
    assert_eq!(le_u32(&listed[..4]), 1);
    assert_eq!(owned(tree), listed, "listing does not drain");
    assert_eq!(drain(tree), listed, "the marked note is dirty");
    assert_eq!(le_u32(&drain(tree)[..4]), 0, "a drained note is clean");
    assert_eq!(owned(tree), listed, "a drained note is still owned");
    assert_eq!(count_of(tree, curvy_bls12_381_sharded_owned_note_count), 1);
    assert_eq!(curvy_bls12_381_sharded_free(tree), OK);
}
