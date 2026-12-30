//! The notes tree through the C ABI: the published roots and paths, a tree restored
//! from block roots, and the boundary.

mod common;

use common::*;
use curvy_ffi::*;
use serde_json::Value;

const OK: CurvyStatus = CurvyStatus::Ok;
const INVALID: CurvyStatus = CurvyStatus::InvalidArgument;
const REJECTED: CurvyStatus = CurvyStatus::Error;
const BAD_HANDLE: CurvyStatus = CurvyStatus::InvalidHandle;

/// Leaf `i` is the integer `i + 1`.
fn leaves(range: std::ops::Range<u32>) -> Vec<u8> {
    range
        .flat_map(|i| {
            let mut leaf = [0; 32];
            leaf[28..].copy_from_slice(&(i + 1).to_be_bytes());
            leaf
        })
        .collect()
}

fn append(tree: u64, note_ids: &[u8]) -> Result<u32, Refusal> {
    u32_call(|out| unsafe {
        curvy_bls12_381_notes_mmr_append(tree, note_ids.as_ptr(), note_ids.len(), out)
    })
}

fn grown(count: u32) -> u64 {
    let tree = handle_call(|out| unsafe { curvy_bls12_381_notes_mmr_new(out) }).unwrap();
    assert_eq!(append(tree, &leaves(0..count)).unwrap(), 0);
    let notes = u32_call(|out| unsafe { curvy_bls12_381_notes_mmr_note_count(tree, out) });
    assert_eq!(notes.unwrap(), count);
    tree
}

fn from_blocks(roots: &[u8], unfinished: &[u8]) -> Result<u64, Refusal> {
    handle_call(|out| unsafe {
        curvy_bls12_381_notes_mmr_from_blocks(
            roots.as_ptr(),
            roots.len(),
            unfinished.as_ptr(),
            unfinished.len(),
            out,
        )
    })
}

fn root_at(tree: u64, count: u32) -> Result<Vec<u8>, Refusal> {
    bytes_call(|out| unsafe { curvy_bls12_381_notes_mmr_root_at(tree, count, out) })
}

fn path(tree: u64, leaf: u32, count: u32) -> Result<Vec<u8>, Refusal> {
    bytes_call(|out| unsafe { curvy_bls12_381_notes_mmr_path(tree, leaf, count, out) })
}

fn path_root(path: &[u8], note_id: &[u8]) -> Result<Vec<u8>, Refusal> {
    bytes_call(|out| unsafe {
        curvy_bls12_381_note_path_root(
            path.as_ptr(),
            path.len(),
            note_id.as_ptr(),
            note_id.len(),
            out,
        )
    })
}

fn note_ids(tree: u64, block: u32) -> Result<Vec<u8>, Refusal> {
    bytes_call(|out| unsafe { curvy_bls12_381_notes_mmr_note_ids(tree, block, out) })
}

/// Whether the tree held the block it dropped.
fn drop_block(tree: u64, block: u32) -> bool {
    flag_call(|out| unsafe { curvy_bls12_381_notes_mmr_drop_block(tree, block, out) }).unwrap()
}

fn reason() -> (CurvyErrorCode, u64) {
    (curvy_last_error_code(), curvy_last_error_value())
}

fn add_block(tree: u64, block: u32, notes: &[u8]) -> CurvyStatus {
    unsafe { curvy_bls12_381_notes_mmr_add_block(tree, block, notes.as_ptr(), notes.len()) }
}

/// A published path in the byte form: the three run lengths, then the steps.
fn path_bytes(case: &Value) -> Vec<u8> {
    let run = |name: &str| case[name].as_array().unwrap();
    let mut out: Vec<u8> = ["node", "upper", "chain"]
        .iter()
        .map(|name| run(name).len() as u8)
        .collect();
    for name in ["node", "upper", "chain"] {
        for step in run(name) {
            out.push(step[0].as_u64().unwrap() as u8);
            match &step[1] {
                Value::Array(siblings) => {
                    siblings.iter().for_each(|s| out.extend(field_be(text(s))));
                }
                sibling => out.extend(field_be(text(sibling))),
            }
        }
    }
    out
}

#[test]
fn published_roots_and_paths_match() {
    let v = json(include_str!(
        "../../../crates/core/testdata/v4_notes_mmr.json"
    ));
    let tree = grown(4097);
    for case in v["roots"].as_array().unwrap() {
        let count = case["count"].as_u64().unwrap() as u32;
        assert_eq!(root_at(tree, count).unwrap(), field_be(text(&case["root"])));
    }
    for case in v["paths"].as_array().unwrap() {
        let count = case["count"].as_u64().unwrap() as u32;
        let leaf = case["leaf"].as_u64().unwrap() as u32;
        let path = path(tree, leaf, count).unwrap();
        assert_eq!(path, path_bytes(case), "leaf {leaf} of {count}");
        let root = path_root(&path, &leaves(leaf..leaf + 1)).unwrap();
        assert_eq!(root, root_at(tree, count).unwrap());
    }
    assert_eq!(curvy_bls12_381_notes_mmr_free(tree), OK);
    assert_eq!(curvy_bls12_381_notes_mmr_free(tree), BAD_HANDLE);
    assert_refused(root_at(tree, 1), BAD_HANDLE);
}

#[test]
fn a_restored_tree_needs_the_blocks_of_its_paths() {
    let full = grown(200);
    let roots =
        bytes_call(|out| unsafe { curvy_bls12_381_notes_mmr_block_roots(full, out) }).unwrap();
    assert_eq!(roots.len(), 3 * 32);
    assert_eq!(note_ids(full, 3).unwrap(), leaves(192..200));
    let restored = from_blocks(&roots, &leaves(192..200)).unwrap();
    assert_eq!(root_at(restored, 200).unwrap(), root_at(full, 200).unwrap());
    assert_refused(path(restored, 70, 200), REJECTED);
    assert_refused(path(restored, 70, 200), REJECTED);
    assert_eq!(reason(), (CurvyErrorCode::MissingBlock, 1));
    assert_refused(note_ids(restored, 1), REJECTED);
    assert_eq!(reason(), (CurvyErrorCode::MissingBlock, 1));
    assert_eq!(add_block(restored, 1, &leaves(65..129)), REJECTED);
    assert_eq!(reason(), (CurvyErrorCode::WrongBlock, 1));
    assert_eq!(add_block(restored, 1, &leaves(64..128)), OK);
    assert_eq!(note_ids(restored, 1).unwrap(), leaves(64..128));
    assert_eq!(
        path(restored, 70, 200).unwrap(),
        path(full, 70, 200).unwrap()
    );
    let held = |tree| {
        strings_call(|out| unsafe { curvy_bls12_381_notes_mmr_held_blocks(tree, out) }).unwrap()
    };
    assert_eq!(held(full), ["0", "1", "2"]);
    assert_eq!(held(restored), ["1"]);
    assert!(drop_block(restored, 1));
    assert!(!drop_block(restored, 1));
    assert!(held(restored).is_empty());
}

#[test]
fn an_empty_unfinished_block_differs_from_a_block_that_is_not_held() {
    let tree = grown(64);
    assert_eq!(note_ids(tree, 1).unwrap(), Vec::<u8>::new());
    assert_refused(note_ids(tree, 2), REJECTED);
    assert_eq!(reason(), (CurvyErrorCode::MissingBlock, 2));
    assert_eq!(curvy_bls12_381_notes_mmr_free(tree), OK);
}

#[test]
fn refusals_have_codes() {
    let tree = grown(5);
    let refused = |result: Result<(), Refusal>, code| {
        assert_refused(result, REJECTED);
        assert_eq!(reason(), (code, 0));
    };
    refused(append(tree, &[0; 32]).map(drop), CurvyErrorCode::ZeroNoteId);
    refused(root_at(tree, 6).map(drop), CurvyErrorCode::UnknownCount);
    refused(path(tree, 5, 5).map(drop), CurvyErrorCode::UnknownLeaf);
    refused(
        from_blocks(&[], &leaves(0..64)).map(drop),
        CurvyErrorCode::UnfinishedBlock,
    );
    assert_eq!(curvy_bls12_381_notes_mmr_free(tree), OK);
}

#[test]
fn malformed_inputs_change_nothing() {
    let tree = grown(5);
    let root = root_at(tree, 5).unwrap();
    assert_refused(append(tree, &[0; 32]), REJECTED);
    assert_refused(append(tree, &[1; 31]), INVALID);
    assert_refused(append(tree, &[0xff; 32]), INVALID);
    let first = unsafe {
        curvy_bls12_381_notes_mmr_append(tree, leaves(5..6).as_ptr(), 32, std::ptr::null_mut())
    };
    assert_eq!(first, INVALID);
    assert_eq!(root_at(tree, 5).unwrap(), root);
    assert_refused(root_at(tree, 6), REJECTED);
    assert_refused(path(tree, 5, 5), REJECTED);
    assert_refused(from_blocks(&[0xff; 32], &[]), INVALID);
    assert_refused(from_blocks(&[], &leaves(0..64)), REJECTED);
    assert_eq!(add_block(tree, 0, &[1; 33]), INVALID);
    let good = path(tree, 0, 5).unwrap();
    assert_refused(path_root(&good[1..], &leaves(0..1)), INVALID);
    assert_refused(path_root(&good, &[0xff; 32]), INVALID);
    assert_refused(path_root(&good, &[]), INVALID);
}
