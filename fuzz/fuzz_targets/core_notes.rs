#![no_main]
//! Notes tree data from a service or a cache: the first byte picks a v4 note
//! path, a v4 tree built from block roots, or a BN254 tree snapshot.
#![allow(deprecated)]
use curvy_core::bls12_381::field::{Fr, fr_from_be_32_checked};
use curvy_core::bls12_381::notes_mmr::{BLOCK_NOTES, NotePath, NotesMmr};
use curvy_core::imt::{NotesFrontier, ShardedNotesTree, ShardedTreeSnapshot};
use libfuzzer_sys::fuzz_target;

/// The input's canonical field elements.
fn fields(data: &[u8]) -> Vec<Fr> {
    data.chunks_exact(32).filter_map(fr_from_be_32_checked).collect()
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, data)) = data.split_first() else { return };
    match selector % 4 {
        0 => {
            if let Ok(path) = NotePath::from_bytes(data) {
                assert_eq!(path.to_bytes(), data);
                path.root(Fr::from(1_u8));
            }
        }
        // A block count, a note's position, block roots, then the unfinished block.
        1 => {
            let Some((&[blocks, leaf, count], data)) = data.split_first_chunk() else { return };
            let values = fields(data);
            let (roots, unfinished) = values.split_at(values.len().min(usize::from(blocks)));
            let Ok(mut tree) = NotesMmr::from_blocks(roots, unfinished) else { return };
            let _ = tree.append(unfinished);
            let block = u32::from(blocks) / 2;
            let _ = tree.add_block(block, &values[..values.len().min(BLOCK_NOTES as usize)]);
            let count = u32::from(count).min(tree.note_count());
            let leaf = u32::from(leaf);
            if let (Ok(path), Ok(root)) = (tree.path(leaf, count), tree.root_at(count)) {
                let notes = tree.note_ids(leaf / BLOCK_NOTES).expect("a path needs its block");
                assert_eq!(path.root(notes[(leaf % BLOCK_NOTES) as usize]), root);
            }
        }
        2 => {
            if let Ok(tree) = NotesFrontier::from_snapshot_bytes(data) {
                let again = NotesFrontier::from_snapshot_bytes(&tree.encode_snapshot()).unwrap();
                assert_eq!(again.root(), tree.root());
            }
        }
        _ => {
            let Ok(snapshot) = ShardedTreeSnapshot::decode(data) else { return };
            if let Ok(tree) = ShardedNotesTree::from_snapshot(snapshot) {
                let bytes = tree.encode_snapshot().unwrap();
                let again = ShardedNotesTree::from_snapshot_bytes(&bytes).unwrap();
                assert_eq!(again.root(), tree.root());
            }
        }
    }
});
