//! The v4 pool's notes tree. Note ids and roots cross as canonical 32-byte
//! big-endian field elements, several of them concatenated.

use curvy_core::bls12_381::field::{fr_to_be_32, fr_to_be_32_packed};
use curvy_core::bls12_381::notes_mmr::{NotePath, NotesMmr, NotesMmrError};
use wasm_bindgen::prelude::*;

use super::params::NumberParam;
use crate::common::{InputError, coded_error, decode_field, decode_fields, input_bytes};

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &'static str = r#"
/**
 * Error thrown by `Bls12381NotesMmr`. The tree is unchanged.
 *
 * | `code` | Meaning |
 * |---|---|
 * | `"missing-block"` | the note ids of `block` are not held: `addBlock` them |
 * | `"wrong-block"` | the note ids are not those of the full block `block` |
 * | `"unknown-count"` | the tree never had this many notes |
 * | `"unknown-leaf"` | the note is not under this root |
 * | `"zero-note-id"` | a note id is 0 |
 * | `"unfinished-block"` | an unfinished block has more than 63 notes |
 * | `"full"` | the notes would pass `2 ** 30 - 1` |
 */
export interface NotesMmrError extends Error {
  code:
    | "missing-block"
    | "wrong-block"
    | "unknown-count"
    | "unknown-leaf"
    | "zero-note-id"
    | "unfinished-block"
    | "full";
  block?: number;
}
"#;

fn tree_error(error: NotesMmrError) -> JsValue {
    let fields = match error {
        NotesMmrError::MissingBlock(block) | NotesMmrError::WrongBlock(block) => {
            vec![("block", block.into())]
        }
        _ => vec![],
    };
    coded_error(&error.to_string(), error.code(), &fields)
}

/// A path of `Bls12381NotesMmr`.
pub(super) fn path_input(path: &js_sys::Uint8Array) -> Result<NotePath, InputError> {
    NotePath::from_bytes(&input_bytes(path, "path")?)
        .map_err(|_| InputError::new("path", "must be a path of Bls12381NotesMmr"))
}

/// The v4 pool's notes tree, as a wallet or a monitor keeps it: the root of every
/// full block of 64 notes, and the note ids of the blocks its paths need. It gives
/// the root and paths of every note count it has had. Refused calls throw a
/// `NotesMmrError`. Call `free()` when done.
///
/// To store a tree, keep `blockRoots()`, the note ids of the unfinished block
/// (`noteIds(Math.floor(noteCount / 64))`), and `noteIds(block)` of each of
/// `heldBlocks()`. To restore it, call `fromBlocks`, then `addBlock` for each held block:
/// without them `path` throws `"missing-block"` for a note in a full block. When a
/// reorganisation removes notes, restore the tree from the block roots and note ids
/// before them.
#[wasm_bindgen]
pub struct Bls12381NotesMmr {
    tree: NotesMmr,
}

#[wasm_bindgen]
impl Bls12381NotesMmr {
    /// An empty tree.
    #[wasm_bindgen(constructor)]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Bls12381NotesMmr {
        Self {
            tree: NotesMmr::new(),
        }
    }

    /// The tree with the full blocks of `blockRoots`, in order, and the note ids of
    /// the unfinished block after them, at most 63. It holds the note ids of no full
    /// block: `addBlock` those of the account's own notes. Check it: compare `rootAt`
    /// with a root the pool holds.
    #[wasm_bindgen(js_name = fromBlocks)]
    pub fn from_blocks(
        #[wasm_bindgen(js_name = blockRoots)] block_roots: js_sys::Uint8Array,
        #[wasm_bindgen(js_name = unfinishedNoteIds)] unfinished_note_ids: js_sys::Uint8Array,
    ) -> Result<Bls12381NotesMmr, JsValue> {
        let block_roots = decode_fields(&block_roots, "blockRoots")?;
        let unfinished = decode_fields(&unfinished_note_ids, "unfinishedNoteIds")?;
        let tree = NotesMmr::from_blocks(&block_roots, &unfinished).map_err(tree_error)?;
        Ok(Self { tree })
    }

    /// Appends note ids in order, without the 0 of an empty note slot, and returns
    /// the leaf index of the first. A refused call changes nothing. The note ids of a
    /// block that fills stay held until `dropBlock`.
    pub fn append(
        &mut self,
        #[wasm_bindgen(js_name = noteIds)] note_ids: js_sys::Uint8Array,
    ) -> Result<u32, JsValue> {
        let note_ids = decode_fields(&note_ids, "noteIds")?;
        self.tree.append(&note_ids).map_err(tree_error)
    }

    /// The number of notes.
    #[wasm_bindgen(getter, js_name = noteCount)]
    pub fn note_count(&self) -> u32 {
        self.tree.note_count()
    }

    /// The 32-byte root when the tree had `noteCount` notes, zero for an empty tree.
    /// It needs the note ids of the block that count ends in.
    #[wasm_bindgen(js_name = rootAt, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
    pub fn root_at(
        &self,
        #[wasm_bindgen(js_name = noteCount)] note_count: &NumberParam,
    ) -> Result<Vec<u8>, JsValue> {
        let root = self.tree.root_at(note_count.u32("noteCount")?);
        Ok(fr_to_be_32(&root.map_err(tree_error)?).to_vec())
    }

    /// The path of the note at `leaf` to `rootAt(noteCount)`, for a spend proof. It
    /// needs the note ids of the note's block and of the block that count ends in.
    #[wasm_bindgen(unchecked_return_type = "Uint8Array<ArrayBuffer>")]
    pub fn path(
        &self,
        leaf: &NumberParam,
        #[wasm_bindgen(js_name = noteCount)] note_count: &NumberParam,
    ) -> Result<Vec<u8>, JsValue> {
        let path = self
            .tree
            .path(leaf.u32("leaf")?, note_count.u32("noteCount")?);
        Ok(path.map_err(tree_error)?.to_bytes())
    }

    /// The root of every full block, for storage and `fromBlocks`.
    #[wasm_bindgen(js_name = blockRoots, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
    pub fn block_roots(&self) -> Vec<u8> {
        fr_to_be_32_packed(self.tree.block_roots())
    }

    /// The note ids of `block` that the tree holds: 64, or fewer in the unfinished
    /// block. `undefined` for a block it does not hold.
    #[wasm_bindgen(js_name = noteIds, unchecked_return_type = "Uint8Array<ArrayBuffer> | undefined")]
    pub fn note_ids(&self, block: &NumberParam) -> Result<Option<Vec<u8>>, JsValue> {
        let note_ids = self.tree.note_ids(block.u32("block")?);
        Ok(note_ids.map(fr_to_be_32_packed))
    }

    /// Holds the 64 note ids of a full block, after checking them against its root.
    #[wasm_bindgen(js_name = addBlock)]
    pub fn add_block(
        &mut self,
        block: &NumberParam,
        #[wasm_bindgen(js_name = noteIds)] note_ids: js_sys::Uint8Array,
    ) -> Result<(), JsValue> {
        let note_ids = decode_fields(&note_ids, "noteIds")?;
        let block = block.u32("block")?;
        self.tree.add_block(block, &note_ids).map_err(tree_error)
    }

    /// The full blocks whose note ids the tree holds, in order.
    #[wasm_bindgen(js_name = heldBlocks)]
    pub fn held_blocks(&self) -> Vec<u32> {
        self.tree.held_blocks().collect()
    }

    /// Drops the note ids of a full block, and returns whether the tree held them.
    /// Keep the blocks of the account's own notes, and the blocks that the note counts
    /// of the roots it may name end in.
    #[wasm_bindgen(js_name = dropBlock)]
    pub fn drop_block(&mut self, block: &NumberParam) -> Result<bool, JsValue> {
        Ok(self.tree.drop_block(block.u32("block")?))
    }
}

/// The 32-byte root that a path of `Bls12381NotesMmr` climbs to from `noteId`. Trust
/// a path only when that is a root the pool holds.
#[wasm_bindgen(js_name = bls12381NotePathRoot, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
pub fn bls12_381_note_path_root(
    path: js_sys::Uint8Array,
    #[wasm_bindgen(js_name = noteId)] note_id: js_sys::Uint8Array,
) -> Result<Vec<u8>, JsValue> {
    let path = path_input(&path)?;
    let note_id = decode_field(&note_id, "noteId")?;
    Ok(fr_to_be_32(&path.root(note_id)).to_vec())
}
