//! The v4 pool's notes tree. Note ids and roots are canonical 32-byte big-endian
//! field elements, several of them concatenated.

use std::ffi::c_char;

use curvy_core::bls12_381::field::{
    Fr, fr_from_be_32_checked, fr_from_be_32_packed, fr_to_be_32, fr_to_be_32_packed,
};
use curvy_core::bls12_381::notes_mmr::{NotePath, NotesMmr, NotesMmrError};

use crate::abi::{
    CurvyBytes, CurvyStatus, Failure, bytes_in, bytes_out, failed, free_status, guard,
    guard_result, invalid, null_output, str_vec_out,
};
use crate::ops::handles::{construct, u32_out, with_handle, with_handle_mut};
use crate::registry::Registry;

static TREES: Registry<NotesMmr> = Registry::new();

/// Reads concatenated field elements.
///
/// # Safety
/// `ptr` is null or readable for `len` bytes.
unsafe fn fields_in(ptr: *const u8, len: usize, what: &str) -> Result<Vec<Fr>, Failure> {
    let bytes =
        unsafe { bytes_in(ptr, len) }.map_err(|_| invalid(format_args!("null {what} argument")))?;
    fr_from_be_32_packed(bytes).map_err(|error| invalid(format_args!("{what}: {error}")))
}

fn refused(error: NotesMmrError) -> Failure {
    failed(error)
}

/// Creates an empty notes tree and writes its handle.
/// # Safety
/// `out` points to writable handle storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_notes_mmr_new(out: *mut u64) -> CurvyStatus {
    construct(&TREES, || Ok(NotesMmr::new()), out)
}

/// Creates the tree with the full blocks of `block_roots`, in order, and the note ids
/// of the unfinished block after them, at most 63, and writes its handle. Check it:
/// compare its root with a root the pool holds.
/// # Safety
/// Both inputs are readable for their lengths, multiples of 32; `out` points to
/// writable handle storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_notes_mmr_from_blocks(
    block_roots: *const u8,
    block_roots_len: usize,
    unfinished_note_ids: *const u8,
    unfinished_note_ids_len: usize,
    out: *mut u64,
) -> CurvyStatus {
    let build = || {
        let block_roots = unsafe { fields_in(block_roots, block_roots_len, "block roots") }?;
        let unfinished = unsafe {
            fields_in(
                unfinished_note_ids,
                unfinished_note_ids_len,
                "unfinished note ids",
            )
        }?;
        NotesMmr::from_blocks(&block_roots, &unfinished).map_err(refused)
    };
    construct(&TREES, build, out)
}

/// Frees a notes tree after its active operation completes.
#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_notes_mmr_free(handle: u64) -> CurvyStatus {
    guard(|| free_status(TREES.remove(handle)))
}

/// Appends note ids in order, without the 0 of an empty note slot, and writes the leaf
/// index of the first. A refused call changes nothing. The note ids of a block that
/// fills stay held until `curvy_bls12_381_notes_mmr_drop_block`.
/// # Safety
/// `note_ids` is readable for `len` bytes, a multiple of 32; `out_first_leaf` points to
/// writable `uint32_t` storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_notes_mmr_append(
    handle: u64,
    note_ids: *const u8,
    len: usize,
    out_first_leaf: *mut u32,
) -> CurvyStatus {
    if out_first_leaf.is_null() {
        return null_output();
    }
    let append = |tree: &mut NotesMmr| {
        let note_ids = unsafe { fields_in(note_ids, len, "note ids") }?;
        tree.append(&note_ids).map_err(refused)
    };
    with_handle_mut(&TREES, handle, append, |first| {
        u32_out(first, out_first_leaf)
    })
}

/// Writes the number of notes.
/// # Safety
/// `out` points to writable `uint32_t` storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_notes_mmr_note_count(
    handle: u64,
    out: *mut u32,
) -> CurvyStatus {
    let count = |tree: &NotesMmr| Ok(tree.note_count());
    with_handle(&TREES, handle, count, |count| u32_out(count, out))
}

/// Writes the 32-byte root when the tree had `note_count` notes, zero for an empty
/// tree. It needs the note ids of the block that count ends in.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_notes_mmr_root_at(
    handle: u64,
    note_count: u32,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    let root = |tree: &NotesMmr| tree.root_at(note_count).map_err(refused);
    with_handle(&TREES, handle, root, |root| {
        bytes_out(fr_to_be_32(&root).to_vec(), out)
    })
}

/// Writes the path of the note at `leaf` to the root of `note_count`, for a spend
/// proof. It needs the note ids of the note's block and of the block that count ends in.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_notes_mmr_path(
    handle: u64,
    leaf: u32,
    note_count: u32,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    let path = |tree: &NotesMmr| tree.path(leaf, note_count).map_err(refused);
    with_handle(&TREES, handle, path, |path| bytes_out(path.to_bytes(), out))
}

/// Writes the root of every full block, for storage and
/// `curvy_bls12_381_notes_mmr_from_blocks`.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_notes_mmr_block_roots(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    let roots = |tree: &NotesMmr| Ok(fr_to_be_32_packed(tree.block_roots()));
    with_handle(&TREES, handle, roots, |roots| bytes_out(roots, out))
}

/// Writes the note ids of `block` that the tree holds: 64, or fewer in the unfinished
/// block. Writes 0 bytes for a block it does not hold.
/// # Safety
/// `out` points to writable `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_notes_mmr_note_ids(
    handle: u64,
    block: u32,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    let note_ids = |tree: &NotesMmr| Ok(tree.note_ids(block).map(fr_to_be_32_packed));
    with_handle(&TREES, handle, note_ids, |note_ids| {
        bytes_out(note_ids.unwrap_or_default(), out)
    })
}

/// Holds the 64 note ids of a full block, after checking them against its root.
/// # Safety
/// `note_ids` is readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_notes_mmr_add_block(
    handle: u64,
    block: u32,
    note_ids: *const u8,
    len: usize,
) -> CurvyStatus {
    let add = |tree: &mut NotesMmr| {
        let note_ids = unsafe { fields_in(note_ids, len, "note ids") }?;
        tree.add_block(block, &note_ids).map_err(refused)
    };
    with_handle_mut(&TREES, handle, add, |()| CurvyStatus::Ok)
}

/// Writes the full blocks whose note ids the tree holds, in order, as a JSON array of
/// decimal strings.
/// # Safety
/// `out` points to writable string-pointer storage. Free output with
/// `curvy_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_notes_mmr_held_blocks(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    let blocks = |tree: &NotesMmr| Ok(tree.held_blocks().map(|block| block.to_string()).collect());
    with_handle(&TREES, handle, blocks, |blocks| str_vec_out(blocks, out))
}

/// Drops the note ids of a full block; a block the tree does not hold is left as it is.
/// Keep the blocks of the account's own notes, and the blocks that the note counts of
/// the roots it may name end in.
#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_notes_mmr_drop_block(handle: u64, block: u32) -> CurvyStatus {
    let drop_block = |tree: &mut NotesMmr| Ok(tree.drop_block(block));
    with_handle_mut(&TREES, handle, drop_block, |_| CurvyStatus::Ok)
}

/// Writes the 32-byte root that a path of a notes tree climbs to from `note_id`. Trust a
/// path only when that is a root the pool holds.
/// # Safety
/// `path` and `note_id` are readable for their lengths; `out` points to writable
/// `CurvyBytes`. Free output with `curvy_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_note_path_root(
    path: *const u8,
    path_len: usize,
    note_id: *const u8,
    note_id_len: usize,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    let root = || {
        let null = |_| invalid("null argument");
        let path = NotePath::from_bytes(unsafe { bytes_in(path, path_len) }.map_err(null)?)
            .map_err(invalid)?;
        let note_id = unsafe { bytes_in(note_id, note_id_len) }.map_err(null)?;
        let note_id = fr_from_be_32_checked(note_id)
            .ok_or_else(|| invalid("note id must be one canonical 32-byte field element"))?;
        Ok(path.root(note_id))
    };
    guard_result(root, |root| bytes_out(fr_to_be_32(&root).to_vec(), out))
}
