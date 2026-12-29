//! BLS12-381 Merkle and notes-tree exports.
//!
//! Field arrays use concatenated canonical 32-byte big-endian values below the
//! BLS12-381 scalar modulus. Object arrays use the packed buffers documented per
//! function. A handle belongs to the curve that created it.

use std::ffi::{c_char, c_int};

use super::Bls12381;
use crate::abi::{CurvyBytes, CurvyStatus};
use crate::ops;

/// Verifies a packed inclusion proof against a tree of the expected `depth`.
///
/// Writes `1` only when `siblings` holds exactly `depth` packed fields and the
/// path from `leaf` at `index` reaches `root`. A proof for another depth,
/// including a truncated proof whose `leaf` is an internal node, writes `0`.
///
/// # Safety
/// All buffer pointers must describe readable regions of the given lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_verify_merkle_proof(
    depth: u32,
    leaf: *const u8,
    leaf_len: usize,
    index: u32,
    siblings: *const u8,
    siblings_len: usize,
    root: *const u8,
    root_len: usize,
    out: *mut c_int,
) -> CurvyStatus {
    unsafe {
        ops::trees::verify_merkle_proof::<Bls12381>(
            depth,
            leaf,
            leaf_len,
            index,
            siblings,
            siblings_len,
            root,
            root_len,
            out,
        )
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_proof_free(handle: u64) -> CurvyStatus {
    ops::trees::proof_free::<Bls12381>(handle)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_proof_index(handle: u64, out: *mut u32) -> CurvyStatus {
    ops::trees::proof_index::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_proof_leaf(handle: u64, out: *mut CurvyBytes) -> CurvyStatus {
    ops::trees::proof_leaf::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_proof_root(handle: u64, out: *mut CurvyBytes) -> CurvyStatus {
    ops::trees::proof_root::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_proof_siblings(handle: u64, out: *mut CurvyBytes) -> CurvyStatus {
    ops::trees::proof_siblings::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_merkle_new(depth: u32, out: *mut u64) -> CurvyStatus {
    ops::trees::merkle_new::<Bls12381>(depth, out)
}

/// # Safety
/// `packed_leaves`/`len` must describe a readable region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_merkle_from_leaves(
    depth: u32,
    packed_leaves: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    unsafe { ops::trees::merkle_from_leaves::<Bls12381>(depth, packed_leaves, len, out) }
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_merkle_free(handle: u64) -> CurvyStatus {
    ops::trees::merkle_free::<Bls12381>(handle)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_merkle_depth(handle: u64, out: *mut u32) -> CurvyStatus {
    ops::trees::merkle_depth::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_merkle_leaf_count(handle: u64, out: *mut u32) -> CurvyStatus {
    ops::trees::merkle_leaf_count::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_merkle_root(handle: u64, out: *mut CurvyBytes) -> CurvyStatus {
    ops::trees::merkle_root::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_merkle_leaves(handle: u64, out: *mut CurvyBytes) -> CurvyStatus {
    ops::trees::merkle_leaves::<Bls12381>(handle, out)
}

/// # Safety
/// `leaf`/`len` must describe a readable region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_merkle_insert(
    handle: u64,
    leaf: *const u8,
    len: usize,
    out: *mut u32,
) -> CurvyStatus {
    unsafe { ops::trees::merkle_insert::<Bls12381>(handle, leaf, len, out) }
}

/// # Safety
/// `packed_leaves`/`len` must describe a readable region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_merkle_insert_many(
    handle: u64,
    packed_leaves: *const u8,
    len: usize,
) -> CurvyStatus {
    unsafe { ops::trees::merkle_insert_many::<Bls12381>(handle, packed_leaves, len) }
}

/// Writes `-1` when the leaf is absent.
///
/// # Safety
/// `leaf`/`len` must describe a readable region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_merkle_get_index(
    handle: u64,
    leaf: *const u8,
    len: usize,
    out: *mut i64,
) -> CurvyStatus {
    unsafe { ops::trees::merkle_get_index::<Bls12381>(handle, leaf, len, out) }
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_merkle_truncate(handle: u64, leaf_count: u32) -> CurvyStatus {
    ops::trees::merkle_truncate::<Bls12381>(handle, leaf_count)
}

/// Appends a pending batch and builds the calldata-bound pending-notes
/// circuit's input for it, as a JSON string array
/// `[circuitInputJson, newNotesRoot, newNoteIndex, commitment, y, x]`.
/// `circuitInputJson` is the witness input, `x` included; the other values are
/// decimal, and the last three are the proof's public signals in their order.
/// `commitPendingNotes` is sent the ids as passed here, without padding.
///
/// Nothing changes unless every id is accepted: `batch_size` between 1 and
/// 4,096, at least one id, at most `batch_size`, none zero, none repeated, none
/// already in the tree. Those refusals return `InvalidArgument`; a full tree
/// returns `Error`.
///
/// # Safety
/// `packed_note_ids`/`len` must describe a readable region of 32-byte fields.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_merkle_build_bound_pending_commitment(
    handle: u64,
    batch_size: u32,
    packed_note_ids: *const u8,
    len: usize,
    out: *mut *mut c_char,
) -> CurvyStatus {
    unsafe {
        ops::trees::merkle_build_bound_pending_commitment::<Bls12381>(
            handle,
            batch_size,
            packed_note_ids,
            len,
            out,
        )
    }
}

/// The calldata-bound circuit's `frontier` input for the next batch, packed
/// bottom to top: the left-hand node where the next free leaf's path turns
/// right, zero where it turns left. Fails when the tree is full.
#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_merkle_next_leaf_frontier(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    ops::trees::merkle_next_leaf_frontier::<Bls12381>(handle, out)
}

/// # Safety
/// `leaf`/`len` must describe a readable region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_merkle_proof(
    handle: u64,
    leaf: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    unsafe { ops::trees::merkle_proof::<Bls12381>(handle, leaf, len, out) }
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_merkle_proof_at(
    handle: u64,
    index: u32,
    out: *mut u64,
) -> CurvyStatus {
    ops::trees::merkle_proof_at::<Bls12381>(handle, index, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_ordered_new(depth: u32, out: *mut u64) -> CurvyStatus {
    ops::trees::ordered_new::<Bls12381>(depth, out)
}

/// # Safety
/// `packed_leaves`/`len` must describe a readable region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_ordered_from_leaves(
    depth: u32,
    packed_leaves: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    unsafe { ops::trees::ordered_from_leaves::<Bls12381>(depth, packed_leaves, len, out) }
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_ordered_free(handle: u64) -> CurvyStatus {
    ops::trees::ordered_free::<Bls12381>(handle)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_ordered_depth(handle: u64, out: *mut u32) -> CurvyStatus {
    ops::trees::ordered_depth::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_ordered_leaf_count(handle: u64, out: *mut u32) -> CurvyStatus {
    ops::trees::ordered_leaf_count::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_ordered_root(handle: u64, out: *mut CurvyBytes) -> CurvyStatus {
    ops::trees::ordered_root::<Bls12381>(handle, out)
}

/// # Safety
/// `leaf`/`len` must describe a readable region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_ordered_insert(
    handle: u64,
    leaf: *const u8,
    len: usize,
    out: *mut u32,
) -> CurvyStatus {
    unsafe { ops::trees::ordered_insert::<Bls12381>(handle, leaf, len, out) }
}

/// # Safety
/// `packed_leaves`/`len` must describe a readable region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_ordered_insert_many(
    handle: u64,
    packed_leaves: *const u8,
    len: usize,
) -> CurvyStatus {
    unsafe { ops::trees::ordered_insert_many::<Bls12381>(handle, packed_leaves, len) }
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_ordered_proof_at(
    handle: u64,
    index: u32,
    out: *mut u64,
) -> CurvyStatus {
    ops::trees::ordered_proof_at::<Bls12381>(handle, index, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_sharded_new(
    depth: u32,
    shard_height: u32,
    out: *mut u64,
) -> CurvyStatus {
    ops::trees::sharded_new::<Bls12381>(depth, shard_height, out)
}

/// # Safety
/// `snapshot`/`len` must describe a readable region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_sharded_restore(
    snapshot: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    unsafe { ops::trees::sharded_restore::<Bls12381>(snapshot, len, out) }
}

/// # Safety
/// Both buffer pointers must describe readable regions of the given lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_sharded_restore_parts(
    depth: u32,
    shard_height: u32,
    completed_roots: *const u8,
    completed_roots_len: usize,
    live_leaves: *const u8,
    live_leaves_len: usize,
    out: *mut u64,
) -> CurvyStatus {
    unsafe {
        ops::trees::sharded_restore_parts::<Bls12381>(
            depth,
            shard_height,
            completed_roots,
            completed_roots_len,
            live_leaves,
            live_leaves_len,
            out,
        )
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_sharded_free(handle: u64) -> CurvyStatus {
    ops::trees::sharded_free::<Bls12381>(handle)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_sharded_depth(handle: u64, out: *mut u32) -> CurvyStatus {
    ops::trees::sharded_depth::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_sharded_leaf_count(handle: u64, out: *mut u32) -> CurvyStatus {
    ops::trees::sharded_leaf_count::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_sharded_shard_height(handle: u64, out: *mut u32) -> CurvyStatus {
    ops::trees::sharded_shard_height::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_sharded_shard_size(handle: u64, out: *mut u32) -> CurvyStatus {
    ops::trees::sharded_shard_size::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_sharded_completed_shard_count(
    handle: u64,
    out: *mut u32,
) -> CurvyStatus {
    ops::trees::sharded_completed_shard_count::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_sharded_owned_note_count(
    handle: u64,
    out: *mut u32,
) -> CurvyStatus {
    ops::trees::sharded_owned_note_count::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_sharded_root(handle: u64, out: *mut CurvyBytes) -> CurvyStatus {
    ops::trees::sharded_root::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_sharded_snapshot(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    ops::trees::sharded_snapshot::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_sharded_completed_shard_roots(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    ops::trees::sharded_completed_shard_roots::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_sharded_completed_shard_root(
    handle: u64,
    shard_index: u32,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    ops::trees::sharded_completed_shard_root::<Bls12381>(handle, shard_index, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_sharded_live_leaves(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    ops::trees::sharded_live_leaves::<Bls12381>(handle, out)
}

/// # Safety
/// `note_id`/`len` must describe a readable region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_sharded_append(
    handle: u64,
    note_id: *const u8,
    len: usize,
) -> CurvyStatus {
    unsafe { ops::trees::sharded_append::<Bls12381>(handle, note_id, len) }
}

/// # Safety
/// `packed_note_ids`/`len` must describe a readable region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_sharded_append_many(
    handle: u64,
    packed_note_ids: *const u8,
    len: usize,
) -> CurvyStatus {
    unsafe { ops::trees::sharded_append_many::<Bls12381>(handle, packed_note_ids, len) }
}

/// # Safety
/// `note_id`/`len` must describe a readable region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_sharded_mark_owned(
    handle: u64,
    note_id: *const u8,
    len: usize,
    leaf_index: u32,
) -> CurvyStatus {
    unsafe { ops::trees::sharded_mark_owned::<Bls12381>(handle, note_id, len, leaf_index) }
}

/// # Safety
/// `note_id`/`len` must describe a readable region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_sharded_unmark_owned(
    handle: u64,
    note_id: *const u8,
    len: usize,
    out: *mut c_int,
) -> CurvyStatus {
    unsafe { ops::trees::sharded_unmark_owned::<Bls12381>(handle, note_id, len, out) }
}

/// # Safety
/// Both buffer pointers must describe readable regions of the given lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_sharded_adopt_frozen_witness(
    handle: u64,
    note_id: *const u8,
    note_id_len: usize,
    leaf_index: u32,
    siblings: *const u8,
    siblings_len: usize,
) -> CurvyStatus {
    unsafe {
        ops::trees::sharded_adopt_frozen_witness::<Bls12381>(
            handle,
            note_id,
            note_id_len,
            leaf_index,
            siblings,
            siblings_len,
        )
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_sharded_rewind_live_to(
    handle: u64,
    leaf_count: u32,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    ops::trees::sharded_rewind_live_to::<Bls12381>(handle, leaf_count, out)
}

/// # Safety
/// `note_id`/`len` must describe a readable region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_sharded_witness(
    handle: u64,
    note_id: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    unsafe { ops::trees::sharded_witness::<Bls12381>(handle, note_id, len, out) }
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_sharded_owned_notes(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    ops::trees::sharded_owned_notes::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_sharded_drain_dirty_owned_notes(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    ops::trees::sharded_drain_dirty_owned_notes::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_frontier_new(
    depth: u32,
    shard_height: u32,
    out: *mut u64,
) -> CurvyStatus {
    ops::trees::frontier_new::<Bls12381>(depth, shard_height, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_frontier_production(out: *mut u64) -> CurvyStatus {
    ops::trees::frontier_production::<Bls12381>(out)
}

/// # Safety
/// `snapshot`/`len` must describe a readable region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_frontier_restore(
    snapshot: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    unsafe { ops::trees::frontier_restore::<Bls12381>(snapshot, len, out) }
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_frontier_free(handle: u64) -> CurvyStatus {
    ops::trees::frontier_free::<Bls12381>(handle)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_frontier_depth(handle: u64, out: *mut u32) -> CurvyStatus {
    ops::trees::frontier_depth::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_frontier_leaf_count(handle: u64, out: *mut u32) -> CurvyStatus {
    ops::trees::frontier_leaf_count::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_frontier_shard_count(handle: u64, out: *mut u32) -> CurvyStatus {
    ops::trees::frontier_shard_count::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_frontier_shard_height(handle: u64, out: *mut u32) -> CurvyStatus {
    ops::trees::frontier_shard_height::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_frontier_shard_size(handle: u64, out: *mut u32) -> CurvyStatus {
    ops::trees::frontier_shard_size::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_frontier_root(handle: u64, out: *mut CurvyBytes) -> CurvyStatus {
    ops::trees::frontier_root::<Bls12381>(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_frontier_snapshot(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    ops::trees::frontier_snapshot::<Bls12381>(handle, out)
}

/// One append, packed as
/// `[u32 leafIndex][u8 hasCompletedShard][u32 shardIndex][32B shardRoot]`.
///
/// # Safety
/// `leaf`/`len` must describe a readable region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_frontier_append(
    handle: u64,
    leaf: *const u8,
    len: usize,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    unsafe { ops::trees::frontier_append::<Bls12381>(handle, leaf, len, out) }
}

/// Bulk append; returns the completed shards as
/// `[u32 count]` then per shard `[u32 shardIndex][32B root]`.
///
/// # Safety
/// `packed_leaves`/`len` must describe a readable region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_frontier_append_many(
    handle: u64,
    packed_leaves: *const u8,
    len: usize,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    unsafe { ops::trees::frontier_append_many::<Bls12381>(handle, packed_leaves, len, out) }
}

/// See [`curvy_bls12_381_merkle_build_bound_pending_commitment`]. A frontier keeps no
/// leaves, so it cannot refuse an id that is already in the tree.
///
/// # Safety
/// `packed_note_ids`/`len` must describe a readable region of 32-byte fields.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_frontier_build_bound_pending_commitment(
    handle: u64,
    batch_size: u32,
    packed_note_ids: *const u8,
    len: usize,
    out: *mut *mut c_char,
) -> CurvyStatus {
    unsafe {
        ops::trees::frontier_build_bound_pending_commitment::<Bls12381>(
            handle,
            batch_size,
            packed_note_ids,
            len,
            out,
        )
    }
}

/// See [`curvy_bls12_381_merkle_next_leaf_frontier`].
#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_frontier_next_leaf_frontier(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    ops::trees::frontier_next_leaf_frontier::<Bls12381>(handle, out)
}
