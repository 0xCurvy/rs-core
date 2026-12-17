//! Merkle and notes-tree bodies over a curve's scalar field.
//!
//! Field arrays are concatenated canonical 32-byte big-endian values; object
//! arrays use the packed buffers documented on the exports.
//!
//! Mutating calls validate out-pointers before changing state or creating
//! handles, so callers can safely retry rejected calls.

use std::ffi::{c_char, c_int};

use curvy_core::protocol::bound_pending::build_bound_pending_commitment_packed;
use curvy_core::protocol::field::{
    ProtocolField, from_be_32_checked, from_be_32_packed, to_be_32, to_be_32_packed, to_dec,
};
use curvy_core::protocol::tree::{
    AppendableNotesTree, InclusionProof, IndexedMerkleTree, NotesFrontier, OrderedMerkleTree,
    OwnedNoteWitness, ShardedNotesTree, verify_proof_at_depth,
};

use super::handles::{construct, handle_out, u32_out, with_handle, with_handle_mut};
use crate::abi::{
    CurvyBytes, CurvyStatus, Failure, bytes_in, bytes_out, failed, free_status, guard,
    guard_result, invalid, null_output, str_vec_out,
};
use crate::curve::Curve;
use crate::registry::Registry;

/// The handle registries of the notes trees of one field.
pub struct TreeRegistries<F: ProtocolField> {
    pub merkle: Registry<IndexedMerkleTree<F>>,
    pub ordered: Registry<OrderedMerkleTree<F>>,
    pub sharded: Registry<ShardedNotesTree<F>>,
    pub frontier: Registry<NotesFrontier<F>>,
    pub proofs: Registry<InclusionProof<F>>,
}

impl<F: ProtocolField> TreeRegistries<F> {
    pub const fn new() -> Self {
        Self {
            merkle: Registry::new(),
            ordered: Registry::new(),
            sharded: Registry::new(),
            frontier: Registry::new(),
            proofs: Registry::new(),
        }
    }
}

impl<F: ProtocolField> Default for TreeRegistries<F> {
    fn default() -> Self {
        Self::new()
    }
}

// Field packing

fn decode_field<F: ProtocolField>(bytes: &[u8], what: &str) -> Result<F, Failure> {
    from_be_32_checked(bytes).ok_or_else(|| {
        invalid(format_args!(
            "{what} must be one canonical 32-byte big-endian field element"
        ))
    })
}

fn decode_fields<F: ProtocolField>(bytes: &[u8], what: &str) -> Result<Vec<F>, Failure> {
    from_be_32_packed(bytes).map_err(|error| invalid(format_args!("{what}: {error}")))
}

/// Appends a little-endian `u32` used by JS decoders.
fn push_u32(buffer: &mut Vec<u8>, value: u32) {
    buffer.extend_from_slice(&value.to_le_bytes());
}

// Inclusion proofs

/// Verifies a packed inclusion proof against a tree of the expected `depth`.
///
/// # Safety
/// All buffer pointers must describe readable regions of the given lengths.
// The parameters are those of the C signature.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn verify_merkle_proof<C: Curve>(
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
    guard_result(
        || {
            let leaf =
                unsafe { bytes_in(leaf, leaf_len) }.map_err(|_| invalid("invalid leaf buffer"))?;
            let siblings = unsafe { bytes_in(siblings, siblings_len) }
                .map_err(|_| invalid("invalid siblings buffer"))?;
            let root =
                unsafe { bytes_in(root, root_len) }.map_err(|_| invalid("invalid root buffer"))?;
            Ok(InclusionProof::<C::Field> {
                leaf: decode_field(leaf, "leaf")?,
                index: index as usize,
                siblings: decode_fields(siblings, "siblings")?,
                root: decode_field(root, "root")?,
            })
        },
        |proof| {
            if out.is_null() {
                return null_output();
            }
            let valid = verify_proof_at_depth(&proof, depth as usize);
            unsafe { std::ptr::write_unaligned(out, c_int::from(valid)) };
            CurvyStatus::Ok
        },
    )
}

pub(crate) fn proof_free<C: Curve>(handle: u64) -> CurvyStatus {
    guard(|| free_status(C::trees().proofs.remove(handle)))
}

pub(crate) fn proof_index<C: Curve>(handle: u64, out: *mut u32) -> CurvyStatus {
    with_handle(
        &C::trees().proofs,
        handle,
        |proof| Ok(proof.index as u32),
        |value| u32_out(value, out),
    )
}

pub(crate) fn proof_leaf<C: Curve>(handle: u64, out: *mut CurvyBytes) -> CurvyStatus {
    with_handle(
        &C::trees().proofs,
        handle,
        |proof| Ok(to_be_32(&proof.leaf).to_vec()),
        |value| bytes_out(value, out),
    )
}

pub(crate) fn proof_root<C: Curve>(handle: u64, out: *mut CurvyBytes) -> CurvyStatus {
    with_handle(
        &C::trees().proofs,
        handle,
        |proof| Ok(to_be_32(&proof.root).to_vec()),
        |value| bytes_out(value, out),
    )
}

pub(crate) fn proof_siblings<C: Curve>(handle: u64, out: *mut CurvyBytes) -> CurvyStatus {
    with_handle(
        &C::trees().proofs,
        handle,
        |proof| Ok(to_be_32_packed(&proof.siblings)),
        |value| bytes_out(value, out),
    )
}

// Calldata-bound pending commitments

/// Appends `note_ids` as one pending batch and returns
/// `[circuitInputJson, newNotesRoot, newNoteIndex, commitment, y, x]`. A
/// refused batch is an invalid argument, anything else a failure.
fn build_bound<T: AppendableNotesTree>(
    tree: &mut T,
    batch_size: u32,
    packed_note_ids: &[u8],
) -> Result<Vec<String>, Failure> {
    let commitment =
        build_bound_pending_commitment_packed(tree, batch_size as usize, packed_note_ids).map_err(
            |error| {
                if error.is_caller_error() {
                    invalid(error)
                } else {
                    failed(error)
                }
            },
        )?;
    let mut values = vec![
        commitment.circuit_input_json(),
        to_dec(&commitment.new_notes_root),
        commitment.new_note_index.to_string(),
    ];
    values.extend(commitment.binding.public_signals().iter().map(to_dec));
    Ok(values)
}

// IndexedMerkleTree

pub(crate) fn merkle_new<C: Curve>(depth: u32, out: *mut u64) -> CurvyStatus {
    construct(
        &C::trees().merkle,
        || IndexedMerkleTree::new(depth as usize).map_err(failed),
        out,
    )
}

/// # Safety
/// `packed_leaves`/`len` must describe a readable region.
pub(crate) unsafe fn merkle_from_leaves<C: Curve>(
    depth: u32,
    packed_leaves: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    construct(
        &C::trees().merkle,
        || {
            let bytes = unsafe { bytes_in(packed_leaves, len) }
                .map_err(|_| invalid("invalid leaves buffer"))?;
            IndexedMerkleTree::from_leaves(depth as usize, &decode_fields(bytes, "leaves")?)
                .map_err(failed)
        },
        out,
    )
}

pub(crate) fn merkle_free<C: Curve>(handle: u64) -> CurvyStatus {
    guard(|| free_status(C::trees().merkle.remove(handle)))
}

pub(crate) fn merkle_depth<C: Curve>(handle: u64, out: *mut u32) -> CurvyStatus {
    with_handle(
        &C::trees().merkle,
        handle,
        |tree| Ok(tree.depth() as u32),
        |value| u32_out(value, out),
    )
}

pub(crate) fn merkle_leaf_count<C: Curve>(handle: u64, out: *mut u32) -> CurvyStatus {
    with_handle(
        &C::trees().merkle,
        handle,
        |tree| Ok(tree.leaf_count() as u32),
        |value| u32_out(value, out),
    )
}

pub(crate) fn merkle_root<C: Curve>(handle: u64, out: *mut CurvyBytes) -> CurvyStatus {
    with_handle(
        &C::trees().merkle,
        handle,
        |tree| Ok(to_be_32(&tree.root()).to_vec()),
        |value| bytes_out(value, out),
    )
}

pub(crate) fn merkle_leaves<C: Curve>(handle: u64, out: *mut CurvyBytes) -> CurvyStatus {
    with_handle(
        &C::trees().merkle,
        handle,
        |tree| Ok(to_be_32_packed(tree.leaves())),
        |value| bytes_out(value, out),
    )
}

/// # Safety
/// `leaf`/`len` must describe a readable region.
pub(crate) unsafe fn merkle_insert<C: Curve>(
    handle: u64,
    leaf: *const u8,
    len: usize,
    out: *mut u32,
) -> CurvyStatus {
    if out.is_null() {
        return null_output();
    }
    with_handle_mut(
        &C::trees().merkle,
        handle,
        |tree| {
            let bytes =
                unsafe { bytes_in(leaf, len) }.map_err(|_| invalid("invalid leaf buffer"))?;
            tree.insert(decode_field(bytes, "leaf")?)
                .map(|index| index as u32)
                .map_err(failed)
        },
        |value| u32_out(value, out),
    )
}

/// # Safety
/// `packed_leaves`/`len` must describe a readable region.
pub(crate) unsafe fn merkle_insert_many<C: Curve>(
    handle: u64,
    packed_leaves: *const u8,
    len: usize,
) -> CurvyStatus {
    with_handle_mut(
        &C::trees().merkle,
        handle,
        |tree| {
            let bytes = unsafe { bytes_in(packed_leaves, len) }
                .map_err(|_| invalid("invalid leaves buffer"))?;
            tree.insert_many(&decode_fields(bytes, "leaves")?)
                .map_err(failed)
        },
        |()| CurvyStatus::Ok,
    )
}

/// # Safety
/// `leaf`/`len` must describe a readable region.
pub(crate) unsafe fn merkle_get_index<C: Curve>(
    handle: u64,
    leaf: *const u8,
    len: usize,
    out: *mut i64,
) -> CurvyStatus {
    with_handle(
        &C::trees().merkle,
        handle,
        |tree| {
            let bytes =
                unsafe { bytes_in(leaf, len) }.map_err(|_| invalid("invalid leaf buffer"))?;
            Ok(tree
                .get_index(decode_field(bytes, "leaf")?)
                .map_or(-1_i64, |index| index as i64))
        },
        |value| {
            if out.is_null() {
                return null_output();
            }
            unsafe { std::ptr::write_unaligned(out, value) };
            CurvyStatus::Ok
        },
    )
}

pub(crate) fn merkle_truncate<C: Curve>(handle: u64, leaf_count: u32) -> CurvyStatus {
    with_handle_mut(
        &C::trees().merkle,
        handle,
        |tree| tree.truncate(leaf_count as usize).map_err(failed),
        |()| CurvyStatus::Ok,
    )
}

/// # Safety
/// `packed_note_ids`/`len` must describe a readable region of 32-byte fields.
pub(crate) unsafe fn merkle_build_bound_pending_commitment<C: Curve>(
    handle: u64,
    batch_size: u32,
    packed_note_ids: *const u8,
    len: usize,
    out: *mut *mut c_char,
) -> CurvyStatus {
    if out.is_null() {
        return null_output();
    }
    with_handle_mut(
        &C::trees().merkle,
        handle,
        |tree| {
            let bytes = unsafe { bytes_in(packed_note_ids, len) }
                .map_err(|_| invalid("invalid pending note ids buffer"))?;
            build_bound(tree, batch_size, bytes)
        },
        |values| str_vec_out(values, out),
    )
}

pub(crate) fn merkle_next_leaf_frontier<C: Curve>(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    with_handle(
        &C::trees().merkle,
        handle,
        |tree| Ok(to_be_32_packed(&tree.next_leaf_frontier().map_err(failed)?)),
        |value| bytes_out(value, out),
    )
}

/// # Safety
/// `leaf`/`len` must describe a readable region.
pub(crate) unsafe fn merkle_proof<C: Curve>(
    handle: u64,
    leaf: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    if out.is_null() {
        return null_output();
    }
    with_handle(
        &C::trees().merkle,
        handle,
        |tree| {
            let bytes =
                unsafe { bytes_in(leaf, len) }.map_err(|_| invalid("invalid leaf buffer"))?;
            tree.create_proof(decode_field(bytes, "leaf")?)
                .map_err(failed)
        },
        |proof| handle_out(C::trees().proofs.insert(proof), out),
    )
}

pub(crate) fn merkle_proof_at<C: Curve>(handle: u64, index: u32, out: *mut u64) -> CurvyStatus {
    if out.is_null() {
        return null_output();
    }
    with_handle(
        &C::trees().merkle,
        handle,
        |tree| tree.create_proof_at(index as usize).map_err(failed),
        |proof| handle_out(C::trees().proofs.insert(proof), out),
    )
}

// OrderedMerkleTree

pub(crate) fn ordered_new<C: Curve>(depth: u32, out: *mut u64) -> CurvyStatus {
    construct(
        &C::trees().ordered,
        || OrderedMerkleTree::new(depth as usize).map_err(failed),
        out,
    )
}

/// # Safety
/// `packed_leaves`/`len` must describe a readable region.
pub(crate) unsafe fn ordered_from_leaves<C: Curve>(
    depth: u32,
    packed_leaves: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    construct(
        &C::trees().ordered,
        || {
            let bytes = unsafe { bytes_in(packed_leaves, len) }
                .map_err(|_| invalid("invalid leaves buffer"))?;
            OrderedMerkleTree::from_leaves(depth as usize, &decode_fields(bytes, "leaves")?)
                .map_err(failed)
        },
        out,
    )
}

pub(crate) fn ordered_free<C: Curve>(handle: u64) -> CurvyStatus {
    guard(|| free_status(C::trees().ordered.remove(handle)))
}

pub(crate) fn ordered_depth<C: Curve>(handle: u64, out: *mut u32) -> CurvyStatus {
    with_handle(
        &C::trees().ordered,
        handle,
        |tree| Ok(tree.depth() as u32),
        |value| u32_out(value, out),
    )
}

pub(crate) fn ordered_leaf_count<C: Curve>(handle: u64, out: *mut u32) -> CurvyStatus {
    with_handle(
        &C::trees().ordered,
        handle,
        |tree| Ok(tree.leaf_count() as u32),
        |value| u32_out(value, out),
    )
}

pub(crate) fn ordered_root<C: Curve>(handle: u64, out: *mut CurvyBytes) -> CurvyStatus {
    with_handle(
        &C::trees().ordered,
        handle,
        |tree| Ok(to_be_32(&tree.root()).to_vec()),
        |value| bytes_out(value, out),
    )
}

/// # Safety
/// `leaf`/`len` must describe a readable region.
pub(crate) unsafe fn ordered_insert<C: Curve>(
    handle: u64,
    leaf: *const u8,
    len: usize,
    out: *mut u32,
) -> CurvyStatus {
    if out.is_null() {
        return null_output();
    }
    with_handle_mut(
        &C::trees().ordered,
        handle,
        |tree| {
            let bytes =
                unsafe { bytes_in(leaf, len) }.map_err(|_| invalid("invalid leaf buffer"))?;
            tree.insert(decode_field(bytes, "leaf")?)
                .map(|index| index as u32)
                .map_err(failed)
        },
        |value| u32_out(value, out),
    )
}

/// # Safety
/// `packed_leaves`/`len` must describe a readable region.
pub(crate) unsafe fn ordered_insert_many<C: Curve>(
    handle: u64,
    packed_leaves: *const u8,
    len: usize,
) -> CurvyStatus {
    with_handle_mut(
        &C::trees().ordered,
        handle,
        |tree| {
            let bytes = unsafe { bytes_in(packed_leaves, len) }
                .map_err(|_| invalid("invalid leaves buffer"))?;
            tree.insert_many(&decode_fields(bytes, "leaves")?)
                .map_err(failed)
        },
        |()| CurvyStatus::Ok,
    )
}

pub(crate) fn ordered_proof_at<C: Curve>(handle: u64, index: u32, out: *mut u64) -> CurvyStatus {
    if out.is_null() {
        return null_output();
    }
    with_handle(
        &C::trees().ordered,
        handle,
        |tree| tree.create_proof_at(index as usize).map_err(failed),
        |proof| handle_out(C::trees().proofs.insert(proof), out),
    )
}

// ShardedNotesTree

pub(crate) fn sharded_new<C: Curve>(depth: u32, shard_height: u32, out: *mut u64) -> CurvyStatus {
    construct(
        &C::trees().sharded,
        || ShardedNotesTree::new(depth as usize, shard_height as usize).map_err(failed),
        out,
    )
}

/// # Safety
/// `snapshot`/`len` must describe a readable region.
pub(crate) unsafe fn sharded_restore<C: Curve>(
    snapshot: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    construct(
        &C::trees().sharded,
        || {
            let bytes = unsafe { bytes_in(snapshot, len) }
                .map_err(|_| invalid("invalid snapshot buffer"))?;
            ShardedNotesTree::from_snapshot_bytes(bytes).map_err(failed)
        },
        out,
    )
}

/// # Safety
/// Both buffer pointers must describe readable regions of the given lengths.
pub(crate) unsafe fn sharded_restore_parts<C: Curve>(
    depth: u32,
    shard_height: u32,
    completed_roots: *const u8,
    completed_roots_len: usize,
    live_leaves: *const u8,
    live_leaves_len: usize,
    out: *mut u64,
) -> CurvyStatus {
    construct(
        &C::trees().sharded,
        || {
            let roots = unsafe { bytes_in(completed_roots, completed_roots_len) }
                .map_err(|_| invalid("invalid completed roots buffer"))?;
            let leaves = unsafe { bytes_in(live_leaves, live_leaves_len) }
                .map_err(|_| invalid("invalid live leaves buffer"))?;
            ShardedNotesTree::from_parts(
                depth as usize,
                shard_height as usize,
                decode_fields(roots, "completed shard roots")?,
                decode_fields(leaves, "live leaves")?,
            )
            .map_err(failed)
        },
        out,
    )
}

pub(crate) fn sharded_free<C: Curve>(handle: u64) -> CurvyStatus {
    guard(|| free_status(C::trees().sharded.remove(handle)))
}

pub(crate) fn sharded_depth<C: Curve>(handle: u64, out: *mut u32) -> CurvyStatus {
    with_handle(
        &C::trees().sharded,
        handle,
        |value| Ok(value.depth() as u32),
        |v| u32_out(v, out),
    )
}

pub(crate) fn sharded_leaf_count<C: Curve>(handle: u64, out: *mut u32) -> CurvyStatus {
    with_handle(
        &C::trees().sharded,
        handle,
        |value| Ok(value.leaf_count() as u32),
        |v| u32_out(v, out),
    )
}

pub(crate) fn sharded_shard_height<C: Curve>(handle: u64, out: *mut u32) -> CurvyStatus {
    with_handle(
        &C::trees().sharded,
        handle,
        |value| Ok(value.shard_height() as u32),
        |v| u32_out(v, out),
    )
}

pub(crate) fn sharded_shard_size<C: Curve>(handle: u64, out: *mut u32) -> CurvyStatus {
    with_handle(
        &C::trees().sharded,
        handle,
        |value| Ok(value.shard_size() as u32),
        |v| u32_out(v, out),
    )
}

pub(crate) fn sharded_completed_shard_count<C: Curve>(handle: u64, out: *mut u32) -> CurvyStatus {
    with_handle(
        &C::trees().sharded,
        handle,
        |value| Ok(value.completed_shard_count() as u32),
        |v| u32_out(v, out),
    )
}

pub(crate) fn sharded_owned_note_count<C: Curve>(handle: u64, out: *mut u32) -> CurvyStatus {
    with_handle(
        &C::trees().sharded,
        handle,
        |value| Ok(value.owned_note_count() as u32),
        |v| u32_out(v, out),
    )
}

pub(crate) fn sharded_root<C: Curve>(handle: u64, out: *mut CurvyBytes) -> CurvyStatus {
    with_handle(
        &C::trees().sharded,
        handle,
        |tree| Ok(to_be_32(&tree.root()).to_vec()),
        |value| bytes_out(value, out),
    )
}

pub(crate) fn sharded_snapshot<C: Curve>(handle: u64, out: *mut CurvyBytes) -> CurvyStatus {
    with_handle(
        &C::trees().sharded,
        handle,
        |tree| tree.encode_snapshot().map_err(failed),
        |value| bytes_out(value, out),
    )
}

pub(crate) fn sharded_completed_shard_roots<C: Curve>(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    with_handle(
        &C::trees().sharded,
        handle,
        |tree| Ok(to_be_32_packed(tree.completed_roots())),
        |value| bytes_out(value, out),
    )
}

pub(crate) fn sharded_completed_shard_root<C: Curve>(
    handle: u64,
    shard_index: u32,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    with_handle(
        &C::trees().sharded,
        handle,
        |tree| {
            tree.completed_shard_root(shard_index as usize)
                .map(|root| to_be_32(&root).to_vec())
                .map_err(failed)
        },
        |value| bytes_out(value, out),
    )
}

pub(crate) fn sharded_live_leaves<C: Curve>(handle: u64, out: *mut CurvyBytes) -> CurvyStatus {
    with_handle(
        &C::trees().sharded,
        handle,
        |tree| Ok(to_be_32_packed(tree.live_leaves())),
        |value| bytes_out(value, out),
    )
}

/// # Safety
/// `note_id`/`len` must describe a readable region.
pub(crate) unsafe fn sharded_append<C: Curve>(
    handle: u64,
    note_id: *const u8,
    len: usize,
) -> CurvyStatus {
    with_handle_mut(
        &C::trees().sharded,
        handle,
        |tree| {
            let bytes =
                unsafe { bytes_in(note_id, len) }.map_err(|_| invalid("invalid note id buffer"))?;
            tree.append(decode_field(bytes, "note id")?).map_err(failed)
        },
        |()| CurvyStatus::Ok,
    )
}

/// # Safety
/// `packed_note_ids`/`len` must describe a readable region.
pub(crate) unsafe fn sharded_append_many<C: Curve>(
    handle: u64,
    packed_note_ids: *const u8,
    len: usize,
) -> CurvyStatus {
    with_handle_mut(
        &C::trees().sharded,
        handle,
        |tree| {
            let bytes = unsafe { bytes_in(packed_note_ids, len) }
                .map_err(|_| invalid("invalid note ids buffer"))?;
            tree.append_many(&decode_fields(bytes, "note ids")?)
                .map_err(failed)
        },
        |()| CurvyStatus::Ok,
    )
}

/// # Safety
/// `note_id`/`len` must describe a readable region.
pub(crate) unsafe fn sharded_mark_owned<C: Curve>(
    handle: u64,
    note_id: *const u8,
    len: usize,
    leaf_index: u32,
) -> CurvyStatus {
    with_handle_mut(
        &C::trees().sharded,
        handle,
        |tree| {
            let bytes =
                unsafe { bytes_in(note_id, len) }.map_err(|_| invalid("invalid note id buffer"))?;
            tree.mark_owned(decode_field(bytes, "note id")?, leaf_index as usize)
                .map_err(failed)
        },
        |()| CurvyStatus::Ok,
    )
}

/// # Safety
/// `note_id`/`len` must describe a readable region.
pub(crate) unsafe fn sharded_unmark_owned<C: Curve>(
    handle: u64,
    note_id: *const u8,
    len: usize,
    out: *mut c_int,
) -> CurvyStatus {
    if out.is_null() {
        return null_output();
    }
    with_handle_mut(
        &C::trees().sharded,
        handle,
        |tree| {
            let bytes =
                unsafe { bytes_in(note_id, len) }.map_err(|_| invalid("invalid note id buffer"))?;
            Ok(tree.unmark_owned(decode_field(bytes, "note id")?))
        },
        |removed| {
            if out.is_null() {
                return null_output();
            }
            unsafe { std::ptr::write_unaligned(out, c_int::from(removed)) };
            CurvyStatus::Ok
        },
    )
}

/// # Safety
/// Both buffer pointers must describe readable regions of the given lengths.
pub(crate) unsafe fn sharded_adopt_frozen_witness<C: Curve>(
    handle: u64,
    note_id: *const u8,
    note_id_len: usize,
    leaf_index: u32,
    siblings: *const u8,
    siblings_len: usize,
) -> CurvyStatus {
    with_handle_mut(
        &C::trees().sharded,
        handle,
        |tree| {
            let note_bytes = unsafe { bytes_in(note_id, note_id_len) }
                .map_err(|_| invalid("invalid note id buffer"))?;
            let sibling_bytes = unsafe { bytes_in(siblings, siblings_len) }
                .map_err(|_| invalid("invalid siblings buffer"))?;
            tree.adopt_frozen_witness(
                decode_field(note_bytes, "note id")?,
                leaf_index as usize,
                decode_fields(sibling_bytes, "within-shard siblings")?,
            )
            .map_err(failed)
        },
        |()| CurvyStatus::Ok,
    )
}

pub(crate) fn sharded_rewind_live_to<C: Curve>(
    handle: u64,
    leaf_count: u32,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    if out.is_null() {
        return null_output();
    }
    with_handle_mut(
        &C::trees().sharded,
        handle,
        |tree| {
            tree.rewind_live_to(leaf_count as usize)
                .map(|removed| to_be_32_packed(&removed))
                .map_err(failed)
        },
        |value| bytes_out(value, out),
    )
}

/// # Safety
/// `note_id`/`len` must describe a readable region.
pub(crate) unsafe fn sharded_witness<C: Curve>(
    handle: u64,
    note_id: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    if out.is_null() {
        return null_output();
    }
    with_handle(
        &C::trees().sharded,
        handle,
        |tree| {
            let bytes =
                unsafe { bytes_in(note_id, len) }.map_err(|_| invalid("invalid note id buffer"))?;
            tree.witness(decode_field(bytes, "note id")?)
                .map_err(failed)
        },
        |proof| handle_out(C::trees().proofs.insert(proof), out),
    )
}

/// Owned-note witnesses, packed as `[u32 count]` then per entry
/// `[u8 frozen][u32 leafIndex][32B noteId][u32 siblingsLen][siblings]`. One
/// buffer carries the whole set, so draining thousands of notes is one call.
fn pack_owned_notes<F: ProtocolField>(notes: &[OwnedNoteWitness<F>]) -> Vec<u8> {
    let mut buffer = Vec::new();
    push_u32(&mut buffer, notes.len() as u32);
    for note in notes {
        // A note is frozen once its shard captures within-shard siblings.
        buffer.push(u8::from(note.within_shard_siblings.is_some()));
        push_u32(&mut buffer, note.leaf_index as u32);
        buffer.extend_from_slice(&to_be_32(&note.note_id));
        let siblings = note
            .within_shard_siblings
            .as_deref()
            .map(to_be_32_packed)
            .unwrap_or_default();
        push_u32(&mut buffer, siblings.len() as u32);
        buffer.extend_from_slice(&siblings);
    }
    buffer
}

pub(crate) fn sharded_owned_notes<C: Curve>(handle: u64, out: *mut CurvyBytes) -> CurvyStatus {
    with_handle(
        &C::trees().sharded,
        handle,
        |tree| Ok(pack_owned_notes(&tree.owned_notes())),
        |value| bytes_out(value, out),
    )
}

pub(crate) fn sharded_drain_dirty_owned_notes<C: Curve>(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    if out.is_null() {
        return null_output();
    }
    with_handle_mut(
        &C::trees().sharded,
        handle,
        |tree| Ok(pack_owned_notes(&tree.drain_dirty_owned_notes())),
        |value| bytes_out(value, out),
    )
}

// NotesFrontier

pub(crate) fn frontier_new<C: Curve>(depth: u32, shard_height: u32, out: *mut u64) -> CurvyStatus {
    construct(
        &C::trees().frontier,
        || NotesFrontier::new(depth as usize, shard_height as usize).map_err(failed),
        out,
    )
}

pub(crate) fn frontier_production<C: Curve>(out: *mut u64) -> CurvyStatus {
    construct(
        &C::trees().frontier,
        || Ok(NotesFrontier::production()),
        out,
    )
}

/// # Safety
/// `snapshot`/`len` must describe a readable region.
pub(crate) unsafe fn frontier_restore<C: Curve>(
    snapshot: *const u8,
    len: usize,
    out: *mut u64,
) -> CurvyStatus {
    construct(
        &C::trees().frontier,
        || {
            let bytes = unsafe { bytes_in(snapshot, len) }
                .map_err(|_| invalid("invalid snapshot buffer"))?;
            NotesFrontier::from_snapshot_bytes(bytes).map_err(failed)
        },
        out,
    )
}

pub(crate) fn frontier_free<C: Curve>(handle: u64) -> CurvyStatus {
    guard(|| free_status(C::trees().frontier.remove(handle)))
}

pub(crate) fn frontier_depth<C: Curve>(handle: u64, out: *mut u32) -> CurvyStatus {
    with_handle(
        &C::trees().frontier,
        handle,
        |value| Ok(value.depth() as u32),
        |v| u32_out(v, out),
    )
}

pub(crate) fn frontier_leaf_count<C: Curve>(handle: u64, out: *mut u32) -> CurvyStatus {
    with_handle(
        &C::trees().frontier,
        handle,
        |value| Ok(value.leaf_count() as u32),
        |v| u32_out(v, out),
    )
}

pub(crate) fn frontier_shard_count<C: Curve>(handle: u64, out: *mut u32) -> CurvyStatus {
    with_handle(
        &C::trees().frontier,
        handle,
        |value| Ok(value.shard_count() as u32),
        |v| u32_out(v, out),
    )
}

pub(crate) fn frontier_shard_height<C: Curve>(handle: u64, out: *mut u32) -> CurvyStatus {
    with_handle(
        &C::trees().frontier,
        handle,
        |value| Ok(value.shard_height() as u32),
        |v| u32_out(v, out),
    )
}

pub(crate) fn frontier_shard_size<C: Curve>(handle: u64, out: *mut u32) -> CurvyStatus {
    with_handle(
        &C::trees().frontier,
        handle,
        |value| Ok(value.shard_size() as u32),
        |v| u32_out(v, out),
    )
}

pub(crate) fn frontier_root<C: Curve>(handle: u64, out: *mut CurvyBytes) -> CurvyStatus {
    with_handle(
        &C::trees().frontier,
        handle,
        |frontier| Ok(to_be_32(&frontier.root()).to_vec()),
        |value| bytes_out(value, out),
    )
}

pub(crate) fn frontier_snapshot<C: Curve>(handle: u64, out: *mut CurvyBytes) -> CurvyStatus {
    with_handle(
        &C::trees().frontier,
        handle,
        |frontier| Ok(frontier.encode_snapshot()),
        |value| bytes_out(value, out),
    )
}

/// One append, packed as
/// `[u32 leafIndex][u8 hasCompletedShard][u32 shardIndex][32B shardRoot]`. The
/// layout is fixed-width: the shard fields are zero when no shard completed.
///
/// # Safety
/// `leaf`/`len` must describe a readable region.
pub(crate) unsafe fn frontier_append<C: Curve>(
    handle: u64,
    leaf: *const u8,
    len: usize,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    if out.is_null() {
        return null_output();
    }
    with_handle_mut(
        &C::trees().frontier,
        handle,
        |frontier| {
            let bytes =
                unsafe { bytes_in(leaf, len) }.map_err(|_| invalid("invalid leaf buffer"))?;
            let append = frontier
                .append(decode_field(bytes, "leaf")?)
                .map_err(failed)?;
            let mut buffer = Vec::with_capacity(41);
            push_u32(&mut buffer, append.leaf_index as u32);
            match append.completed_shard {
                Some(shard) => {
                    buffer.push(1);
                    push_u32(&mut buffer, shard.shard_index as u32);
                    buffer.extend_from_slice(&to_be_32(&shard.root));
                }
                None => {
                    buffer.push(0);
                    push_u32(&mut buffer, 0);
                    buffer.extend_from_slice(&[0_u8; 32]);
                }
            }
            Ok(buffer)
        },
        |value| bytes_out(value, out),
    )
}

/// Bulk append; returns the completed shards as `[u32 count]` then per shard
/// `[u32 shardIndex][32B root]`.
///
/// # Safety
/// `packed_leaves`/`len` must describe a readable region.
pub(crate) unsafe fn frontier_append_many<C: Curve>(
    handle: u64,
    packed_leaves: *const u8,
    len: usize,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    if out.is_null() {
        return null_output();
    }
    with_handle_mut(
        &C::trees().frontier,
        handle,
        |frontier| {
            let bytes = unsafe { bytes_in(packed_leaves, len) }
                .map_err(|_| invalid("invalid leaves buffer"))?;
            let shards = frontier
                .append_many(&decode_fields(bytes, "leaves")?)
                .map_err(failed)?;
            let mut buffer = Vec::with_capacity(4 + shards.len() * 36);
            push_u32(&mut buffer, shards.len() as u32);
            for shard in shards {
                push_u32(&mut buffer, shard.shard_index as u32);
                buffer.extend_from_slice(&to_be_32(&shard.root));
            }
            Ok(buffer)
        },
        |value| bytes_out(value, out),
    )
}

/// # Safety
/// `packed_note_ids`/`len` must describe a readable region of 32-byte fields.
pub(crate) unsafe fn frontier_build_bound_pending_commitment<C: Curve>(
    handle: u64,
    batch_size: u32,
    packed_note_ids: *const u8,
    len: usize,
    out: *mut *mut c_char,
) -> CurvyStatus {
    if out.is_null() {
        return null_output();
    }
    with_handle_mut(
        &C::trees().frontier,
        handle,
        |frontier| {
            let bytes = unsafe { bytes_in(packed_note_ids, len) }
                .map_err(|_| invalid("invalid pending note ids buffer"))?;
            build_bound(frontier, batch_size, bytes)
        },
        |values| str_vec_out(values, out),
    )
}

pub(crate) fn frontier_next_leaf_frontier<C: Curve>(
    handle: u64,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    with_handle(
        &C::trees().frontier,
        handle,
        |frontier| {
            Ok(to_be_32_packed(
                &frontier.next_leaf_frontier().map_err(failed)?,
            ))
        },
        |value| bytes_out(value, out),
    )
}
