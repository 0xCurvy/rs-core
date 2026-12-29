//! The notes trees over the BLS12-381 scalar field. Field elements cross as
//! canonical packed 32-byte big-endian values.

use curvy_core::bls12_381::field::{Fr, fr_to_be_32, fr_to_be_32_packed};
use curvy_core::bls12_381::imt::{
    CompletedShard, FrontierAppend, InclusionProof, IndexedMerkleTree, NotesFrontier,
    OrderedMerkleTree, OwnedNoteWitness, ShardedNotesTree, verify_proof_at_depth,
};
use wasm_bindgen::prelude::*;

use super::params::NumberParam;
use crate::common::{decode_field, decode_fields, input_bytes, js_tree_error};

fn field_bytes(value: &Fr) -> Vec<u8> {
    fr_to_be_32(value).to_vec()
}

/// Generic incremental Merkle tree with a reverse leaf index.
#[wasm_bindgen]
pub struct Bls12381MerkleTree {
    pub(super) inner: IndexedMerkleTree,
}

#[wasm_bindgen]
impl Bls12381MerkleTree {
    #[wasm_bindgen(constructor)]
    pub fn new(depth: &NumberParam) -> Result<Bls12381MerkleTree, JsError> {
        let depth = depth.u32("depth")?;
        Ok(Self {
            inner: IndexedMerkleTree::new(depth as usize).map_err(js_tree_error)?,
        })
    }

    #[wasm_bindgen(js_name = fromLeaves)]
    pub fn from_leaves(
        depth: &NumberParam,
        packed_leaves: &js_sys::Uint8Array,
    ) -> Result<Bls12381MerkleTree, JsError> {
        let depth = depth.u32("depth")?;
        Ok(Self {
            inner: IndexedMerkleTree::from_leaves(
                depth as usize,
                &decode_fields(packed_leaves, "leaves")?,
            )
            .map_err(js_tree_error)?,
        })
    }

    pub fn insert(&mut self, leaf: &js_sys::Uint8Array) -> Result<u32, JsError> {
        let index = self
            .inner
            .insert(decode_field(leaf, "leaf")?)
            .map_err(js_tree_error)?;
        Ok(index as u32)
    }

    #[wasm_bindgen(js_name = insertMany)]
    pub fn insert_many(&mut self, packed_leaves: &js_sys::Uint8Array) -> Result<(), JsError> {
        self.inner
            .insert_many(&decode_fields(packed_leaves, "leaves")?)
            .map_err(js_tree_error)
    }

    #[wasm_bindgen(js_name = getIndex)]
    pub fn get_index(&self, leaf: &js_sys::Uint8Array) -> Result<Option<u32>, JsError> {
        Ok(self
            .inner
            .get_index(decode_field(leaf, "leaf")?)
            .map(|index| index as u32))
    }

    pub fn proof(
        &self,
        leaf: &js_sys::Uint8Array,
    ) -> Result<Bls12381ShardedInclusionProof, JsError> {
        Ok(Bls12381ShardedInclusionProof(
            self.inner
                .create_proof(decode_field(leaf, "leaf")?)
                .map_err(js_tree_error)?,
        ))
    }

    #[wasm_bindgen(js_name = proofAt)]
    pub fn proof_at(&self, index: &NumberParam) -> Result<Bls12381ShardedInclusionProof, JsError> {
        let index = index.u32("index")?;
        Ok(Bls12381ShardedInclusionProof(
            self.inner
                .create_proof_at(index as usize)
                .map_err(js_tree_error)?,
        ))
    }

    pub fn truncate(&mut self, leaf_count: &NumberParam) -> Result<(), JsError> {
        let leaf_count = leaf_count.u32("leaf_count")?;
        self.inner
            .truncate(leaf_count as usize)
            .map_err(js_tree_error)
    }

    pub fn root(&self) -> Vec<u8> {
        field_bytes(&self.inner.root())
    }

    pub fn leaves(&self) -> Vec<u8> {
        fr_to_be_32_packed(self.inner.leaves())
    }

    #[wasm_bindgen(getter)]
    pub fn depth(&self) -> u32 {
        self.inner.depth() as u32
    }

    #[wasm_bindgen(getter, js_name = leafCount)]
    pub fn leaf_count(&self) -> u32 {
        self.inner.leaf_count() as u32
    }
}

/// Position-addressed tree for public vectors whose values may repeat.
#[wasm_bindgen]
pub struct Bls12381OrderedMerkleTree {
    inner: OrderedMerkleTree,
}

#[wasm_bindgen]
impl Bls12381OrderedMerkleTree {
    #[wasm_bindgen(constructor)]
    pub fn new(depth: &NumberParam) -> Result<Bls12381OrderedMerkleTree, JsError> {
        let depth = depth.u32("depth")?;
        Ok(Self {
            inner: OrderedMerkleTree::new(depth as usize).map_err(js_tree_error)?,
        })
    }

    #[wasm_bindgen(js_name = fromLeaves)]
    pub fn from_leaves(
        depth: &NumberParam,
        packed_leaves: &js_sys::Uint8Array,
    ) -> Result<Bls12381OrderedMerkleTree, JsError> {
        let depth = depth.u32("depth")?;
        Ok(Self {
            inner: OrderedMerkleTree::from_leaves(
                depth as usize,
                &decode_fields(packed_leaves, "leaves")?,
            )
            .map_err(js_tree_error)?,
        })
    }

    pub fn insert(&mut self, leaf: &js_sys::Uint8Array) -> Result<u32, JsError> {
        let index = self
            .inner
            .insert(decode_field(leaf, "leaf")?)
            .map_err(js_tree_error)?;
        Ok(index as u32)
    }

    #[wasm_bindgen(js_name = insertMany)]
    pub fn insert_many(&mut self, packed_leaves: &js_sys::Uint8Array) -> Result<(), JsError> {
        self.inner
            .insert_many(&decode_fields(packed_leaves, "leaves")?)
            .map_err(js_tree_error)
    }

    #[wasm_bindgen(js_name = proofAt)]
    pub fn proof_at(&self, index: &NumberParam) -> Result<Bls12381ShardedInclusionProof, JsError> {
        let index = index.u32("index")?;
        Ok(Bls12381ShardedInclusionProof(
            self.inner
                .create_proof_at(index as usize)
                .map_err(js_tree_error)?,
        ))
    }

    pub fn root(&self) -> Vec<u8> {
        field_bytes(&self.inner.root())
    }

    #[wasm_bindgen(getter)]
    pub fn depth(&self) -> u32 {
        self.inner.depth() as u32
    }

    #[wasm_bindgen(getter, js_name = leafCount)]
    pub fn leaf_count(&self) -> u32 {
        self.inner.leaf_count() as u32
    }
}

/// Verify a packed conventional inclusion proof against a tree of the
/// expected `depth` without reimplementing Poseidon/path ordering in JavaScript.
///
/// Returns `true` only when `packedSiblings` holds exactly `depth` fields and
/// the path from `leaf` at `index` reaches `root`. A proof for another depth,
/// including a truncated proof whose `leaf` is an internal node, returns
/// `false`. Throws for malformed field encodings.
#[wasm_bindgen(js_name = bls12381VerifyMerkleProof)]
pub fn verify_merkle_proof(
    depth: &NumberParam,
    leaf: &js_sys::Uint8Array,
    index: &NumberParam,
    packed_siblings: &js_sys::Uint8Array,
    root: &js_sys::Uint8Array,
) -> Result<bool, JsError> {
    let depth = depth.u32("depth")?;
    let index = index.u32("index")?;
    let proof = InclusionProof {
        leaf: decode_field(leaf, "leaf")?,
        index: index as usize,
        siblings: decode_fields(packed_siblings, "siblings")?,
        root: decode_field(root, "root")?,
    };
    Ok(verify_proof_at_depth(&proof, depth as usize))
}

/// Constant-space append frontier. It retains no
/// leaves or witnesses and emits a shard descriptor only at an exact boundary.
#[wasm_bindgen]
pub struct Bls12381NotesFrontier {
    pub(super) inner: NotesFrontier,
}

#[wasm_bindgen]
impl Bls12381NotesFrontier {
    #[wasm_bindgen(constructor)]
    pub fn new(
        depth: &NumberParam,
        shard_height: &NumberParam,
    ) -> Result<Bls12381NotesFrontier, JsError> {
        let depth = depth.u32("depth")?;
        let shard_height = shard_height.u32("shard_height")?;
        Ok(Self {
            inner: NotesFrontier::new(depth as usize, shard_height as usize)
                .map_err(js_tree_error)?,
        })
    }

    /// An empty frontier with the production notes-tree geometry, so callers
    /// stop restating `depth = 30` / `shardHeight = 14` on the JS side.
    #[wasm_bindgen(js_name = production)]
    pub fn production() -> Bls12381NotesFrontier {
        Self {
            inner: NotesFrontier::production(),
        }
    }

    #[wasm_bindgen(js_name = restore)]
    pub fn restore(snapshot: &js_sys::Uint8Array) -> Result<Bls12381NotesFrontier, JsError> {
        Ok(Self {
            inner: NotesFrontier::from_snapshot_bytes(&input_bytes(snapshot, "snapshot")?)
                .map_err(js_tree_error)?,
        })
    }

    pub fn append(
        &mut self,
        leaf: &js_sys::Uint8Array,
    ) -> Result<Bls12381NotesFrontierAppend, JsError> {
        Ok(Bls12381NotesFrontierAppend(
            self.inner
                .append(decode_field(leaf, "leaf")?)
                .map_err(js_tree_error)?,
        ))
    }

    #[wasm_bindgen(js_name = appendMany)]
    pub fn append_many(
        &mut self,
        packed_leaves: &js_sys::Uint8Array,
    ) -> Result<Vec<Bls12381NotesFrontierCompletedShard>, JsError> {
        Ok(self
            .inner
            .append_many(&decode_fields(packed_leaves, "leaves")?)
            .map_err(js_tree_error)?
            .into_iter()
            .map(Bls12381NotesFrontierCompletedShard)
            .collect())
    }

    pub fn root(&self) -> Vec<u8> {
        field_bytes(&self.inner.root())
    }

    pub fn snapshot(&self) -> Vec<u8> {
        self.inner.encode_snapshot()
    }

    #[wasm_bindgen(getter)]
    pub fn depth(&self) -> u32 {
        self.inner.depth() as u32
    }

    #[wasm_bindgen(getter, js_name = shardHeight)]
    pub fn shard_height(&self) -> u32 {
        self.inner.shard_height() as u32
    }

    #[wasm_bindgen(getter, js_name = shardSize)]
    pub fn shard_size(&self) -> u32 {
        self.inner.shard_size() as u32
    }

    #[wasm_bindgen(getter, js_name = leafCount)]
    pub fn leaf_count(&self) -> u32 {
        self.inner.leaf_count() as u32
    }

    #[wasm_bindgen(getter, js_name = shardCount)]
    pub fn shard_count(&self) -> u32 {
        self.inner.shard_count() as u32
    }
}

#[wasm_bindgen]
pub struct Bls12381NotesFrontierAppend(FrontierAppend);

#[wasm_bindgen]
impl Bls12381NotesFrontierAppend {
    #[wasm_bindgen(getter, js_name = leafIndex)]
    pub fn leaf_index(&self) -> u32 {
        self.0.leaf_index as u32
    }

    #[wasm_bindgen(getter, js_name = hasCompletedShard)]
    pub fn has_completed_shard(&self) -> bool {
        self.0.completed_shard.is_some()
    }

    #[wasm_bindgen(getter, js_name = completedShardIndex)]
    pub fn completed_shard_index(&self) -> Option<u32> {
        self.0
            .completed_shard
            .as_ref()
            .map(|shard| shard.shard_index as u32)
    }

    #[wasm_bindgen(getter, js_name = completedShardRoot)]
    pub fn completed_shard_root(&self) -> Vec<u8> {
        self.0
            .completed_shard
            .as_ref()
            .map(|shard| field_bytes(&shard.root))
            .unwrap_or_default()
    }
}

#[wasm_bindgen]
pub struct Bls12381NotesFrontierCompletedShard(CompletedShard);

#[wasm_bindgen]
impl Bls12381NotesFrontierCompletedShard {
    #[wasm_bindgen(getter, js_name = shardIndex)]
    pub fn shard_index(&self) -> u32 {
        self.0.shard_index as u32
    }

    #[wasm_bindgen(getter)]
    pub fn root(&self) -> Vec<u8> {
        field_bytes(&self.0.root)
    }
}

/// Rust-owned sharded notes tree. Field elements cross this bulk boundary as
/// canonical packed 32-byte big-endian values, avoiding one JS↔wasm call and one
/// decimal-string allocation per Poseidon node.
#[wasm_bindgen]
pub struct Bls12381ShardedNotesTree {
    inner: ShardedNotesTree,
}

#[wasm_bindgen]
impl Bls12381ShardedNotesTree {
    #[wasm_bindgen(constructor)]
    pub fn new(
        depth: &NumberParam,
        shard_height: &NumberParam,
    ) -> Result<Bls12381ShardedNotesTree, JsError> {
        let depth = depth.u32("depth")?;
        let shard_height = shard_height.u32("shard_height")?;
        Ok(Self {
            inner: ShardedNotesTree::new(depth as usize, shard_height as usize)
                .map_err(js_tree_error)?,
        })
    }

    /// Restore a versioned snapshot previously returned by [`Self::snapshot`].
    #[wasm_bindgen(js_name = restore)]
    pub fn restore(snapshot: &js_sys::Uint8Array) -> Result<Bls12381ShardedNotesTree, JsError> {
        Ok(Self {
            inner: ShardedNotesTree::from_snapshot_bytes(&input_bytes(snapshot, "snapshot")?)
                .map_err(js_tree_error)?,
        })
    }

    /// Restore public tree state from storage tables before account-scoped
    /// witnesses are marked/adopted.
    #[wasm_bindgen(js_name = restoreParts)]
    pub fn restore_parts(
        depth: &NumberParam,
        shard_height: &NumberParam,
        packed_completed_roots: &js_sys::Uint8Array,
        packed_live_leaves: &js_sys::Uint8Array,
    ) -> Result<Bls12381ShardedNotesTree, JsError> {
        let depth = depth.u32("depth")?;
        let shard_height = shard_height.u32("shard_height")?;
        Ok(Self {
            inner: ShardedNotesTree::from_parts(
                depth as usize,
                shard_height as usize,
                decode_fields(packed_completed_roots, "completed shard roots")?,
                decode_fields(packed_live_leaves, "live leaves")?,
            )
            .map_err(js_tree_error)?,
        })
    }

    /// Append one canonical 32-byte note commitment.
    pub fn append(&mut self, note_id: &js_sys::Uint8Array) -> Result<(), JsError> {
        self.inner
            .append(decode_field(note_id, "note id")?)
            .map_err(js_tree_error)
    }

    /// Append `N` concatenated 32-byte note commitments in one wasm call.
    #[wasm_bindgen(js_name = appendMany)]
    pub fn append_many(&mut self, packed_note_ids: &js_sys::Uint8Array) -> Result<(), JsError> {
        let note_ids = decode_fields(packed_note_ids, "note ids")?;
        self.inner.append_many(&note_ids).map_err(js_tree_error)
    }

    #[wasm_bindgen(js_name = markOwned)]
    pub fn mark_owned(
        &mut self,
        note_id: &js_sys::Uint8Array,
        leaf_index: &NumberParam,
    ) -> Result<(), JsError> {
        let leaf_index = leaf_index.u32("leaf_index")?;
        self.inner
            .mark_owned(decode_field(note_id, "note id")?, leaf_index as usize)
            .map_err(js_tree_error)
    }

    #[wasm_bindgen(js_name = unmarkOwned)]
    pub fn unmark_owned(&mut self, note_id: &js_sys::Uint8Array) -> Result<bool, JsError> {
        Ok(self.inner.unmark_owned(decode_field(note_id, "note id")?))
    }

    #[wasm_bindgen(js_name = adoptFrozenWitness)]
    pub fn adopt_frozen_witness(
        &mut self,
        note_id: &js_sys::Uint8Array,
        leaf_index: &NumberParam,
        packed_siblings: &js_sys::Uint8Array,
    ) -> Result<(), JsError> {
        let leaf_index = leaf_index.u32("leaf_index")?;
        self.inner
            .adopt_frozen_witness(
                decode_field(note_id, "note id")?,
                leaf_index as usize,
                decode_fields(packed_siblings, "within-shard siblings")?,
            )
            .map_err(js_tree_error)
    }

    pub fn witness(
        &self,
        note_id: &js_sys::Uint8Array,
    ) -> Result<Bls12381ShardedInclusionProof, JsError> {
        Ok(Bls12381ShardedInclusionProof(
            self.inner
                .witness(decode_field(note_id, "note id")?)
                .map_err(js_tree_error)?,
        ))
    }

    /// Rewind only within the current live shard. Restore an earlier persisted
    /// snapshot when a rollback crosses a completed-shard boundary.
    #[wasm_bindgen(js_name = rewindLiveTo)]
    pub fn rewind_live_to(&mut self, leaf_count: &NumberParam) -> Result<Vec<u8>, JsError> {
        let leaf_count = leaf_count.u32("leaf_count")?;
        let removed = self
            .inner
            .rewind_live_to(leaf_count as usize)
            .map_err(js_tree_error)?;
        Ok(fr_to_be_32_packed(&removed))
    }

    pub fn root(&self) -> Vec<u8> {
        field_bytes(&self.inner.root())
    }

    #[wasm_bindgen(getter)]
    pub fn depth(&self) -> u32 {
        self.inner.depth() as u32
    }

    #[wasm_bindgen(getter, js_name = shardHeight)]
    pub fn shard_height(&self) -> u32 {
        self.inner.shard_height() as u32
    }

    #[wasm_bindgen(getter, js_name = shardSize)]
    pub fn shard_size(&self) -> u32 {
        self.inner.shard_size() as u32
    }

    #[wasm_bindgen(getter, js_name = leafCount)]
    pub fn leaf_count(&self) -> u32 {
        self.inner.leaf_count() as u32
    }

    #[wasm_bindgen(getter, js_name = completedShardCount)]
    pub fn completed_shard_count(&self) -> u32 {
        self.inner.completed_shard_count() as u32
    }

    #[wasm_bindgen(getter, js_name = ownedNoteCount)]
    pub fn owned_note_count(&self) -> u32 {
        self.inner.owned_note_count() as u32
    }

    #[wasm_bindgen(js_name = completedShardRoots)]
    pub fn completed_shard_roots(&self) -> Vec<u8> {
        fr_to_be_32_packed(self.inner.completed_roots())
    }

    #[wasm_bindgen(js_name = completedShardRoot)]
    pub fn completed_shard_root(&self, shard_index: &NumberParam) -> Result<Vec<u8>, JsError> {
        let shard_index = shard_index.u32("shard_index")?;
        Ok(field_bytes(
            &self
                .inner
                .completed_shard_root(shard_index as usize)
                .map_err(js_tree_error)?,
        ))
    }

    #[wasm_bindgen(js_name = liveLeaves)]
    pub fn live_leaves(&self) -> Vec<u8> {
        fr_to_be_32_packed(self.inner.live_leaves())
    }

    #[wasm_bindgen(js_name = drainDirtyOwnedNotes)]
    pub fn drain_dirty_owned_notes(&mut self) -> Vec<Bls12381ShardedOwnedNoteWitness> {
        self.inner
            .drain_dirty_owned_notes()
            .into_iter()
            .map(Bls12381ShardedOwnedNoteWitness)
            .collect()
    }

    #[wasm_bindgen(js_name = ownedNotes)]
    pub fn owned_notes(&self) -> Vec<Bls12381ShardedOwnedNoteWitness> {
        self.inner
            .owned_notes()
            .into_iter()
            .map(Bls12381ShardedOwnedNoteWitness)
            .collect()
    }

    /// Deterministic versioned binary state. Storage layers should associate
    /// chain/deployment/block metadata with this opaque tree blob.
    pub fn snapshot(&self) -> Result<Vec<u8>, JsError> {
        self.inner.encode_snapshot().map_err(js_tree_error)
    }
}

#[wasm_bindgen]
pub struct Bls12381ShardedInclusionProof(InclusionProof);

#[wasm_bindgen]
impl Bls12381ShardedInclusionProof {
    #[wasm_bindgen(getter)]
    pub fn leaf(&self) -> Vec<u8> {
        field_bytes(&self.0.leaf)
    }

    #[wasm_bindgen(getter)]
    pub fn index(&self) -> u32 {
        self.0.index as u32
    }

    #[wasm_bindgen(getter)]
    pub fn siblings(&self) -> Vec<u8> {
        fr_to_be_32_packed(&self.0.siblings)
    }

    #[wasm_bindgen(getter)]
    pub fn root(&self) -> Vec<u8> {
        field_bytes(&self.0.root)
    }
}

#[wasm_bindgen]
pub struct Bls12381ShardedOwnedNoteWitness(OwnedNoteWitness);

#[wasm_bindgen]
impl Bls12381ShardedOwnedNoteWitness {
    #[wasm_bindgen(getter, js_name = noteId)]
    pub fn note_id(&self) -> Vec<u8> {
        field_bytes(&self.0.note_id)
    }

    #[wasm_bindgen(getter, js_name = leafIndex)]
    pub fn leaf_index(&self) -> u32 {
        self.0.leaf_index as u32
    }

    #[wasm_bindgen(getter)]
    pub fn frozen(&self) -> bool {
        self.0.within_shard_siblings.is_some()
    }

    #[wasm_bindgen(getter, js_name = withinShardSiblings)]
    pub fn within_shard_siblings(&self) -> Vec<u8> {
        self.0
            .within_shard_siblings
            .as_deref()
            .map(fr_to_be_32_packed)
            .unwrap_or_default()
    }
}
