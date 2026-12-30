//! The BN254 notes trees: the indexed tree, the frontier and the SHA-256
//! pending-notes commitment. The `#[napi]` classes wrap [`IndexedTree`] and
//! [`Frontier`] and forward to them.

use std::collections::HashSet;

use curvy_core::{
    field::{Fr, fr_from_be_32_packed, fr_to_be_32, fr_to_biguint, fr_to_dec},
    hash_utils::sha256_bigint,
    imt::{IndexedMerkleTree, NotesFrontier, TreeError},
    witness::MAX_PENDING_BATCH_SIZE,
};
use napi::{Error, Result, Status};

use crate::{
    PendingCommitmentInput,
    input::{
        DECIMAL_JSON_BYTES_PER_FIELD, fields_from_decimals, integer_from_js,
        parse_fields_json_at_most, strings_json_at_most,
    },
    native_error,
};

/// A JavaScript number is a batch size only as an integer from 1 to
/// `MAX_PENDING_BATCH_SIZE`, padding included.
pub(crate) fn batch_size_from_js(batch_size: f64) -> Result<usize> {
    integer_from_js(batch_size, 1, MAX_PENDING_BATCH_SIZE as u32)
        .map(|size| size as usize)
        .ok_or_else(|| {
            Error::new(
                Status::InvalidArg,
                format!("batchSize must be an integer between 1 and {MAX_PENDING_BATCH_SIZE}"),
            )
        })
}

/// Resource ceiling for one frontier `append` call: 32 MiB of packed leaves.
const MAX_APPEND_LEAVES: usize = 1 << 20;
/// `leafCount` is a `u32`, which holds every count up to a full depth-31 tree.
const MAX_FRONTIER_DEPTH: u32 = 31;

/// Pending note ids as JSON, refused before parsing once they exceed the byte
/// budget of a full batch, or the batch size.
pub(crate) fn parse_pending_note_ids_json(json: &str, batch_size: usize) -> Result<Vec<Fr>> {
    let budget = batch_size * DECIMAL_JSON_BYTES_PER_FIELD + 2;
    if json.len() > budget {
        return Err(Error::new(
            Status::InvalidArg,
            format!("pending note ids JSON exceeds the batch byte budget of {budget} bytes"),
        ));
    }
    parse_fields_json_at_most(json, "pending note ids", batch_size, |count| {
        Error::new(
            Status::InvalidArg,
            format!("pending note id count {count} exceeds batch size {batch_size}"),
        )
    })
}

pub(crate) fn parse_fields_packed(bytes: &[u8], label: &str) -> Result<Vec<Fr>> {
    fr_from_be_32_packed(bytes)
        .map_err(|error| Error::new(Status::InvalidArg, format!("{label}: {error}")))
}

/// Native indexed Poseidon tree.
pub(crate) struct IndexedTree {
    pub(crate) tree: IndexedMerkleTree,
}

impl IndexedTree {
    /// A tree of `depth` over the leaves of a JSON array of at most `2 ** depth`
    /// decimals.
    pub(crate) fn new(depth: u32, leaves_json: &str) -> Result<Self> {
        let capacity = 1usize.checked_shl(depth).ok_or_else(|| {
            tree_error(TreeError::CapacityOverflow {
                depth: depth as usize,
            })
        })?;
        let leaves = parse_fields_json_at_most(leaves_json, "leaves", capacity, |_| {
            tree_error(TreeError::TreeFull {
                depth: depth as usize,
            })
        })?;
        Self::from_leaves(depth, &leaves)
    }

    pub(crate) fn from_packed_leaves(depth: u32, packed_leaves: &[u8]) -> Result<Self> {
        let leaves = parse_fields_packed(packed_leaves, "leaves")?;
        Self::from_leaves(depth, &leaves)
    }

    fn from_leaves(depth: u32, leaves: &[Fr]) -> Result<Self> {
        let tree = IndexedMerkleTree::from_leaves(depth as usize, leaves).map_err(tree_error)?;
        Ok(Self { tree })
    }

    pub(crate) fn root(&self) -> String {
        fr_to_dec(&self.tree.root())
    }

    pub(crate) fn root_packed(&self) -> Vec<u8> {
        fr_to_be_32(&self.tree.root()).to_vec()
    }

    pub(crate) fn leaf_count(&self) -> u32 {
        self.tree.leaf_count() as u32
    }

    pub(crate) fn build_pending_commitment(
        &mut self,
        batch_size: f64,
        pending_note_ids_json: &str,
    ) -> Result<PendingCommitmentInput> {
        pending_commitment_json(&mut self.tree, batch_size, pending_note_ids_json)
    }

    pub(crate) fn build_pending_commitment_packed(
        &mut self,
        batch_size: f64,
        pending_note_ids: &[u8],
    ) -> Result<PendingCommitmentInput> {
        pending_commitment_packed(&mut self.tree, batch_size, pending_note_ids)
    }
}

/// Constant-space frontier of the notes tree over `Fr`.
pub(crate) struct Frontier {
    pub(crate) frontier: NotesFrontier,
}

impl Frontier {
    pub(crate) fn new(depth: u32, shard_height: u32) -> Result<Self> {
        validate_frontier_depth(depth as usize)?;
        let frontier = NotesFrontier::new(depth as usize, shard_height as usize)
            .map_err(|error| native_error("initialize notes frontier", error))?;
        Ok(Self { frontier })
    }

    pub(crate) fn production() -> Self {
        Self {
            frontier: NotesFrontier::production(),
        }
    }

    pub(crate) fn from_snapshot(snapshot: &[u8]) -> Result<Self> {
        let frontier = NotesFrontier::from_snapshot_bytes(snapshot)
            .map_err(|error| native_error("restore notes frontier", error))?;
        Ok(Self { frontier })
    }

    pub(crate) fn snapshot(&self) -> Vec<u8> {
        self.frontier.encode_snapshot()
    }

    pub(crate) fn root(&self) -> String {
        fr_to_dec(&self.frontier.root())
    }

    pub(crate) fn root_packed(&self) -> Vec<u8> {
        self.frontier.root_be_32().to_vec()
    }

    pub(crate) fn leaf_count(&self) -> u32 {
        self.frontier.leaf_count() as u32
    }

    pub(crate) fn depth(&self) -> u32 {
        self.frontier.depth() as u32
    }

    pub(crate) fn append(&mut self, leaves_json: &str) -> Result<()> {
        let leaves = fields_from_decimals(&append_strings_json(leaves_json)?, "leaves")?;
        self.append_fields(leaves)
    }

    pub(crate) fn append_packed(&mut self, leaves: &[u8]) -> Result<()> {
        if leaves.len() > MAX_APPEND_LEAVES * 32 {
            return Err(too_many_leaves());
        }
        self.append_fields(parse_fields_packed(leaves, "leaves")?)
    }

    fn append_fields(&mut self, leaves: Vec<Fr>) -> Result<()> {
        let mut work = self.frontier.clone();
        work.append_many(&leaves)
            .map_err(|error| native_error("append leaves", error))?;
        self.frontier = work;
        Ok(())
    }

    pub(crate) fn build_pending_commitment(
        &mut self,
        batch_size: f64,
        pending_note_ids_json: &str,
    ) -> Result<PendingCommitmentInput> {
        pending_commitment_json(&mut self.frontier, batch_size, pending_note_ids_json)
    }

    pub(crate) fn build_pending_commitment_packed(
        &mut self,
        batch_size: f64,
        pending_note_ids: &[u8],
    ) -> Result<PendingCommitmentInput> {
        pending_commitment_packed(&mut self.frontier, batch_size, pending_note_ids)
    }
}

fn tree_error(error: TreeError) -> Error {
    native_error("initialize native Merkle tree", error)
}

fn validate_frontier_depth(depth: usize) -> Result<()> {
    if depth > MAX_FRONTIER_DEPTH as usize {
        return Err(Error::new(
            Status::InvalidArg,
            format!("frontier depth must be at most {MAX_FRONTIER_DEPTH}; received {depth}"),
        ));
    }
    Ok(())
}

/// The strings of an `append` JSON array: at most `MAX_APPEND_LEAVES`, counted
/// as the array is read, in at most that many leaves' worth of JSON bytes.
fn append_strings_json(json: &str) -> Result<Vec<String>> {
    if json.len() > MAX_APPEND_LEAVES * DECIMAL_JSON_BYTES_PER_FIELD + 2 {
        return Err(too_many_leaves());
    }
    strings_json_at_most(json, "leaves", MAX_APPEND_LEAVES, |_| too_many_leaves())
}

fn too_many_leaves() -> Error {
    Error::new(
        Status::InvalidArg,
        format!("append accepts at most {MAX_APPEND_LEAVES} leaves per call"),
    )
}

fn pending_commitment_json<T: PendingNotesTree>(
    tree: &mut T,
    batch_size: f64,
    pending_note_ids_json: &str,
) -> Result<PendingCommitmentInput> {
    let batch_size = batch_size_from_js(batch_size)?;
    let pending_note_ids = parse_pending_note_ids_json(pending_note_ids_json, batch_size)?;
    build_pending_commitment_input(tree, batch_size, pending_note_ids)
}

fn pending_commitment_packed<T: PendingNotesTree>(
    tree: &mut T,
    batch_size: f64,
    pending_note_ids: &[u8],
) -> Result<PendingCommitmentInput> {
    let batch_size = batch_size_from_js(batch_size)?;
    if pending_note_ids.len() > batch_size * 32 {
        return Err(Error::new(
            Status::InvalidArg,
            "pending note ids exceed batch size",
        ));
    }
    let pending_note_ids = parse_fields_packed(pending_note_ids, "pending note ids")?;
    build_pending_commitment_input(tree, batch_size, pending_note_ids)
}

/// What the pending-commitment adapter needs from a notes tree: take one note,
/// and say which siblings prove it in the tree as it then stands.
pub(crate) trait PendingNotesTree: Clone {
    fn depth(&self) -> usize;
    fn root(&self) -> Fr;
    fn leaf_count(&self) -> usize;
    fn insert_with_siblings(&mut self, note_id: Fr) -> Result<Vec<Fr>>;

    /// The refusals the tree itself cannot make while inserting. The default
    /// has none: a tree that holds its leaves refuses a repeat as it inserts.
    fn check_batch(&self, _note_ids: &[Fr]) -> Result<()> {
        Ok(())
    }
}

impl PendingNotesTree for IndexedMerkleTree {
    fn depth(&self) -> usize {
        IndexedMerkleTree::depth(self)
    }

    fn root(&self) -> Fr {
        IndexedMerkleTree::root(self)
    }

    fn leaf_count(&self) -> usize {
        IndexedMerkleTree::leaf_count(self)
    }

    fn insert_with_siblings(&mut self, note_id: Fr) -> Result<Vec<Fr>> {
        self.insert(note_id)
            .map_err(|error| native_error("insert pending note", error))?;
        let proof = self
            .create_proof(note_id)
            .map_err(|error| native_error("create pending note proof", error))?;
        Ok(proof.siblings)
    }
}

impl PendingNotesTree for NotesFrontier {
    fn depth(&self) -> usize {
        NotesFrontier::depth(self)
    }

    fn root(&self) -> Fr {
        NotesFrontier::root(self)
    }

    fn leaf_count(&self) -> usize {
        NotesFrontier::leaf_count(self)
    }

    fn insert_with_siblings(&mut self, note_id: Fr) -> Result<Vec<Fr>> {
        self.append_with_siblings(note_id)
            .map(|(_, siblings)| siblings)
            .map_err(|error| native_error("insert pending note", error))
    }

    /// A frontier holds no leaves, so the only repeat it can see is one inside
    /// the batch.
    fn check_batch(&self, note_ids: &[Fr]) -> Result<()> {
        let mut seen = HashSet::with_capacity(note_ids.len());
        let zero = Fr::from(0u64);
        for note_id in note_ids {
            if *note_id != zero && !seen.insert(*note_id) {
                return Err(native_error(
                    "insert pending note",
                    TreeError::DuplicateLeaf,
                ));
            }
        }
        Ok(())
    }
}

/// The pending-notes-commitment circuit input for appending `pending_note_ids`
/// to `tree`. One implementation for both tree forms, so they cannot drift.
/// `tree` changes only after every insertion, sibling proof and the input hash
/// have succeeded.
fn build_pending_commitment_input<T: PendingNotesTree>(
    tree: &mut T,
    batch_size: usize,
    pending_note_ids: Vec<Fr>,
) -> Result<PendingCommitmentInput> {
    tree.check_batch(&pending_note_ids)?;
    if pending_note_ids.is_empty() {
        return Err(Error::new(
            Status::InvalidArg,
            "pending note ids must not be empty".to_owned(),
        ));
    }
    if pending_note_ids.len() > batch_size {
        return Err(Error::new(
            Status::InvalidArg,
            format!(
                "pending note id count {} exceeds batch size {batch_size}",
                pending_note_ids.len()
            ),
        ));
    }

    let current_notes_root = tree.root();
    let current_note_index = tree.leaf_count();
    let zero = Fr::from(0u64);
    let mut padded_note_ids = pending_note_ids;
    padded_note_ids.resize(batch_size, zero);

    let mut work = tree.clone();
    let mut siblings = Vec::with_capacity(batch_size);
    for &note_id in &padded_note_ids {
        if note_id == zero {
            siblings.push(vec!["0".to_owned(); tree.depth()]);
            continue;
        }
        let proof_siblings = work.insert_with_siblings(note_id)?;
        siblings.push(proof_siblings.iter().map(fr_to_dec).collect::<Vec<_>>());
    }

    let new_notes_root = work.root();
    let new_note_index = work.leaf_count();
    let mut hash_inputs = padded_note_ids
        .iter()
        .map(fr_to_biguint)
        .collect::<Vec<_>>();
    hash_inputs.push(fr_to_biguint(&current_notes_root));
    hash_inputs.push(fr_to_biguint(&new_notes_root));
    hash_inputs.push(current_note_index.into());
    hash_inputs.push(new_note_index.into());
    let input_hash = sha256_bigint(&hash_inputs).to_str_radix(10);
    let padded_note_ids = padded_note_ids.iter().map(fr_to_dec).collect::<Vec<_>>();
    let current_notes_root = fr_to_dec(&current_notes_root);
    let new_notes_root = fr_to_dec(&new_notes_root);

    let circuit_input_json = serde_json::json!({
        "currentNoteIndex": current_note_index.to_string(),
        "inputHash": input_hash,
        "currentNotesRoot": current_notes_root,
        "pendingNoteIds": padded_note_ids,
        "siblings": siblings,
    })
    .to_string();

    *tree = work;
    Ok(PendingCommitmentInput {
        circuit_input_json,
        input_hash,
        padded_note_ids,
        new_notes_root,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invalid_arg(error: &Error) -> &str {
        assert_eq!(error.status, Status::InvalidArg);
        &error.reason
    }

    #[test]
    fn a_batch_size_is_an_integer_up_to_the_maximum() {
        let error = batch_size_from_js(4097.0).unwrap_err();
        assert_eq!(
            invalid_arg(&error),
            "batchSize must be an integer between 1 and 4096"
        );
        assert_eq!(batch_size_from_js(4096.0).unwrap(), 4096);
    }

    #[test]
    fn append_takes_exactly_a_million_and_forty_eight_thousand_leaves() {
        let leaves = |count: usize| format!("[{}]", vec![r#""1""#; count].join(","));
        let refusal = "append accepts at most 1048576 leaves per call";
        assert_eq!(
            append_strings_json(&leaves(1_048_576)).unwrap().len(),
            1_048_576
        );
        for json in [
            leaves(1_048_577),
            format!(r#"["x",{}"#, &leaves(1_048_576)[1..]),
        ] {
            let error = append_strings_json(&json).unwrap_err();
            assert_eq!(invalid_arg(&error), refusal);
        }

        // The byte budget is 82 bytes for each leaf, and 2.
        let padded = |length: usize| format!("[{}]", " ".repeat(length - 2));
        assert!(append_strings_json(&padded(85_983_234)).unwrap().is_empty());
        let error = append_strings_json(&padded(85_983_235)).unwrap_err();
        assert_eq!(invalid_arg(&error), refusal);
    }

    #[test]
    fn pending_ids_have_a_byte_budget_of_82_bytes_a_note_and_2() {
        for batch_size in [1, 4, 4096] {
            let budget = 82 * batch_size + 2;
            let padded = |length: usize| format!(r#"["1"]{}"#, " ".repeat(length - 5));
            let ids = parse_pending_note_ids_json(&padded(budget), batch_size).unwrap();
            assert_eq!(ids.len(), 1);
            let error = parse_pending_note_ids_json(&padded(budget + 1), batch_size).unwrap_err();
            assert_eq!(
                invalid_arg(&error),
                format!("pending note ids JSON exceeds the batch byte budget of {budget} bytes")
            );
        }
    }
}
