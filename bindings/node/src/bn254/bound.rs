//! The calldata-bound pending-notes commitment on both BN254 notes-tree forms.

use curvy_core::{
    field::fr_to_dec,
    imt::AppendableNotesTree,
    witness::{
        BoundPendingCommitment, PendingCommitmentError, build_bound_pending_commitment,
        build_bound_pending_commitment_packed,
    },
};
use napi::{Error, Result, Status};
use napi_derive::napi;

use super::trees::{Frontier, IndexedTree, batch_size_from_js, parse_pending_note_ids_json};
use crate::native_error;

/// One pending batch as the calldata-bound pending-notes circuit and
/// `commitPendingNotes` see it. Field elements are decimal strings.
#[napi(object)]
pub struct BoundPendingCommitmentInput {
    /// `VerifyPendingNotesCommitmentBound` input, `x` included: currentNoteIndex,
    /// currentNotesRoot, pendingNoteIds (the batch padded with zeros at the end),
    /// frontier and x.
    pub circuit_input_json: String,
    /// What `commitPendingNotes` is sent: the batch without its padding.
    pub note_ids: Vec<String>,
    pub new_notes_root: String,
    pub new_note_index: u32,
    /// The proof's public signals are `[commitment, y, x]`.
    pub commitment: String,
    pub y: String,
    pub x: String,
}

impl IndexedTree {
    pub(crate) fn build_bound_pending_commitment(
        &mut self,
        batch_size: f64,
        pending_note_ids_json: &str,
    ) -> Result<BoundPendingCommitmentInput> {
        build_bound(
            &mut self.tree,
            batch_size,
            NoteIds::Json(pending_note_ids_json),
        )
    }

    pub(crate) fn build_bound_pending_commitment_packed(
        &mut self,
        batch_size: f64,
        pending_note_ids: &[u8],
    ) -> Result<BoundPendingCommitmentInput> {
        build_bound(
            &mut self.tree,
            batch_size,
            NoteIds::Packed(pending_note_ids),
        )
    }

    pub(crate) fn next_leaf_frontier(&self) -> Result<Vec<String>> {
        next_leaf_frontier(&self.tree)
    }
}

impl Frontier {
    pub(crate) fn build_bound_pending_commitment(
        &mut self,
        batch_size: f64,
        pending_note_ids_json: &str,
    ) -> Result<BoundPendingCommitmentInput> {
        build_bound(
            &mut self.frontier,
            batch_size,
            NoteIds::Json(pending_note_ids_json),
        )
    }

    pub(crate) fn build_bound_pending_commitment_packed(
        &mut self,
        batch_size: f64,
        pending_note_ids: &[u8],
    ) -> Result<BoundPendingCommitmentInput> {
        build_bound(
            &mut self.frontier,
            batch_size,
            NoteIds::Packed(pending_note_ids),
        )
    }

    pub(crate) fn next_leaf_frontier(&self) -> Result<Vec<String>> {
        next_leaf_frontier(&self.frontier)
    }
}

/// Pending note ids as the JSON and the packed calls receive them.
enum NoteIds<'a> {
    Json(&'a str),
    Packed(&'a [u8]),
}

/// The calldata-bound pending-notes circuit input for appending `note_ids` to
/// `tree`. Everything is checked before the tree changes: the batch size, the
/// input budget, that the new note index fits `newNoteIndex`, then the core
/// builder's own checks.
fn build_bound<T: AppendableNotesTree>(
    tree: &mut T,
    batch_size: f64,
    note_ids: NoteIds<'_>,
) -> Result<BoundPendingCommitmentInput> {
    let batch_size = batch_size_from_js(batch_size)?;
    let built = match note_ids {
        NoteIds::Json(json) => {
            let note_ids = parse_pending_note_ids_json(json, batch_size)?;
            let new_note_index = new_note_index(tree.leaf_count(), note_ids.len())?;
            build_bound_pending_commitment(tree, batch_size, &note_ids)
                .map(|commitment| (commitment, new_note_index))
        }
        NoteIds::Packed(bytes) => {
            // A batch longer than `batch_size` is the core builder's to refuse.
            let new_note_index =
                new_note_index(tree.leaf_count(), (bytes.len() / 32).min(batch_size))?;
            build_bound_pending_commitment_packed(tree, batch_size, bytes)
                .map(|commitment| (commitment, new_note_index))
        }
    };
    let (commitment, new_note_index) = built.map_err(pending_commitment_error)?;
    debug_assert_eq!(commitment.new_note_index, u64::from(new_note_index));
    Ok(output(&commitment, new_note_index))
}

/// `newNoteIndex` is a `u32`, so a batch that would carry the tree past it is
/// refused before the tree changes.
fn new_note_index(leaf_count: usize, note_count: usize) -> Result<u32> {
    leaf_count
        .checked_add(note_count)
        .and_then(|index| u32::try_from(index).ok())
        .ok_or_else(|| {
            Error::new(
                Status::GenericFailure,
                "the new note index would not fit a u32",
            )
        })
}

fn output(commitment: &BoundPendingCommitment, new_note_index: u32) -> BoundPendingCommitmentInput {
    BoundPendingCommitmentInput {
        circuit_input_json: commitment.circuit_input_json(),
        note_ids: commitment.note_ids().iter().map(fr_to_dec).collect(),
        new_notes_root: fr_to_dec(&commitment.new_notes_root),
        new_note_index,
        commitment: fr_to_dec(&commitment.binding.commitment),
        y: fr_to_dec(&commitment.binding.y),
        x: fr_to_dec(&commitment.binding.x),
    }
}

/// A refused batch is an invalid argument; anything else, a full tree
/// included, is a failure of the call.
fn pending_commitment_error(error: PendingCommitmentError) -> Error {
    if error.is_caller_error() {
        Error::new(Status::InvalidArg, error.to_string())
    } else {
        native_error("build the bound pending commitment", error)
    }
}

fn next_leaf_frontier<T: AppendableNotesTree>(tree: &T) -> Result<Vec<String>> {
    let frontier = tree
        .next_leaf_frontier()
        .map_err(|error| native_error("read the next leaf's frontier", error))?;
    Ok(frontier.iter().map(fr_to_dec).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_new_note_index_is_a_u32() {
        let top = u32::MAX as usize;
        assert_eq!(new_note_index(0, 0).unwrap(), 0);
        assert_eq!(new_note_index(top - 4096, 4096).unwrap(), u32::MAX);
        assert_eq!(new_note_index(top, 0).unwrap(), u32::MAX);
        for (leaf_count, note_count) in [(top, 1), (top - 4095, 4096), (usize::MAX, 1)] {
            let error = new_note_index(leaf_count, note_count).unwrap_err();
            assert_eq!(error.status, Status::GenericFailure);
            assert_eq!(error.reason, "the new note index would not fit a u32");
        }
    }
}
