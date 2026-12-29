//! The aggregator's calldata-bound circuits over any [`ProtocolField`]: the
//! calldata binding, and the calldata-bound pending-notes commitment on both
//! notes-tree forms. Field elements cross as decimal strings, or packed in the
//! `*_packed` calls.

use curvy_core::protocol::{
    bound_pending::{
        BoundPendingCommitment, PendingCommitmentError, build_bound_pending_commitment,
        build_bound_pending_commitment_packed,
    },
    calldata::{
        CalldataBinding as CoreCalldataBinding, CalldataError, MAX_CALLDATA_WORDS, bind_calldata,
        bind_calldata_packed,
    },
    field::{ProtocolField, to_dec},
    tree::AppendableNotesTree,
};
use napi::{Error, Result, Status};
use napi_derive::napi;

use crate::{
    native_error,
    trees::{
        DECIMAL_JSON_BYTES_PER_FIELD, Frontier, IndexedTree, batch_size_from_js,
        parse_fields_json_at_most, parse_pending_note_ids_json,
    },
};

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

/// The three values that tie a proof to its calldata words, in the order of
/// the proof's public signals, `[commitment, y, x]`. Decimal strings.
#[napi(object)]
pub struct CalldataBinding {
    pub commitment: String,
    pub y: String,
    pub x: String,
}

impl<F: ProtocolField> From<CoreCalldataBinding<F>> for CalldataBinding {
    fn from(binding: CoreCalldataBinding<F>) -> Self {
        Self {
            commitment: to_dec(&binding.commitment),
            y: to_dec(&binding.y),
            x: to_dec(&binding.x),
        }
    }
}

/// Bind the words of a JSON array of at most 8,192 canonical decimal strings.
/// `packed_name` is the export that takes the same words packed, named in the
/// error for a JSON array over the byte budget.
pub(crate) fn calldata_json<F: ProtocolField>(
    words_json: &str,
    packed_name: &str,
) -> Result<CalldataBinding> {
    let budget = MAX_CALLDATA_WORDS * DECIMAL_JSON_BYTES_PER_FIELD + 2;
    if words_json.len() > budget {
        return Err(Error::new(
            Status::InvalidArg,
            format!(
                "calldata words JSON exceeds its {budget}-byte budget; send it without whitespace or use {packed_name}"
            ),
        ));
    }
    let words = parse_fields_json_at_most::<F>(
        words_json,
        "calldata words",
        MAX_CALLDATA_WORDS,
        |count| calldata_error(CalldataError::TooManyWords { count }),
    )?;
    bind_calldata(&words)
        .map(CalldataBinding::from)
        .map_err(calldata_error)
}

/// Bind words packed as canonical 32-byte big-endian field elements.
pub(crate) fn calldata_packed<F: ProtocolField>(words: &[u8]) -> Result<CalldataBinding> {
    bind_calldata_packed::<F>(words)
        .map(CalldataBinding::from)
        .map_err(calldata_error)
}

/// Every calldata refusal is the caller's: no words, too many, or one that is
/// not a canonical field element.
fn calldata_error(error: CalldataError) -> Error {
    Error::new(Status::InvalidArg, error.to_string())
}

impl<F: ProtocolField> IndexedTree<F> {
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

impl<F: ProtocolField> Frontier<F> {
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
            let note_ids = parse_pending_note_ids_json::<T::Field>(json, batch_size)?;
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

fn output<F: ProtocolField>(
    commitment: &BoundPendingCommitment<F>,
    new_note_index: u32,
) -> BoundPendingCommitmentInput {
    BoundPendingCommitmentInput {
        circuit_input_json: commitment.circuit_input_json(),
        note_ids: commitment.note_ids().iter().map(to_dec).collect(),
        new_notes_root: to_dec(&commitment.new_notes_root),
        new_note_index,
        commitment: to_dec(&commitment.binding.commitment),
        y: to_dec(&commitment.binding.y),
        x: to_dec(&commitment.binding.x),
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
    Ok(frontier.iter().map(to_dec).collect())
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
