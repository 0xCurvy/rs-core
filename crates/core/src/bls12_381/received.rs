//! Received notes: which opened outputs are notes of the account, each counted once.
//!
//! A payer can post one note id twice, in one spend's records or in two spends. Both
//! copies open and both match the chain, and they share one nullifier, so only one of
//! them can be spent. Credit a payment only when [`ReceivedNotes::receive`] accepts it.

use std::collections::BTreeSet;
use std::fmt;

use super::field::{Fr, fr_to_be_32};
use super::hash_ownership::{DeliveredNote, InvalidNote, delivered_note};
use crate::mlkem_delivery::ReceivedOutput;

/// Why an opened output is not a new note of the account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReceiveError {
    /// A note secret or amount that no note has.
    Note(InvalidNote),
    /// The output does not make the posted note id: it was altered, or belongs to
    /// another slot, spend or account.
    NotPosted,
    /// A note with this id was counted before.
    Repeated,
}

impl fmt::Display for ReceiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Note(error) => return error.fmt(f),
            Self::NotPosted => "the output does not make the posted note id",
            Self::Repeated => "a note with this id was counted before",
        })
    }
}

impl std::error::Error for ReceiveError {}

impl ReceiveError {
    /// The stable name of the reason, which the JavaScript binding gives as `code`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Note(error) => error.code(),
            Self::NotPosted => "not-posted",
            Self::Repeated => "repeated-note",
        }
    }
}

/// The note ids that an account has counted. Note ids are public; the set as a whole
/// shows which notes are the account's.
///
/// Store [`ReceivedNotes::note_ids`] with the account's state and restore them with
/// [`ReceivedNotes::restore`]: a set that starts empty accepts an old note again.
#[derive(Clone)]
pub struct ReceivedNotes {
    pk_hash: Fr,
    counted: BTreeSet<[u8; 32]>,
}

impl ReceivedNotes {
    /// An empty set for the account with `pk_hash`.
    pub fn new(pk_hash: Fr) -> Self {
        Self::restore(pk_hash, [])
    }

    /// The set of an account that has counted `note_ids`, 32 big-endian bytes each.
    pub fn restore(pk_hash: Fr, note_ids: impl IntoIterator<Item = [u8; 32]>) -> Self {
        Self {
            pk_hash,
            counted: note_ids.into_iter().collect(),
        }
    }

    /// Counts an opened output as a note of the account. `posted_note_id` is the note id
    /// that the pool appended for the output's own slot of the same spend, or for the
    /// same portal deposit, as 32 big-endian bytes. For a portal deposit the output holds
    /// the deposit's amount and token and the portal owner blinding.
    ///
    /// Refuses an output that does not make that id, and an id counted before. A refused
    /// output changes nothing.
    pub fn receive(
        &mut self,
        output: &ReceivedOutput,
        posted_note_id: &[u8; 32],
    ) -> Result<DeliveredNote, ReceiveError> {
        let note = delivered_note(
            self.pk_hash,
            &output.note_secret,
            output.amount,
            output.token_id,
        )
        .map_err(ReceiveError::Note)?;
        if fr_to_be_32(&note.note_id) != *posted_note_id {
            return Err(ReceiveError::NotPosted);
        }
        if !self.counted.insert(*posted_note_id) {
            return Err(ReceiveError::Repeated);
        }
        Ok(note)
    }

    /// Forgets a counted note, and returns whether it was counted. For a note whose
    /// block a reorganisation removed.
    pub fn forget(&mut self, note_id: &[u8; 32]) -> bool {
        self.counted.remove(note_id)
    }

    /// The counted note ids, for storage and [`ReceivedNotes::restore`].
    pub fn note_ids(&self) -> impl ExactSizeIterator<Item = &[u8; 32]> {
        self.counted.iter()
    }
}

impl fmt::Debug for ReceivedNotes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceivedNotes")
            .field("counted", &self.counted.len())
            .finish_non_exhaustive()
    }
}
