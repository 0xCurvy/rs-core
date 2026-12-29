//! Witness builders over the BLS12-381 scalar field: the withdrawal and
//! aggregation circuit inputs (feature `bls12-381`), the encoding of a note's
//! ephemeral key, and the pending-notes commitment in its SHA-256 and
//! calldata-bound forms.
//!
//! Outputs follow flat snarkjs field order and accept supplied inclusion
//! proofs. They have the JSON field names and array shapes of the BN254
//! builders in [`crate::witness`]: [`WithdrawalWitness`], [`AggregationWitness`]
//! and [`PendingCommitmentWitness`] are those types.
//!
//! | Item | Contents |
//! |---|---|
//! | `build_withdrawal`, `build_withdrawal_with_signer` | the withdrawal witness, signed over `Poseidon([nullifier_i…, destinationAddress, total, tokenId])` |
//! | `build_aggregation`, `build_aggregation_with_signer` | the aggregation witness, signed over `Poseidon([Poseidon(output note ids), Poseidon(flat encrypted amount and token)])` |
//! | `KnownOwner`, `Note::encrypted`, `Note::flat_encrypted` | notes of a known owner and their `encryptedNoteData` rows |
//! | [`encode_ephemeral_key`], [`decode_ephemeral_key`] | a note's ephemeral key as two witness slots |
//! | [`build_pending_commitment`], [`build_bound_pending_commitment`] | the pending-notes commitment |
//!
//! The first three rows need the `bls12-381` feature. The builders sign with
//! the `NoteSigner`s of `bls12_381::eddsa`: the public key is a Jubjub point and
//! the signature is `[S, R8.x, R8.y]`. Notes are encrypted with
//! [`super::cipher`]. An aggregation has 1 to 7 output notes and a withdrawal at
//! most 13 input notes: the signing messages are Poseidon hashes of at most 16
//! inputs.
//!
//! A note's `shared_secret` is its one shared secret,
//! [`super::stealth::shared_secret`]. The note's owner hash and nullifier, and
//! the cipher of `encrypted`, take that value.
//!
//! # The ephemeral key
//!
//! The BN254 witness carries a note's ephemeral key as two coordinates,
//! `eph.x` and `eph.y`. On BLS12-381 the ephemeral key is the stealth
//! announcement `R`, a G1 point whose coordinates are 381-bit integers and do
//! not fit a scalar-field element, so the witness keeps two slots and fills
//! them with the 48-byte compressed encoding of `R` split into two 24-byte
//! big-endian limbs `(hi, lo)`, each below `2^192`. [`encode_ephemeral_key`]
//! defines the encoding; [`decode_ephemeral_key`] refuses anything that is not
//! a valid, prime-order, non-identity G1 point. The note cipher takes the
//! decoded point.

use super::field::Fr;
use super::imt::{AppendableNotesTree, Imt};
use crate::protocol::bound_pending as bound;
use crate::protocol::witness as generic;

mod ephemeral;
pub use ephemeral::{
    EPHEMERAL_LIMB_BYTES, EphemeralKeyError, decode_ephemeral_key, encode_ephemeral_key,
};

#[cfg(feature = "bls12-381")]
mod builders;
#[cfg(feature = "bls12-381")]
pub use builders::{
    KnownOwner, MAX_AGGREGATION_OUTPUT_NOTES, MAX_WITHDRAWAL_INPUT_NOTES,
    MIN_AGGREGATION_OUTPUT_NOTES, WitnessError, build_aggregation, build_aggregation_with_signer,
    build_withdrawal, build_withdrawal_with_signer,
};

pub use bound::{BoundPendingCommitmentInput, PendingCommitmentError};
pub use generic::{
    AggregationWitness, MAX_PENDING_BATCH_SIZE, PendingCommitmentWitness, WithdrawalWitness,
};

/// A note as the witness builders see it, with every field an element of the
/// BLS12-381 scalar field: `owner_pub` holds the coordinates of a Jubjub point
/// and `ephemeral_key` the limbs `(hi, lo)` of [`encode_ephemeral_key`].
pub type Note = generic::Note<Fr>;

/// A supplied inclusion proof: `(leaf_index, siblings)`.
pub type Proof = generic::Proof<Fr>;

/// One pending batch as the calldata-bound circuit and `commitPendingNotes` see it.
pub type BoundPendingCommitment = bound::BoundPendingCommitment<Fr>;

/// The input of the SHA-256 pending-notes circuit,
/// `VerifyPendingNotesCommitment(batchSize, treeDepth)`. Mutates a copy of the
/// tree: each non-zero pending id is inserted (zero ids are skip slots with zero
/// siblings).
///
/// `inputHash = sha256BigInt([...paddedIds, currentRoot, newRoot, currentIndex,
/// newIndex])`, the unreduced SHA-256 digest: the circuit reduces it into its
/// field.
///
/// # Panics
///
/// Before allocating or inserting anything, if `batch_size` exceeds
/// [`MAX_PENDING_BATCH_SIZE`], if the ids exceed `batch_size`, if `tree_depth` is
/// not the tree's depth, or if the non-zero ids do not fit in the tree.
pub fn build_pending_commitment(
    tree: &Imt,
    tree_depth: usize,
    batch_size: usize,
    pending_note_ids: &[Fr],
) -> PendingCommitmentWitness {
    generic::build_pending_commitment(tree, tree_depth, batch_size, pending_note_ids)
}

/// Append `note_ids` to `tree` and build the calldata-bound circuit's input for
/// it, `x` and the commitment included.
///
/// The circuit is `VerifyPendingNotesCommitmentBound(batchSize, treeDepth)`; the
/// words it is bound to are
/// `[pendingNoteIds..., currentRoot, newRoot, currentIndex, newIndex]`.
///
/// Everything that can fail is checked before `tree` changes: the batch size
/// (1 to [`MAX_PENDING_BATCH_SIZE`]), the ids (at least one, at most
/// `batch_size`, none zero, none repeated), the tree's capacity and, for an
/// [`IndexedMerkleTree`](super::imt::IndexedMerkleTree), ids it already holds. A
/// [`NotesFrontier`](super::imt::NotesFrontier) holds no leaves, so it can refuse
/// only a repeat inside the batch.
///
/// The tree may have any depth; the circuit fixes one.
pub fn build_bound_pending_commitment<T: AppendableNotesTree<Field = Fr>>(
    tree: &mut T,
    batch_size: usize,
    note_ids: &[Fr],
) -> Result<BoundPendingCommitment, PendingCommitmentError> {
    bound::build_bound_pending_commitment(tree, batch_size, note_ids)
}

/// [`build_bound_pending_commitment`] over note ids packed as canonical 32-byte
/// big-endian values, as the bindings pass them. The batch size and the byte
/// length are checked before anything is decoded, and an id at or above the
/// field modulus is refused.
pub fn build_bound_pending_commitment_packed<T: AppendableNotesTree<Field = Fr>>(
    tree: &mut T,
    batch_size: usize,
    packed_note_ids: &[u8],
) -> Result<BoundPendingCommitment, PendingCommitmentError> {
    bound::build_bound_pending_commitment_packed(tree, batch_size, packed_note_ids)
}
