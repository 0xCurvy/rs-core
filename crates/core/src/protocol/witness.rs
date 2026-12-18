//! Witness building blocks that do not depend on the signature scheme: notes,
//! inclusion-proof inputs, the output shapes of the withdrawal and aggregation
//! circuits and the SHA-256 pending-notes commitment.
//!
//! Outputs follow flat snarkjs field order.

use serde::Serialize;

use super::field::{ProtocolField, to_biguint, to_dec};
use super::note as commitments;
use super::tree::Imt;
use crate::hash_utils::sha256_bigint;

/// A note as the witness builders see it: the owner's public key, the shared
/// secret and the ephemeral key are elements of the circuit's field. The BN254
/// ephemeral key holds the two coordinates of a BabyJubjub point; the BLS12-381
/// one holds the two limbs of `bls12_381::witness::encode_ephemeral_key`.
#[derive(Clone)]
pub struct Note<F: ProtocolField> {
    pub amount: F,
    pub token: F,
    pub owner_pub: (F, F),
    pub shared_secret: F,
    pub ephemeral_key: (F, F),
    pub view_tag: F,
}

impl<F: ProtocolField> Note<F> {
    pub fn owner_hash(&self) -> F {
        commitments::owner_hash(self.owner_pub, self.shared_secret)
    }

    pub fn id(&self) -> F {
        commitments::note_id(self.owner_hash(), self.amount, self.token)
    }

    pub fn nullifier(&self) -> F {
        commitments::nullifier(self.shared_secret, self.owner_pub)
    }

    /// `flatNote`: `[owner.x, owner.y, sharedSecret, amount, token]`.
    pub fn flat(&self) -> Vec<String> {
        vec![
            to_dec(&self.owner_pub.0),
            to_dec(&self.owner_pub.1),
            to_dec(&self.shared_secret),
            to_dec(&self.amount),
            to_dec(&self.token),
        ]
    }
}

/// A supplied inclusion proof: `(leaf_index, siblings)`.
pub struct Proof<F: ProtocolField> {
    pub leaf_index: u64,
    pub siblings: Vec<F>,
}

impl<F: ProtocolField> Proof<F> {
    /// `flatInclusion`: `[leafIndex, ...siblings]`.
    pub fn flat(&self) -> Vec<String> {
        let mut out = vec![self.leaf_index.to_string()];
        out.extend(self.siblings.iter().map(to_dec));
        out
    }
}

// Withdrawal and aggregation circuit inputs

/// The input of the withdrawal circuit as snarkjs takes it: every value is a
/// decimal string, in the order the circuit declares its signals.
///
/// The BN254 and BLS12-381 builders produce this shape. `signature` is
/// `[S, R8.x, R8.y]`.
#[derive(Serialize, PartialEq, Eq, Debug)]
pub struct WithdrawalWitness {
    #[serde(rename = "inputNotes")]
    pub input_notes: Vec<Vec<String>>,
    #[serde(rename = "publicKey")]
    pub public_key: [String; 2],
    #[serde(rename = "inputNoteInclusionProofs")]
    pub input_note_inclusion_proofs: Vec<Vec<String>>,
    pub signature: [String; 3],
    #[serde(rename = "notesRoot")]
    pub notes_root: String,
    #[serde(rename = "destinationAddress")]
    pub destination_address: String,
    #[serde(rename = "tokenId")]
    pub token_id: String,
}

/// The input of the aggregation circuit as snarkjs takes it: every value is a
/// decimal string, in the order the circuit declares its signals.
///
/// The BN254 and BLS12-381 builders produce this shape. `signature` is
/// `[S, R8.x, R8.y]`; each `encryptedNoteData` row is
/// `[encryptedAmount, encryptedToken, ephemeral.x, ephemeral.y, viewTag]`.
#[derive(Serialize, PartialEq, Eq, Debug)]
pub struct AggregationWitness {
    #[serde(rename = "inputNotes")]
    pub input_notes: Vec<Vec<String>>,
    #[serde(rename = "inputNoteInclusionProofs")]
    pub input_note_inclusion_proofs: Vec<Vec<String>>,
    #[serde(rename = "outputNotes")]
    pub output_notes: Vec<Vec<String>>,
    #[serde(rename = "publicKey")]
    pub public_key: [String; 2],
    pub signature: [String; 3],
    #[serde(rename = "feeNote")]
    pub fee_note: Vec<String>,
    #[serde(rename = "encryptedNoteData")]
    pub encrypted_note_data: Vec<Vec<String>>,
    #[serde(rename = "notesRoot")]
    pub notes_root: String,
    #[serde(rename = "protocolFeePerThousand")]
    pub protocol_fee_per_thousand: String,
    #[serde(rename = "gasFee")]
    pub gas_fee: String,
    #[serde(rename = "feeNotePublicKey")]
    pub fee_note_public_key: [String; 2],
}

// Pending-notes commitment

/// Resource ceiling for one pending batch, padding included, for both
/// pending-notes circuits: well above the batch sizes they are built for.
/// [`build_bound_pending_commitment`](super::bound_pending::build_bound_pending_commitment)
/// refuses a larger batch size, and the bindings refuse one before they parse
/// anything.
pub const MAX_PENDING_BATCH_SIZE: usize = 4096;

/// The input of the SHA-256 pending-notes circuit.
#[derive(Serialize, PartialEq, Eq, Debug)]
pub struct PendingCommitmentWitness {
    #[serde(rename = "currentNoteIndex")]
    pub current_note_index: String,
    #[serde(rename = "inputHash")]
    pub input_hash: String,
    #[serde(rename = "currentNotesRoot")]
    pub current_notes_root: String,
    #[serde(rename = "pendingNoteIds")]
    pub pending_note_ids: Vec<String>,
    pub siblings: Vec<Vec<String>>,
    #[serde(rename = "newNotesRoot")]
    pub new_notes_root: String,
}

/// `generatePendingNotesCommitmentCircuitInputs`. Mutates a copy of the tree: each
/// non-zero pending id is inserted (zero ids are skip slots with zero siblings).
/// `inputHash = sha256BigInt([...paddedIds, currentRoot, newRoot, currentIndex, newIndex])`,
/// the unreduced SHA-256 digest: the circuit reduces it into its field.
///
/// This is the input of the SHA-256 pending-notes circuit. The calldata-bound
/// circuit that replaces it takes
/// [`build_bound_pending_commitment`](super::bound_pending::build_bound_pending_commitment)'s
/// input.
///
/// # Panics
///
/// Before allocating or inserting anything, if `batch_size` exceeds
/// [`MAX_PENDING_BATCH_SIZE`], if the ids exceed `batch_size`, if `tree_depth` is
/// not the tree's depth, or if the non-zero ids do not fit in the tree.
pub fn build_pending_commitment<F: ProtocolField>(
    tree: &Imt<F>,
    tree_depth: usize,
    batch_size: usize,
    pending_note_ids: &[F],
) -> PendingCommitmentWitness {
    assert!(
        batch_size <= MAX_PENDING_BATCH_SIZE,
        "batch size exceeds {MAX_PENDING_BATCH_SIZE}"
    );
    assert!(
        pending_note_ids.len() <= batch_size,
        "pending ids exceed batch size"
    );
    assert_eq!(
        tree_depth,
        tree.depth(),
        "tree_depth is not the tree's depth"
    );
    let inserted = pending_note_ids.iter().filter(|id| **id != F::ZERO).count();
    assert!(
        inserted <= tree.capacity().expect("imt: capacity overflow") - tree.leaf_count(),
        "imt: tree is full"
    );
    let current_notes_root = tree.root();
    let current_note_index = tree.leaf_count() as u64;

    let mut padded = pending_note_ids.to_vec();
    padded.resize(batch_size, F::ZERO);

    let mut work = tree.clone();
    let mut siblings: Vec<Vec<F>> = Vec::with_capacity(batch_size);
    for &id in &padded {
        if id == F::ZERO {
            siblings.push(vec![F::ZERO; tree_depth]);
            continue;
        }
        work.insert(id);
        let idx = work.leaf_count() - 1;
        siblings.push(work.create_proof(idx).siblings);
    }

    let new_notes_root = work.root();
    let new_note_index = work.leaf_count() as u64;

    let mut hash_inputs: Vec<num_bigint::BigUint> = padded.iter().map(to_biguint).collect();
    hash_inputs.push(to_biguint(&current_notes_root));
    hash_inputs.push(to_biguint(&new_notes_root));
    hash_inputs.push(num_bigint::BigUint::from(current_note_index));
    hash_inputs.push(num_bigint::BigUint::from(new_note_index));
    let input_hash = sha256_bigint(&hash_inputs);

    PendingCommitmentWitness {
        current_note_index: current_note_index.to_string(),
        input_hash: input_hash.to_string(),
        current_notes_root: to_dec(&current_notes_root),
        pending_note_ids: padded.iter().map(to_dec).collect(),
        siblings: siblings
            .iter()
            .map(|row| row.iter().map(to_dec).collect())
            .collect(),
        new_notes_root: to_dec(&new_notes_root),
    }
}
