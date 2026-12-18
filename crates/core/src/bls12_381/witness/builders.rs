//! The withdrawal and aggregation witness builders over BLS12-381.
//!
//! Notes are keyed by Jubjub points, signed with EdDSA-Poseidon over Jubjub and
//! encrypted with the BLS12-381 note cipher. The outputs have the shapes of the
//! BN254 builders.

use core::fmt;

use ark_ff::AdditiveGroup;

use super::ephemeral::{EphemeralKeyError, decode_ephemeral_key};
use super::{AggregationWitness, Note, Proof, WithdrawalWitness};
use crate::bls12_381::cipher::encrypt_amount_token;
use crate::bls12_381::eddsa::{EddsaJubjubError, NoteSigner, SeedNoteSigner};
use crate::bls12_381::field::{Bls12381Fr, Fr, fr_to_dec};
use crate::jubjub::JubjubPoint;
use crate::poseidon_bls12_381::poseidon;

/// Largest input-note count a withdrawal witness can sign.
///
/// The signing message is `[..nullifiers, destinationAddress, withdrawnAmount,
/// tokenId]`, so one Poseidon input is spent per note plus three fixed fields.
/// Poseidon accepts at most 16 inputs, leaving 13 notes.
pub const MAX_WITHDRAWAL_INPUT_NOTES: usize = 13;

/// Smallest output-note count an aggregation witness can sign: the output-note
/// id hash needs at least one input.
pub const MIN_AGGREGATION_OUTPUT_NOTES: usize = 1;

/// Largest output-note count an aggregation witness can sign.
///
/// Aggregation hashes the output-note ids, and separately the flattened
/// `(amount, token)` pairs of the output notes plus the fee note: `2 * (n + 1)`
/// inputs. That second hash is the tighter bound, leaving 7 output notes.
pub const MAX_AGGREGATION_OUTPUT_NOTES: usize = 7;

/// Failure to build a withdrawal or aggregation witness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WitnessError {
    /// A seed, a stored public key or a signature that EdDSA refuses.
    Signature(EddsaJubjubError),
    /// A note count outside what the signing message's Poseidon arity allows.
    UnsupportedNoteCount {
        notes: usize,
        min: usize,
        max: usize,
    },
    /// The ephemeral key of a note does not decode to a G1 point. `note` is the
    /// position in the output notes followed by the fee note.
    InvalidEphemeralKey {
        note: usize,
        error: EphemeralKeyError,
    },
}

impl fmt::Display for WitnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Signature(error) => write!(f, "signing failed: {error}"),
            Self::UnsupportedNoteCount { notes, min, max } => write!(
                f,
                "unsupported note count {notes}: this witness supports {min}..={max} notes \
                 because Poseidon accepts at most 16 inputs"
            ),
            Self::InvalidEphemeralKey { note, error } => {
                write!(f, "note {note}: {error}")
            }
        }
    }
}

impl std::error::Error for WitnessError {}

impl From<EddsaJubjubError> for WitnessError {
    fn from(value: EddsaJubjubError) -> Self {
        Self::Signature(value)
    }
}

/// Explicit note-owner construction for profiles that already know the checked
/// Jubjub owner point and shared secret. Neither value is derived from the
/// other.
///
/// `shared_secret` is the note's shared secret,
/// [`stealth::shared_secret`](crate::bls12_381::stealth::shared_secret) of the
/// note's one-time spending public key. `Debug` shows the owner point and
/// redacts the secret.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct KnownOwner {
    pub owner: JubjubPoint,
    pub shared_secret: Bls12381Fr,
}

impl fmt::Debug for KnownOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KnownOwner")
            .field("owner", &self.owner)
            .field("shared_secret", &format_args!("<redacted>"))
            .finish()
    }
}

impl KnownOwner {
    pub fn new(owner: JubjubPoint, shared_secret: Bls12381Fr) -> Self {
        Self {
            owner,
            shared_secret,
        }
    }

    /// A note of this owner. `ephemeral_key` is the pair of limbs of
    /// [`encode_ephemeral_key`](super::encode_ephemeral_key).
    pub fn note(self, amount: Fr, token: Fr, ephemeral_key: (Fr, Fr), view_tag: Fr) -> Note {
        Note {
            amount,
            token,
            owner_pub: (self.owner.x(), self.owner.y()),
            shared_secret: self.shared_secret.into_inner(),
            ephemeral_key,
            view_tag,
        }
    }
}

impl Note {
    /// `(encryptedAmount, encryptedToken)` for this note's amount and token.
    ///
    /// The key material of the note cipher is the note's shared secret and the
    /// announcement `R` its `ephemeral_key` limbs decode to
    /// ([`decode_ephemeral_key`]), so limbs that are not a valid G1 point are
    /// refused.
    pub fn encrypted(&self) -> Result<(Fr, Fr), EphemeralKeyError> {
        let point = decode_ephemeral_key(self.ephemeral_key)?;
        let encrypted = encrypt_amount_token(
            self.amount,
            self.token,
            &Bls12381Fr::from_fr(self.shared_secret),
            &point,
        );
        Ok((encrypted.encrypted_amount, encrypted.encrypted_token))
    }

    /// `flatEncrypted`: `[encAmount, encToken, eph.hi, eph.lo, viewTag]`.
    pub fn flat_encrypted(&self) -> Result<Vec<String>, EphemeralKeyError> {
        Ok(self.flat_encrypted_from(self.encrypted()?))
    }

    fn flat_encrypted_from(&self, (amount, token): (Fr, Fr)) -> Vec<String> {
        vec![
            fr_to_dec(&amount),
            fr_to_dec(&token),
            fr_to_dec(&self.ephemeral_key.0),
            fr_to_dec(&self.ephemeral_key.1),
            fr_to_dec(&self.view_tag),
        ]
    }
}

fn dec_pair(point: &JubjubPoint) -> [String; 2] {
    let (x, y) = point.to_dec();
    [x, y]
}

/// `generateWithdrawalCircuitInputsFromNotes` + `flattenWithdrawalCircuitInputs`.
/// Signing message: `Poseidon([...nullifiers, destinationAddress, withdrawnAmount, tokenId])`.
///
/// `owner_key_hex` is a 32-byte seed as unprefixed hex and `public_key` the
/// public key stored with it; a `public_key` that is not the seed's is refused.
/// Returns [`WitnessError::UnsupportedNoteCount`] for more than
/// [`MAX_WITHDRAWAL_INPUT_NOTES`] notes.
pub fn build_withdrawal(
    notes: &[Note],
    owner_key_hex: &str,
    public_key: JubjubPoint,
    proofs: &[Proof],
    notes_root: Fr,
    destination_address: Fr,
    token_id: Fr,
) -> Result<WithdrawalWitness, WitnessError> {
    let signer = SeedNoteSigner::from_parts(owner_key_hex, &public_key)?;
    build_withdrawal_with_signer(
        notes,
        &signer,
        proofs,
        notes_root,
        destination_address,
        token_id,
    )
}

/// Build a withdrawal witness using either a seed-backed or scalar-backed
/// signer. The witness public key is always obtained from the signer.
///
/// The witness `signature` is `[S, R8.x, R8.y]`.
pub fn build_withdrawal_with_signer(
    notes: &[Note],
    signer: &impl NoteSigner,
    proofs: &[Proof],
    notes_root: Fr,
    destination_address: Fr,
    token_id: Fr,
) -> Result<WithdrawalWitness, WitnessError> {
    if notes.len() > MAX_WITHDRAWAL_INPUT_NOTES {
        return Err(WitnessError::UnsupportedNoteCount {
            notes: notes.len(),
            min: 0,
            max: MAX_WITHDRAWAL_INPUT_NOTES,
        });
    }
    let total: Fr = notes.iter().fold(Fr::ZERO, |sum, note| sum + note.amount);
    let mut message: Vec<Fr> = notes.iter().map(Note::nullifier).collect();
    message.push(destination_address);
    message.push(total);
    message.push(token_id);
    let signature = signer.sign(poseidon(&message))?;

    Ok(WithdrawalWitness {
        input_notes: notes.iter().map(Note::flat).collect(),
        public_key: dec_pair(&signer.public_key()),
        input_note_inclusion_proofs: proofs.iter().map(Proof::flat).collect(),
        signature: signature.to_witness_dec(),
        notes_root: fr_to_dec(&notes_root),
        destination_address: fr_to_dec(&destination_address),
        token_id: fr_to_dec(&token_id),
    })
}

/// `buildAggregationWitnessBundle` (deterministic tail) + `flattenAggregationCircuitInputs`.
/// `input_notes` and `output_notes` are already resolved and padded.
/// Signing message: `Poseidon([ Poseidon(outputNoteIds), Poseidon(encNoteData flat amount/token) ])`,
/// where the second hash runs over `[encAmount, encToken]` of each output note
/// and then of the fee note.
///
/// `owner_key_hex` is a 32-byte seed as unprefixed hex and `public_key` the
/// public key stored with it; a `public_key` that is not the seed's is refused.
#[allow(clippy::too_many_arguments)]
pub fn build_aggregation(
    input_notes: &[Note],
    input_proofs: &[Proof],
    output_notes: &[Note],
    fee_note: &Note,
    owner_key_hex: &str,
    public_key: JubjubPoint,
    notes_root: Fr,
    protocol_fee_per_thousand: Fr,
    gas_fee: Fr,
    fee_note_public_key: JubjubPoint,
) -> Result<AggregationWitness, WitnessError> {
    let signer = SeedNoteSigner::from_parts(owner_key_hex, &public_key)?;
    build_aggregation_with_signer(
        input_notes,
        input_proofs,
        output_notes,
        fee_note,
        &signer,
        notes_root,
        protocol_fee_per_thousand,
        gas_fee,
        fee_note_public_key,
    )
}

/// Build an aggregation witness using either a seed-backed or scalar-backed
/// signer. The witness public key is always obtained from the signer.
///
/// Returns [`WitnessError::UnsupportedNoteCount`] unless the output-note count
/// is within [`MIN_AGGREGATION_OUTPUT_NOTES`]`..=`[`MAX_AGGREGATION_OUTPUT_NOTES`],
/// and [`WitnessError::InvalidEphemeralKey`] for an output or fee note whose
/// ephemeral key limbs are not a valid G1 point.
///
/// The witness `signature` is `[S, R8.x, R8.y]`. Each `encryptedNoteData` row
/// is `[encAmount, encToken, eph.hi, eph.lo, viewTag]`, with the ephemeral key
/// in the encoding of [`encode_ephemeral_key`](super::encode_ephemeral_key).
#[allow(clippy::too_many_arguments)]
pub fn build_aggregation_with_signer(
    input_notes: &[Note],
    input_proofs: &[Proof],
    output_notes: &[Note],
    fee_note: &Note,
    signer: &impl NoteSigner,
    notes_root: Fr,
    protocol_fee_per_thousand: Fr,
    gas_fee: Fr,
    fee_note_public_key: JubjubPoint,
) -> Result<AggregationWitness, WitnessError> {
    if !(MIN_AGGREGATION_OUTPUT_NOTES..=MAX_AGGREGATION_OUTPUT_NOTES).contains(&output_notes.len())
    {
        return Err(WitnessError::UnsupportedNoteCount {
            notes: output_notes.len(),
            min: MIN_AGGREGATION_OUTPUT_NOTES,
            max: MAX_AGGREGATION_OUTPUT_NOTES,
        });
    }
    let encrypted_notes: Vec<&Note> = output_notes.iter().chain(Some(fee_note)).collect();
    let mut encrypted = Vec::with_capacity(encrypted_notes.len());
    let mut encrypted_rows = Vec::with_capacity(encrypted_notes.len());
    for (index, note) in encrypted_notes.iter().enumerate() {
        let pair = note
            .encrypted()
            .map_err(|error| WitnessError::InvalidEphemeralKey { note: index, error })?;
        encrypted.push(pair);
        encrypted_rows.push(note.flat_encrypted_from(pair));
    }

    let output_note_hash = poseidon(&output_notes.iter().map(Note::id).collect::<Vec<_>>());
    let mut encrypted_fields: Vec<Fr> = Vec::with_capacity(2 * encrypted.len());
    for (amount, token) in &encrypted {
        encrypted_fields.push(*amount);
        encrypted_fields.push(*token);
    }
    let encrypted_note_data_hash = poseidon(&encrypted_fields);
    let signing_hash = poseidon(&[output_note_hash, encrypted_note_data_hash]);
    let signature = signer.sign(signing_hash)?;

    Ok(AggregationWitness {
        input_notes: input_notes.iter().map(Note::flat).collect(),
        input_note_inclusion_proofs: input_proofs.iter().map(Proof::flat).collect(),
        output_notes: output_notes.iter().map(Note::flat).collect(),
        public_key: dec_pair(&signer.public_key()),
        signature: signature.to_witness_dec(),
        fee_note: fee_note.flat(),
        encrypted_note_data: encrypted_rows,
        notes_root: fr_to_dec(&notes_root),
        protocol_fee_per_thousand: fr_to_dec(&protocol_fee_per_thousand),
        gas_fee: fr_to_dec(&gas_fee),
        fee_note_public_key: dec_pair(&fee_note_public_key),
    })
}
