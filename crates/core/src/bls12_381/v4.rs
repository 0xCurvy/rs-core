//! Inputs of Curvy's v4 circuits: withdrawal, aggregation and portal recovery of
//! hash-owned notes ([`super::hash_ownership`]).
//!
//! The spend secret `sk` authorizes each of them inside the circuit, so nothing
//! is signed. A builder checks what the circuit checks before a proof is
//! attempted, fills the unused note slots, and returns the circuit's input as
//! the JSON a prover takes.
//!
//! | Builder | Circuit | Contract call |
//! |---|---|---|
//! | [`build_withdrawal`] | `VerifyWithdrawalV4Bound(maxInputs, 30)` | `submitWithdrawalRequest` |
//! | [`build_aggregation`] | `VerifyAggregationV4Bound(maxInputs, maxOutputs, 30, 6)` | `submitAggregationRequest` |
//! | [`build_portal_recovery`] | `VerifyPortalRecoveryV4Bound()` | a portal's `recover` |
//!
//! Each proof is bound to its calldata words ([`super::calldata`]):
//! `CurvyAggregatorAlphaV4` reads its words from the call, a portal builds its own
//! from its arguments, its chain and address, and the call.
//!
//! # Unused slots
//!
//! A circuit has a fixed number of slots. An unused one holds a note of amount
//! zero that belongs to the spender. Its nullifier, or note id, still goes on
//! chain, where a repeated one is refused, so the builders draw a fresh shared
//! secret for each from the system generator.

use core::fmt;

use ark_ff::PrimeField;
use serde::Serialize;
use sha3::{Digest, Keccak256};
use zeroize::Zeroizing;

use super::calldata::{CalldataBinding, bind_calldata};
use super::field::{Fr, fr_from_be_32_checked, fr_to_dec};
use super::hash_ownership::{SpendSecret, note_id, owner_hash};
use super::imt::{InclusionProof, NOTES_TREE_DEPTH, verify_proof_at_depth};
use crate::account_secret::{RandomnessError, fill_random};
use crate::mlkem_delivery::MAX_AMOUNT;

/// Depth of the per-token gas-fee tree, whose leaf index is the token id.
pub const GAS_FEE_TREE_DEPTH: usize = 6;
/// The most input slots, and the most output slots with the fee note, a v4
/// circuit has.
pub const MAX_NOTE_SLOTS: usize = 255;
/// The largest protocol fee rate, in parts per thousand.
pub const MAX_PROTOCOL_FEE_PER_THOUSAND: u32 = 1000;

/// Why a v4 circuit input was not built.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum V4InputError {
    /// The circuit's slot counts are out of range: 2 to [`MAX_NOTE_SLOTS`] inputs,
    /// 1 to `MAX_NOTE_SLOTS - 1` outputs.
    InvalidCircuitSize,
    /// A spend needs at least one note.
    NoInputs,
    /// More notes than the circuit has input slots.
    TooManyInputs { count: usize, max: usize },
    /// More notes than the circuit has output slots.
    TooManyOutputs { count: usize, max: usize },
    /// An input or output note of amount zero, or above [`MAX_AMOUNT`].
    AmountOutOfRange,
    /// The gas fee is above [`MAX_AMOUNT`].
    GasFeeOutOfRange,
    /// The protocol fee rate is above [`MAX_PROTOCOL_FEE_PER_THOUSAND`].
    ProtocolFeeOutOfRange,
    /// The same note twice.
    RepeatedInput,
    /// Two output notes, or an output and the fee note, with one owner hash: each
    /// needs its own shared secret.
    RepeatedOwnerHash,
    /// The path of input note `input` does not lead from its note id to the notes
    /// root. The note is of another owner, amount or token, or the path is stale.
    NoteNotInTree { input: usize },
    /// The token's gas fee is not in the gas-fee tree under the given root.
    GasFeeNotInTree,
    /// The fee note's amount is not the gas fee plus the protocol fee.
    WrongFee { expected: u128 },
    /// The outputs and the fee note do not add up to the inputs.
    Unbalanced { inputs: u128, outputs: u128 },
    /// The spend secret and blinding do not open the portal's owner hash.
    OwnerHashMismatch,
    /// The system generator failed.
    Randomness(RandomnessError),
}

impl fmt::Display for V4InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCircuitSize => f.write_str("no v4 circuit has these slot counts"),
            Self::NoInputs => f.write_str("a spend needs at least one note"),
            Self::TooManyInputs { count, max } => {
                write!(f, "{count} input notes exceed the circuit's {max} slots")
            }
            Self::TooManyOutputs { count, max } => {
                write!(f, "{count} output notes exceed the circuit's {max} slots")
            }
            Self::AmountOutOfRange => {
                f.write_str("a note amount must be above zero and below 2^96")
            }
            Self::GasFeeOutOfRange => f.write_str("the gas fee must be below 2^96"),
            Self::ProtocolFeeOutOfRange => {
                f.write_str("the protocol fee is above 1000 per thousand")
            }
            Self::RepeatedInput => f.write_str("the same note is spent twice"),
            Self::RepeatedOwnerHash => f.write_str("two output notes have one owner hash"),
            Self::NoteNotInTree { input } => {
                write!(
                    f,
                    "input note {input} is not in the tree under the notes root"
                )
            }
            Self::GasFeeNotInTree => {
                f.write_str("the token's gas fee is not in the tree under the gas-fee root")
            }
            Self::WrongFee { expected } => write!(f, "the fee note must hold {expected}"),
            Self::Unbalanced { inputs, outputs } => {
                write!(f, "the inputs hold {inputs}, the outputs and fee {outputs}")
            }
            Self::OwnerHashMismatch => {
                f.write_str("the spend secret and blinding do not open the portal's owner hash")
            }
            Self::Randomness(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for V4InputError {}

impl From<RandomnessError> for V4InputError {
    fn from(error: RandomnessError) -> Self {
        Self::Randomness(error)
    }
}

/// A note the spender owns, and its path in the notes tree.
#[derive(Clone)]
pub struct SpendNote {
    /// The note's shared secret, from its delivery.
    pub shared_secret: Fr,
    /// The amount.
    pub amount: u128,
    /// The note's position in the notes tree.
    pub leaf_index: u64,
    /// Its sibling at each of the tree's 30 levels, from the leaf up.
    pub siblings: Vec<Fr>,
}

/// A note an aggregation creates.
#[derive(Clone)]
pub struct OutputNote {
    /// The recipient's `pkHash`.
    pub pk_hash: Fr,
    /// The shared secret the note's delivery carries.
    pub shared_secret: Fr,
    /// The amount.
    pub amount: u128,
}

/// The notes and terms of a withdrawal.
pub struct WithdrawalRequest<'a> {
    /// The owner of every input note.
    pub spend_secret: &'a SpendSecret,
    /// The notes, withdrawn whole.
    pub inputs: &'a [SpendNote],
    /// The notes' token.
    pub token_id: u32,
    /// The notes root the paths lead to.
    pub notes_root: Fr,
    /// The address that is paid.
    pub destination: [u8; 20],
    /// The circuit's input slots.
    pub max_inputs: usize,
}

/// The notes and terms of an aggregation.
pub struct AggregationRequest<'a> {
    /// The owner of every input note.
    pub spend_secret: &'a SpendSecret,
    /// The notes spent.
    pub inputs: &'a [SpendNote],
    /// The token of every note.
    pub token_id: u32,
    /// The notes root the paths lead to.
    pub notes_root: Fr,
    /// The notes created, change included. One to the spender's own `pkHash` pays
    /// no protocol fee.
    pub outputs: &'a [OutputNote],
    /// The protocol fee recipient's note, of [`aggregation_fee`].
    pub fee_note: &'a OutputNote,
    /// The token's leaf in the gas-fee tree.
    pub gas_fee: u128,
    /// The leaf's sibling at each of the tree's 6 levels, from the leaf up.
    pub gas_fee_siblings: &'a [Fr],
    /// The gas-fee root the contract accepts.
    pub gas_fee_root: Fr,
    /// The contract's protocol fee rate.
    pub protocol_fee_per_thousand: u32,
    /// The deliveries of the output notes and the fee note, one
    /// [`crate::mlkem_delivery`] item each, as they are posted.
    pub deliveries: &'a [Vec<u8>],
    /// The circuit's input slots.
    pub max_inputs: usize,
    /// The circuit's output slots, the fee note not counted.
    pub max_outputs: usize,
}

/// A spend, or a portal recovery, as the prover and the contract take it.
pub struct BoundSpend {
    /// The circuit's input as JSON. It holds the spend secret.
    pub circuit_input: Zeroizing<String>,
    /// The words the contract is posted. A portal builds a recovery's itself.
    pub words: Vec<Fr>,
    /// The proof's public signals are `[commitment, y, x]`; the contract is posted
    /// the commitment.
    pub binding: CalldataBinding,
}

impl fmt::Debug for BoundSpend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundSpend")
            .field("words", &self.words)
            .field("binding", &self.binding)
            .finish_non_exhaustive()
    }
}

/// The recovery a portal's `recover` performs, which its proof is bound to.
///
/// The proof has no nonce: it stays valid for this token and recipient, and whoever
/// has read it from the chain can submit it again. Funds of the same token that reach
/// the portal later can then be sent to `to`, and nowhere else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortalRecoveryCall {
    /// The portal's chain.
    pub chain_id: u64,
    /// The portal.
    pub portal: [u8; 20],
    /// The token moved, all of it, as the call names it: `address(0)` and `0xEeee…EEeE`
    /// both mean the native coin, but are different words.
    pub token: [u8; 20],
    /// The recipient.
    pub to: [u8; 20],
}

/// Input of `VerifyWithdrawalV4Bound`.
#[derive(Serialize)]
struct WithdrawalInput<'a> {
    #[serde(rename = "inputNotes")]
    input_notes: Vec<[String; 4]>,
    #[serde(rename = "inputNoteInclusionProofs")]
    input_note_inclusion_proofs: Vec<Vec<String>>,
    sk: &'a str,
    #[serde(rename = "notesRoot")]
    notes_root: String,
    #[serde(rename = "tokenId")]
    token_id: String,
    #[serde(rename = "destinationAddress")]
    destination_address: String,
    x: String,
}

/// Input of `VerifyAggregationV4Bound`.
#[derive(Serialize)]
struct AggregationInput<'a> {
    #[serde(rename = "inputNotes")]
    input_notes: Vec<[String; 4]>,
    #[serde(rename = "inputNoteInclusionProofs")]
    input_note_inclusion_proofs: Vec<Vec<String>>,
    #[serde(rename = "outputNotes")]
    output_notes: Vec<[String; 4]>,
    #[serde(rename = "feeNote")]
    fee_note: [String; 4],
    sk: &'a str,
    #[serde(rename = "gasFee")]
    gas_fee: String,
    #[serde(rename = "gasFeeSiblings")]
    gas_fee_siblings: Vec<String>,
    #[serde(rename = "notesRoot")]
    notes_root: String,
    #[serde(rename = "protocolFeePerThousand")]
    protocol_fee_per_thousand: String,
    #[serde(rename = "commitPendingNotesGasFeeRoot")]
    commit_pending_notes_gas_fee_root: String,
    #[serde(rename = "feeNotePkHash")]
    fee_note_pk_hash: String,
    #[serde(rename = "deliveryHash")]
    delivery_hash: String,
    x: String,
}

/// Input of `VerifyPortalRecoveryV4Bound`.
#[derive(Serialize)]
struct PortalRecoveryInput<'a> {
    sk: &'a str,
    blinding: &'a str,
    #[serde(rename = "ownerHash")]
    owner_hash: String,
    #[serde(rename = "chainId")]
    chain_id: String,
    portal: String,
    token: String,
    to: String,
    x: String,
}

fn to_json(input: &impl Serialize) -> Zeroizing<String> {
    Zeroizing::new(serde_json::to_string(input).expect("a struct of strings always serializes"))
}

fn spend_secret_dec(spend_secret: &SpendSecret) -> Zeroizing<String> {
    let sk =
        fr_from_be_32_checked(&spend_secret.to_bytes()[..]).expect("a spend secret is below r");
    Zeroizing::new(fr_to_dec(&sk))
}

fn address_field(address: &[u8; 20]) -> Fr {
    Fr::from_be_bytes_mod_order(address)
}

/// The shared secret of an unused slot: 240 random bits, as a delivery's.
fn random_shared_secret() -> Result<Fr, V4InputError> {
    let mut bytes = Zeroizing::new([0_u8; 30]);
    fill_random(&mut bytes[..])?;
    Ok(Fr::from_be_bytes_mod_order(&bytes[..]))
}

fn check_amount(amount: u128) -> Result<(), V4InputError> {
    if (1..=MAX_AMOUNT).contains(&amount) {
        Ok(())
    } else {
        Err(V4InputError::AmountOutOfRange)
    }
}

/// The circuit's `HashNote`: `[pkHash, sharedSecret, amount, token]`.
fn flat_note(pk_hash: &Fr, shared_secret: &Fr, amount: u128, token_id: u32) -> [String; 4] {
    [
        fr_to_dec(pk_hash),
        fr_to_dec(shared_secret),
        amount.to_string(),
        token_id.to_string(),
    ]
}

fn id_of(owner_hash: Fr, amount: u128, token_id: u32) -> Fr {
    note_id(owner_hash, Fr::from(amount), Fr::from(token_id))
}

/// The input slots of a spend, unused ones filled.
struct InputSlots {
    notes: Vec<[String; 4]>,
    proofs: Vec<Vec<String>>,
    nullifiers: Vec<Fr>,
    total: u128,
}

fn fill_input_slots(
    spend_secret: &SpendSecret,
    inputs: &[SpendNote],
    token_id: u32,
    notes_root: Fr,
    max_inputs: usize,
    shared_secret: &mut impl FnMut() -> Result<Fr, V4InputError>,
) -> Result<InputSlots, V4InputError> {
    if !(2..=MAX_NOTE_SLOTS).contains(&max_inputs) {
        return Err(V4InputError::InvalidCircuitSize);
    }
    if inputs.is_empty() {
        return Err(V4InputError::NoInputs);
    }
    if inputs.len() > max_inputs {
        return Err(V4InputError::TooManyInputs {
            count: inputs.len(),
            max: max_inputs,
        });
    }

    let pk_hash = spend_secret.pk_hash();
    let nullifier_key = spend_secret.nullifier_key();
    let mut slots = InputSlots {
        notes: Vec::with_capacity(max_inputs),
        proofs: Vec::with_capacity(max_inputs),
        nullifiers: Vec::with_capacity(max_inputs),
        total: 0,
    };
    for (input, note) in inputs.iter().enumerate() {
        check_amount(note.amount)?;
        let id = id_of(
            owner_hash(pk_hash, note.shared_secret),
            note.amount,
            token_id,
        );
        let proof = InclusionProof {
            leaf: id,
            index: usize::try_from(note.leaf_index)
                .map_err(|_| V4InputError::NoteNotInTree { input })?,
            siblings: note.siblings.clone(),
            root: notes_root,
        };
        if !verify_proof_at_depth(&proof, NOTES_TREE_DEPTH) {
            return Err(V4InputError::NoteNotInTree { input });
        }
        let nullifier = nullifier_key.nullifier(id);
        if slots.nullifiers.contains(&nullifier) {
            return Err(V4InputError::RepeatedInput);
        }
        let mut path = vec![note.leaf_index.to_string()];
        path.extend(note.siblings.iter().map(fr_to_dec));
        slots.notes.push(flat_note(
            &pk_hash,
            &note.shared_secret,
            note.amount,
            token_id,
        ));
        slots.proofs.push(path);
        slots.nullifiers.push(nullifier);
        slots.total += note.amount;
    }
    // The circuit skips the path of a zero amount.
    for _ in inputs.len()..max_inputs {
        let secret = shared_secret()?;
        slots.notes.push(flat_note(&pk_hash, &secret, 0, token_id));
        slots
            .proofs
            .push(vec!["0".to_owned(); NOTES_TREE_DEPTH + 1]);
        slots.nullifiers.push(nullifier_key.nullifier(id_of(
            owner_hash(pk_hash, secret),
            0,
            token_id,
        )));
    }
    Ok(slots)
}

fn bind(words: &[Fr]) -> CalldataBinding {
    bind_calldata(words).expect("a v4 spend has at most 516 words")
}

/// The input of a withdrawal. Its words are
/// `[withdrawnAmount, nullifiers…, notesRoot, destination, tokenId]`.
pub fn build_withdrawal(request: &WithdrawalRequest<'_>) -> Result<BoundSpend, V4InputError> {
    build_withdrawal_with(request, &mut random_shared_secret)
}

fn build_withdrawal_with(
    request: &WithdrawalRequest<'_>,
    shared_secret: &mut impl FnMut() -> Result<Fr, V4InputError>,
) -> Result<BoundSpend, V4InputError> {
    let slots = fill_input_slots(
        request.spend_secret,
        request.inputs,
        request.token_id,
        request.notes_root,
        request.max_inputs,
        shared_secret,
    )?;
    let destination = address_field(&request.destination);

    let mut words = vec![Fr::from(slots.total)];
    words.extend_from_slice(&slots.nullifiers);
    words.extend([request.notes_root, destination, Fr::from(request.token_id)]);
    let binding = bind(&words);

    let circuit_input = to_json(&WithdrawalInput {
        input_notes: slots.notes,
        input_note_inclusion_proofs: slots.proofs,
        sk: &spend_secret_dec(request.spend_secret),
        notes_root: fr_to_dec(&request.notes_root),
        token_id: request.token_id.to_string(),
        destination_address: fr_to_dec(&destination),
        x: fr_to_dec(&binding.x),
    });
    Ok(BoundSpend {
        circuit_input,
        words,
        binding,
    })
}

/// The amount of an aggregation's fee note: the gas fee, plus `spent` times the
/// rate, rounded down. `spent` is what the outputs to other owners hold.
///
/// It does not depend on the change, so a payer computes it first, then the
/// change, then the deliveries.
pub fn aggregation_fee(
    spent: u128,
    gas_fee: u128,
    protocol_fee_per_thousand: u32,
) -> Result<u128, V4InputError> {
    if protocol_fee_per_thousand > MAX_PROTOCOL_FEE_PER_THOUSAND {
        return Err(V4InputError::ProtocolFeeOutOfRange);
    }
    if gas_fee > MAX_AMOUNT {
        return Err(V4InputError::GasFeeOutOfRange);
    }
    let protocol_fee = spent
        .checked_mul(u128::from(protocol_fee_per_thousand))
        .ok_or(V4InputError::AmountOutOfRange)?
        / 1000;
    Ok(gas_fee + protocol_fee)
}

/// The word an aggregation carries for its deliveries:
/// `keccak256(abi.encode(bytes[] deliveries)) mod r`.
pub fn delivery_hash<D: AsRef<[u8]>>(deliveries: &[D]) -> Fr {
    let mut keccak = Keccak256::new();
    keccak.update(abi_word(32));
    keccak.update(abi_length(deliveries.len()));
    let mut offset = 32 * deliveries.len();
    for delivery in deliveries {
        keccak.update(abi_length(offset));
        offset += 32 + delivery.as_ref().len().next_multiple_of(32);
    }
    for delivery in deliveries {
        let bytes = delivery.as_ref();
        keccak.update(abi_length(bytes.len()));
        keccak.update(bytes);
        keccak.update(&[0_u8; 32][..bytes.len().next_multiple_of(32) - bytes.len()]);
    }
    Fr::from_be_bytes_mod_order(&keccak.finalize())
}

fn abi_word(value: u64) -> [u8; 32] {
    let mut word = [0_u8; 32];
    word[24..].copy_from_slice(&value.to_be_bytes());
    word
}

fn abi_length(length: usize) -> [u8; 32] {
    abi_word(u64::try_from(length).expect("a length fits in 64 bits"))
}

/// The input of an aggregation. Its words are `[nullifiers…, outputNoteIds…,
/// feeNoteId, deliveryHash, notesRoot, protocolFeePerThousand, gasFeeRoot,
/// feeNotePkHash]`.
///
/// An unused output slot has no delivery: nobody needs to find its note.
pub fn build_aggregation(request: &AggregationRequest<'_>) -> Result<BoundSpend, V4InputError> {
    build_aggregation_with(request, &mut random_shared_secret)
}

fn build_aggregation_with(
    request: &AggregationRequest<'_>,
    shared_secret: &mut impl FnMut() -> Result<Fr, V4InputError>,
) -> Result<BoundSpend, V4InputError> {
    let AggregationRequest {
        spend_secret,
        inputs,
        token_id,
        notes_root,
        outputs,
        fee_note,
        gas_fee,
        gas_fee_siblings,
        gas_fee_root,
        protocol_fee_per_thousand,
        deliveries,
        max_inputs,
        max_outputs,
    } = *request;
    if !(1..MAX_NOTE_SLOTS).contains(&max_outputs) {
        return Err(V4InputError::InvalidCircuitSize);
    }
    if outputs.len() > max_outputs {
        return Err(V4InputError::TooManyOutputs {
            count: outputs.len(),
            max: max_outputs,
        });
    }

    let slots = fill_input_slots(
        spend_secret,
        inputs,
        token_id,
        notes_root,
        max_inputs,
        shared_secret,
    )?;
    let pk_hash = spend_secret.pk_hash();

    let mut spent = 0_u128;
    let mut created = 0_u128;
    for output in outputs {
        check_amount(output.amount)?;
        created += output.amount;
        if output.pk_hash != pk_hash {
            spent += output.amount;
        }
    }
    let expected = aggregation_fee(spent, gas_fee, protocol_fee_per_thousand)?;
    if fee_note.amount != expected {
        return Err(V4InputError::WrongFee { expected });
    }
    if expected > MAX_AMOUNT {
        return Err(V4InputError::AmountOutOfRange);
    }
    if created + expected != slots.total {
        return Err(V4InputError::Unbalanced {
            inputs: slots.total,
            outputs: created + expected,
        });
    }
    let gas_fee_proof = InclusionProof {
        leaf: Fr::from(gas_fee),
        index: token_id as usize,
        siblings: gas_fee_siblings.to_vec(),
        root: gas_fee_root,
    };
    if !verify_proof_at_depth(&gas_fee_proof, GAS_FEE_TREE_DEPTH) {
        return Err(V4InputError::GasFeeNotInTree);
    }

    let mut output_notes = Vec::with_capacity(max_outputs);
    let mut owner_hashes = Vec::with_capacity(max_outputs + 1);
    let mut output_note_ids = Vec::with_capacity(max_outputs + 1);
    let mut add = |pk_hash: Fr, secret: Fr, amount: u128| {
        let owner = owner_hash(pk_hash, secret);
        let repeated = owner_hashes.contains(&owner);
        owner_hashes.push(owner);
        output_note_ids.push(id_of(owner, amount, token_id));
        if repeated {
            Err(V4InputError::RepeatedOwnerHash)
        } else {
            Ok(flat_note(&pk_hash, &secret, amount, token_id))
        }
    };
    for output in outputs {
        output_notes.push(add(output.pk_hash, output.shared_secret, output.amount)?);
    }
    for _ in outputs.len()..max_outputs {
        output_notes.push(add(pk_hash, shared_secret()?, 0)?);
    }
    let fee_note_input = add(fee_note.pk_hash, fee_note.shared_secret, fee_note.amount)?;

    let delivery_hash = delivery_hash(deliveries);
    let mut words = slots.nullifiers;
    words.extend_from_slice(&output_note_ids);
    words.extend([
        delivery_hash,
        notes_root,
        Fr::from(protocol_fee_per_thousand),
        gas_fee_root,
        fee_note.pk_hash,
    ]);
    let binding = bind(&words);

    let circuit_input = to_json(&AggregationInput {
        input_notes: slots.notes,
        input_note_inclusion_proofs: slots.proofs,
        output_notes,
        fee_note: fee_note_input,
        sk: &spend_secret_dec(spend_secret),
        gas_fee: gas_fee.to_string(),
        gas_fee_siblings: gas_fee_siblings.iter().map(fr_to_dec).collect(),
        notes_root: fr_to_dec(&notes_root),
        protocol_fee_per_thousand: protocol_fee_per_thousand.to_string(),
        commit_pending_notes_gas_fee_root: fr_to_dec(&gas_fee_root),
        fee_note_pk_hash: fr_to_dec(&fee_note.pk_hash),
        delivery_hash: fr_to_dec(&delivery_hash),
        x: fr_to_dec(&binding.x),
    });
    Ok(BoundSpend {
        circuit_input,
        words,
        binding,
    })
}

/// The calldata words of a portal recovery, `[recoveryHash, chainId, portal, token, to]`.
/// `recovery_hash` is the portal's `recoveryHash()`.
pub fn portal_recovery_words(recovery_hash: Fr, call: &PortalRecoveryCall) -> [Fr; 5] {
    [
        recovery_hash,
        Fr::from(call.chain_id),
        address_field(&call.portal),
        address_field(&call.token),
        address_field(&call.to),
    ]
}

/// The input of a portal recovery. `portal_owner_blinding` is what the portal
/// record delivers ([`crate::mlkem_delivery`]): 32 big-endian bytes, a 254-bit value.
/// `recovery_hash` is the portal's `recoveryHash()`.
///
/// It needs only the spend secret, the portal record and the chain: no server
/// takes part, and any account can submit the proof.
pub fn build_portal_recovery(
    spend_secret: &SpendSecret,
    portal_owner_blinding: &[u8; 32],
    recovery_hash: Fr,
    call: &PortalRecoveryCall,
) -> Result<BoundSpend, V4InputError> {
    let blinding =
        fr_from_be_32_checked(portal_owner_blinding).ok_or(V4InputError::OwnerHashMismatch)?;
    if owner_hash(spend_secret.pk_hash(), blinding) != recovery_hash {
        return Err(V4InputError::OwnerHashMismatch);
    }
    let words = portal_recovery_words(recovery_hash, call);
    let binding = bind(&words);
    let [owner_hash, chain_id, portal, token, to] = words.each_ref().map(fr_to_dec);
    let circuit_input = to_json(&PortalRecoveryInput {
        sk: &spend_secret_dec(spend_secret),
        blinding: &Zeroizing::new(fr_to_dec(&blinding)),
        owner_hash,
        chain_id,
        portal,
        token,
        to,
        x: fr_to_dec(&binding.x),
    });
    Ok(BoundSpend {
        circuit_input,
        words: words.to_vec(),
        binding,
    })
}

#[cfg(test)]
mod tests;
