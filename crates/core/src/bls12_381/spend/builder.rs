//! Spends built from the account's notes, checked against their circuit's rules.

use core::fmt;

use ark_ff::Zero;
use zeroize::Zeroizing;

use super::encoding::{
    AggregationEffects, BoundSpend, InvalidEffects, MAX_FEE_RATE, NotesRootName, PROOF_POINTS_LEN,
    SpendEffects, SpendSize, SpendTarget, WithdrawalEffects, bind_spend, encode_records,
};
use super::witness_input::{WitnessInput, push_value};
use crate::bls12_381::delivery::delivery_word;
use crate::bls12_381::field::{Fr, fr_to_be_32};
use crate::bls12_381::hash_ownership::{
    DeliveredNote, InvalidNote, NullifierKey, SpendKey, delivered_note, field_from_u128,
    shared_secret_field,
};
use crate::bls12_381::notes_mmr::NotePath;
use crate::mlkem_delivery::{ANNOUNCEMENT_LEN, MAX_AMOUNT, NOTE_SLOTS, NoteSlot, SHORT_RECORD_LEN};
use crate::protocol::field::from_be_bytes_mod;

/// The outputs of an aggregation, the fee note not counted.
const OUTPUTS: usize = NOTE_SLOTS - 1;

/// Why a spend was not built. No message holds an amount or a secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SpendError {
    /// A note secret or amount that no note has.
    Note(InvalidNote),
    /// No input note was added.
    NoInputs,
    /// More input notes than the circuit has slots.
    TooManyInputs,
    /// The same note twice.
    RepeatedInput,
    /// The path does not lead from the note to the notes root: the note is of another
    /// account, secret, amount or token, or the path is for another root.
    NoteNotUnderRoot,
    /// Slot 3 is the protocol fee note's.
    FeeSlot,
    /// Two output notes, or an output and the fee note, have one owner hash: each
    /// needs a note secret of its own.
    RepeatedOwnerHash,
    /// The outputs and the protocol fee do not add up to the inputs.
    Unbalanced,
    /// The owner is 0, which nobody can spend.
    NoOwner,
    /// The fee note is missing, is not of the protocol fee, or is set when the fee is 0.
    FeeNote,
    /// The slot has a note and no record, a record and no note, or a record of a size
    /// that no wallet opens there.
    Record {
        /// The note slot.
        slot: usize,
    },
    /// A withdrawal creates no notes.
    WithdrawalHasOutputs,
    /// A version, fee rate or network fee that no spend has.
    Effects(InvalidEffects),
}

impl fmt::Display for SpendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Note(error) => return error.fmt(f),
            Self::NoInputs => "a spend needs an input note",
            Self::TooManyInputs => "the circuit has no input slot left",
            Self::RepeatedInput => "the note is already an input",
            Self::NoteNotUnderRoot => "the path does not lead from the note to the notes root",
            Self::FeeSlot => "slot 3 is the protocol fee note's",
            Self::RepeatedOwnerHash => "two output notes have one owner hash",
            Self::Unbalanced => "the outputs and the protocol fee do not add up to the inputs",
            Self::NoOwner => "a note needs an owner",
            Self::FeeNote => "a fee note of the protocol fee is needed, and none when it is 0",
            Self::Record { slot } => {
                return write!(
                    f,
                    "slot {slot} needs a record that opens there, and none without a note"
                );
            }
            Self::WithdrawalHasOutputs => "a withdrawal creates no notes",
            Self::Effects(error) => return error.fmt(f),
        })
    }
}

impl std::error::Error for SpendError {}

impl From<InvalidNote> for SpendError {
    fn from(error: InvalidNote) -> Self {
        Self::Note(error)
    }
}

impl From<InvalidEffects> for SpendError {
    fn from(error: InvalidEffects) -> Self {
        Self::Effects(error)
    }
}

/// What every spend states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpendTerms {
    /// The pool.
    pub target: SpendTarget,
    /// The circuit version, from 1.
    pub version: u16,
    /// The circuit's input slots.
    pub size: SpendSize,
    /// The token of every note.
    pub token: u32,
    /// The notes root every path leads to.
    pub notes_root: Fr,
}

struct Input {
    note: DeliveredNote,
    amount: Zeroizing<u128>,
    path: NotePath,
    nullifier: Fr,
}

struct Output {
    note: DeliveredNote,
    pk_hash: Fr,
    amount: Zeroizing<u128>,
}

struct FeeNote {
    secret: Zeroizing<[u8; 32]>,
    amount: Zeroizing<u128>,
}

/// The protocol fee on `leaving`, the sum of the outputs that go to another owner:
/// `floor(leaving * fee_rate / 1000)`.
///
/// Refuses a rate above [`MAX_FEE_RATE`] and a sum that three outputs cannot reach.
pub fn protocol_fee(leaving: u128, fee_rate: u16) -> Result<u128, InvalidEffects> {
    if fee_rate > MAX_FEE_RATE {
        return Err(InvalidEffects("fee rate"));
    }
    if leaving > MAX_AMOUNT * OUTPUTS as u128 {
        return Err(InvalidEffects("amount"));
    }
    // Long division by 1000, one bit at a time: 3 * 2^96 * 1000 has 108 bits.
    let product = leaving * u128::from(fee_rate);
    let (mut quotient, mut remainder) = (0_u128, 0_u32);
    for bit in (0..108).rev() {
        remainder = (remainder << 1) | (product >> bit) as u32 & 1;
        let fits = 999_u32.wrapping_sub(remainder) >> 31;
        remainder -= 1000 * fits;
        quotient = (quotient << 1) | u128::from(fits);
    }
    Ok(quotient)
}

/// Builds one spend.
///
/// Add the input notes, then finish with [`SpendBuilder::withdrawal`], or set the
/// output notes and their records and finish with [`SpendBuilder::aggregation`].
/// Every rule of the circuit is checked before a proof is attempted. The slots left
/// over are padding, which looks like any other slot on chain.
///
/// The builder cannot tell whether a note will be found, so the caller makes sure that:
///
/// - each record was made for its note: this owner, note secret, amount and token, and
///   for a short record this note id;
/// - self records use the pool, the chain and [`SpendBuilder::first_nullifier`];
/// - a payee's `pkHash` and view key come from one address record;
/// - the fee rate, fee owner and fee view key are the pool's current ones;
/// - the notes root is one the pool holds, and no output's note id is in the pool.
///
/// The first note added goes into slot 0. Its nullifier keys the account's own
/// records ([`SpendBuilder::first_nullifier`]). When a payment is proved again, add
/// the first attempt's first note first, until a final block holds its nullifier.
///
/// Keys, note secrets and amounts are erased on drop.
pub struct SpendBuilder {
    spend_key: SpendKey,
    pk_hash: Fr,
    nullifier_key: NullifierKey,
    terms: SpendTerms,
    /// Never grown, so that no old buffer keeps a secret.
    inputs: Vec<Input>,
    outputs: Vec<Option<Output>>,
    fee_note: Option<Box<FeeNote>>,
    records: [Vec<u8>; NOTE_SLOTS],
}

impl SpendBuilder {
    /// A spend of notes that `spend_key` owns.
    pub fn new(spend_key: &SpendKey, terms: SpendTerms) -> Self {
        Self {
            pk_hash: spend_key.pk_hash(),
            nullifier_key: spend_key.nullifier_key(),
            spend_key: spend_key.duplicate(),
            terms,
            inputs: Vec::with_capacity(terms.size.inputs()),
            outputs: (0..OUTPUTS).map(|_| None).collect(),
            fee_note: None,
            records: Default::default(),
        }
    }

    /// Adds a note to spend, from its note secret and amount, with its path to the
    /// notes root.
    pub fn add_input(
        &mut self,
        note_secret: &[u8; 32],
        amount: u128,
        path: NotePath,
    ) -> Result<(), SpendError> {
        if self.inputs.len() == self.terms.size.inputs() {
            return Err(SpendError::TooManyInputs);
        }
        let note = delivered_note(self.pk_hash, note_secret, amount, self.terms.token)?;
        if path.root(note.note_id) != self.terms.notes_root {
            return Err(SpendError::NoteNotUnderRoot);
        }
        let nullifier = self.nullifier_key.nullifier(note.note_id);
        if self.inputs.iter().any(|input| input.nullifier == nullifier) {
            return Err(SpendError::RepeatedInput);
        }
        self.inputs.push(Input {
            note,
            amount: Zeroizing::new(amount),
            path,
            nullifier,
        });
        Ok(())
    }

    /// The nullifier of the first note added.
    pub fn first_nullifier(&self) -> Option<Fr> {
        self.inputs.first().map(|input| input.nullifier)
    }

    /// The sum of the input notes.
    pub fn total(&self) -> u128 {
        self.inputs.iter().map(|input| *input.amount).sum()
    }

    /// Sets the note of `slot`, 0 to 2, for the owner `pk_hash`, and returns its note
    /// id. The note secret comes from the slot's record. A slot set before is replaced
    /// and its record dropped, so set the record after the note.
    pub fn set_output(
        &mut self,
        slot: NoteSlot,
        pk_hash: Fr,
        note_secret: &[u8; 32],
        amount: u128,
    ) -> Result<Fr, SpendError> {
        let output = self
            .outputs
            .get_mut(slot.index())
            .ok_or(SpendError::FeeSlot)?;
        if pk_hash.is_zero() {
            return Err(SpendError::NoOwner);
        }
        let note = delivered_note(pk_hash, note_secret, amount, self.terms.token)?;
        let note_id = note.note_id;
        *output = Some(Output {
            note,
            pk_hash,
            amount: Zeroizing::new(amount),
        });
        self.records[slot.index()].clear();
        Ok(note_id)
    }

    /// Sets the protocol fee note from the record of slot 3: its note secret and the
    /// amount the record was made for, which must still be [`SpendBuilder::protocol_fee`]
    /// when the aggregation is finished. No fee note is set when that is 0. It drops the
    /// record of slot 3, so set the record after the note.
    pub fn set_fee_note(&mut self, note_secret: &[u8; 32], amount: u128) -> Result<(), SpendError> {
        let _ = Zeroizing::new(shared_secret_field(note_secret)?);
        self.fee_note = Some(Box::new(FeeNote {
            secret: Zeroizing::new(*note_secret),
            amount: Zeroizing::new(amount),
        }));
        self.records[NOTE_SLOTS - 1].clear();
        Ok(())
    }

    /// Sets the record that delivers the note of `slot`: an announcement, or in slots 0
    /// to 2 a short record. The builder does not check that it opens to that note.
    pub fn set_record(&mut self, slot: NoteSlot, record: &[u8]) -> Result<(), SpendError> {
        let slot = slot.index();
        let short = record.len() == SHORT_RECORD_LEN && slot < OUTPUTS;
        if record.len() != ANNOUNCEMENT_LEN && !short {
            return Err(SpendError::Record { slot });
        }
        self.records[slot] = record.to_vec();
        Ok(())
    }

    /// The protocol fee on the outputs set so far: those to the spender's own `pkHash`
    /// pay none.
    pub fn protocol_fee(&self, fee_rate: u16) -> Result<u128, SpendError> {
        let leaving = self
            .outputs
            .iter()
            .flatten()
            .filter(|output| output.pk_hash != self.pk_hash);
        Ok(protocol_fee(
            leaving.map(|output| *output.amount).sum(),
            fee_rate,
        )?)
    }

    /// The nullifier of every slot, padding included.
    fn nullifiers(&self) -> Result<Vec<Fr>, SpendError> {
        let first = self.first_nullifier().ok_or(SpendError::NoInputs)?;
        let real = self.inputs.iter().map(|input| input.nullifier);
        let padding = (self.inputs.len()..self.terms.size.inputs())
            .map(|slot| self.nullifier_key.padding_nullifier(first, slot as u32))
            .map(|nullifier| nullifier.expect("a slot from 1 to 9"));
        Ok(real.chain(padding).collect())
    }

    /// Finishes an aggregation at the pool's current fee rate and fee owner.
    pub fn aggregation(&self, fee_rate: u16, fee_pk_hash: Fr) -> Result<PreparedSpend, SpendError> {
        let nullifiers = self.nullifiers()?;
        let fee = self.protocol_fee(fee_rate)?;
        let outputs = self.outputs.iter().flatten();
        if outputs.map(|output| *output.amount).sum::<u128>() + fee != self.total() {
            return Err(SpendError::Unbalanced);
        }
        let fee_note = match &self.fee_note {
            None if fee == 0 => None,
            Some(_) if fee != 0 && fee_pk_hash.is_zero() => return Err(SpendError::NoOwner),
            Some(set) if fee != 0 && *set.amount == fee => Some(delivered_note(
                fee_pk_hash,
                &set.secret,
                fee,
                self.terms.token,
            )?),
            _ => return Err(SpendError::FeeNote),
        };

        let notes: [Option<&DeliveredNote>; NOTE_SLOTS] = core::array::from_fn(|slot| {
            let output = self.outputs.get(slot).map(Option::as_ref);
            output.map_or(fee_note.as_ref(), |output| output.map(|o| &o.note))
        });
        let repeated = |slot: usize| {
            let earlier = notes[..slot].iter().flatten();
            notes[slot].is_some_and(|note| {
                earlier
                    .into_iter()
                    .any(|other| other.owner_hash == note.owner_hash)
            })
        };
        if (1..NOTE_SLOTS).any(repeated) {
            return Err(SpendError::RepeatedOwnerHash);
        }
        let mut note_ids = [Fr::from(0_u8); NOTE_SLOTS];
        let mut delivery_words = note_ids;
        for (slot, record) in self.records.iter().enumerate() {
            if notes[slot].is_some() == record.is_empty() {
                return Err(SpendError::Record { slot });
            }
            if let Some(note) = notes[slot] {
                note_ids[slot] = note.note_id;
                delivery_words[slot] = delivery_word(record);
            }
        }
        let records = encode_records(&self.records.each_ref().map(Vec::as_slice))
            .expect("set_record checks each length");

        let effects = SpendEffects::Aggregation(AggregationEffects {
            version: self.terms.version,
            notes_root: self.terms.notes_root,
            fee_rate,
            fee_pk_hash,
            note_ids,
            delivery_words,
        });
        let bound = bind_spend(&self.terms.target, &nullifiers, &effects)?;

        let zero = Fr::from(0_u8);
        let outputs = || self.outputs.iter().map(Option::as_ref);
        let mut input = self.shared_input(3 * OUTPUTS + NOTE_SLOTS + 3);
        input.list("outputPkHashes", outputs(), |out, output| {
            push_value(out, output.map_or(&zero, |output| &output.pk_hash));
        });
        input.list("outputSharedSecrets", outputs(), |out, output| {
            push_value(out, output.map_or(&zero, |o| &o.note.shared_secret));
        });
        input.list("outputAmounts", outputs(), |out, output| {
            let amount = output.map_or(0, |output| *output.amount);
            push_value(out, &Zeroizing::new(field_from_u128(amount)));
        });
        input.value(
            "feeSharedSecret",
            fee_note.as_ref().map_or(&zero, |note| &note.shared_secret),
        );
        input.list("deliveryWords", &delivery_words, push_value);
        input.value("feeRate", &Fr::from(fee_rate));
        input.value("feePkHash", &fee_pk_hash);
        Ok(PreparedSpend::new(nullifiers, bound, records, input))
    }

    /// Finishes a withdrawal of every input note, whole, to `destination`. The pool
    /// takes `network_fee` and its own fee out of the amount.
    pub fn withdrawal(
        &self,
        destination: [u8; 20],
        network_fee: u128,
        payout_gas: u32,
    ) -> Result<PreparedSpend, SpendError> {
        let nullifiers = self.nullifiers()?;
        if self.outputs.iter().any(Option::is_some)
            || self.fee_note.is_some()
            || self.records.iter().any(|record| !record.is_empty())
        {
            return Err(SpendError::WithdrawalHasOutputs);
        }
        let effects = SpendEffects::Withdrawal(WithdrawalEffects {
            version: self.terms.version,
            notes_root: self.terms.notes_root,
            amount: self.total(),
            token: self.terms.token,
            destination,
            network_fee,
            payout_gas,
        });
        let bound = bind_spend(&self.terms.target, &nullifiers, &effects)?;
        let mut input = self.shared_input(3);
        input.value("destination", &from_be_bytes_mod(&destination));
        input.value("networkFee", &field_from_u128(network_fee));
        input.value("payoutGas", &Fr::from(payout_gas));
        Ok(PreparedSpend::new(nullifiers, bound, Vec::new(), input))
    }

    /// The inputs both circuits have, with room for `more` values and `x`.
    fn shared_input(&self, more: usize) -> WitnessInput {
        /// The values of one slot: an amount, a secret and a path.
        const SLOT_VALUES: usize = 2 + 3 * 6 + 12 * 9 + 3 * 6;
        let slots = self.terms.size.inputs();
        let zero = Fr::from(0_u8);
        let inputs = || (0..slots).map(|slot| self.inputs.get(slot));
        let mut input = WitnessInput::with_capacity(24, slots * SLOT_VALUES + more + 4);
        input.value("spendKey", self.spend_key.field());
        input.value("notesRoot", &self.terms.notes_root);
        input.value("token", &field_from_u128(u128::from(self.terms.token)));
        input.list("inputAmounts", inputs(), |out, note| {
            let amount = note.map_or(0, |note| *note.amount);
            push_value(out, &Zeroizing::new(field_from_u128(amount)));
        });
        input.list("inputSharedSecrets", inputs(), |out, note| {
            push_value(out, note.map_or(&zero, |note| &note.note.shared_secret));
        });
        let empty = NotePath::default();
        let paths: Vec<&NotePath> = inputs()
            .map(|note| note.map_or(&empty, |note| &note.path))
            .collect();
        input.paths(&paths);
        input
    }
}

/// A secret and an amount as the circuit input writes them.
#[cfg(feature = "leakage")]
pub(crate) fn leakage_input(secret: &Fr, amount: u128) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(160));
    push_value(&mut text, secret);
    push_value(&mut text, &Zeroizing::new(field_from_u128(amount)));
    text
}

impl fmt::Debug for SpendBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpendBuilder")
            .field("terms", &self.terms)
            .finish_non_exhaustive()
    }
}

/// A spend ready to prove, and the arguments of the pool call that sends it.
pub struct PreparedSpend {
    nullifiers: Vec<Fr>,
    bound: BoundSpend,
    records: Vec<u8>,
    circuit_input: Zeroizing<String>,
}

impl PreparedSpend {
    fn new(
        nullifiers: Vec<Fr>,
        bound: BoundSpend,
        records: Vec<u8>,
        mut input: WitnessInput,
    ) -> Self {
        input.value("x", &bound.binding.x);
        Self {
            nullifiers,
            bound,
            records,
            circuit_input: input.finish(),
        }
    }

    /// The nullifier of every input slot, in order.
    pub fn nullifiers(&self) -> &[Fr] {
        &self.nullifiers
    }

    /// The effects, spend id, words and public signals.
    pub fn bound(&self) -> &BoundSpend {
        &self.bound
    }

    /// The input of the circuit as JSON. It holds the spend key and the notes'
    /// secrets: give it to the prover on this device only, and never store it.
    pub fn circuit_input(&self) -> &str {
        &self.circuit_input
    }

    /// The pool's `proof` argument: the three points, the commitment, the notes
    /// root's name and the records.
    pub fn proof_bytes(&self, points: &[u8; PROOF_POINTS_LEN], root: NotesRootName) -> Vec<u8> {
        let mut out = Vec::with_capacity(PROOF_POINTS_LEN + 32 + 5 + self.records.len());
        out.extend(points);
        out.extend(fr_to_be_32(&self.bound.binding.commitment));
        out.extend(root.to_bytes());
        out.extend(&self.records);
        out
    }
}

impl fmt::Debug for PreparedSpend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedSpend")
            .field("nullifiers", &self.nullifiers)
            .field("bound", &self.bound)
            .finish_non_exhaustive()
    }
}
