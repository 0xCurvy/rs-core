//! Spends of the v4 pool and recoveries of its portals: `Bls12381SpendBuilder`,
//! `Bls12381Spend`, `Bls12381PortalRecovery` and `bls12381ProofPoints`.

use curvy_core::bls12_381::calldata::CalldataBinding;
use curvy_core::bls12_381::field::{fr_to_be_32, fr_to_be_32_packed, fr_to_dec};
use curvy_core::bls12_381::notes_mmr::NotePath;
use curvy_core::bls12_381::spend::{
    self, NotesRootName, PortalRecoveryCall, PreparedRecovery, PreparedSpend, SpendBuilder,
    SpendError, SpendSize, SpendTarget, SpendTerms, prepare_portal_recovery,
};
use curvy_core::mlkem_delivery::{NoteSlot, amount_from_dec};
use wasm_bindgen::prelude::*;

use super::hash_ownership::{Bls12381SpendKey, amount_input, field_input, invalid_note};
use super::params::{NumberParam, StringParam};
use crate::account_secret::coded_error;
use crate::common::{decode_field, fixed_bytes, input_bytes, integer_in_range, named_key_bytes};

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &'static str = r#"
/**
 * Error thrown when a spend breaks a rule of its circuit. `code` names the rule;
 * `slot` is set with `"record-mismatch"`. No message holds an amount or a secret.
 */
export interface SpendError extends Error {
  code:
    | "no-inputs"
    | "too-many-inputs"
    | "repeated-input"
    | "note-not-under-root"
    | "fee-slot"
    | "repeated-owner-hash"
    | "no-owner"
    | "unbalanced"
    | "fee-note-mismatch"
    | "record-mismatch"
    | "withdrawal-has-outputs"
    | "out-of-range"
    | "invalid-note-secret"
    | "invalid-amount"
    | "invalid-field-element";
  slot?: number;
}
"#;

fn spend_error(error: SpendError) -> JsValue {
    let code = match error {
        SpendError::Note(error) => return invalid_note(error),
        SpendError::NoInputs => "no-inputs",
        SpendError::TooManyInputs => "too-many-inputs",
        SpendError::RepeatedInput => "repeated-input",
        SpendError::NoteNotUnderRoot => "note-not-under-root",
        SpendError::FeeSlot => "fee-slot",
        SpendError::RepeatedOwnerHash => "repeated-owner-hash",
        SpendError::Unbalanced => "unbalanced",
        SpendError::NoOwner => "no-owner",
        SpendError::FeeNote => "fee-note-mismatch",
        SpendError::Record { slot } => {
            return coded_error(&error.to_string(), "record-mismatch", &[("slot", slot)]);
        }
        SpendError::WithdrawalHasOutputs => "withdrawal-has-outputs",
        _ => "out-of-range",
    };
    coded_error(&error.to_string(), code, &[])
}

/// An integer from 1 to `2 ** 53 - 1`.
fn chain_id_input(value: &NumberParam) -> Result<u64, JsError> {
    value
        .as_f64()
        .filter(|id| id.fract() == 0.0 && (1.0..=js_sys::Number::MAX_SAFE_INTEGER).contains(id))
        .map(|id| id as u64)
        .ok_or_else(|| JsError::new("chainId must be an integer between 1 and 2 ** 53 - 1"))
}

/// An integer that a spend states, from 0 to `max`. Any other value is a `SpendError`.
fn stated_input(value: &NumberParam, name: &str, max: u32) -> Result<u32, JsValue> {
    integer_in_range(value, 0, max).ok_or_else(|| {
        let message = format!("{name} must be an integer between 0 and {max}");
        coded_error(&message, "out-of-range", &[])
    })
}

fn u16_input(value: &NumberParam, name: &str) -> Result<u16, JsValue> {
    Ok(stated_input(value, name, u32::from(u16::MAX))? as u16)
}

fn slot_input(value: &NumberParam) -> Result<NoteSlot, JsError> {
    let slot = value.integer("slot", 0, 3)?;
    Ok(NoteSlot::new(slot).expect("a slot from 0 to 3"))
}

fn address_input(value: &js_sys::Uint8Array, name: &str) -> Result<[u8; 20], JsError> {
    Ok(*fixed_bytes::<20>(value, name)?)
}

/// `[commitment, y, x]`, 32 bytes each.
fn public_signals(binding: &CalldataBinding) -> Vec<u8> {
    fr_to_be_32_packed(&binding.public_signals())
}

/// Builds one spend of the v4 pool.
///
/// Add the input notes, then finish with `withdrawal`, or set the output notes and
/// their records and finish with `aggregation`. Every rule of the circuit is checked
/// before a proof is attempted, and a broken one throws a `SpendError`. The slots left
/// over are padding, which looks like any other slot on chain.
///
/// The first note added goes into slot 0. When a payment is proved again, add the
/// first attempt's first note first, until a final block holds its nullifier.
///
/// It holds a copy of the spend key. Call `free()` to erase it.
#[wasm_bindgen]
pub struct Bls12381SpendBuilder {
    builder: SpendBuilder,
}

#[wasm_bindgen]
impl Bls12381SpendBuilder {
    /// A spend of notes of `tokenId` that `spendKey` owns, in the pool at the 20-byte
    /// address `pool` on chain `chainId`, for the circuit `version` with `size` input
    /// slots: 2, 5 or 10. Every path leads to the 32-byte `notesRoot`.
    #[wasm_bindgen(constructor)]
    pub fn new(
        #[wasm_bindgen(js_name = spendKey)] spend_key: &Bls12381SpendKey,
        #[wasm_bindgen(js_name = chainId)] chain_id: &NumberParam,
        pool: js_sys::Uint8Array,
        version: &NumberParam,
        size: &NumberParam,
        #[wasm_bindgen(js_name = tokenId)] token_id: &NumberParam,
        #[wasm_bindgen(js_name = notesRoot)] notes_root: js_sys::Uint8Array,
    ) -> Result<Bls12381SpendBuilder, JsError> {
        let size = SpendSize::new(size.u32("size")? as usize)
            .ok_or_else(|| JsError::new("size must be 2, 5 or 10"))?;
        let terms = SpendTerms {
            target: SpendTarget {
                chain_id: chain_id_input(chain_id)?,
                pool: address_input(&pool, "pool")?,
            },
            version: version.integer("version", 0, u32::from(u16::MAX))? as u16,
            size,
            token: token_id.u32("tokenId")?,
            notes_root: decode_field(&notes_root, "notesRoot")?,
        };
        Ok(Self {
            builder: SpendBuilder::new(&spend_key.key, terms),
        })
    }

    /// Adds a note to spend, from its 32-byte note secret and decimal amount, with its
    /// `Bls12381NotesMmr` path to the notes root. Throws a `SpendError`.
    #[wasm_bindgen(js_name = addInput)]
    pub fn add_input(
        &mut self,
        #[wasm_bindgen(js_name = noteSecret)] note_secret: js_sys::Uint8Array,
        amount: &StringParam,
        path: js_sys::Uint8Array,
    ) -> Result<(), JsValue> {
        let note_secret = named_key_bytes(&note_secret, "noteSecret")?;
        let amount = amount_input(amount)?;
        let path = NotePath::from_bytes(&input_bytes(&path, "path")?)
            .map_err(|error| JsError::new(&format!("path: {error}")))?;
        self.builder
            .add_input(&note_secret, amount, path)
            .map_err(spend_error)
    }

    /// The 32-byte nullifier of the first note added, for `selfRecords`. `undefined`
    /// before it.
    #[wasm_bindgen(getter, js_name = firstNullifier)]
    pub fn first_nullifier(&self) -> Option<Vec<u8>> {
        let first = self.builder.first_nullifier()?;
        Some(fr_to_be_32(&first).to_vec())
    }

    /// The sum of the input notes, as a decimal string.
    #[wasm_bindgen(getter)]
    pub fn total(&self) -> String {
        self.builder.total().to_string()
    }

    /// Sets the note of `slot`, 0 to 2, for the owner `pkHash`, from the 32-byte note
    /// secret of the slot's record and a decimal amount, and returns its 32-byte note
    /// id. A slot set before is replaced and its record dropped, so set the record after
    /// the note. Throws a `SpendError`.
    #[wasm_bindgen(js_name = setOutput)]
    pub fn set_output(
        &mut self,
        slot: &NumberParam,
        #[wasm_bindgen(js_name = pkHash)] pk_hash: &StringParam,
        #[wasm_bindgen(js_name = noteSecret)] note_secret: js_sys::Uint8Array,
        amount: &StringParam,
    ) -> Result<Vec<u8>, JsValue> {
        let slot = slot_input(slot)?;
        let pk_hash = field_input(pk_hash, "pkHash")?;
        let note_secret = named_key_bytes(&note_secret, "noteSecret")?;
        let amount = amount_input(amount)?;
        self.builder
            .set_output(slot, pk_hash, &note_secret, amount)
            .map(|note_id| fr_to_be_32(&note_id).to_vec())
            .map_err(spend_error)
    }

    /// Sets the protocol fee note from the record of slot 3: its 32-byte note secret and
    /// the decimal amount the record was made for, which must still be `protocolFee` when
    /// the aggregation is finished. Leave it unset when that is 0. It drops the record of
    /// slot 3, so set the record after the note. Throws a `SpendError`.
    #[wasm_bindgen(js_name = setFeeNote)]
    pub fn set_fee_note(
        &mut self,
        #[wasm_bindgen(js_name = noteSecret)] note_secret: js_sys::Uint8Array,
        amount: &StringParam,
    ) -> Result<(), JsValue> {
        let note_secret = named_key_bytes(&note_secret, "noteSecret")?;
        let amount = amount_input(amount)?;
        self.builder
            .set_fee_note(&note_secret, amount)
            .map_err(spend_error)
    }

    /// Sets the record that delivers the note of `slot`: a 1592-byte announcement, or in
    /// slots 0 to 2 a 24-byte short record. The builder does not check that it opens to
    /// that note. Throws a `SpendError`.
    #[wasm_bindgen(js_name = setRecord)]
    pub fn set_record(
        &mut self,
        slot: &NumberParam,
        record: js_sys::Uint8Array,
    ) -> Result<(), JsValue> {
        let slot = slot_input(slot)?;
        let record = input_bytes(&record, "record")?;
        self.builder.set_record(slot, &record).map_err(spend_error)
    }

    /// The protocol fee on the outputs set so far, as a decimal string, at `feeRate`
    /// parts per thousand. Outputs to the spender's own `pkHash` pay none.
    #[wasm_bindgen(js_name = protocolFee)]
    pub fn protocol_fee(
        &self,
        #[wasm_bindgen(js_name = feeRate)] fee_rate: &NumberParam,
    ) -> Result<String, JsValue> {
        let fee = self.builder.protocol_fee(u16_input(fee_rate, "feeRate")?);
        fee.map(|fee| fee.to_string()).map_err(spend_error)
    }

    /// Finishes an aggregation at the pool's current fee rate and fee owner. Throws a
    /// `SpendError`.
    pub fn aggregation(
        &self,
        #[wasm_bindgen(js_name = feeRate)] fee_rate: &NumberParam,
        #[wasm_bindgen(js_name = feePkHash)] fee_pk_hash: &StringParam,
    ) -> Result<Bls12381Spend, JsValue> {
        let fee_rate = u16_input(fee_rate, "feeRate")?;
        let fee_pk_hash = field_input(fee_pk_hash, "feePkHash")?;
        let spend = self.builder.aggregation(fee_rate, fee_pk_hash);
        spend
            .map(|spend| Bls12381Spend { spend })
            .map_err(spend_error)
    }

    /// Finishes a withdrawal of every input note, whole, to the 20-byte address
    /// `destination`. The pool takes the decimal `networkFee`, from 0 to `2 ** 96 - 1`,
    /// and its own fee out of the amount. Throws a `SpendError`.
    pub fn withdrawal(
        &self,
        destination: js_sys::Uint8Array,
        #[wasm_bindgen(js_name = networkFee)] network_fee: &StringParam,
        #[wasm_bindgen(js_name = payoutGas)] payout_gas: &NumberParam,
    ) -> Result<Bls12381Spend, JsValue> {
        let destination = address_input(&destination, "destination")?;
        let network_fee = network_fee.text("networkFee")?;
        let network_fee = match network_fee.as_str() {
            "0" => 0,
            text => amount_from_dec(text).ok_or_else(|| {
                let message = "networkFee must be a decimal from 0 to 2 ** 96 - 1";
                coded_error(message, "out-of-range", &[])
            })?,
        };
        let payout_gas = stated_input(payout_gas, "payoutGas", u32::MAX)?;
        let spend = self
            .builder
            .withdrawal(destination, network_fee, payout_gas);
        spend
            .map(|spend| Bls12381Spend { spend })
            .map_err(spend_error)
    }
}

/// A spend ready to prove, and the arguments of the pool call that sends it. It holds
/// the notes' secrets. Call `free()` to erase them.
#[wasm_bindgen]
pub struct Bls12381Spend {
    spend: PreparedSpend,
}

#[wasm_bindgen]
impl Bls12381Spend {
    /// The input of the circuit as JSON, for a prover's `prove`. It holds the spend key
    /// and the notes' secrets: keep it on this device, and never store it.
    #[wasm_bindgen(js_name = circuitInput)]
    pub fn circuit_input(&self) -> js_sys::JsString {
        js_sys::JsString::from(self.spend.circuit_input())
    }

    /// The nullifier of every input slot, 32 bytes each, in order.
    pub fn nullifiers(&self) -> Vec<u8> {
        fr_to_be_32_packed(self.spend.nullifiers())
    }

    /// The effects bytes: 326 for an aggregation, 108 for a withdrawal.
    pub fn effects(&self) -> Vec<u8> {
        self.spend.bound().effects.clone()
    }

    /// The 32-byte spend id.
    #[wasm_bindgen(js_name = spendId)]
    pub fn spend_id(&self) -> Vec<u8> {
        self.spend.bound().spend_id.to_vec()
    }

    /// The proof's public signals `[commitment, y, x]`, 32 bytes each.
    #[wasm_bindgen(js_name = publicSignals)]
    pub fn public_signals(&self) -> Vec<u8> {
        public_signals(&self.spend.bound().binding)
    }

    /// The pool's proof argument, from a prover's proof JSON and the name of the notes
    /// root: `rootKind` 0 is the current root, whose `rootIndex` is 0, 1 the root of
    /// ring period `rootIndex`, and 2 kept root `rootIndex`. The proof does not cover
    /// the name, so one proof can be sent again under another name of the same root.
    #[wasm_bindgen(js_name = proofBytes)]
    pub fn proof_bytes(
        &self,
        #[wasm_bindgen(js_name = proofJson)] proof_json: &StringParam,
        #[wasm_bindgen(js_name = rootKind)] root_kind: &NumberParam,
        #[wasm_bindgen(js_name = rootIndex)] root_index: &NumberParam,
    ) -> Result<Vec<u8>, JsError> {
        let points = points_input(proof_json)?;
        let kind = root_kind.integer("rootKind", 0, 2)?;
        let root = NotesRootName::new(kind, root_index.u32("rootIndex")?)
            .ok_or_else(|| JsError::new("rootIndex must be 0 for the current root"))?;
        Ok(self.spend.proof_bytes(&points, root))
    }
}

/// The recovery of all of one token from a portal that the account owns. It holds the
/// spend key. Call `free()` to erase it.
#[wasm_bindgen]
pub struct Bls12381PortalRecovery {
    recovery: PreparedRecovery,
}

#[wasm_bindgen]
impl Bls12381PortalRecovery {
    /// Prepares the recovery. `blinding` is the 32-byte note secret of the portal's
    /// record; `portal`, `token` and `to` are 20-byte addresses, `token` as the
    /// portal's call names it. The proof stays valid for this portal, token and
    /// recipient, and anyone who has read it can send it again.
    #[wasm_bindgen(constructor)]
    pub fn new(
        #[wasm_bindgen(js_name = spendKey)] spend_key: &Bls12381SpendKey,
        blinding: js_sys::Uint8Array,
        #[wasm_bindgen(js_name = chainId)] chain_id: &NumberParam,
        portal: js_sys::Uint8Array,
        token: js_sys::Uint8Array,
        to: js_sys::Uint8Array,
    ) -> Result<Bls12381PortalRecovery, JsValue> {
        let blinding = named_key_bytes(&blinding, "blinding")?;
        let call = PortalRecoveryCall {
            chain_id: chain_id_input(chain_id)?,
            portal: address_input(&portal, "portal")?,
            token: address_input(&token, "token")?,
            to: address_input(&to, "to")?,
        };
        prepare_portal_recovery(&spend_key.key, &blinding, &call)
            .map(|recovery| Self { recovery })
            .map_err(invalid_note)
    }

    /// The input of the circuit as JSON, for a prover's `prove`. It holds the spend
    /// key: keep it on this device, and never store it.
    #[wasm_bindgen(js_name = circuitInput)]
    pub fn circuit_input(&self) -> js_sys::JsString {
        js_sys::JsString::from(self.recovery.circuit_input())
    }

    /// The portal's owner hash, as a decimal string.
    #[wasm_bindgen(js_name = ownerHash)]
    pub fn owner_hash(&self) -> String {
        fr_to_dec(&self.recovery.owner_hash)
    }

    /// The proof's public signals `[commitment, y, x]`, 32 bytes each.
    #[wasm_bindgen(js_name = publicSignals)]
    pub fn public_signals(&self) -> Vec<u8> {
        public_signals(&self.recovery.binding)
    }
}

fn points_input(proof_json: &StringParam) -> Result<[u8; spend::PROOF_POINTS_LEN], JsError> {
    spend::proof_points(&proof_json.text("proofJson")?)
        .ok_or_else(|| JsError::new("proofJson is not a BLS12-381 Groth16 proof"))
}

/// The points A, B and C of a proof in 512 bytes, as the EIP-2537 precompiles read
/// them.
#[wasm_bindgen(js_name = bls12381ProofPoints)]
pub fn bls12_381_proof_points(
    #[wasm_bindgen(js_name = proofJson)] proof_json: &StringParam,
) -> Result<Vec<u8>, JsError> {
    Ok(points_input(proof_json)?.to_vec())
}
