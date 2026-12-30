//! Spends of the v4 pool and recoveries of its portals: `Bls12381SpendBuilder`,
//! `Bls12381Spend`, `Bls12381PortalRecovery`, `bls12381DecodeEffects`,
//! `bls12381DecodeRecords` and `bls12381ProofPoints`.

use std::num::{NonZeroU16, NonZeroU64};

use curvy_core::bls12_381::calldata::CalldataBinding;
use curvy_core::bls12_381::delivery::{ADDRESS_RECORD_LEN, AddressRecord};
use curvy_core::bls12_381::field::{Fr, fr_to_be_32, fr_to_be_32_packed, fr_to_dec};
use curvy_core::bls12_381::spend::{
    self, NotesRootName, PortalRecoveryCall, PreparedRecovery, PreparedSpend, SpendBuilder,
    SpendEffects, SpendError, SpendSize, SpendTarget, SpendTerms, decode_records,
    prepare_portal_recovery,
};
use curvy_core::mlkem_delivery::{NoteSlot, SpendContext, amount_from_dec};
use wasm_bindgen::convert::TryFromJsValue;
use wasm_bindgen::prelude::*;

use super::hash_ownership::{Bls12381SpendKey, amount_input, field_input, invalid_note};
use super::notes_mmr::path_input;
use super::params::{NumberParam, StringParam};
use crate::common::{
    InputError, coded_error, decode_field, erasing_stack, fixed_bytes, input_bytes,
    integer_in_range, key_bytes, set, set_bytes,
};
use crate::mlkem_delivery::{WasmMlKem1024ShortRecords, chain_id_from_js};

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &'static str = r#"
/** A note that `Bls12381SpendBuilder.pay` made. Erase `paymentSecret` after use. */
export interface PaidNote {
  /** The 32-byte note id. */
  noteId: Uint8Array<ArrayBuffer>;
  /** The 32-byte secret its announcement shares with the payee: the key of a session. */
  paymentSecret: Uint8Array<ArrayBuffer>;
}

/** What `bls12381DecodeEffects` reads. Fields and note ids are 32 big-endian bytes. */
export type SpendEffects =
  | {
      kind: "aggregation";
      size: number;
      version: number;
      notesRoot: Uint8Array<ArrayBuffer>;
      /** Parts per thousand. */
      feeRate: number;
      feePkHash: Uint8Array<ArrayBuffer>;
      /** Slots 0 to 2, then the fee note; zero for an empty slot. */
      noteIds: Uint8Array<ArrayBuffer>[];
      /** The delivery word of each slot's record; zero for an empty slot. */
      deliveryWords: Uint8Array<ArrayBuffer>[];
    }
  | {
      kind: "withdrawal";
      size: number;
      version: number;
      notesRoot: Uint8Array<ArrayBuffer>;
      /** A decimal string. */
      amount: string;
      tokenId: number;
      /** 20 bytes. */
      destination: Uint8Array<ArrayBuffer>;
      /** A decimal string. */
      networkFee: string;
      payoutGas: number;
    };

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
    | "invalid-field-element"
    | "randomness";
  slot?: number;
}
"#;

fn spend_error(error: SpendError) -> JsValue {
    let fields = match error {
        SpendError::Record { slot } => vec![("slot", slot.into())],
        _ => vec![],
    };
    coded_error(&error.to_string(), error.code(), &fields)
}

#[wasm_bindgen]
extern "C" {
    /// A `MlKem1024ViewKey` beside a `&mut self`. The glue throws for a freed instance of
    /// a class parameter, and would leave the object borrowed.
    #[wasm_bindgen(typescript_type = "MlKem1024ViewKey")]
    pub type ViewKeyParam;

    #[wasm_bindgen(method, catch, js_name = selfRecords)]
    fn self_records(
        this: &ViewKeyParam,
        chain_id: f64,
        pool: &js_sys::Uint8Array,
        first_nullifier: &js_sys::Uint8Array,
    ) -> Result<JsValue, JsValue>;
}

impl ViewKeyParam {
    fn records(
        &self,
        name: &str,
        context: &SpendContext,
    ) -> Result<WasmMlKem1024ShortRecords, InputError> {
        self.self_records(
            context.chain_id.get() as f64,
            &js_sys::Uint8Array::from(&context.pool[..]),
            &js_sys::Uint8Array::from(&context.first_nullifier[..]),
        )
        .and_then(WasmMlKem1024ShortRecords::try_from_js_value)
        .map_err(|_| InputError::new(name, "must be a MlKem1024ViewKey that is not freed"))
    }
}

fn chain_id_input(value: &NumberParam) -> Result<NonZeroU64, InputError> {
    chain_id_from_js(value)
        .ok_or_else(|| InputError::new("chainId", "must be an integer between 1 and 2 ** 53 - 1"))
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

fn slot_input(value: &NumberParam) -> Result<NoteSlot, InputError> {
    let slot = value.integer("slot", 0, 3)?;
    Ok(NoteSlot::new(slot).expect("a slot from 0 to 3"))
}

fn address_input(value: &js_sys::Uint8Array, name: &str) -> Result<[u8; 20], InputError> {
    Ok(*fixed_bytes::<20>(value, name)?)
}

fn record_input(value: &js_sys::Uint8Array, name: &str) -> Result<AddressRecord, InputError> {
    let record = fixed_bytes::<ADDRESS_RECORD_LEN>(value, name)?;
    AddressRecord::from_bytes(&record[..])
        .map_err(|error| InputError::new(name, format_args!("is refused: {error}")))
}

/// `[commitment, y, x]`, 32 bytes each.
fn public_signals(binding: &CalldataBinding) -> Vec<u8> {
    fr_to_be_32_packed(&binding.public_signals())
}

/// Builds one spend of the v4 pool.
///
/// Add the input notes, then finish with `withdrawal`, or add the output notes and finish
/// with `aggregation`. Every rule of the circuit is checked before a proof is attempted,
/// and a broken one throws a `SpendError`. Input slots left over are padding, which looks
/// like any other input on chain. An output slot left over is visibly empty.
///
/// | Output | Call | Slots |
/// |---|---|---|
/// | a payment to an address record | `pay` | 0 to 2 |
/// | change, or another note of the account's own | `keep` | 0 to 2 |
/// | the protocol fee | `payFee`, after every other output | 3 |
///
/// Each of these makes the note and the record that delivers it. `setOutput`,
/// `setFeeNote` and `setRecord` take a note and a record made elsewhere, such as linked
/// and session records. The builder cannot tell whether such a note will be found: the
/// record must be made for that owner, note secret, amount, token and, if short, note id.
///
/// The fee rate, fee owner and notes root must be the pool's, and a withdrawal must keep
/// the pool's limits on the network fee, payout gas and destination.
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
    /// address `pool` on chain `chainId`, for the circuit `version`, from 1 to 65535, with
    /// `size` input slots: 2, 5 or 10. Every path leads to the 32-byte `notesRoot`.
    #[wasm_bindgen(constructor)]
    pub fn new(
        #[wasm_bindgen(js_name = spendKey)] spend_key: &Bls12381SpendKey,
        #[wasm_bindgen(js_name = chainId)] chain_id: &NumberParam,
        pool: js_sys::Uint8Array,
        version: &NumberParam,
        size: &NumberParam,
        #[wasm_bindgen(js_name = tokenId)] token_id: &NumberParam,
        #[wasm_bindgen(js_name = notesRoot)] notes_root: js_sys::Uint8Array,
    ) -> Result<Bls12381SpendBuilder, JsValue> {
        erasing_stack(|| {
            let size = SpendSize::new(size.u32("size")? as usize)
                .ok_or_else(|| InputError::new("size", "must be 2, 5 or 10"))?;
            let version = version.integer("version", 1, u32::from(u16::MAX))? as u16;
            let terms = SpendTerms {
                target: SpendTarget {
                    chain_id: chain_id_input(chain_id)?,
                    pool: address_input(&pool, "pool")?,
                },
                version: NonZeroU16::new(version).expect("a version from 1"),
                size,
                token: token_id.u32("tokenId")?,
                notes_root: decode_field(&notes_root, "notesRoot")?,
            };
            Ok(Self {
                builder: SpendBuilder::new(&spend_key.key, terms),
            })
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
        erasing_stack(|| {
            let note_secret = key_bytes(&note_secret, "noteSecret")?;
            let amount = amount_input(amount)?;
            let path = path_input(&path)?;
            self.builder
                .add_input(&note_secret, amount, path)
                .map_err(spend_error)
        })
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

    /// Pays the decimal `amount` to the account of the 1606-byte address record `payee` in
    /// `slot`, 0 to 2: makes the note and the announcement that delivers it. A slot set
    /// before is replaced. Throws a `SpendError`.
    #[wasm_bindgen(unchecked_return_type = "PaidNote")]
    pub fn pay(
        &mut self,
        slot: &NumberParam,
        payee: js_sys::Uint8Array,
        amount: &StringParam,
    ) -> Result<JsValue, JsValue> {
        erasing_stack(|| {
            let slot = slot_input(slot)?;
            let payee = record_input(&payee, "payee")?;
            let paid = self.builder.pay(slot, &payee, amount_input(amount)?);
            let paid = paid.map_err(spend_error)?;
            let object = js_sys::Object::new();
            set_bytes(&object, "noteId", &fr_to_be_32(&paid.note_id));
            let payment_secret = paid.payment_secret.to_bytes();
            set_bytes(&object, "paymentSecret", &payment_secret[..]);
            Ok(object.into())
        })
    }

    /// Makes a note of the decimal `amount` for the spender itself in `slot`, 0 to 2, with
    /// the self record that delivers it, and returns its 32-byte note id. `viewKey` is the
    /// account's view key of the version its address record has. Add the first input
    /// before this call. A slot set before is replaced. Throws a `SpendError`.
    #[wasm_bindgen(unchecked_return_type = "Uint8Array<ArrayBuffer>")]
    pub fn keep(
        &mut self,
        slot: &NumberParam,
        #[wasm_bindgen(js_name = viewKey)] view_key: &ViewKeyParam,
        amount: &StringParam,
    ) -> Result<Vec<u8>, JsValue> {
        erasing_stack(|| {
            let slot = slot_input(slot)?;
            let amount = amount_input(amount)?;
            let context = self.builder.self_record_context().map_err(spend_error)?;
            let records = view_key.records("viewKey", &context)?;
            self.builder
                .keep_with(slot, &records.records, amount)
                .map(|note_id| fr_to_be_32(&note_id).to_vec())
                .map_err(spend_error)
        })
    }

    /// Pays the protocol fee on the outputs set so far, at the pool's current `feeRate` in
    /// parts per thousand, to the 1606-byte address record `feeOwner`, and returns the fee
    /// as a decimal string: makes the fee note and its announcement, or no note when the
    /// fee is 0. Call it after every other output is set, and again when one changes. A
    /// fee note set before is replaced. Throws a `SpendError`.
    #[wasm_bindgen(js_name = payFee)]
    pub fn pay_fee(
        &mut self,
        #[wasm_bindgen(js_name = feeRate)] fee_rate: &NumberParam,
        #[wasm_bindgen(js_name = feeOwner)] fee_owner: js_sys::Uint8Array,
    ) -> Result<String, JsValue> {
        erasing_stack(|| {
            let fee_rate = u16_input(fee_rate, "feeRate")?;
            let fee_owner = record_input(&fee_owner, "feeOwner")?;
            let fee = self.builder.pay_fee(fee_rate, &fee_owner);
            fee.map(|fee| fee.to_string()).map_err(spend_error)
        })
    }

    /// Removes the note of `slot`, 0 to 2, and its record. Throws a `SpendError`.
    #[wasm_bindgen(js_name = clearOutput)]
    pub fn clear_output(&mut self, slot: &NumberParam) -> Result<(), JsValue> {
        let slot = slot_input(slot)?;
        self.builder.clear_output(slot).map_err(spend_error)
    }

    /// Removes the fee note, its record and the short records that `setRecord` set.
    #[wasm_bindgen(js_name = clearFeeNote)]
    pub fn clear_fee_note(&mut self) {
        self.builder.clear_fee_note();
    }

    /// Sets the note of `slot`, 0 to 2, for the owner `pkHash`, from the 32-byte note
    /// secret of the slot's record and a decimal amount, and returns its 32-byte note
    /// id. A slot set before is replaced and its record dropped, so set the record after
    /// the note. Throws a `SpendError`.
    #[wasm_bindgen(js_name = setOutput, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
    pub fn set_output(
        &mut self,
        slot: &NumberParam,
        #[wasm_bindgen(js_name = pkHash)] pk_hash: &StringParam,
        #[wasm_bindgen(js_name = noteSecret)] note_secret: js_sys::Uint8Array,
        amount: &StringParam,
    ) -> Result<Vec<u8>, JsValue> {
        erasing_stack(|| {
            let slot = slot_input(slot)?;
            let pk_hash = field_input(pk_hash, "pkHash")?;
            let note_secret = key_bytes(&note_secret, "noteSecret")?;
            let amount = amount_input(amount)?;
            self.builder
                .set_output(slot, pk_hash, &note_secret, amount)
                .map(|note_id| fr_to_be_32(&note_id).to_vec())
                .map_err(spend_error)
        })
    }

    /// Sets the protocol fee note from the record of slot 3: its 32-byte note secret and
    /// the decimal amount the record was made for, which must still be `protocolFee` when
    /// the aggregation is finished. Leave it unset when that is 0. It drops the record of
    /// slot 3, so set the record after the note. Replacing a fee note also drops every
    /// short record that `setRecord` set, since a linked record opens only with the
    /// announcement it was made beside. Throws a `SpendError`.
    #[wasm_bindgen(js_name = setFeeNote)]
    pub fn set_fee_note(
        &mut self,
        #[wasm_bindgen(js_name = noteSecret)] note_secret: js_sys::Uint8Array,
        amount: &StringParam,
    ) -> Result<(), JsValue> {
        erasing_stack(|| {
            let note_secret = key_bytes(&note_secret, "noteSecret")?;
            let amount = amount_input(amount)?;
            self.builder
                .set_fee_note(&note_secret, amount)
                .map_err(spend_error)
        })
    }

    /// Sets the record that delivers the note of `slot`: a 1592-byte announcement, or in
    /// slots 0 to 2 a 24-byte short record. The builder does not check that it opens to
    /// that note. Replacing the announcement of slot 3 drops the short records set by this
    /// call. Throws a `SpendError`.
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
        erasing_stack(|| {
            let fee = self.builder.protocol_fee(u16_input(fee_rate, "feeRate")?);
            fee.map(|fee| fee.to_string()).map_err(spend_error)
        })
    }

    /// Finishes an aggregation at the pool's current fee rate and fee owner. Throws a
    /// `SpendError`.
    pub fn aggregation(
        &self,
        #[wasm_bindgen(js_name = feeRate)] fee_rate: &NumberParam,
        #[wasm_bindgen(js_name = feePkHash)] fee_pk_hash: &StringParam,
    ) -> Result<Bls12381Spend, JsValue> {
        erasing_stack(|| {
            let fee_rate = u16_input(fee_rate, "feeRate")?;
            let fee_pk_hash = field_input(fee_pk_hash, "feePkHash")?;
            let spend = self.builder.aggregation(fee_rate, fee_pk_hash);
            spend
                .map(|spend| Bls12381Spend { spend })
                .map_err(spend_error)
        })
    }

    /// Finishes a withdrawal of every input note, whole, to the 20-byte address
    /// `destination`, which is not 0 or the pool. The pool takes the decimal
    /// `networkFee`, from 0 to the amount, and its own fee out of the amount, and limits
    /// the network fee and the payout gas further. Throws a `SpendError`.
    pub fn withdrawal(
        &self,
        destination: js_sys::Uint8Array,
        #[wasm_bindgen(js_name = networkFee)] network_fee: &StringParam,
        #[wasm_bindgen(js_name = payoutGas)] payout_gas: &NumberParam,
    ) -> Result<Bls12381Spend, JsValue> {
        erasing_stack(|| {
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
        })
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
    /// The input of the circuit as the UTF-8 bytes of its JSON, for a prover's `prove`. It
    /// holds the spend key and the notes' secrets: keep it on this device, never store it,
    /// and erase it (`fill(0)`) after proving. Do not turn it into a string, which cannot
    /// be erased.
    #[wasm_bindgen(js_name = circuitInput, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
    pub fn circuit_input(&self) -> js_sys::Uint8Array {
        js_sys::Uint8Array::from(self.spend.circuit_input().as_bytes())
    }

    /// The nullifier of every input slot, 32 bytes each, in order.
    #[wasm_bindgen(unchecked_return_type = "Uint8Array<ArrayBuffer>")]
    pub fn nullifiers(&self) -> Vec<u8> {
        fr_to_be_32_packed(self.spend.nullifiers())
    }

    /// The effects bytes: 326 for an aggregation, 108 for a withdrawal.
    /// `bls12381DecodeEffects` reads them.
    #[wasm_bindgen(unchecked_return_type = "Uint8Array<ArrayBuffer>")]
    pub fn effects(&self) -> Vec<u8> {
        self.spend.bound().effects.clone()
    }

    /// The 32-byte spend id.
    #[wasm_bindgen(js_name = spendId, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
    pub fn spend_id(&self) -> Vec<u8> {
        self.spend.bound().spend_id.to_vec()
    }

    /// The proof's public signals `[commitment, y, x]`, 32 bytes each.
    #[wasm_bindgen(js_name = publicSignals, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
    pub fn public_signals(&self) -> Vec<u8> {
        public_signals(&self.spend.bound().binding)
    }

    /// The pool's proof argument, from a prover's proof JSON and the name of the notes
    /// root:
    ///
    /// | `rootKind` | `rootIndex` | Root |
    /// |---|---|---|
    /// | 0 | 0 | the current one: any note appended before the spend lands makes it fail |
    /// | 1 | `floor(block timestamp / the pool's period)` | the one the pool stored in that period and accepts for 6 hours |
    /// | 2 | its position in the pool's kept list | one the pool keeps for good |
    ///
    /// The proof does not cover the name, so one proof can be sent again under another
    /// name of the same root.
    #[wasm_bindgen(js_name = proofBytes, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
    pub fn proof_bytes(
        &self,
        #[wasm_bindgen(js_name = proofJson)] proof_json: &StringParam,
        #[wasm_bindgen(js_name = rootKind)] root_kind: &NumberParam,
        #[wasm_bindgen(js_name = rootIndex)] root_index: &NumberParam,
    ) -> Result<Vec<u8>, JsValue> {
        let points = points_input(proof_json)?;
        let kind = root_kind.integer("rootKind", 0, 2)?;
        let root = NotesRootName::new(kind, root_index.u32("rootIndex")?)
            .ok_or_else(|| InputError::new("rootIndex", "must be 0 for the current root"))?;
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
    /// Prepares the recovery. `portalOwnerBlinding` is the 32-byte note secret of the portal's
    /// record; `portal`, `token` and `to` are 20-byte addresses, `token` as the
    /// portal's call names it. The proof stays valid for this portal, token and
    /// recipient, and anyone who has read it can send it again.
    #[wasm_bindgen(constructor)]
    pub fn new(
        #[wasm_bindgen(js_name = spendKey)] spend_key: &Bls12381SpendKey,
        #[wasm_bindgen(js_name = portalOwnerBlinding)] portal_owner_blinding: js_sys::Uint8Array,
        #[wasm_bindgen(js_name = chainId)] chain_id: &NumberParam,
        portal: js_sys::Uint8Array,
        token: js_sys::Uint8Array,
        to: js_sys::Uint8Array,
    ) -> Result<Bls12381PortalRecovery, JsValue> {
        erasing_stack(|| {
            let blinding = key_bytes(&portal_owner_blinding, "portalOwnerBlinding")?;
            let call = PortalRecoveryCall {
                chain_id: chain_id_input(chain_id)?,
                portal: address_input(&portal, "portal")?,
                token: address_input(&token, "token")?,
                to: address_input(&to, "to")?,
            };
            prepare_portal_recovery(&spend_key.key, &blinding, &call)
                .map(|recovery| Self { recovery })
                .map_err(invalid_note)
        })
    }

    /// The input of the circuit as the UTF-8 bytes of its JSON, for a prover's `prove`. It
    /// holds the spend key: keep it on this device, never store it, and erase it
    /// (`fill(0)`) after proving.
    #[wasm_bindgen(js_name = circuitInput, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
    pub fn circuit_input(&self) -> js_sys::Uint8Array {
        js_sys::Uint8Array::from(self.recovery.circuit_input().as_bytes())
    }

    /// The portal's owner hash, as a decimal string.
    #[wasm_bindgen(js_name = ownerHash)]
    pub fn owner_hash(&self) -> String {
        fr_to_dec(&self.recovery.owner_hash)
    }

    /// The proof's public signals `[commitment, y, x]`, 32 bytes each.
    #[wasm_bindgen(js_name = publicSignals, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
    pub fn public_signals(&self) -> Vec<u8> {
        public_signals(&self.recovery.binding)
    }
}

fn points_input(proof_json: &StringParam) -> Result<[u8; spend::PROOF_POINTS_LEN], InputError> {
    spend::proof_points(&proof_json.text("proofJson")?)
        .ok_or_else(|| InputError::new("proofJson", "is not a BLS12-381 Groth16 proof"))
}

/// The points A, B and C of a proof in 512 bytes, as the EIP-2537 precompiles read
/// them. `proofJson` is the proof alone, without the public signals.
#[wasm_bindgen(js_name = bls12381ProofPoints, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
pub fn bls12_381_proof_points(
    #[wasm_bindgen(js_name = proofJson)] proof_json: &StringParam,
) -> Result<Vec<u8>, JsValue> {
    Ok(points_input(proof_json)?.to_vec())
}

fn field_bytes(value: &Fr) -> JsValue {
    js_sys::Uint8Array::from(&fr_to_be_32(value)[..]).into()
}

/// Reads the effects bytes of a posted spend: its note ids, for a scan, or what a
/// withdrawal paid. Throws an `InvalidArgumentError` for bytes that no spend has.
#[wasm_bindgen(js_name = bls12381DecodeEffects, unchecked_return_type = "SpendEffects")]
pub fn bls12_381_decode_effects(effects: js_sys::Uint8Array) -> Result<JsValue, JsValue> {
    let (size, effects) = SpendEffects::from_bytes(&input_bytes(&effects, "effects")?)
        .map_err(|error| InputError::new("effects", format_args!("are refused: {error}")))?;
    let object = js_sys::Object::new();
    let set = |key: &str, value: JsValue| set(&object, key, &value);
    let fields = |fields: &[Fr]| fields.iter().map(field_bytes).collect::<js_sys::Array>();
    let (kind, version, notes_root) = match &effects {
        SpendEffects::Aggregation(e) => ("aggregation", e.version, e.notes_root),
        SpendEffects::Withdrawal(e) => ("withdrawal", e.version, e.notes_root),
    };
    set("kind", kind.into());
    set("size", (size.inputs() as u32).into());
    set("version", version.get().into());
    set("notesRoot", field_bytes(&notes_root));
    match effects {
        SpendEffects::Aggregation(effects) => {
            set("feeRate", effects.fee_rate.into());
            set("feePkHash", field_bytes(&effects.fee_pk_hash));
            set("noteIds", fields(&effects.note_ids).into());
            set("deliveryWords", fields(&effects.delivery_words).into());
        }
        SpendEffects::Withdrawal(effects) => {
            set("amount", effects.amount.to_string().into());
            set("tokenId", effects.token.into());
            let destination = js_sys::Uint8Array::from(&effects.destination[..]);
            set("destination", destination.into());
            set("networkFee", effects.network_fee.to_string().into());
            set("payoutGas", effects.payout_gas.into());
        }
    }
    Ok(object.into())
}

/// The records of the four note slots of a posted aggregation, empty for an empty slot.
/// `records` is the pool's proof argument after its first 549 bytes: the points, the
/// commitment and the root's name. Throws an `InvalidArgumentError` for other bytes.
#[wasm_bindgen(js_name = bls12381DecodeRecords, unchecked_return_type = "Uint8Array[]")]
pub fn bls12_381_decode_records(records: js_sys::Uint8Array) -> Result<js_sys::Array, JsValue> {
    let bytes = input_bytes(&records, "records")?;
    let records = decode_records(&bytes)
        .ok_or_else(|| InputError::new("records", "are not the records of four note slots"))?;
    Ok(records
        .iter()
        .map(|record| JsValue::from(js_sys::Uint8Array::from(*record)))
        .collect())
}
