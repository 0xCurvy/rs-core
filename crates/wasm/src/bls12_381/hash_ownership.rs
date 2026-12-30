//! Hash note ownership: `Bls12381SpendKey`, `Bls12381NullifierKey` and the
//! `bls12381HashOwnership*` functions.
//!
//! Only `circuitInput()` of a spend or a recovery holds the spend key, and no call
//! returns the nullifier key. A field element is a
//! canonical decimal below the BLS12-381 scalar modulus; nothing is reduced. A
//! refused field element, note secret or amount throws a `HashOwnershipError`. A
//! parameter of another JavaScript type throws an `InvalidArgumentError`.

use curvy_core::bls12_381::field::{Bls12381Fr, Fr, fr_to_dec};
use curvy_core::bls12_381::hash_ownership::{
    self, DeliveredNote, InvalidNote, NullifierKey, SpendKey, delivered_note, domain_tags,
};
use curvy_core::mlkem_delivery::amount_from_dec;
use wasm_bindgen::prelude::*;

use super::params::{NumberParam, StringParam};
use crate::account_secret::WasmAccountSecret;
use crate::common::{coded_error, erasing_stack, key_bytes, set};

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &'static str = r#"
/** The domain tags of hash note ownership, as decimal strings. */
export interface HashOwnershipDomainTags {
  spend: string;
  ownerKey: string;
  nullifierKey: string;
  owner: string;
  noteId: string;
  nullifier: string;
  padding: string;
}

/**
 * A delivered note's `ownerHash` and `noteId`, as decimal strings.
 */
export interface HashOwnershipDeliveredNote {
  ownerHash: string;
  noteId: string;
}

/**
 * Error thrown by the hash ownership functions. `code` is
 * `"invalid-field-element"` (with `argument`, the parameter's name),
 * `"invalid-note-secret"` or `"invalid-amount"`.
 */
export interface HashOwnershipError extends Error {
  code: "invalid-field-element" | "invalid-note-secret" | "invalid-amount";
  argument?: string;
}
"#;

fn invalid_field_element(argument: &str) -> JsValue {
    coded_error(
        &format!("{argument} is not a canonical BLS12-381 field element"),
        "invalid-field-element",
        &[("argument", argument.into())],
    )
}

pub(super) fn invalid_note(error: InvalidNote) -> JsValue {
    coded_error(&error.to_string(), error.code(), &[])
}

/// A note's amount: a primitive string holding a canonical decimal from 1 to
/// `2 ** 96 - 1`.
pub(super) fn amount_input(value: &StringParam) -> Result<u128, JsValue> {
    amount_from_dec(&value.text("amount")?).ok_or_else(|| invalid_note(InvalidNote::Amount))
}

fn token_input(value: &NumberParam) -> Result<u32, JsValue> {
    Ok(value.u32("tokenId")?)
}

/// The canonical decimal field element `argument`: a primitive string below the
/// BLS12-381 scalar modulus.
pub(super) fn field_input(value: &StringParam, argument: &str) -> Result<Fr, JsValue> {
    let text = value.text(argument)?;
    canonical_field(&text).ok_or_else(|| invalid_field_element(argument))
}

/// A canonical decimal below the BLS12-381 scalar modulus.
pub(super) fn canonical_field(text: &str) -> Option<Fr> {
    Bls12381Fr::try_from_dec(text)
        .map(Bls12381Fr::into_inner)
        .ok()
}

fn set_field(object: &js_sys::Object, key: &str, value: &Fr) {
    set(object, key, &fr_to_dec(value).into());
}

/// The account's spend key, the only credential that spends its notes. It stays
/// in WebAssembly memory. Call `free()` to erase it.
#[wasm_bindgen]
pub struct Bls12381SpendKey {
    pub(super) key: SpendKey,
}

#[wasm_bindgen]
impl Bls12381SpendKey {
    /// `spendKey = Poseidon(SPEND, sk)` of the account's spend secret `sk`.
    #[wasm_bindgen(js_name = fromAccountSecret)]
    pub fn from_account_secret(secret: &WasmAccountSecret) -> Bls12381SpendKey {
        erasing_stack(|| Self {
            key: SpendKey::from_account_secret(&secret.secret),
        })
    }

    /// `pkHash = Poseidon(OWNER_KEY, spendKey)`, as a decimal string.
    #[wasm_bindgen(js_name = pkHash)]
    pub fn pk_hash(&self) -> String {
        erasing_stack(|| fr_to_dec(&self.key.pk_hash()))
    }

    /// The nullifier key `nk = Poseidon(NK, spendKey)`.
    #[wasm_bindgen(js_name = nullifierKey)]
    pub fn nullifier_key(&self) -> Bls12381NullifierKey {
        erasing_stack(|| Bls12381NullifierKey {
            key: self.key.nullifier_key(),
        })
    }
}

/// The nullifier key `nk`, which computes the nullifiers of the account's notes
/// and cannot spend. It stays in WebAssembly memory. Call `free()` to erase it.
#[wasm_bindgen]
pub struct Bls12381NullifierKey {
    key: NullifierKey,
}

#[wasm_bindgen]
impl Bls12381NullifierKey {
    /// `nullifier = Poseidon(NULLIFIER, nk, noteId)`, from a canonical decimal
    /// note id. Throws a `HashOwnershipError`.
    pub fn nullifier(
        &self,
        #[wasm_bindgen(js_name = noteId)] note_id: &StringParam,
    ) -> Result<String, JsValue> {
        erasing_stack(|| {
            let note_id = field_input(note_id, "noteId")?;
            Ok(fr_to_dec(&self.key.nullifier(note_id)))
        })
    }
}

/// A `HashOwnershipDeliveredNote`.
pub(super) fn note_value(note: &DeliveredNote) -> JsValue {
    let object = js_sys::Object::new();
    set_field(&object, "ownerHash", &note.owner_hash);
    set_field(&object, "noteId", &note.note_id);
    object.into()
}

/// The domain tags: `SHA-256(label) mod r` of each label.
#[wasm_bindgen(
    js_name = bls12381HashOwnershipDomainTags,
    unchecked_return_type = "HashOwnershipDomainTags"
)]
pub fn hash_ownership_domain_tags() -> JsValue {
    let tags = domain_tags();
    let object = js_sys::Object::new();
    set_field(&object, "spend", &tags.spend);
    set_field(&object, "ownerKey", &tags.owner_key);
    set_field(&object, "nullifierKey", &tags.nullifier_key);
    set_field(&object, "owner", &tags.owner);
    set_field(&object, "noteId", &tags.note_id);
    set_field(&object, "nullifier", &tags.nullifier);
    set_field(&object, "padding", &tags.padding);
    object.into()
}

/// `ownerHash = Poseidon(OWNER, pkHash, noteSecret)`, from a canonical decimal
/// `pkHash` and a 32-byte note secret or portal owner blinding. Throws a
/// `HashOwnershipError`.
#[wasm_bindgen(js_name = bls12381HashOwnershipOwnerHash)]
pub fn hash_ownership_owner_hash(
    #[wasm_bindgen(js_name = pkHash)] pk_hash: &StringParam,
    #[wasm_bindgen(js_name = noteSecret)] note_secret: js_sys::Uint8Array,
) -> Result<String, JsValue> {
    erasing_stack(|| {
        let pk_hash = field_input(pk_hash, "pkHash")?;
        let note_secret = key_bytes(&note_secret, "noteSecret")?;
        hash_ownership::owner_hash(pk_hash, &note_secret)
            .map(|hash| fr_to_dec(&hash))
            .map_err(invalid_note)
    })
}

/// `noteId = Poseidon(NOTE_ID, ownerHash, amount, token)`, from a canonical
/// decimal `ownerHash`, a decimal amount from 1 to `2 ** 96 - 1` and the token
/// id, an integer from 0 to `2 ** 32 - 1`. Throws a `HashOwnershipError`.
#[wasm_bindgen(js_name = bls12381HashOwnershipNoteId)]
pub fn hash_ownership_note_id(
    #[wasm_bindgen(js_name = ownerHash)] owner_hash: &StringParam,
    amount: &StringParam,
    #[wasm_bindgen(js_name = tokenId)] token_id: &NumberParam,
) -> Result<String, JsValue> {
    erasing_stack(|| {
        let owner_hash = field_input(owner_hash, "ownerHash")?;
        hash_ownership::note_id(owner_hash, amount_input(amount)?, token_input(token_id)?)
            .map(|id| fr_to_dec(&id))
            .map_err(invalid_note)
    })
}

/// The `ownerHash` and `noteId` of an output delivered to the
/// holder of `pkHash`: `noteSecret` is the 32-byte note secret of its record,
/// `amount` its decimal amount from 1 to `2 ** 96 - 1`, `tokenId` its token id.
/// A received output is a note only when `noteId` equals the note id posted in its
/// record's own slot and was not counted before: `Bls12381ReceivedNotes` checks both.
/// Throws a `HashOwnershipError`.
#[wasm_bindgen(
    js_name = bls12381HashOwnershipDeliveredNote,
    unchecked_return_type = "HashOwnershipDeliveredNote"
)]
pub fn hash_ownership_delivered_note(
    #[wasm_bindgen(js_name = pkHash)] pk_hash: &StringParam,
    #[wasm_bindgen(js_name = noteSecret)] note_secret: js_sys::Uint8Array,
    amount: &StringParam,
    #[wasm_bindgen(js_name = tokenId)] token_id: &NumberParam,
) -> Result<JsValue, JsValue> {
    erasing_stack(|| {
        let pk_hash = field_input(pk_hash, "pkHash")?;
        let note_secret = key_bytes(&note_secret, "noteSecret")?;
        let note = delivered_note(
            pk_hash,
            &note_secret,
            amount_input(amount)?,
            token_input(token_id)?,
        )
        .map_err(invalid_note)?;
        Ok(note_value(&note))
    })
}
