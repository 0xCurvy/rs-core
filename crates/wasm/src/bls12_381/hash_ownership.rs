//! Hash note ownership: `Bls12381SpendKey`, `Bls12381NullifierKey` and the
//! `bls12381HashOwnership*` functions.
//!
//! No call returns the spend key or the nullifier key. A field element is a
//! canonical decimal below the BLS12-381 scalar modulus; nothing is reduced. A
//! refused field element, note secret or amount throws a `HashOwnershipError`. A
//! parameter of another JavaScript type throws an `Error` that names it.

use curvy_core::bls12_381::field::{Bls12381Fr, Fr, fr_to_dec};
use curvy_core::bls12_381::hash_ownership::{
    self, InvalidNote, NullifierKey, SpendKey, delivered_note, domain_tags,
};
use curvy_core::mlkem_delivery::amount_from_dec;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use super::params::{NumberParam, StringParam};
use crate::account_secret::{WasmAccountSecret, coded_error};
use crate::common::named_key_bytes;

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
 * A delivered note's `sharedSecret`, `ownerHash` and `noteId`, as decimal
 * strings.
 */
export interface HashOwnershipDeliveredNote {
  sharedSecret: string;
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

fn set(object: &js_sys::Object, key: &str, value: &str) {
    js_sys::Reflect::set(object, &JsValue::from_str(key), &JsValue::from_str(value))
        .expect("setting a property on a fresh object");
}

fn invalid_field_element(argument: &str) -> JsValue {
    let error = coded_error(
        &format!("{argument} is not a canonical BLS12-381 field element"),
        "invalid-field-element",
        &[],
    );
    js_sys::Reflect::set(
        &error,
        &JsValue::from_str("argument"),
        &JsValue::from_str(argument),
    )
    .expect("setting a property on a fresh Error");
    error
}

pub(super) fn invalid_note(error: InvalidNote) -> JsValue {
    let code = match error {
        InvalidNote::SharedSecret => "invalid-note-secret",
        InvalidNote::Amount => "invalid-amount",
    };
    coded_error(&error.to_string(), code, &[])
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
    Bls12381Fr::try_from_dec(&text)
        .map(Bls12381Fr::into_inner)
        .map_err(|_| invalid_field_element(argument))
}

/// A 32-byte input: a `Uint8Array` of exactly 32 bytes over a buffer that is
/// not detached, copied into zeroizing storage.
fn bytes_32(input: &js_sys::Uint8Array, what: &str) -> Result<Zeroizing<[u8; 32]>, JsValue> {
    Ok(named_key_bytes(input, what)?)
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
        Self {
            key: SpendKey::from_account_secret(&secret.secret),
        }
    }

    /// `pkHash = Poseidon(OWNER_KEY, spendKey)`, as a decimal string.
    #[wasm_bindgen(js_name = pkHash)]
    pub fn pk_hash(&self) -> String {
        fr_to_dec(&self.key.pk_hash())
    }

    /// The nullifier key `nk = Poseidon(NK, spendKey)`.
    #[wasm_bindgen(js_name = nullifierKey)]
    pub fn nullifier_key(&self) -> Bls12381NullifierKey {
        Bls12381NullifierKey {
            key: self.key.nullifier_key(),
        }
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
        let note_id = field_input(note_id, "noteId")?;
        Ok(fr_to_dec(&self.key.nullifier(note_id)))
    }
}

/// The domain tags: `SHA-256(label) mod r` of each label.
#[wasm_bindgen(
    js_name = bls12381HashOwnershipDomainTags,
    unchecked_return_type = "HashOwnershipDomainTags"
)]
pub fn hash_ownership_domain_tags() -> JsValue {
    let tags = domain_tags();
    let object = js_sys::Object::new();
    set(&object, "spend", &fr_to_dec(&tags.spend));
    set(&object, "ownerKey", &fr_to_dec(&tags.owner_key));
    set(&object, "nullifierKey", &fr_to_dec(&tags.nullifier_key));
    set(&object, "owner", &fr_to_dec(&tags.owner));
    set(&object, "noteId", &fr_to_dec(&tags.note_id));
    set(&object, "nullifier", &fr_to_dec(&tags.nullifier));
    set(&object, "padding", &fr_to_dec(&tags.padding));
    object.into()
}

/// `ownerHash = Poseidon(OWNER, pkHash, sharedSecret)`, from a canonical decimal
/// `pkHash` and a 32-byte note secret or portal owner blinding. Throws a
/// `HashOwnershipError`.
#[wasm_bindgen(js_name = bls12381HashOwnershipOwnerHash)]
pub fn hash_ownership_owner_hash(
    #[wasm_bindgen(js_name = pkHash)] pk_hash: &StringParam,
    #[wasm_bindgen(js_name = sharedSecret)] shared_secret: js_sys::Uint8Array,
) -> Result<String, JsValue> {
    let pk_hash = field_input(pk_hash, "pkHash")?;
    let shared_secret = bytes_32(&shared_secret, "sharedSecret")?;
    hash_ownership::owner_hash(pk_hash, &shared_secret)
        .map(|hash| fr_to_dec(&hash))
        .map_err(invalid_note)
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
    let owner_hash = field_input(owner_hash, "ownerHash")?;
    hash_ownership::note_id(owner_hash, amount_input(amount)?, token_input(token_id)?)
        .map(|id| fr_to_dec(&id))
        .map_err(invalid_note)
}

/// The `sharedSecret`, `ownerHash` and `noteId` of an output delivered to the
/// holder of `pkHash`: `noteSecret` is the 32-byte note secret of its record,
/// `amount` its decimal amount from 1 to `2 ** 96 - 1`, `tokenId` its token id.
/// A received output is a note only when `noteId` equals the note id on chain.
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
    let pk_hash = field_input(pk_hash, "pkHash")?;
    let note_secret = bytes_32(&note_secret, "noteSecret")?;
    let note = delivered_note(
        pk_hash,
        &note_secret,
        amount_input(amount)?,
        token_input(token_id)?,
    )
    .map_err(invalid_note)?;
    let object = js_sys::Object::new();
    set(&object, "sharedSecret", &fr_to_dec(&note.shared_secret));
    set(&object, "ownerHash", &fr_to_dec(&note.owner_hash));
    set(&object, "noteId", &fr_to_dec(&note.note_id));
    Ok(object.into())
}
