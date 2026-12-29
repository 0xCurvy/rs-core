//! Hash note ownership over the BLS12-381 scalar field: `Bls12381SpendSecret`,
//! `Bls12381NullifierKey` and the `bls12381HashOwnership*` functions, the
//! counterparts of `SpendSecret`, `NullifierKey` and `hashOwnership*`.
//!
//! The shapes and error codes are the BN254 exports': a refused field element,
//! note secret or amount throws a `HashOwnershipError`. A field element is a
//! canonical decimal below the BLS12-381 scalar modulus; nothing is reduced. A
//! string parameter that is not a primitive string throws an `Error` that names
//! it.

use curvy_core::bls12_381::field::{Bls12381Fr, Fr, fr_to_dec};
use curvy_core::bls12_381::hash_ownership::{
    self, NullifierKey, SpendSecret, delivered_note, domain_tags,
};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use super::params::StringParam;
use crate::account_secret::{WasmAccountSecret, coded_error};
use crate::common::named_key_bytes;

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

fn invalid_amount() -> JsValue {
    coded_error(
        "amount must be a decimal string below 2^128",
        "invalid-amount",
        &[],
    )
}

/// The canonical decimal field element `argument`: a primitive string below the
/// BLS12-381 scalar modulus.
fn field_input(value: &StringParam, argument: &str) -> Result<Fr, JsValue> {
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

/// The spend secret `sk` over the BLS12-381 scalar field, the only credential
/// that spends the account's notes. Call `free()` to erase it.
#[wasm_bindgen]
pub struct Bls12381SpendSecret {
    secret: SpendSecret,
}

#[wasm_bindgen]
impl Bls12381SpendSecret {
    /// The account's spend secret: the 240-bit value of
    /// `AccountSecret.spendSecret()`, the same for both curves.
    #[wasm_bindgen(js_name = fromAccountSecret)]
    pub fn from_account_secret(secret: &WasmAccountSecret) -> Bls12381SpendSecret {
        Self {
            secret: SpendSecret::from_account_secret(&secret.secret),
        }
    }

    /// Imports a spend secret from a canonical 32-byte big-endian BLS12-381
    /// field element. Throws a `HashOwnershipError` with `code`
    /// `"invalid-field-element"`. The caller owns `bytes`.
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(bytes: js_sys::Uint8Array) -> Result<Bls12381SpendSecret, JsValue> {
        let bytes = bytes_32(&bytes, "bytes")?;
        SpendSecret::from_bytes(&bytes)
            .map(|secret| Self { secret })
            .map_err(|_| invalid_field_element("bytes"))
    }

    /// The spend secret as 32 big-endian bytes, the private witness of a spend
    /// proof. Erase the returned array (`fill(0)`) after use.
    #[wasm_bindgen(js_name = toBytes)]
    pub fn to_bytes(&self) -> js_sys::Uint8Array {
        js_sys::Uint8Array::from(&self.secret.to_bytes()[..])
    }

    /// `pkHash = Poseidon(SK_DOMAIN, sk)`, as a decimal string.
    #[wasm_bindgen(js_name = pkHash)]
    pub fn pk_hash(&self) -> String {
        fr_to_dec(&self.secret.pk_hash())
    }

    /// The nullifier key `nk = Poseidon(NK_DOMAIN, sk)`.
    #[wasm_bindgen(js_name = nullifierKey)]
    pub fn nullifier_key(&self) -> Bls12381NullifierKey {
        Bls12381NullifierKey {
            key: self.secret.nullifier_key(),
        }
    }
}

/// The nullifier key `nk` over the BLS12-381 scalar field: viewing-key material
/// that computes the nullifiers of the account's notes. Call `free()` to erase
/// it.
#[wasm_bindgen]
pub struct Bls12381NullifierKey {
    key: NullifierKey,
}

#[wasm_bindgen]
impl Bls12381NullifierKey {
    /// Imports a nullifier key from a canonical 32-byte big-endian BLS12-381
    /// field element. Throws a `HashOwnershipError` with `code`
    /// `"invalid-field-element"`. The caller owns `bytes`.
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(bytes: js_sys::Uint8Array) -> Result<Bls12381NullifierKey, JsValue> {
        let bytes = bytes_32(&bytes, "bytes")?;
        NullifierKey::from_bytes(&bytes)
            .map(|key| Self { key })
            .map_err(|_| invalid_field_element("bytes"))
    }

    /// The nullifier key as 32 big-endian bytes, for a viewing-key export.
    /// Erase the returned array (`fill(0)`) after use.
    #[wasm_bindgen(js_name = toBytes)]
    pub fn to_bytes(&self) -> js_sys::Uint8Array {
        js_sys::Uint8Array::from(&self.key.to_bytes()[..])
    }

    /// `nullifier = Poseidon(NULLIFIER_DOMAIN, nk, noteId)`, from a canonical
    /// decimal note id. Throws a `HashOwnershipError`.
    pub fn nullifier(
        &self,
        #[wasm_bindgen(js_name = noteId)] note_id: &StringParam,
    ) -> Result<String, JsValue> {
        let note_id = field_input(note_id, "noteId")?;
        Ok(fr_to_dec(&self.key.nullifier(note_id)))
    }
}

/// The five BLS12-381 domain tags: `SHA-256(label) mod r` of each label.
#[wasm_bindgen(
    js_name = bls12381HashOwnershipDomainTags,
    unchecked_return_type = "HashOwnershipDomainTags"
)]
pub fn hash_ownership_domain_tags() -> JsValue {
    let tags = domain_tags();
    let object = js_sys::Object::new();
    set(&object, "spendSecret", &fr_to_dec(&tags.spend_secret));
    set(&object, "nullifierKey", &fr_to_dec(&tags.nullifier_key));
    set(&object, "owner", &fr_to_dec(&tags.owner));
    set(&object, "noteId", &fr_to_dec(&tags.note_id));
    set(&object, "nullifier", &fr_to_dec(&tags.nullifier));
    object.into()
}

/// `ownerHash = Poseidon(OWNER_DOMAIN, pkHash, sharedSecret)` from canonical
/// decimal field elements. Throws a `HashOwnershipError`.
#[wasm_bindgen(js_name = bls12381HashOwnershipOwnerHash)]
pub fn hash_ownership_owner_hash(
    #[wasm_bindgen(js_name = pkHash)] pk_hash: &StringParam,
    #[wasm_bindgen(js_name = sharedSecret)] shared_secret: &StringParam,
) -> Result<String, JsValue> {
    Ok(fr_to_dec(&hash_ownership::owner_hash(
        field_input(pk_hash, "pkHash")?,
        field_input(shared_secret, "sharedSecret")?,
    )))
}

/// `noteId = Poseidon(NOTE_ID_DOMAIN, ownerHash, amount, token)` from
/// canonical decimal field elements. Throws a `HashOwnershipError`.
#[wasm_bindgen(js_name = bls12381HashOwnershipNoteId)]
pub fn hash_ownership_note_id(
    #[wasm_bindgen(js_name = ownerHash)] owner_hash: &StringParam,
    amount: &StringParam,
    token: &StringParam,
) -> Result<String, JsValue> {
    Ok(fr_to_dec(&hash_ownership::note_id(
        field_input(owner_hash, "ownerHash")?,
        field_input(amount, "amount")?,
        field_input(token, "token")?,
    )))
}

/// The `sharedSecret`, `ownerHash` and `noteId` of an output delivered to the
/// holder of `pkHash`: `noteSecret` is the 32-byte note secret of a delivery
/// (first two bytes zero), `amount` its decimal amount below `2 ** 128`, and
/// `token` the token's canonical decimal field element. A received output is a
/// note only when `noteId` equals the note id on chain. Throws a
/// `HashOwnershipError`.
#[wasm_bindgen(
    js_name = bls12381HashOwnershipDeliveredNote,
    unchecked_return_type = "HashOwnershipDeliveredNote"
)]
pub fn hash_ownership_delivered_note(
    #[wasm_bindgen(js_name = pkHash)] pk_hash: &StringParam,
    #[wasm_bindgen(js_name = noteSecret)] note_secret: js_sys::Uint8Array,
    amount: &StringParam,
    token: &StringParam,
) -> Result<JsValue, JsValue> {
    let pk_hash = field_input(pk_hash, "pkHash")?;
    let note_secret = bytes_32(&note_secret, "noteSecret")?;
    let amount = amount.text("amount")?;
    if amount.is_empty() || amount.len() > 39 || !amount.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid_amount());
    }
    let amount: u128 = amount.parse().map_err(|_| invalid_amount())?;
    let token = field_input(token, "token")?;
    let note = delivered_note(pk_hash, &note_secret, amount, token)
        .map_err(|error| coded_error(&error.to_string(), "invalid-note-secret", &[]))?;
    let object = js_sys::Object::new();
    set(&object, "sharedSecret", &fr_to_dec(&note.shared_secret));
    set(&object, "ownerHash", &fr_to_dec(&note.owner_hash));
    set(&object, "noteId", &fr_to_dec(&note.note_id));
    Ok(object.into())
}
