use curvy_core::field::{Bn254Fr, Fr, fr_to_dec};
use curvy_core::hash_ownership::{
    self, InvalidFieldElement, NullifierKey, SpendSecret, delivered_note, domain_tags,
};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::account_secret::{WasmAccountSecret, coded_error, fixed_bytes};

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &'static str = r#"
/**
 * The domain tags of hash note ownership, as decimal strings: BN254 for
 * `hashOwnershipDomainTags`, BLS12-381 for `bls12381HashOwnershipDomainTags`.
 */
export interface HashOwnershipDomainTags {
  spendSecret: string;
  nullifierKey: string;
  owner: string;
  noteId: string;
  nullifier: string;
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
        &format!("{argument} is not a canonical BN254 field element"),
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

/// Parses a canonical decimal BN254 field element.
fn field_from_decimal(value: &str, argument: &str) -> Result<Fr, JsValue> {
    Bn254Fr::try_from_dec(value)
        .map(Bn254Fr::into_inner)
        .map_err(|_| invalid_field_element(argument))
}

fn field_bytes(bytes: &js_sys::Uint8Array) -> Result<Zeroizing<[u8; 32]>, JsValue> {
    Ok(fixed_bytes::<32>(bytes, "bytes")?)
}

fn invalid_bytes(_: InvalidFieldElement) -> JsValue {
    invalid_field_element("bytes")
}

/// The spend secret `sk`, the only credential that spends the account's
/// notes. Call `free()` to erase it.
/// @deprecated BN254 is removed in a future release; use `Bls12381SpendSecret`
#[wasm_bindgen(js_name = SpendSecret)]
pub struct WasmSpendSecret {
    secret: SpendSecret,
}

#[wasm_bindgen(js_class = SpendSecret)]
impl WasmSpendSecret {
    /// The account's spend secret, `AccountSecret.spendSecret()` reduced modulo
    /// the BN254 order.
    #[wasm_bindgen(js_name = fromAccountSecret)]
    pub fn from_account_secret(secret: &WasmAccountSecret) -> WasmSpendSecret {
        Self {
            secret: SpendSecret::from_account_secret(&secret.secret),
        }
    }

    /// Imports a spend secret from a canonical 32-byte big-endian field
    /// element. Throws a `HashOwnershipError` with `code`
    /// `"invalid-field-element"`. The caller owns `bytes`.
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(bytes: js_sys::Uint8Array) -> Result<WasmSpendSecret, JsValue> {
        let bytes = field_bytes(&bytes)?;
        SpendSecret::from_bytes(&bytes)
            .map(|secret| Self { secret })
            .map_err(invalid_bytes)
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
    pub fn nullifier_key(&self) -> WasmNullifierKey {
        WasmNullifierKey {
            key: self.secret.nullifier_key(),
        }
    }
}

/// The nullifier key `nk`: viewing-key material that computes the nullifiers
/// of the account's notes. Call `free()` to erase it.
/// @deprecated BN254 is removed in a future release; use `Bls12381NullifierKey`
#[wasm_bindgen(js_name = NullifierKey)]
pub struct WasmNullifierKey {
    key: NullifierKey,
}

#[wasm_bindgen(js_class = NullifierKey)]
impl WasmNullifierKey {
    /// Imports a nullifier key from a canonical 32-byte big-endian field
    /// element. Throws a `HashOwnershipError` with `code`
    /// `"invalid-field-element"`. The caller owns `bytes`.
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(bytes: js_sys::Uint8Array) -> Result<WasmNullifierKey, JsValue> {
        let bytes = field_bytes(&bytes)?;
        NullifierKey::from_bytes(&bytes)
            .map(|key| Self { key })
            .map_err(invalid_bytes)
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
        #[wasm_bindgen(js_name = noteId)] note_id: String,
    ) -> Result<String, JsValue> {
        let note_id = field_from_decimal(&note_id, "noteId")?;
        Ok(fr_to_dec(&self.key.nullifier(note_id)))
    }
}

/// The five BN254 domain tags: `SHA-256(label) mod r` of each label.
/// @deprecated BN254 is removed in a future release; use `bls12381HashOwnershipDomainTags`
#[wasm_bindgen(js_name = hashOwnershipDomainTags, unchecked_return_type = "HashOwnershipDomainTags")]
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
/// @deprecated BN254 is removed in a future release; use `bls12381HashOwnershipOwnerHash`
#[wasm_bindgen(js_name = hashOwnershipOwnerHash)]
pub fn hash_ownership_owner_hash(
    #[wasm_bindgen(js_name = pkHash)] pk_hash: String,
    #[wasm_bindgen(js_name = sharedSecret)] shared_secret: String,
) -> Result<String, JsValue> {
    let shared_secret = Zeroizing::new(shared_secret);
    Ok(fr_to_dec(&hash_ownership::owner_hash(
        field_from_decimal(&pk_hash, "pkHash")?,
        field_from_decimal(&shared_secret, "sharedSecret")?,
    )))
}

/// `noteId = Poseidon(NOTE_ID_DOMAIN, ownerHash, amount, token)` from
/// canonical decimal field elements. Throws a `HashOwnershipError`.
/// @deprecated BN254 is removed in a future release; use `bls12381HashOwnershipNoteId`
#[wasm_bindgen(js_name = hashOwnershipNoteId)]
pub fn hash_ownership_note_id(
    #[wasm_bindgen(js_name = ownerHash)] owner_hash: String,
    amount: String,
    token: String,
) -> Result<String, JsValue> {
    Ok(fr_to_dec(&hash_ownership::note_id(
        field_from_decimal(&owner_hash, "ownerHash")?,
        field_from_decimal(&amount, "amount")?,
        field_from_decimal(&token, "token")?,
    )))
}

/// The `sharedSecret`, `ownerHash` and `noteId` of an output delivered to the
/// holder of `pkHash`: `noteSecret` is the 32-byte note secret of a delivery
/// (first two bytes zero), `amount` its decimal amount below `2 ** 128`, and
/// `token` the token's canonical decimal field element. A received output is a
/// note only when `noteId` equals the note id on chain. Throws a
/// `HashOwnershipError`.
/// @deprecated BN254 is removed in a future release; use `bls12381HashOwnershipDeliveredNote`
#[wasm_bindgen(
    js_name = hashOwnershipDeliveredNote,
    unchecked_return_type = "HashOwnershipDeliveredNote"
)]
pub fn hash_ownership_delivered_note(
    #[wasm_bindgen(js_name = pkHash)] pk_hash: String,
    #[wasm_bindgen(js_name = noteSecret)] note_secret: js_sys::Uint8Array,
    amount: String,
    token: String,
) -> Result<JsValue, JsValue> {
    let pk_hash = field_from_decimal(&pk_hash, "pkHash")?;
    let note_secret = fixed_bytes::<32>(&note_secret, "noteSecret")?;
    if amount.is_empty() || amount.len() > 39 || !amount.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid_amount());
    }
    let amount: u128 = amount.parse().map_err(|_| invalid_amount())?;
    let token = field_from_decimal(&token, "token")?;
    let note = delivered_note(pk_hash, &note_secret, amount, token)
        .map_err(|error| coded_error(&error.to_string(), "invalid-note-secret", &[]))?;
    let object = js_sys::Object::new();
    set(&object, "sharedSecret", &fr_to_dec(&note.shared_secret));
    set(&object, "ownerHash", &fr_to_dec(&note.owner_hash));
    set(&object, "noteId", &fr_to_dec(&note.note_id));
    Ok(object.into())
}

fn invalid_amount() -> JsValue {
    coded_error(
        "amount must be a decimal string below 2^128",
        "invalid-amount",
        &[],
    )
}
