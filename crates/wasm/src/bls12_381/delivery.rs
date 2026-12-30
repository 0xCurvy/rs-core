//! The delivery word of a record, and the address record a payer looks up.

use curvy_core::bls12_381::delivery::{AddressRecord, InvalidAddressRecord, delivery_word};
use curvy_core::bls12_381::field::fr_to_dec;
use curvy_core::mlkem_delivery::{MlKem1024ViewPublicKey, VIEW_PUBLIC_KEY_LEN};
use wasm_bindgen::prelude::*;

use super::hash_ownership::canonical_field;
use super::params::{NumberParam, StringParam};
use crate::account_secret::WasmAccountSecret;
use crate::common::{coded_error, erasing_stack, input_bytes, set, set_bytes};

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &'static str = r#"
/** What an address record holds, and the code two people compare. */
export interface AddressRecord {
  /** The feature byte. A payer ignores features it does not know. */
  features: number;
  keyVersion: number;
  /** The account's `pkHash`, a decimal string. */
  pkHash: string;
  /** The 1568-byte ML-KEM-1024 view public key payers send to. */
  viewPublicKey: Uint8Array<ArrayBuffer>;
  /** Twenty characters in five groups, such as `"GCW7-4F86-210A-9E47-SRWV"`. */
  code: string;
}

/**
 * Error thrown by the address record functions. `code` is `"unknown-version"`
 * (with `version`), `"invalid-length"` (with `length`), `"invalid-pk-hash"` or
 * `"invalid-view-public-key"`.
 */
export interface AddressRecordError extends Error {
  code: "unknown-version" | "invalid-length" | "invalid-pk-hash" | "invalid-view-public-key";
  version?: number;
  length?: number;
}
"#;

fn record_error(error: InvalidAddressRecord) -> JsValue {
    let fields = match error {
        InvalidAddressRecord::Version(version) => vec![("version", version.into())],
        InvalidAddressRecord::Length(length) => vec![("length", length.into())],
        _ => vec![],
    };
    coded_error(&error.to_string(), error.code(), &fields)
}

/// The 1606-byte address record of an account with its view key of `keyVersion`, an
/// integer from 0 to `2 ** 32 - 1`: what the account publishes to be paid. An account's
/// first key version is 0.
#[wasm_bindgen(js_name = bls12381AccountAddressRecord, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
pub fn bls12_381_account_address_record(
    account: &WasmAccountSecret,
    #[wasm_bindgen(js_name = keyVersion)] key_version: &NumberParam,
) -> Result<Vec<u8>, JsValue> {
    let key_version = key_version.u32("keyVersion")?;
    erasing_stack(|| {
        let record = AddressRecord::of_account(&account.secret, key_version);
        Ok(record.to_bytes().to_vec())
    })
}

/// The delivery word of a record, `keccak256(record) mod r`, as a decimal
/// string: `"0"` for the empty record of an empty note slot.
#[wasm_bindgen(js_name = bls12381DeliveryWord)]
pub fn bls12_381_delivery_word(record: js_sys::Uint8Array) -> Result<String, JsValue> {
    Ok(fr_to_dec(&delivery_word(&input_bytes(&record, "record")?)))
}

/// The 1606-byte address record of an account: its canonical decimal `pkHash`
/// and its 1568-byte view public key of `keyVersion`, an integer from 0 to
/// `2 ** 32 - 1`. Both keys must be of one account: a payment to a mixed pair is lost.
/// `bls12381AccountAddressRecord` takes both from one account. Throws an
/// `AddressRecordError`.
#[wasm_bindgen(js_name = bls12381EncodeAddressRecord, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
pub fn bls12_381_encode_address_record(
    #[wasm_bindgen(js_name = keyVersion)] key_version: &NumberParam,
    #[wasm_bindgen(js_name = pkHash)] pk_hash: &StringParam,
    #[wasm_bindgen(js_name = viewPublicKey)] view_public_key: js_sys::Uint8Array,
) -> Result<Vec<u8>, JsValue> {
    let key_version = key_version.u32("keyVersion")?;
    let pk_hash = canonical_field(&pk_hash.text("pkHash")?)
        .ok_or_else(|| record_error(InvalidAddressRecord::PkHash))?;
    let view_public_key = input_bytes(&view_public_key, "viewPublicKey")?;
    let view_public_key = <&[u8; VIEW_PUBLIC_KEY_LEN]>::try_from(view_public_key.as_slice())
        .ok()
        .and_then(|bytes| MlKem1024ViewPublicKey::from_bytes(bytes).ok())
        .ok_or_else(|| record_error(InvalidAddressRecord::ViewPublicKey))?;
    let record = AddressRecord::new(key_version, pk_hash, view_public_key).map_err(record_error)?;
    Ok(record.to_bytes().to_vec())
}

/// Reads an address record. Throws an `AddressRecordError` for another version
/// or length, a `pkHash` that is 0 or not below the scalar modulus, or a view
/// public key that fails the FIPS 203 encapsulation key check.
#[wasm_bindgen(js_name = bls12381DecodeAddressRecord, unchecked_return_type = "AddressRecord")]
pub fn bls12_381_decode_address_record(record: js_sys::Uint8Array) -> Result<JsValue, JsValue> {
    let record =
        AddressRecord::from_bytes(&input_bytes(&record, "record")?).map_err(record_error)?;
    let object = js_sys::Object::new();
    set(&object, "features", &record.features().into());
    set(&object, "keyVersion", &record.key_version().into());
    set(&object, "pkHash", &fr_to_dec(&record.pk_hash()).into());
    set_bytes(
        &object,
        "viewPublicKey",
        record.view_public_key().as_bytes(),
    );
    set(&object, "code", &record.code().into());
    Ok(object.into())
}
