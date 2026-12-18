//! Poseidon and the note hashes over the BLS12-381 scalar field.

use curvy_core::bls12_381::field::fr_to_dec;
use curvy_core::bls12_381::note;
use curvy_core::bls12_381::poseidon as core_poseidon;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use super::field_input;
use super::params::{StringArrayParam, StringParam, strings};
use crate::common::{StringArrayError, string_array};

const POSEIDON_MAX_INPUTS: usize = 16;
const POSEIDON_ARITY: &str = "Poseidon requires 1..=16 inputs";

/// Poseidon hash of `1..=16` canonical decimal field elements.
#[wasm_bindgen(js_name = bls12381Poseidon)]
pub fn poseidon(inputs: &StringArrayParam) -> Result<String, JsError> {
    let inputs = string_array(inputs, POSEIDON_MAX_INPUTS).map_err(|error| match error {
        StringArrayError::TooLong(_) => JsError::new(POSEIDON_ARITY),
        error => error.into_js("inputs", POSEIDON_MAX_INPUTS),
    })?;
    if inputs.is_empty() {
        return Err(JsError::new(POSEIDON_ARITY));
    }
    let fes = Zeroizing::new(
        inputs
            .iter()
            .map(|s| field_input(s))
            .collect::<Result<Vec<_>, _>>()?,
    );
    Ok(fr_to_dec(&core_poseidon(&fes)))
}

/// `ownerHash = Poseidon([pub.x, pub.y, sharedSecret])`, over field elements.
#[wasm_bindgen(js_name = bls12381OwnerHash)]
pub fn owner_hash(
    pub_x: &StringParam,
    pub_y: &StringParam,
    shared_secret: &StringParam,
) -> Result<String, JsError> {
    strings!(pub_x, pub_y, shared_secret);
    Ok(fr_to_dec(&note::owner_hash(
        (field_input(&pub_x)?, field_input(&pub_y)?),
        field_input(&shared_secret)?,
    )))
}

/// `id = Poseidon([ownerHash, amount, token])`.
#[wasm_bindgen(js_name = bls12381NoteId)]
pub fn note_id(
    owner_hash: &StringParam,
    amount: &StringParam,
    token: &StringParam,
) -> Result<String, JsError> {
    strings!(owner_hash, amount, token);
    Ok(fr_to_dec(&note::note_id(
        field_input(&owner_hash)?,
        field_input(&amount)?,
        field_input(&token)?,
    )))
}

/// `nullifier = Poseidon([sharedSecret, pub.x, pub.y])`, over field elements.
#[wasm_bindgen(js_name = bls12381Nullifier)]
pub fn nullifier(
    shared_secret: &StringParam,
    pub_x: &StringParam,
    pub_y: &StringParam,
) -> Result<String, JsError> {
    strings!(shared_secret, pub_x, pub_y);
    Ok(fr_to_dec(&note::nullifier(
        field_input(&shared_secret)?,
        (field_input(&pub_x)?, field_input(&pub_y)?),
    )))
}
