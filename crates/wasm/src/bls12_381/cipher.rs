//! The note-data cipher over the BLS12-381 scalar field.

use curvy_core::bls12_381::cipher::{
    decrypt_amount_token as decrypt, encrypt_amount_token as encrypt,
};
use curvy_core::bls12_381::field::fr_to_dec;
use curvy_core::bls12_381::stealth::g1_point_from_dec;
use wasm_bindgen::prelude::*;

use super::params::{StringParam, strings};
use super::{canonical_input, field_input};

/// Encrypt `(amount, token)` -> `[encryptedAmount, encryptedToken]` under the
/// note's shared secret (a canonical field element) and the ephemeral key
/// `R = (x, y)`, a valid G1 point.
#[wasm_bindgen(js_name = bls12381EncryptAmountToken)]
pub fn encrypt_amount_token(
    amount: &StringParam,
    token: &StringParam,
    shared_secret: &StringParam,
    ephemeral_key_x: &StringParam,
    ephemeral_key_y: &StringParam,
) -> Result<Vec<String>, JsError> {
    strings!(
        amount,
        token,
        shared_secret,
        ephemeral_key_x,
        ephemeral_key_y
    );
    let ss = canonical_input(&shared_secret)?;
    let ephemeral_key = g1_point_from_dec(&ephemeral_key_x, &ephemeral_key_y)?;
    let out = encrypt(
        field_input(&amount)?,
        field_input(&token)?,
        &ss,
        &ephemeral_key,
    );
    Ok(vec![
        fr_to_dec(&out.encrypted_amount),
        fr_to_dec(&out.encrypted_token),
    ])
}

/// Decrypt `(encryptedAmount, encryptedToken)` -> `[amount, token]`. The
/// cipher does not detect a wrong key: check the recomputed note id.
#[wasm_bindgen(js_name = bls12381DecryptAmountToken)]
pub fn decrypt_amount_token(
    encrypted_amount: &StringParam,
    encrypted_token: &StringParam,
    shared_secret: &StringParam,
    ephemeral_key_x: &StringParam,
    ephemeral_key_y: &StringParam,
) -> Result<Vec<String>, JsError> {
    strings!(
        encrypted_amount,
        encrypted_token,
        shared_secret,
        ephemeral_key_x,
        ephemeral_key_y
    );
    let ss = canonical_input(&shared_secret)?;
    let ephemeral_key = g1_point_from_dec(&ephemeral_key_x, &ephemeral_key_y)?;
    let (amount, token) = decrypt(
        field_input(&encrypted_amount)?,
        field_input(&encrypted_token)?,
        &ss,
        &ephemeral_key,
    );
    Ok(vec![fr_to_dec(&amount), fr_to_dec(&token)])
}
