//! EdDSA-Poseidon over Jubjub: the seed-backed and direct-scalar profiles, the
//! verifier, and the two byte-key signer classes.

use curvy_core::bls12_381::eddsa::{ScalarSigningKey, SeedNoteSigner, Signature, verify};
use curvy_core::jubjub::JubjubPoint;
use wasm_bindgen::prelude::*;

use super::field_input;
use super::params::{StringParam, strings};
use crate::common::key_bytes;

fn signature_values(signature: &Signature) -> Vec<String> {
    signature.to_dec().to_vec()
}

fn point_values(point: &JubjubPoint) -> Vec<String> {
    let (x, y) = point.to_dec();
    vec![x, y]
}

fn private_key_error(error: impl std::fmt::Display) -> JsError {
    JsError::new(&format!("invalid EdDSA private key: {error}"))
}

fn error_message(error: impl std::fmt::Display) -> JsError {
    JsError::new(&error.to_string())
}

/// Public key `[x, y]` of a seed given as exactly 32 bytes of unprefixed hex.
/// Throws for malformed hex and for a seed whose secret scalar is zero.
#[wasm_bindgen(js_name = bls12381PubFromPrivateKey)]
pub fn pub_from_private_key(private_key_hex: &StringParam) -> Result<Vec<String>, JsError> {
    strings!(private_key_hex);
    let signer = SeedNoteSigner::new(&private_key_hex).map_err(private_key_error)?;
    Ok(point_values(signer.verifying_key()))
}

/// Seed-backed EdDSA-Poseidon signature `[R8.x, R8.y, S]` over a canonical
/// decimal field message. Throws for malformed private-key hex.
#[wasm_bindgen(js_name = bls12381Sign)]
pub fn sign(message: &StringParam, private_key_hex: &StringParam) -> Result<Vec<String>, JsError> {
    strings!(message, private_key_hex);
    let message = field_input(&message)?;
    let signer = SeedNoteSigner::new(&private_key_hex).map_err(private_key_error)?;
    let signature = signer.sign(message).map_err(error_message)?;
    Ok(signature_values(&signature))
}

/// Jubjub public key `[x, y] = scalar · G` from a canonical secret scalar in
/// `[1, l)`. This path performs no seed hashing, pruning, or clamping.
#[wasm_bindgen(js_name = bls12381PubFromScalar)]
pub fn pub_from_scalar(scalar: &StringParam) -> Result<Vec<String>, JsError> {
    strings!(scalar);
    let key = ScalarSigningKey::from_decimal(&scalar).map_err(error_message)?;
    Ok(point_values(key.verifying_key()))
}

/// Direct-scalar signature `[R8.x, R8.y, S]` from a canonical Jubjub secret
/// scalar and a canonical BLS12-381 field message.
#[wasm_bindgen(js_name = bls12381SignWithScalar)]
pub fn sign_with_scalar(
    message: &StringParam,
    scalar: &StringParam,
) -> Result<Vec<String>, JsError> {
    strings!(message, scalar);
    let message = field_input(&message)?;
    let key = ScalarSigningKey::from_decimal(&scalar).map_err(error_message)?;
    let signature = key.sign(message).map_err(error_message)?;
    Ok(signature_values(&signature))
}

/// Verify the signature `[R8.x, R8.y, S]` of either signer over a canonical
/// field message for a Jubjub public key. A malformed or non-canonical value, a
/// point outside the prime-order subgroup or the identity, and `S` at or above
/// the subgroup order throw; a well-formed but invalid signature returns
/// `false`.
#[wasm_bindgen(js_name = bls12381VerifySignature)]
pub fn verify_signature(
    message: &StringParam,
    public_x: &StringParam,
    public_y: &StringParam,
    r8_x: &StringParam,
    r8_y: &StringParam,
    s: &StringParam,
) -> Result<bool, JsError> {
    strings!(message, public_x, public_y, r8_x, r8_y, s);
    let message = field_input(&message)?;
    let public = JubjubPoint::try_from_dec(&public_x, &public_y).map_err(error_message)?;
    let signature = Signature::from_dec(&r8_x, &r8_y, &s).map_err(error_message)?;
    Ok(verify(message, &signature, &public))
}

/// An owned 32-byte seed signer. Call `free()` to erase the owned seed.
#[wasm_bindgen]
pub struct Bls12381SeedSigner {
    key: Box<SeedNoteSigner>,
}

#[wasm_bindgen]
impl Bls12381SeedSigner {
    /// Copies a 32-byte seed whose secret scalar is non-zero. The caller
    /// retains ownership of the input buffer.
    #[wasm_bindgen(constructor)]
    pub fn new(seed: js_sys::Uint8Array) -> Result<Bls12381SeedSigner, JsError> {
        let bytes = key_bytes(&seed)?;
        let key = SeedNoteSigner::from_bytes(&bytes).map_err(error_message)?;
        Ok(Self { key: Box::new(key) })
    }

    #[wasm_bindgen(js_name = publicKey)]
    pub fn public_key(&self) -> Vec<String> {
        point_values(self.key.verifying_key())
    }

    /// Signs a canonical decimal field message, returning `[R8.x, R8.y, S]`.
    pub fn sign(&self, message: &StringParam) -> Result<Vec<String>, JsError> {
        strings!(message);
        let signature = self
            .key
            .sign(field_input(&message)?)
            .map_err(error_message)?;
        Ok(signature_values(&signature))
    }
}

/// An owned scalar signer. Keys are canonical nonzero little-endian scalars
/// below the Jubjub subgroup order. Call `free()` to erase the owned key.
#[wasm_bindgen]
pub struct Bls12381ScalarSigner {
    key: Box<ScalarSigningKey>,
}

#[wasm_bindgen]
impl Bls12381ScalarSigner {
    /// Copies a 32-byte scalar. The caller retains ownership of the input buffer.
    #[wasm_bindgen(constructor)]
    pub fn new(scalar: js_sys::Uint8Array) -> Result<Bls12381ScalarSigner, JsError> {
        let bytes = key_bytes(&scalar)?;
        let key = ScalarSigningKey::from_le_bytes(&bytes).map_err(error_message)?;
        Ok(Self { key: Box::new(key) })
    }

    #[wasm_bindgen(js_name = publicKey)]
    pub fn public_key(&self) -> Vec<String> {
        point_values(self.key.verifying_key())
    }

    /// Signs a canonical decimal field message, returning `[R8.x, R8.y, S]`.
    pub fn sign(&self, message: &StringParam) -> Result<Vec<String>, JsError> {
        strings!(message);
        let signature = self
            .key
            .sign(field_input(&message)?)
            .map_err(error_message)?;
        Ok(signature_values(&signature))
    }
}
