//! G1 points at the boundary and the ephemeral-key encoding: a note's ephemeral
//! key is the stealth announcement `R`, carried in a witness as two field
//! elements `(hi, lo)`, the 48-byte compressed encoding of `R` split into two
//! 24-byte big-endian limbs.

use curvy_core::bls12_381::field::fr_to_dec;
use curvy_core::bls12_381::stealth::{g1_point_from_dec, g1_point_to_dec};
use curvy_core::bls12_381::witness;
use wasm_bindgen::prelude::*;

use super::field_input;
use super::params::{StringParam, strings};

/// `[hi, lo]`, the two witness slots of the ephemeral key `R = (x, y)`: the
/// 48-byte compressed encoding of `R` as two 24-byte big-endian limbs, each a
/// decimal below `2^192`. Throws unless `R` is a valid G1 point.
#[wasm_bindgen(js_name = bls12381EncodeEphemeralKey)]
pub fn encode_ephemeral_key(x: &StringParam, y: &StringParam) -> Result<Vec<String>, JsError> {
    strings!(x, y);
    let point = g1_point_from_dec(&x, &y)?;
    let (hi, lo) =
        witness::encode_ephemeral_key(&point).map_err(|e| JsError::new(&e.to_string()))?;
    Ok(vec![fr_to_dec(&hi), fr_to_dec(&lo)])
}

/// `[x, y]`, the ephemeral key `R` of the witness slots `(hi, lo)`. Throws
/// unless `hi` and `lo` are canonical field elements below `2^192` forming the
/// compressed encoding of a non-identity point of the G1 prime-order subgroup.
#[wasm_bindgen(js_name = bls12381DecodeEphemeralKey)]
pub fn decode_ephemeral_key(hi: &StringParam, lo: &StringParam) -> Result<Vec<String>, JsError> {
    strings!(hi, lo);
    let point = witness::decode_ephemeral_key((field_input(&hi)?, field_input(&lo)?))
        .map_err(|e| JsError::new(&e.to_string()))?;
    let (x, y) = g1_point_to_dec(&point).expect("a decoded ephemeral key is not the identity");
    Ok(vec![x, y])
}
