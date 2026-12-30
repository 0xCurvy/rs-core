//! Poseidon and the calldata binding over the BLS12-381 scalar field.

use curvy_core::bls12_381::calldata::CalldataBinding;
use curvy_core::bls12_381::field::{Bls12381Fr, fr_to_be_32, fr_to_dec};
use curvy_core::bls12_381::poseidon as core_poseidon;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use super::hash_ownership::field_input;
use super::params::{StringArrayParam, StringParam};
use crate::common::{InputError, bind_calldata_words, decode_field, erasing_stack, string_array};

const POSEIDON_MAX_INPUTS: usize = 16;

/// Poseidon hash of `1..=16` canonical decimal field elements.
#[wasm_bindgen(js_name = bls12381Poseidon)]
pub fn poseidon(inputs: &StringArrayParam) -> Result<String, JsValue> {
    let refused = || InputError::new("inputs", "must hold 1 to 16 canonical field elements");
    erasing_stack(|| {
        let inputs = string_array(inputs, POSEIDON_MAX_INPUTS)
            .map_err(|error| error.input("inputs", POSEIDON_MAX_INPUTS))?;
        if inputs.is_empty() {
            return Err(refused().into());
        }
        let elements = inputs.iter().map(|text| {
            Bls12381Fr::try_from_dec(text)
                .map(Bls12381Fr::into_inner)
                .map_err(|_| refused())
        });
        let elements = Zeroizing::new(elements.collect::<Result<Vec<_>, _>>()?);
        Ok(fr_to_dec(&core_poseidon(&elements)))
    })
}

/// The 32 big-endian bytes of a canonical decimal field element, such as a note id,
/// nullifier, owner hash or `pkHash`. Throws a `HashOwnershipError`.
#[wasm_bindgen(js_name = bls12381FieldToBytes, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
pub fn field_to_bytes(value: &StringParam) -> Result<Vec<u8>, JsValue> {
    Ok(fr_to_be_32(&field_input(value, "value")?).to_vec())
}

/// The canonical decimal of 32 big-endian bytes below the scalar modulus. Throws an
/// `InvalidArgumentError` for any others.
#[wasm_bindgen(js_name = bls12381FieldFromBytes)]
pub fn field_from_bytes(bytes: js_sys::Uint8Array) -> Result<String, JsValue> {
    Ok(fr_to_dec(&decode_field(&bytes, "bytes")?))
}

/// Bind calldata words the way the pool's circuits and contract do.
/// `words` is an array of canonical decimal field elements below the modulus, at
/// most 8,192; the proof's public signals are `[commitment, y, x]`.
#[wasm_bindgen(js_name = bls12381BindCalldata)]
pub fn bind_calldata(words: &StringArrayParam) -> Result<Bls12381CalldataBinding, JsError> {
    bind_calldata_words(words).map(Bls12381CalldataBinding)
}

/// `commitment`, `y` and `x`, the proof's public signals in their order, as
/// decimal strings.
#[wasm_bindgen]
pub struct Bls12381CalldataBinding(CalldataBinding);

#[wasm_bindgen]
impl Bls12381CalldataBinding {
    #[wasm_bindgen(getter)]
    pub fn commitment(&self) -> String {
        fr_to_dec(&self.0.commitment)
    }

    #[wasm_bindgen(getter)]
    pub fn y(&self) -> String {
        fr_to_dec(&self.0.y)
    }

    #[wasm_bindgen(getter)]
    pub fn x(&self) -> String {
        fr_to_dec(&self.0.x)
    }
}
