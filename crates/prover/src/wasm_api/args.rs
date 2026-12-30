//! Checked parameters of the prover classes.
//!
//! A `String` or `&[u8]` parameter makes the generated glue read the value's
//! `length` and copy it whatever its type: a number or an object where a
//! string belongs corrupts the allocator's state, and in a threaded build the
//! next allocation never returns. A `u32` parameter wraps `2 ** 32 + n` to `n`
//! and truncates fractions, and a `bool` parameter takes any truthy value. The
//! classes declare the types below and check them here. A refusal names the
//! parameter and never repeats its value.

use js_sys::Reflect;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use super::errors::Failure;

#[wasm_bindgen]
extern "C" {
    /// A JavaScript value that [`StringParam::text`] checks.
    #[wasm_bindgen(typescript_type = "string")]
    pub type StringParam;

    /// A JavaScript value that [`BytesParam::bytes`] checks.
    #[wasm_bindgen(typescript_type = "Uint8Array")]
    pub type BytesParam;

    /// A circuit input that [`InputParam::text`] checks.
    #[wasm_bindgen(typescript_type = "string | Uint8Array")]
    pub type InputParam;

    /// A JavaScript value that [`BoolParam::bool`] checks.
    #[wasm_bindgen(typescript_type = "boolean")]
    pub type BoolParam;

    /// `Uint8Array.prototype.set.call(destination, source)`, which throws when
    /// `source` is detached or out of bounds of its resizable buffer.
    #[wasm_bindgen(catch, js_namespace = Uint8Array, js_name = "prototype.set.call")]
    fn copy_bytes(destination: &mut [u8], source: &js_sys::Uint8Array) -> Result<(), JsValue>;
}

#[cfg(feature = "sparrow")]
#[wasm_bindgen]
extern "C" {
    /// A JavaScript value that [`NumberParam::u32`] checks.
    #[wasm_bindgen(typescript_type = "number")]
    pub type NumberParam;
}

impl StringParam {
    /// The text of a primitive string. Any other value, a `String` object
    /// included, is an error that names `name` and not the value.
    pub(crate) fn text(&self, name: &str) -> Result<Zeroizing<String>, Failure> {
        self.as_string()
            .map(Zeroizing::new)
            .ok_or_else(|| Failure::argument(format!("{name} must be a string")))
    }
}

/// A copy of a `Uint8Array` in zeroizing storage; the caller's array is left as
/// it is. Any other value, and a detached array, is an error that names `name`.
fn copy(value: &JsValue, name: &str) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let unreadable = || {
        Failure::argument(format!(
            "{name} could not be read: its buffer is detached or out of bounds"
        ))
    };
    let array = value
        .dyn_ref::<js_sys::Uint8Array>()
        .ok_or_else(|| Failure::argument(format!("{name} must be a Uint8Array")))?;
    let property = |target: &JsValue, key: &str| Reflect::get(target, &JsValue::from_str(key)).ok();
    // A detached view reports length 0: an error, never an empty input.
    // Engines without `ArrayBuffer.prototype.detached` fail in the copy.
    let detached = property(array, "buffer")
        .and_then(|buffer| property(&buffer, "detached"))
        .and_then(|detached| detached.as_bool())
        .unwrap_or(false);
    let length = property(array, "length")
        .and_then(|length| length.as_f64())
        .filter(|_| !detached)
        .ok_or_else(unreadable)? as usize;
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(length)
        .map_err(|_| Failure::memory(name))?;
    bytes.resize(length, 0);
    copy_bytes(&mut bytes, array).map_err(|_| unreadable())?;
    Ok(bytes)
}

impl BytesParam {
    pub(crate) fn bytes(&self, name: &str) -> Result<Zeroizing<Vec<u8>>, Failure> {
        copy(self, name)
    }
}

impl InputParam {
    /// The circuit input JSON: a primitive string, or its UTF-8 bytes in a
    /// `Uint8Array`, copied into zeroizing storage without becoming a
    /// JavaScript string.
    pub(crate) fn text(&self) -> Result<Zeroizing<String>, Failure> {
        if let Some(text) = self.as_string() {
            return Ok(Zeroizing::new(text));
        }
        if !self.is_instance_of::<js_sys::Uint8Array>() {
            return Err(Failure::argument(
                "input_json must be a string or a Uint8Array".into(),
            ));
        }
        let mut bytes = copy(self, "input_json")?;
        match String::from_utf8(std::mem::take(&mut *bytes)) {
            Ok(text) => Ok(Zeroizing::new(text)),
            Err(error) => {
                drop(Zeroizing::new(error.into_bytes()));
                Err(Failure::input("input_json is not valid UTF-8".into()))
            }
        }
    }
}

impl BoolParam {
    pub(crate) fn bool(&self, name: &str) -> Result<bool, Failure> {
        self.as_bool()
            .ok_or_else(|| Failure::argument(format!("{name} must be a boolean")))
    }
}

#[cfg(feature = "sparrow")]
impl NumberParam {
    /// An integral JavaScript number in `0..=u32::MAX`. A string, boolean,
    /// bigint, `null`, `NaN`, a fraction or a number out of range is an error
    /// that names `name` and not the value.
    pub(crate) fn u32(&self, name: &str) -> Result<u32, Failure> {
        match self.as_f64() {
            Some(number)
                if number.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(&number) =>
            {
                Ok(number as u32)
            }
            _ => Err(Failure::argument(format!(
                "{name} must be an integer between 0 and {}",
                u32::MAX
            ))),
        }
    }
}

/// `let a = a.text("a")?;` for each named `&StringParam` parameter, the name
/// being the parameter's own: the one the TypeScript signature shows.
macro_rules! strings {
    ($($name:ident),+ $(,)?) => {
        $(let $name = $name.text(stringify!($name))?;)+
    };
}
pub(super) use strings;

/// `let a = a.bytes("a")?;` for each named `&BytesParam` parameter.
macro_rules! byte_inputs {
    ($($name:ident),+ $(,)?) => {
        $(let $name = $name.bytes(stringify!($name))?;)+
    };
}
pub(super) use byte_inputs;
