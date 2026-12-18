//! Checked parameters of the BLS12-381 exports.
//!
//! A `String`, `Vec<String>` or `u32` parameter makes the generated glue read the
//! value's `length` or convert it whatever its type: a number or an object where
//! a string belongs corrupts the allocator's state, and in a threaded build the
//! next allocation never returns; `2 ** 32 + n` wraps to `n`. An export declares
//! such a parameter as [`StringParam`], [`StringArrayParam`] or [`NumberParam`]
//! and checks it on entry: only a primitive string, a real array of primitive
//! strings and an integral number are accepted, and a refusal names the
//! parameter and never repeats its value.

use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::common::{StringArrayError, integer_in_range, string_array};

#[wasm_bindgen]
extern "C" {
    /// A JavaScript value that [`StringParam::text`] checks, declared `string`
    /// in the TypeScript signature.
    #[wasm_bindgen(typescript_type = "string")]
    pub type StringParam;

    /// A JavaScript value that [`StringArrayParam::texts`] checks, declared
    /// `string[]` in the TypeScript signature.
    #[wasm_bindgen(typescript_type = "string[]")]
    pub type StringArrayParam;

    /// A JavaScript value that [`NumberParam::integer`] checks, declared
    /// `number` in the TypeScript signature.
    #[wasm_bindgen(typescript_type = "number")]
    pub type NumberParam;
}

impl StringParam {
    /// The text of a primitive string. Any other value, a `String` object
    /// included, is an error that names `name` and not the value.
    pub(super) fn text(&self, name: &str) -> Result<Zeroizing<String>, JsError> {
        self.as_string()
            .map(Zeroizing::new)
            .ok_or_else(|| JsError::new(&format!("{name} must be a string")))
    }
}

impl StringArrayParam {
    /// The elements of an array of at most `max_len` primitive strings. Any
    /// other value is an error that names `name` and not the value.
    pub(super) fn texts(
        &self,
        name: &str,
        max_len: usize,
    ) -> Result<Zeroizing<Vec<String>>, JsError> {
        string_array(self, max_len).map_err(|error| error.into_js(name, max_len))
    }
}

impl NumberParam {
    /// An integral JavaScript number in `min..=max`. A string, boolean, bigint,
    /// `null`, `NaN`, a fraction or a number out of range is an error that
    /// names `name` and not the value.
    pub(super) fn integer(&self, name: &str, min: u32, max: u32) -> Result<u32, JsError> {
        integer_in_range(self, min, max).ok_or_else(|| {
            JsError::new(&format!(
                "{name} must be an integer between {min} and {max}"
            ))
        })
    }

    /// An integral JavaScript number in `0..=u32::MAX`.
    pub(super) fn u32(&self, name: &str) -> Result<u32, JsError> {
        self.integer(name, 0, u32::MAX)
    }
}

impl StringArrayError {
    /// The error for an array parameter `name` of at most `max_len` elements.
    pub(super) fn into_js(self, name: &str, max_len: usize) -> JsError {
        JsError::new(&match self {
            Self::NotArray => format!("{name} must be an array of strings"),
            Self::TooLong(_) => format!("{name} must hold at most {max_len} strings"),
            Self::NotString(index) => format!("{name}[{index}] must be a string"),
            Self::Unreadable => format!("{name} could not be read"),
        })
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
