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

pub(super) use crate::common::StringParam;
use crate::common::{InputError, StringArrayError, integer_in_range};

#[wasm_bindgen]
extern "C" {
    /// A JavaScript value that [`string_array`](crate::common::string_array) checks,
    /// declared `string[]` in the TypeScript signature.
    #[wasm_bindgen(typescript_type = "string[]")]
    pub type StringArrayParam;

    /// A JavaScript value that [`NumberParam::integer`] checks, declared
    /// `number` in the TypeScript signature.
    #[wasm_bindgen(typescript_type = "number")]
    pub type NumberParam;
}

impl NumberParam {
    /// An integral JavaScript number in `min..=max`. A string, boolean, bigint,
    /// `null`, `NaN`, a fraction or a number out of range is an error that
    /// names `name` and not the value.
    pub(super) fn integer(&self, name: &str, min: u32, max: u32) -> Result<u32, InputError> {
        integer_in_range(self, min, max).ok_or_else(|| {
            let problem = format!("must be an integer between {min} and {max}");
            InputError::new(name, problem)
        })
    }

    /// An integral JavaScript number in `0..=u32::MAX`.
    pub(super) fn u32(&self, name: &str) -> Result<u32, InputError> {
        self.integer(name, 0, u32::MAX)
    }
}

impl StringArrayError {
    /// The error for an array parameter `name` of at most `max_len` elements.
    pub(super) fn input(self, name: &str, max_len: usize) -> InputError {
        match self {
            Self::NotArray => InputError::new(name, "must be an array of strings"),
            Self::TooLong(_) => {
                InputError::new(name, format_args!("must hold at most {max_len} strings"))
            }
            Self::NotString(index) => InputError::new(
                name,
                format_args!("must hold strings; element {index} is none"),
            ),
            Self::Unreadable => InputError::new(name, "could not be read"),
        }
    }
}
