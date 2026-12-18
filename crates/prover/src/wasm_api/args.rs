//! Checked parameters of the prover classes.
//!
//! A `String` or `&str` parameter makes the generated glue read the value's
//! `length` and copy it whatever its type: a number or an object where a
//! string belongs corrupts the allocator's state, and in a threaded build the
//! next allocation never returns. A `u32` parameter wraps `2 ** 32 + n` to `n`
//! and truncates fractions. The classes declare such parameters as
//! [`StringParam`] and [`NumberParam`] and check them here: only a primitive
//! string and an integral number are accepted, and a refusal names the
//! parameter and never repeats its value.

use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

#[wasm_bindgen]
extern "C" {
    /// A JavaScript value that [`StringParam::text`] checks, declared `string`
    /// in the TypeScript signature.
    #[wasm_bindgen(typescript_type = "string")]
    pub type StringParam;
}

#[cfg(feature = "sparrow")]
#[wasm_bindgen]
extern "C" {
    /// A JavaScript value that [`NumberParam::u32`] checks, declared `number`
    /// in the TypeScript signature.
    #[wasm_bindgen(typescript_type = "number")]
    pub type NumberParam;
}

impl StringParam {
    /// The text of a primitive string. Any other value, a `String` object
    /// included, is an error that names `name` and not the value.
    pub(crate) fn text(&self, name: &str) -> Result<Zeroizing<String>, JsError> {
        self.as_string()
            .map(Zeroizing::new)
            .ok_or_else(|| JsError::new(&format!("{name} must be a string")))
    }
}

#[cfg(feature = "sparrow")]
impl NumberParam {
    /// An integral JavaScript number in `0..=u32::MAX`. A string, boolean,
    /// bigint, `null`, `NaN`, a fraction or a number out of range is an error
    /// that names `name` and not the value.
    pub(crate) fn u32(&self, name: &str) -> Result<u32, JsError> {
        match self.as_f64() {
            Some(number)
                if number.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(&number) =>
            {
                Ok(number as u32)
            }
            _ => Err(JsError::new(&format!(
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
