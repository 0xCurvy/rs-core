//! Checked arguments and byte inputs shared by the exports.
//!
//! A byte input is read through the intrinsic `TypedArray` getters, so an object that
//! redefines `length` or `buffer` gives neither a wrong length nor a call back into the
//! module. It is copied through a call that reports a throw, so a detached buffer, or a
//! view outside its resizable buffer, is an error and not an exception that crosses Rust
//! frames and leaves an object borrowed. Array elements are read as own data properties,
//! which runs no getter. A string array and an integer are checked before they are used:
//! only a real `Array` of primitive strings and a number that is an integer in range are
//! accepted.
//!
//! A refused argument is an [`InputError`]. The v4 exports throw it with `code`
//! `"invalid-argument"` and the parameter's name as `argument`.

use curvy_core::protocol::calldata::{
    CalldataBinding, CalldataError, MAX_CALLDATA_WORDS, bind_calldata,
};
use curvy_core::protocol::field::{
    CanonicalFr, ProtocolField, from_be_32_checked, from_be_32_packed,
};
use js_sys::Reflect;
use std::fmt;
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

#[wasm_bindgen]
extern "C" {
    /// A JavaScript value that [`StringParam::text`] checks, declared `string` in the
    /// TypeScript signature. The generated glue for a `String` parameter reads the
    /// value's `length` whatever its type.
    #[wasm_bindgen(typescript_type = "string")]
    pub type StringParam;

    /// `Array.isArray`, which throws for a revoked proxy.
    #[wasm_bindgen(catch, js_namespace = Array, js_name = isArray)]
    fn is_array(value: &JsValue) -> Result<bool, JsValue>;

    /// `Uint8Array.prototype.set.call(destination, source)`, which throws when
    /// `source` is detached or out of bounds of its resizable buffer.
    #[wasm_bindgen(catch, js_namespace = Uint8Array, js_name = "prototype.set.call")]
    fn copy_bytes(destination: &mut [u8], source: &js_sys::Uint8Array) -> Result<(), JsValue>;

    /// `Object.getOwnPropertyDescriptor`, which throws only for a proxy.
    #[wasm_bindgen(catch, js_namespace = Object, js_name = getOwnPropertyDescriptor)]
    fn own_property(target: &JsValue, name: &JsValue) -> Result<JsValue, JsValue>;
}

/// A refused argument: what is wrong with it, and the parameter's name.
#[derive(Debug)]
pub(crate) struct InputError {
    message: String,
    argument: String,
}

impl InputError {
    pub(crate) fn new(argument: &str, problem: impl fmt::Display) -> Self {
        Self {
            message: format!("{argument} {problem}"),
            argument: argument.to_owned(),
        }
    }
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for InputError {}

impl From<InputError> for JsValue {
    fn from(error: InputError) -> Self {
        coded_error(
            &error.message,
            "invalid-argument",
            &[("argument", error.argument.as_str().into())],
        )
    }
}

/// An `Error` with a `code` and further properties.
pub(crate) fn coded_error(message: &str, code: &str, fields: &[(&str, JsValue)]) -> JsValue {
    let error = js_sys::Error::new(message);
    set(&error, "code", &JsValue::from_str(code));
    for (key, value) in fields {
        set(&error, key, value);
    }
    error.into()
}

/// Sets a property of an object that this module made.
pub(crate) fn set(object: &js_sys::Object, key: &str, value: &JsValue) {
    Reflect::set(object, &JsValue::from_str(key), value)
        .expect("setting a property on a fresh object");
}

pub(crate) fn set_bytes(object: &js_sys::Object, key: &str, bytes: &[u8]) {
    set(object, key, &js_sys::Uint8Array::from(bytes).into());
}

impl StringParam {
    /// The text of a primitive string. Any other value, a `String` object
    /// included, is an error that names `name` and not the value.
    pub(crate) fn text(&self, name: &str) -> Result<Zeroizing<String>, InputError> {
        self.as_string()
            .map(Zeroizing::new)
            .ok_or_else(|| InputError::new(name, "must be a string"))
    }
}

/// An integral JavaScript number in `min..=max`, `None` for any other value:
/// a string, boolean or bigint, `NaN`, a fraction, or a number out of range that
/// a `u32` parameter would wrap or truncate.
pub(crate) fn integer_in_range(value: &JsValue, min: u32, max: u32) -> Option<u32> {
    let number = value.as_f64()?;
    (number.fract() == 0.0 && (f64::from(min)..=f64::from(max)).contains(&number))
        .then_some(number as u32)
}

/// Why a JavaScript value is not an array of primitive strings.
pub(crate) enum StringArrayError {
    NotArray,
    TooLong(usize),
    /// The element at this index is not a primitive string.
    NotString(usize),
    /// A proxy trap threw.
    Unreadable,
}

/// The elements of an array of at most `max_len` primitive strings. The value
/// must be an `Array`, never another array-like or iterable, and each element a
/// primitive string, never a `String` object or a value converted to one.
/// Elements are read only after the length is known to be within `max_len`,
/// and no storage is reserved for a length the elements do not back.
pub(crate) fn string_array(
    value: &JsValue,
    max_len: usize,
) -> Result<Zeroizing<Vec<String>>, StringArrayError> {
    if !is_array(value).map_err(|_| StringArrayError::Unreadable)? {
        return Err(StringArrayError::NotArray);
    }
    let length = array_length(value).ok_or(StringArrayError::Unreadable)?;
    if length > max_len {
        return Err(StringArrayError::TooLong(length));
    }
    let mut strings = Zeroizing::new(Vec::new());
    for index in 0..length {
        let element = element(value, index).ok_or(StringArrayError::Unreadable)?;
        strings.push(
            element
                .as_string()
                .ok_or(StringArrayError::NotString(index))?,
        );
    }
    Ok(strings)
}

/// The length of an array, or `None` where a proxy throws or gives no array length.
fn array_length(array: &JsValue) -> Option<usize> {
    let length = property(array, "length")?;
    integer_in_range(&length, 0, u32::MAX).map(|length| length as usize)
}

/// The element `index` of an array as an own data property: `undefined` for a hole or a
/// getter, `None` where a proxy throws.
fn element(array: &JsValue, index: usize) -> Option<JsValue> {
    let descriptor = own_property(array, &JsValue::from_f64(index as f64)).ok()?;
    if descriptor.is_undefined() {
        return Some(descriptor);
    }
    property(&descriptor, "value")
}

/// The stack that [`erasing_stack`] erases. The deepest call, ML-KEM key generation, uses
/// less.
const ERASED_STACK: usize = 64 * 1024;

#[inline(never)]
fn erase_stack() {
    let mut used = [0_u8; ERASED_STACK];
    used.zeroize();
    std::hint::black_box(&used);
}

/// Runs `work`, then erases the stack its calls used: a value moved out of a frame
/// leaves its bytes there, and linear memory keeps them until a later call. Every export
/// that handles a secret runs in it.
pub(crate) fn erasing_stack<T>(work: impl FnOnce() -> T) -> T {
    #[inline(never)]
    fn run<T>(work: impl FnOnce() -> T) -> T {
        work()
    }
    let result = run(work);
    erase_stack();
    result
}

/// [`erasing_stack`] for work that a threaded build spreads over Rayon's pool: it also
/// erases the stack of every pool thread.
pub(crate) fn erasing_pool_stacks<T>(work: impl FnOnce() -> T) -> T {
    let result = erasing_stack(work);
    #[cfg(feature = "wasm-threads")]
    rayon::broadcast(|_| erase_stack());
    result
}

/// The byte inputs of an array, each a `Uint8Array`. Anything else, an array-like, a hole
/// and a getter included, is an error that names `what`.
pub(crate) fn byte_arrays(value: &JsValue, what: &str) -> Result<Vec<Vec<u8>>, InputError> {
    let not_bytes = || InputError::new(what, "must be an array of Uint8Array");
    if !is_array(value).unwrap_or(false) {
        return Err(not_bytes());
    }
    let length = array_length(value).ok_or_else(not_bytes)?;
    let mut out = Vec::new();
    for index in 0..length {
        let item = element(value, index).ok_or_else(not_bytes)?;
        if byte_length(&item).is_none() {
            return Err(not_bytes());
        }
        out.push(input_bytes(item.unchecked_ref(), what)?);
    }
    Ok(out)
}

/// A property of `target`, or `None` where reading it throws.
fn property(target: &JsValue, name: &str) -> Option<JsValue> {
    Reflect::get(target, &JsValue::from_str(name)).ok()
}

thread_local! {
    /// The getters `byteLength` and `[Symbol.toStringTag]` of `%TypedArray%.prototype`.
    static TYPED_ARRAY_GETTERS: [js_sys::Function; 2] = {
        let prototype = property(&js_sys::global(), "Uint8Array")
            .and_then(|constructor| property(&constructor, "prototype"))
            .map(|prototype| js_sys::Object::get_prototype_of(&prototype))
            .expect("Uint8Array.prototype");
        let tag: JsValue = js_sys::Symbol::to_string_tag().into();
        [JsValue::from_str("byteLength"), tag].map(|name| {
            own_property(&prototype, &name)
                .ok()
                .and_then(|descriptor| property(&descriptor, "get"))
                .and_then(|getter| getter.dyn_into().ok())
                .expect("a getter of %TypedArray%.prototype")
        })
    };
}

/// The length of a `Uint8Array` of any realm, a Node `Buffer` included, and `None` for
/// any other value. A detached array and a view outside its buffer have length 0.
fn byte_length(value: &JsValue) -> Option<usize> {
    TYPED_ARRAY_GETTERS.with(|[length, tag]| {
        // The tag getter gives the name of the real type, and `undefined` for a value that
        // is no typed array.
        if tag.call0(value).ok()?.as_string()? != "Uint8Array" {
            return None;
        }
        Some(length.call0(value).ok()?.as_f64()? as usize)
    })
}

/// Copies all of `input` into `destination`, which has its [`byte_length`]. Throws
/// nothing into the caller's frames: a failed copy is an error.
fn copy_into(
    input: &js_sys::Uint8Array,
    destination: &mut [u8],
    what: &str,
) -> Result<(), InputError> {
    copy_bytes(destination, input).map_err(|_| {
        InputError::new(
            what,
            "could not be read: its buffer is detached or out of bounds",
        )
    })
}

/// A byte input, which must be a `Uint8Array` (a Node `Buffer` is one) over a
/// buffer that is not detached. A `&[u8]` parameter would copy any array-like
/// instead, converting each element to a byte: a string's characters, or an
/// array's numbers wrapped modulo 256.
pub(crate) fn input_bytes(input: &js_sys::Uint8Array, what: &str) -> Result<Vec<u8>, InputError> {
    let length = byte_length(input).ok_or_else(|| InputError::new(what, "must be a Uint8Array"))?;
    let mut bytes = vec![0_u8; length];
    copy_into(input, &mut bytes, what)?;
    Ok(bytes)
}

/// The bytes of an `ArrayBuffer`, as WebAuthn and `fetch` give them, or the value itself.
pub(crate) fn buffer_or_view(value: &JsValue) -> js_sys::Uint8Array {
    if value.is_instance_of::<js_sys::ArrayBuffer>()
        && let Some(constructor) = property(&js_sys::global(), "Uint8Array")
        && let Ok(view) = Reflect::construct(
            constructor.unchecked_ref::<js_sys::Function>(),
            &js_sys::Array::of1(value),
        )
    {
        return view.unchecked_into();
    }
    value.clone().unchecked_into()
}

/// A 32-byte key input that its errors call `what`, copied into zeroizing storage.
pub(crate) fn key_bytes(
    input: &js_sys::Uint8Array,
    what: &str,
) -> Result<Zeroizing<[u8; 32]>, InputError> {
    fixed_bytes(input, what)
}

/// An input of exactly `N` bytes: a `Uint8Array` over a buffer that is not detached,
/// copied into zeroizing storage. A JavaScript exception never crosses the caller's
/// frames, which would leave its object borrowed.
pub(crate) fn fixed_bytes<const N: usize>(
    input: &js_sys::Uint8Array,
    what: &str,
) -> Result<Zeroizing<[u8; N]>, InputError> {
    if byte_length(input) != Some(N) {
        let problem = format!("must be a Uint8Array containing exactly {N} bytes");
        return Err(InputError::new(what, problem));
    }
    let mut bytes = Zeroizing::new([0_u8; N]);
    copy_into(input, &mut bytes[..], what)?;
    Ok(bytes)
}

/// One canonical 32-byte big-endian field element.
pub(crate) fn decode_field<F: ProtocolField>(
    input: &js_sys::Uint8Array,
    what: &str,
) -> Result<F, InputError> {
    from_be_32_checked(&input_bytes(input, what)?).ok_or_else(|| {
        InputError::new(
            what,
            "must be one canonical 32-byte big-endian field element",
        )
    })
}

/// Concatenated canonical 32-byte big-endian field elements.
pub(crate) fn decode_fields<F: ProtocolField>(
    input: &js_sys::Uint8Array,
    what: &str,
) -> Result<Vec<F>, InputError> {
    from_be_32_packed(&input_bytes(input, what)?)
        .map_err(|error| InputError::new(what, format_args!("is refused: {error}")))
}

/// Calldata words must already be field elements: a word and that word plus the
/// modulus are one value to the proof but two to the contract.
fn canonical_field_input<F: ProtocolField>(s: &str) -> Result<F, JsError> {
    CanonicalFr::<F>::try_from_dec(s)
        .map(CanonicalFr::into_inner)
        .map_err(|e| JsError::new(&e.to_string()))
}

/// The calldata binding of an array of at most [`MAX_CALLDATA_WORDS`] decimal
/// field elements below the modulus. `words` must be an `Array` of primitive
/// strings.
pub(crate) fn bind_calldata_words<F: ProtocolField>(
    words: &JsValue,
) -> Result<CalldataBinding<F>, JsError> {
    let words = string_array(words, MAX_CALLDATA_WORDS).map_err(|error| match error {
        StringArrayError::NotArray => JsError::new("words must be an array of decimal strings"),
        StringArrayError::Unreadable => JsError::new("words could not be read"),
        StringArrayError::TooLong(count) => {
            JsError::new(&CalldataError::TooManyWords { count }.to_string())
        }
        StringArrayError::NotString(index) => {
            JsError::new(&format!("word {index} is not a string"))
        }
    })?;
    let words = words
        .iter()
        .map(|word| canonical_field_input::<F>(word))
        .collect::<Result<Vec<_>, _>>()?;
    bind_calldata(&words).map_err(|error| JsError::new(&error.to_string()))
}
