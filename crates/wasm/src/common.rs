//! Helpers shared by the BN254 and BLS12-381 exports: checked arguments, byte
//! inputs, packed field codecs, and the batch-size, tree and calldata checks,
//! generic over the protocol field.
//!
//! A byte input is copied through a call that reports a throw, so a detached
//! buffer, or a view outside its resizable buffer, is an error and not an
//! exception that crosses Rust frames and leaves a tree borrowed. A string
//! array and an integer are checked before they are used: only a real `Array`
//! of primitive strings and a number that is an integer in range are accepted.
#![deny(deprecated)]

use curvy_core::protocol::bound_pending::{
    BoundPendingCommitment, build_bound_pending_commitment_packed,
};
use curvy_core::protocol::calldata::{
    CalldataBinding, CalldataError, MAX_CALLDATA_WORDS, bind_calldata,
};
use curvy_core::protocol::field::{
    CanonicalFr, ProtocolField, from_be_32_checked, from_be_32_packed,
};
use curvy_core::protocol::tree::{AppendableNotesTree, TreeError};
use curvy_core::protocol::witness::MAX_PENDING_BATCH_SIZE;
use js_sys::Reflect;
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
    /// A getter or a proxy trap threw.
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
    let length = Reflect::get(value, &JsValue::from_str("length"))
        .ok()
        .and_then(|length| length.as_f64())
        .ok_or(StringArrayError::Unreadable)? as usize;
    if length > max_len {
        return Err(StringArrayError::TooLong(length));
    }
    let mut strings = Zeroizing::new(Vec::new());
    for index in 0..length {
        let element = Reflect::get(value, &JsValue::from_f64(index as f64))
            .map_err(|_| StringArrayError::Unreadable)?;
        strings.push(
            element
                .as_string()
                .ok_or(StringArrayError::NotString(index))?,
        );
    }
    Ok(strings)
}

/// The stack that [`erasing_stack`] erases.
const ERASED_STACK: usize = 16 * 1024;

/// Runs `work`, then erases the stack its calls used: a value moved out of a frame
/// leaves its bytes there, and linear memory keeps them until a later call.
pub(crate) fn erasing_stack<T>(work: impl FnOnce() -> T) -> T {
    #[inline(never)]
    fn run<T>(work: impl FnOnce() -> T) -> T {
        work()
    }
    #[inline(never)]
    fn erase() {
        let mut used = [0_u8; ERASED_STACK];
        used.zeroize();
        std::hint::black_box(&used);
    }
    let result = run(work);
    erase();
    result
}

/// The byte inputs of an array, each a `Uint8Array`. Anything else, an array-like and an
/// element that throws included, is an error that names `what`.
pub(crate) fn byte_arrays(value: &JsValue, what: &str) -> Result<Vec<Vec<u8>>, JsError> {
    let not_bytes = || JsError::new(&format!("{what} must be an array of Uint8Array"));
    if !is_array(value).unwrap_or(false) {
        return Err(not_bytes());
    }
    let length = property(value, "length").and_then(|length| length.as_f64());
    let length = length.ok_or_else(not_bytes)? as usize;
    let mut out = Vec::new();
    for index in 0..length {
        let item = Reflect::get(value, &JsValue::from_f64(index as f64))
            .ok()
            .and_then(|item| item.dyn_into::<js_sys::Uint8Array>().ok())
            .ok_or_else(not_bytes)?;
        out.push(input_bytes(&item, what)?);
    }
    Ok(out)
}

/// A property of `target`, or `None` where reading it throws.
fn property(target: &JsValue, name: &str) -> Option<JsValue> {
    Reflect::get(target, &JsValue::from_str(name)).ok()
}

/// The length of a `Uint8Array` whose bytes can be copied. A view whose buffer
/// is detached, or that lies outside its resizable buffer, reports length 0 and
/// makes every copy throw: it is an error here, never an empty input.
fn readable_length(input: &js_sys::Uint8Array, what: &str) -> Result<usize, JsError> {
    if !input.is_instance_of::<js_sys::Uint8Array>() {
        return Err(JsError::new(&format!("{what} must be a Uint8Array")));
    }
    // `ArrayBuffer.prototype.detached` is missing from older engines; there the
    // copy in `copy_into` is what fails.
    let detached = property(input, "buffer")
        .and_then(|buffer| property(&buffer, "detached"))
        .and_then(|detached| detached.as_bool())
        .unwrap_or(false);
    if detached {
        return Err(JsError::new(&format!("{what} is a detached Uint8Array")));
    }
    property(input, "length")
        .and_then(|length| length.as_f64())
        .map(|length| length as usize)
        .ok_or_else(|| JsError::new(&format!("{what} could not be read")))
}

/// Copies all of `input` into `destination`, which has the length that
/// [`readable_length`] returned. Throws nothing into the caller's frames: a
/// failed copy is an error.
fn copy_into(
    input: &js_sys::Uint8Array,
    destination: &mut [u8],
    what: &str,
) -> Result<(), JsError> {
    copy_bytes(destination, input).map_err(|_| {
        JsError::new(&format!(
            "{what} could not be read: its buffer is detached or out of bounds"
        ))
    })
}

/// A byte input, which must be a `Uint8Array` (a Node `Buffer` is one) over a
/// buffer that is not detached. A `&[u8]` parameter would copy any array-like
/// instead, converting each element to a byte: a string's characters, or an
/// array's numbers wrapped modulo 256.
pub(crate) fn input_bytes(input: &js_sys::Uint8Array, what: &str) -> Result<Vec<u8>, JsError> {
    let mut bytes = vec![0_u8; readable_length(input, what)?];
    copy_into(input, &mut bytes, what)?;
    Ok(bytes)
}

/// A 32-byte key input: a `Uint8Array` of exactly 32 bytes over a buffer that
/// is not detached, copied into zeroizing storage.
pub(crate) fn key_bytes(input: &js_sys::Uint8Array) -> Result<Zeroizing<[u8; 32]>, JsError> {
    named_key_bytes(input, "key")
}

/// [`key_bytes`] for an input that its errors call `what`.
pub(crate) fn named_key_bytes(
    input: &js_sys::Uint8Array,
    what: &str,
) -> Result<Zeroizing<[u8; 32]>, JsError> {
    fixed_bytes(input, what)
}

/// An input of exactly `N` bytes: a `Uint8Array` over a buffer that is not detached,
/// copied into zeroizing storage. A JavaScript exception never crosses the caller's
/// frames, which would leave its object borrowed.
pub(crate) fn fixed_bytes<const N: usize>(
    input: &js_sys::Uint8Array,
    what: &str,
) -> Result<Zeroizing<[u8; N]>, JsError> {
    let exact = input.is_instance_of::<js_sys::Uint8Array>() && readable_length(input, what)? == N;
    if !exact {
        return Err(JsError::new(&format!(
            "{what} must be a Uint8Array containing exactly {N} bytes"
        )));
    }
    let mut bytes = Zeroizing::new([0_u8; N]);
    copy_into(input, &mut bytes[..], what)?;
    Ok(bytes)
}

/// One canonical 32-byte big-endian field element of a tree boundary.
pub(crate) fn decode_field<F: ProtocolField>(
    input: &js_sys::Uint8Array,
    what: &str,
) -> Result<F, JsError> {
    from_be_32_checked(&input_bytes(input, what)?).ok_or_else(|| {
        JsError::new(&format!(
            "sharded tree: {what} must be one canonical 32-byte big-endian field element",
        ))
    })
}

/// Concatenated canonical 32-byte big-endian field elements of a tree boundary.
pub(crate) fn decode_fields<F: ProtocolField>(
    input: &js_sys::Uint8Array,
    what: &str,
) -> Result<Vec<F>, JsError> {
    from_be_32_packed(&input_bytes(input, what)?)
        .map_err(|error| JsError::new(&format!("sharded tree: {what}: {error}")))
}

pub(crate) fn js_tree_error(error: TreeError) -> JsError {
    JsError::new(&error.to_string())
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

/// A batch size is a JavaScript number, and only an integer from 1 to
/// `MAX_PENDING_BATCH_SIZE`: not a string or boolean converted to one, and not
/// a number that would wrap or truncate into range.
fn batch_size_from_js(value: &JsValue) -> Result<usize, JsError> {
    u32::try_from(MAX_PENDING_BATCH_SIZE)
        .ok()
        .and_then(|max| integer_in_range(value, 1, max))
        .map(|size| size as usize)
        .ok_or_else(|| {
            JsError::new(&format!(
                "batchSize must be an integer between 1 and {MAX_PENDING_BATCH_SIZE}"
            ))
        })
}

/// Every check runs before the tree changes: the batch size, that the new note
/// index fits `newNoteIndex`, and then the core builder's own. Refusals and
/// failures alike throw an `Error`, as every other call here does. Returns the
/// batch and its new note index.
pub(crate) fn build_bound<T: AppendableNotesTree>(
    tree: &mut T,
    batch_size: &JsValue,
    packed_note_ids: &js_sys::Uint8Array,
) -> Result<(BoundPendingCommitment<T::Field>, u32), JsError> {
    let batch_size = batch_size_from_js(batch_size)?;
    let packed_note_ids = input_bytes(packed_note_ids, "packedNoteIds")?;
    // A batch longer than `batch_size` is the core builder's to refuse.
    let note_count = (packed_note_ids.len() / 32).min(batch_size);
    let new_note_index = tree
        .leaf_count()
        .checked_add(note_count)
        .and_then(|index| u32::try_from(index).ok())
        .ok_or_else(|| JsError::new("the new note index would not fit a u32"))?;
    let commitment = build_bound_pending_commitment_packed(tree, batch_size, &packed_note_ids)
        .map_err(|error| JsError::new(&error.to_string()))?;
    debug_assert_eq!(commitment.new_note_index, u64::from(new_note_index));
    Ok((commitment, new_note_index))
}
