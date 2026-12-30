//! The calldata binding of the calldata-bound circuits, over any
//! [`ProtocolField`].

use curvy_core::protocol::{
    calldata::{
        CalldataBinding as CoreCalldataBinding, CalldataError, MAX_CALLDATA_WORDS, bind_calldata,
        bind_calldata_packed,
    },
    field::{ProtocolField, to_dec},
};
use napi::{Error, Result, Status};
use napi_derive::napi;

use crate::input::{DECIMAL_JSON_BYTES_PER_FIELD, parse_fields_json_at_most};

/// The three values that tie a proof to its calldata words, in the order of
/// the proof's public signals, `[commitment, y, x]`. Decimal strings.
#[napi(object)]
pub struct CalldataBinding {
    pub commitment: String,
    pub y: String,
    pub x: String,
}

impl<F: ProtocolField> From<CoreCalldataBinding<F>> for CalldataBinding {
    fn from(binding: CoreCalldataBinding<F>) -> Self {
        Self {
            commitment: to_dec(&binding.commitment),
            y: to_dec(&binding.y),
            x: to_dec(&binding.x),
        }
    }
}

/// Bind the words of a JSON array of at most 8,192 canonical decimal strings.
/// `packed_name` is the export that takes the same words packed, named in the
/// error for a JSON array over the byte budget.
pub(crate) fn calldata_json<F: ProtocolField>(
    words_json: &str,
    packed_name: &str,
) -> Result<CalldataBinding> {
    let budget = MAX_CALLDATA_WORDS * DECIMAL_JSON_BYTES_PER_FIELD + 2;
    if words_json.len() > budget {
        return Err(Error::new(
            Status::InvalidArg,
            format!(
                "calldata words JSON exceeds its {budget}-byte budget; send it without whitespace or use {packed_name}"
            ),
        ));
    }
    let words = parse_fields_json_at_most::<F>(
        words_json,
        "calldata words",
        MAX_CALLDATA_WORDS,
        |count| calldata_error(CalldataError::TooManyWords { count }),
    )?;
    bind_calldata(&words)
        .map(CalldataBinding::from)
        .map_err(calldata_error)
}

/// Bind words packed as canonical 32-byte big-endian field elements.
pub(crate) fn calldata_packed<F: ProtocolField>(words: &[u8]) -> Result<CalldataBinding> {
    bind_calldata_packed::<F>(words)
        .map(CalldataBinding::from)
        .map_err(calldata_error)
}

/// Every calldata refusal is the caller's: no words, too many, or one that is
/// not a canonical field element.
fn calldata_error(error: CalldataError) -> Error {
    Error::new(Status::InvalidArg, error.to_string())
}
