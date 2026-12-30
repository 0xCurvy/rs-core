//! Parsing of untrusted numbers and field elements, over any [`ProtocolField`].
//! Field elements are canonical decimal strings or packed 32-byte big-endian
//! values; nothing is reduced.

use std::fmt;

use curvy_core::protocol::field::{CanonicalFr, ProtocolField};
use napi::bindgen_prelude::{
    ArrayBuffer, Buffer, FromNapiValue, JsObjectValue, JsValue, Object, TypeName, Unknown,
    ValidateNapiValue,
};
use napi::{Error, Result, Status, ValueType, sys};
use serde::de::{self, DeserializeSeed, Deserializer, SeqAccess, Visitor};

/// The bytes of a packed input. A detached `Buffer`, whose memory was
/// transferred away, is refused: it reads as empty.
pub struct Packed(Buffer);

impl std::ops::Deref for Packed {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl TypeName for Packed {
    fn type_name() -> &'static str {
        "Buffer"
    }

    fn value_type() -> ValueType {
        ValueType::Object
    }
}

impl ValidateNapiValue for Packed {}

#[allow(unsafe_code)] // the trait method is unsafe
impl FromNapiValue for Packed {
    unsafe fn from_napi_value(env: sys::napi_env, value: sys::napi_value) -> Result<Self> {
        // SAFETY: the caller passes a live value of this environment.
        let bytes = unsafe { Buffer::from_napi_value(env, value)? };
        if bytes.is_empty() {
            // SAFETY: as above; a `Buffer` is an object.
            let object = unsafe { Object::from_napi_value(env, value)? };
            let backing: Unknown = object.get_named_property("buffer")?;
            // A `SharedArrayBuffer` cannot be detached.
            if backing.is_arraybuffer()?
                // SAFETY: `backing` is a live `ArrayBuffer` of this environment.
                && unsafe { ArrayBuffer::from_napi_value(env, backing.value().value) }?
                    .is_detached()?
            {
                return Err(Error::new(Status::InvalidArg, "the buffer is detached"));
            }
        }
        Ok(Self(bytes))
    }
}

/// The integer from `min` to `max` that a JavaScript number holds. A `u32`
/// conversion would wrap `2 ** 32 + 4` and truncate `4.9`, both to 4.
pub(crate) fn integer_from_js(value: f64, min: u32, max: u32) -> Option<u32> {
    (value.fract() == 0.0 && (f64::from(min)..=f64::from(max)).contains(&value))
        .then_some(value as u32)
}

/// A JavaScript number is a tree depth or shard height only as an integer from
/// 0 to `u32::MAX`. The error names `name` and the value received.
pub(crate) fn u32_from_js(value: f64, name: &str) -> Result<u32> {
    integer_from_js(value, 0, u32::MAX).ok_or_else(|| {
        Error::new(
            Status::InvalidArg,
            format!(
                "{name} must be an integer between 0 and {}; received {}",
                u32::MAX,
                js_number(value)
            ),
        )
    })
}

/// An optional integer from `min` to `max`, `default` when it is absent.
pub(crate) fn option_in_range(
    value: Option<f64>,
    name: &str,
    min: u32,
    max: u32,
    default: u32,
) -> Result<u32> {
    let Some(value) = value else {
        return Ok(default);
    };
    integer_from_js(value, min, max).ok_or_else(|| {
        Error::new(
            Status::InvalidArg,
            format!(
                "{name} must be an integer between {min} and {max}; received {}",
                js_number(value)
            ),
        )
    })
}

/// A number as JavaScript prints it: `NaN` and the infinities by name, and an
/// exponent for magnitudes that would otherwise print as dozens of digits.
fn js_number(value: f64) -> String {
    if value.is_nan() {
        "NaN".to_owned()
    } else if value.is_infinite() {
        if value > 0.0 { "Infinity" } else { "-Infinity" }.to_owned()
    } else if value != 0.0 && !(1e-6..1e21).contains(&value.abs()) {
        format!("{value:e}")
    } else {
        value.to_string()
    }
}

/// JSON bytes budgeted per decimal field element: 77 digits, two quotes and a
/// comma, with room to spare. Both fields have 77-digit moduli.
pub(crate) const DECIMAL_JSON_BYTES_PER_FIELD: usize = 82;

/// A JSON array of at most `max` canonical decimal field elements. A longer
/// array is refused with `too_many(length)` before any value is parsed, and
/// only the first `max` strings are held while it is read. A value that is not
/// a canonical decimal is the caller's mistake, like a malformed array.
pub(crate) fn parse_fields_json_at_most<F: ProtocolField>(
    json: &str,
    label: &str,
    max: usize,
    too_many: impl FnOnce(usize) -> Error,
) -> Result<Vec<F>> {
    fields_from_decimals(&strings_json_at_most(json, label, max, too_many)?, label)
}

/// The strings of a JSON array of at most `max` strings.
pub(crate) fn strings_json_at_most(
    json: &str,
    label: &str,
    max: usize,
    too_many: impl FnOnce(usize) -> Error,
) -> Result<Vec<String>> {
    let strings = decimal_strings_json(json, label, max)?;
    if strings.length > max {
        return Err(too_many(strings.length));
    }
    Ok(strings.kept)
}

/// The first `max` strings of a JSON array and the array's length.
struct DecimalStrings {
    kept: Vec<String>,
    length: usize,
}

fn decimal_strings_json(json: &str, label: &str, max: usize) -> Result<DecimalStrings> {
    let malformed = |_| {
        Error::new(
            Status::InvalidArg,
            format!("expected {label} as a JSON array of decimal strings"),
        )
    };
    let mut deserializer = serde_json::Deserializer::from_str(json);
    let strings = BoundedStrings { max }
        .deserialize(&mut deserializer)
        .map_err(malformed)?;
    deserializer.end().map_err(malformed)?;
    Ok(strings)
}

/// Reads a JSON array of strings into a [`DecimalStrings`]. Strings past the
/// first `max` are checked to be strings and counted, not kept.
struct BoundedStrings {
    max: usize,
}

impl<'de> DeserializeSeed<'de> for BoundedStrings {
    type Value = DecimalStrings;

    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<DecimalStrings, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for BoundedStrings {
    type Value = DecimalStrings;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("an array of strings")
    }

    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<DecimalStrings, A::Error> {
        let mut kept = Vec::new();
        while kept.len() < self.max {
            match seq.next_element::<String>()? {
                Some(value) => kept.push(value),
                None => {
                    let length = kept.len();
                    return Ok(DecimalStrings { kept, length });
                }
            }
        }
        let mut length = kept.len();
        while seq.next_element_seed(DroppedString)?.is_some() {
            length += 1;
        }
        Ok(DecimalStrings { kept, length })
    }
}

/// A JSON string that is read and not kept.
struct DroppedString;

impl<'de> DeserializeSeed<'de> for DroppedString {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<(), D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for DroppedString {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a string")
    }

    fn visit_str<E: de::Error>(self, _: &str) -> std::result::Result<(), E> {
        Ok(())
    }
}

pub(crate) fn fields_from_decimals<F: ProtocolField>(
    values: &[String],
    label: &str,
) -> Result<Vec<F>> {
    values
        .iter()
        .enumerate()
        .map(|(index, value)| {
            CanonicalFr::<F>::try_from_dec(value)
                .map(CanonicalFr::into_inner)
                .map_err(|error| {
                    Error::new(
                        Status::InvalidArg,
                        format!("{label} field element {index}: {error}"),
                    )
                })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    type Bn254Fr = ark_bn254::Fr;
    type Bls12381Fr = curvy_core::bls12_381::Fr;

    /// A quoted modulus-sized decimal and its comma fit the per-element budget.
    #[test]
    fn the_json_budget_covers_every_field() {
        for modulus in [Bn254Fr::MODULUS_DEC, Bls12381Fr::MODULUS_DEC] {
            assert!(modulus.len() + 3 <= DECIMAL_JSON_BYTES_PER_FIELD);
        }
    }

    fn invalid_arg(error: &Error) -> &str {
        assert_eq!(error.status, Status::InvalidArg);
        &error.reason
    }

    #[test]
    fn integers_are_taken_from_numbers_that_hold_one() {
        assert_eq!(integer_from_js(0.0, 0, 9), Some(0));
        assert_eq!(integer_from_js(-0.0, 0, 9), Some(0));
        assert_eq!(integer_from_js(9.0, 0, 9), Some(9));
        assert_eq!(
            integer_from_js(4_294_967_295.0, 0, u32::MAX),
            Some(u32::MAX)
        );
        for value in [
            -1.0,
            10.0,
            4.9,
            0.5,
            4_294_967_296.0,
            4_294_967_300.0,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ] {
            assert_eq!(integer_from_js(value, 0, 9), None, "{value}");
        }
        assert_eq!(integer_from_js(0.0, 1, 9), None);
        assert_eq!(integer_from_js(-0.0, 1, 9), None);
    }

    #[test]
    fn a_geometry_error_names_the_parameter_and_the_value() {
        assert_eq!(u32_from_js(7.0, "depth").unwrap(), 7);
        for (value, shown) in [
            (4_294_967_298.0, "4294967298"),
            (4.9, "4.9"),
            (-1.0, "-1"),
            (f64::NAN, "NaN"),
            (f64::INFINITY, "Infinity"),
            (f64::NEG_INFINITY, "-Infinity"),
            (1e300, "1e300"),
            (1e-7, "1e-7"),
        ] {
            let error = u32_from_js(value, "shardHeight").unwrap_err();
            assert_eq!(
                invalid_arg(&error),
                format!(
                    "shardHeight must be an integer between 0 and 4294967295; received {shown}"
                )
            );
        }
    }

    #[test]
    fn an_array_is_read_up_to_its_bound_and_counted_past_it() {
        let strings = decimal_strings_json(r#"["1","2","3","4","5"]"#, "values", 2).unwrap();
        assert_eq!(strings.kept, ["1", "2"]);
        assert_eq!(strings.length, 5);

        let strings = decimal_strings_json(r#"[ "1" , "\u0032" ]"#, "values", 5).unwrap();
        assert_eq!(strings.kept, ["1", "2"]);
        assert_eq!(strings.length, 2);
        let strings = decimal_strings_json("[]", "values", 0).unwrap();
        assert_eq!((strings.kept.len(), strings.length), (0, 0));

        // A value past the bound is counted before it is parsed as a decimal.
        let refused =
            parse_fields_json_at_most::<Bn254Fr>(r#"["1","x","y"]"#, "values", 1, |count| {
                Error::new(Status::InvalidArg, format!("{count} values"))
            })
            .unwrap_err();
        assert_eq!(invalid_arg(&refused), "3 values");
        let refused =
            parse_fields_json_at_most::<Bn254Fr>(r#"["x"]"#, "values", 1, |_| unreachable!())
                .unwrap_err();
        assert!(invalid_arg(&refused).starts_with("values field element 0:"));

        // Whatever stands past the bound is still a string in an array.
        for json in [
            r#"["1","2",3]"#,
            r#"["1","2","3",null]"#,
            r#"["1","2",["3"]]"#,
            r#"["1","2","3""#,
            r#"["1","2","3"] ["4"]"#,
            r#"["1","2","3",]"#,
            r#"{"a":"1"}"#,
            "",
        ] {
            let error = decimal_strings_json(json, "values", 1).err().expect(json);
            assert_eq!(
                invalid_arg(&error),
                "expected values as a JSON array of decimal strings",
                "{json}"
            );
        }
    }

    #[test]
    fn a_decimal_is_parsed_in_its_own_field() {
        let bn254_modulus = Bn254Fr::MODULUS_DEC.to_owned();
        let values = vec![bn254_modulus];
        assert!(fields_from_decimals::<Bn254Fr>(&values, "leaves").is_err());
        assert_eq!(
            fields_from_decimals::<Bls12381Fr>(&values, "leaves")
                .expect("below the BLS12-381 modulus")
                .len(),
            1
        );
    }
}
