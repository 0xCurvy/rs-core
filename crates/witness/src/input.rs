//! Streaming circuit-input decoding: no JSON DOM, duplicate keys, or value echo.
use crate::{GraphField, InputMapping, Limits, WitnessError, fnv1a, reserved_vec};
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use std::fmt;

/// Decode circuit inputs into the graph's input buffer, whose slot 0 holds the
/// constant one. Every slot that a mapping names is written exactly once.
pub(super) fn build_input_buffer<F: GraphField>(
    mappings: &[InputMapping],
    length: usize,
    json: &str,
    limits: &Limits,
) -> Result<Vec<F>, WitnessError> {
    if json.len() > limits.input_json_bytes {
        return Err(WitnessError::InputTooLarge {
            maximum: limits.input_json_bytes,
        });
    }
    // A float cannot tell a fraction or an exponent literal from an integer or
    // zero, so those are refused from the text.
    if let Some(name) = first_inexact_number(json) {
        // Only in well-formed JSON is the string before a `:` a signal name. In
        // malformed text it can be a value, which no error may repeat.
        serde_json::from_str::<de::IgnoredAny>(json).map_err(WitnessError::InvalidInputJson)?;
        return Err(WitnessError::InvalidInputValue {
            name: bounded_name(name.to_owned()),
        });
    }
    let mut values = zeroize::Zeroizing::new(reserved_vec("input values", length)?);
    values.resize(length, F::zero());
    values[0] = F::one();
    let mut written = reserved_vec("input slots", length)?;
    written.resize(length, false);
    let mut decoder = serde_json::Deserializer::from_str(json);
    let mut failure = None;
    let result = InputObject {
        mappings,
        values: &mut values,
        written: &mut written,
        failure: &mut failure,
    }
    .deserialize(&mut decoder);
    if let Some(error) = failure {
        return Err(error);
    }
    result.map_err(WitnessError::InvalidInputJson)?;
    decoder.end().map_err(WitnessError::InvalidInputJson)?;
    check_complete(mappings, &written)?;
    Ok(std::mem::take(&mut *values))
}

/// The key that precedes the first number written with a fraction or an
/// exponent, `""` if none does. In text that is not well-formed JSON the result
/// can be a value.
fn first_inexact_number(json: &str) -> Option<&str> {
    let bytes = json.as_bytes();
    let (mut key, mut last_string) = ("", "");
    let mut in_number = false;
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => {
                in_number = false;
                let start = index + 1;
                let mut end = start;
                while end < bytes.len() && bytes[end] != b'"' {
                    end += if bytes[end] == b'\\' { 2 } else { 1 };
                }
                // Both ends are next to an ASCII quote, so on a char boundary.
                last_string = json.get(start..end).unwrap_or_default();
                index = end;
            }
            b':' => (key, in_number) = (last_string, false),
            b'-' | b'0'..=b'9' => in_number = true,
            b'.' | b'e' | b'E' if in_number => return Some(key),
            _ => in_number = false,
        }
        index += 1;
    }
    None
}

/// Refuses inputs that leave a mapped slot unwritten, naming the innermost
/// mapping of the first one.
fn check_complete(mappings: &[InputMapping], written: &[bool]) -> Result<(), WitnessError> {
    let mut mapped = reserved_vec("input slots", written.len())?;
    mapped.resize(written.len(), false);
    for mapping in mappings {
        mapped[mapping.signal_id..mapping.signal_id + mapping.signal_size].fill(true);
    }
    let mut unwritten = (0..written.len()).filter(|&slot| mapped[slot] && !written[slot]);
    let Some(first) = unwritten.next() else {
        return Ok(());
    };
    let missing = 1 + unwritten.count();
    let innermost = mappings
        .iter()
        .filter(|m| (m.signal_id..m.signal_id + m.signal_size).contains(&first))
        .min_by_key(|m| m.signal_size);
    Err(WitnessError::MissingInput {
        // A mapped slot is in some mapping.
        signal_hash: innermost.map_or(0, |mapping| mapping.hash),
        missing,
    })
}

struct InputObject<'a, F> {
    mappings: &'a [InputMapping],
    values: &'a mut [F],
    written: &'a mut [bool],
    failure: &'a mut Option<WitnessError>,
}
impl<F> InputObject<'_, F> {
    fn not_an_object<E: de::Error>(self) -> Result<(), E> {
        *self.failure = Some(WitnessError::InputNotObject);
        Err(E::custom("witness input must be an object"))
    }
}
impl<'de, F: GraphField> DeserializeSeed<'de> for InputObject<'_, F> {
    type Value = ();
    fn deserialize<D: de::Deserializer<'de>>(self, decoder: D) -> Result<(), D::Error> {
        decoder.deserialize_any(self)
    }
}
impl<'de, F: GraphField> Visitor<'de> for InputObject<'_, F> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a circuit input object")
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        self.not_an_object()
    }
    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        self.not_an_object()
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
        self.not_an_object()
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
        self.not_an_object()
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
        self.not_an_object()
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<(), E> {
        self.not_an_object()
    }
    fn visit_seq<S: SeqAccess<'de>>(self, _: S) -> Result<(), S::Error> {
        self.not_an_object()
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
        while let Some(name) = map.next_key::<String>()? {
            let hash = fnv1a(&name);
            let Some(mapping) = self.mappings.iter().find(|m| m.hash == hash) else {
                *self.failure = Some(WitnessError::UnknownInput(bounded_name(name)));
                return Err(de::Error::custom("unknown input signal"));
            };
            let range = mapping.signal_id..mapping.signal_id + mapping.signal_size;
            // A repeated name, or a bus beside one of its fields.
            if self.written[range.clone()].contains(&true) {
                *self.failure = Some(WitnessError::DuplicateInput {
                    name: bounded_name(name),
                });
                return Err(de::Error::custom("input signal set twice"));
            }
            self.written[range.clone()].fill(true);
            let (mut count, mut unsupported) = (0, false);
            let value = map.next_value_seed(Fields {
                output: &mut self.values[range],
                count: &mut count,
                unsupported: &mut unsupported,
            });
            // The graph stores only name hashes, so this is the caller's key:
            // an FNV-1a collision can match an arbitrarily long one.
            if unsupported {
                *self.failure = Some(WitnessError::InvalidInputValue {
                    name: bounded_name(name),
                });
            } else if value.is_ok() && count != mapping.signal_size {
                *self.failure = Some(WitnessError::InputLength {
                    name: bounded_name(name),
                    expected: mapping.signal_size,
                    actual: count,
                });
                return Err(de::Error::custom("incorrect input length"));
            }
            value?;
        }
        Ok(())
    }
}
/// Echo a signal name into an error only while it is plausibly a name.
fn bounded_name(name: String) -> String {
    if name.len() <= MAX_ECHOED_NAME_BYTES {
        name
    } else {
        "<oversized signal name>".into()
    }
}
const MAX_ECHOED_NAME_BYTES: usize = 128;

/// The values of one signal. `count` counts every value given, past the
/// signal's length too.
struct Fields<'a, F> {
    output: &'a mut [F],
    count: &'a mut usize,
    unsupported: &'a mut bool,
}
impl<F: GraphField> Fields<'_, F> {
    fn push<E: de::Error>(self, value: F) -> Result<(), E> {
        if let Some(slot) = self.output.get_mut(*self.count) {
            *slot = value;
        }
        *self.count += 1;
        Ok(())
    }
    fn refuse<E: de::Error>(self) -> Result<(), E> {
        *self.unsupported = true;
        Err(E::custom("unsupported input value"))
    }
}
impl<'de, F: GraphField> DeserializeSeed<'de> for Fields<'_, F> {
    type Value = ();
    fn deserialize<D: de::Deserializer<'de>>(self, decoder: D) -> Result<(), D::Error> {
        decoder.deserialize_any(self)
    }
}
impl<'de, F: GraphField> Visitor<'de> for Fields<'_, F> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("decimal integers or arrays")
    }
    fn visit_str<E: de::Error>(self, value: &str) -> Result<(), E> {
        match parse_field(value) {
            Some(value) => self.push(value),
            None => self.refuse(),
        }
    }
    fn visit_u64<E: de::Error>(self, value: u64) -> Result<(), E> {
        self.push(F::from(value))
    }
    fn visit_i64<E: de::Error>(self, value: i64) -> Result<(), E> {
        let field = F::from(value.unsigned_abs());
        self.push(if value < 0 { -field } else { field })
    }
    fn visit_f64<E: de::Error>(self, value: f64) -> Result<(), E> {
        // Fraction and exponent literals are refused before decoding, so a zero
        // here is the literal `-0` and any other value an integer beyond 64 bits.
        if value == 0.0 {
            self.push(F::zero())
        } else {
            self.refuse()
        }
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        self.refuse()
    }
    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        self.refuse()
    }
    fn visit_map<M: MapAccess<'de>>(self, _: M) -> Result<(), M::Error> {
        self.refuse()
    }
    fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<(), S::Error> {
        while seq
            .next_element_seed(Fields {
                output: self.output,
                count: self.count,
                unsupported: self.unsupported,
            })?
            .is_some()
        {}
        Ok(())
    }
}
fn parse_field<F: GraphField>(value: &str) -> Option<F> {
    let (negative, digits) = value
        .strip_prefix('-')
        .map_or((false, value), |d| (true, d));
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let radix = F::from(10_000_000_000_000_000_000u64);
    let mut field = F::zero();
    for chunk in digits.as_bytes().chunks(19) {
        let word = chunk.iter().fold(0u64, |n, b| n * 10 + u64::from(b - b'0'));
        let scale = if chunk.len() == 19 {
            radix
        } else {
            F::from(10u64.pow(chunk.len() as u32))
        };
        field = field * scale + F::from(word);
    }
    Some(if negative { -field } else { field })
}
#[cfg(test)]
mod tests {
    use super::*;
    use num_bigint::BigUint;
    fn input_decoding_rejects_duplicates_overflow_and_redacts_values<F: GraphField>() {
        let mapping = [InputMapping {
            hash: fnv1a("a"),
            signal_id: 1,
            signal_size: 1,
        }];
        let limits = Limits::client();
        for json in [
            r#"{"a":"PRIVATE_SENTINEL!"}"#,
            r#"{"a":[["PRIVATE_SENTINEL!"]]}"#,
            r#"{"a":[1,2]}"#,
            r#"{"a":1,"a":2}"#,
            r#"{"a":1e21}"#,
            r#""PRIVATE_SENTINEL!""#,
        ] {
            let error = build_input_buffer::<F>(&mapping, 2, json, &limits).unwrap_err();
            assert!(!error.to_string().contains("PRIVATE_SENTINEL"));
        }
        assert_eq!(
            build_input_buffer::<F>(&mapping, 2, r#"{"a":[[-3]]}"#, &limits).unwrap(),
            vec![F::from(1u64), -F::from(3u64)]
        );
    }

    fn json_integer_literals_cover_the_64_bit_range_including_negative_zero<F: GraphField>() {
        let mapping = [InputMapping {
            hash: fnv1a("a"),
            signal_id: 1,
            signal_size: 1,
        }];
        let limits = Limits::client();
        let decode = |json: &str| build_input_buffer::<F>(&mapping, 2, json, &limits).map(|v| v[1]);
        for zero in [r#"{"a":-0}"#, r#"{"a":[-0]}"#, r#"{"a":0}"#] {
            assert_eq!(decode(zero).unwrap(), F::from(0u64), "{zero}");
        }
        assert_eq!(
            decode(r#"{"a":18446744073709551615}"#).unwrap(),
            F::from(u64::MAX)
        );
        assert_eq!(
            decode(r#"{"a":-9223372036854775808}"#).unwrap(),
            -F::from(1u64 << 63)
        );
        for rejected in [
            r#"{"a":1.5}"#,
            r#"{"a":1e2}"#,
            r#"{"a":0.0}"#,
            r#"{"a":1e-400}"#,
            r#"{"a":[-1E-400]}"#,
            r#"{"a":18446744073709551616}"#,
            r#"{"a":-9223372036854775809}"#,
        ] {
            let error = decode(rejected).unwrap_err();
            assert!(
                matches!(&error, WitnessError::InvalidInputValue { name } if name == "a"),
                "{rejected}: {error:?}"
            );
            assert!(
                error.to_string().contains("without a fraction or exponent"),
                "{error}"
            );
        }
        // Letters and dots inside strings and keywords are not numbers.
        assert_eq!(
            first_inexact_number(r#"{"1.e":"2e5","b":[true,"\\",-0]}"#),
            None
        );
    }

    fn errors_name_the_signal<F: GraphField>() {
        let mapping = |name, signal_id, signal_size| InputMapping {
            hash: fnv1a(name),
            signal_id,
            signal_size,
        };
        // A bus `n` of the fields `n.x` and `n.y`.
        let mappings = [
            mapping("n", 1, 3),
            mapping("n.x", 1, 1),
            mapping("n.y", 2, 2),
        ];
        let decode = |json: &str| build_input_buffer::<F>(&mappings, 4, json, &Limits::client());
        assert_eq!(
            decode(r#"{"n":[1,2,3]}"#).unwrap(),
            decode(r#"{"n.y":[2,3],"n.x":1}"#).unwrap()
        );
        for (json, name, missing) in [
            ("{}", "n.x", 3),
            (r#"{"n.x":1}"#, "n.y", 2),
            (r#"{"n.y":[2,3]}"#, "n.x", 1),
        ] {
            let error = decode(json).unwrap_err();
            assert!(
                matches!(error, WitnessError::MissingInput { signal_hash, missing: count }
                    if signal_hash == fnv1a(name) && count == missing),
                "{json}: {error:?}"
            );
        }
        for json in [
            r#"{"n":[1,2,3],"n.x":9}"#,
            r#"{"n.x":9,"n":[1,2,3]}"#,
            r#"{"n.x":9,"n.x":9,"n.y":[2,3]}"#,
        ] {
            assert!(
                matches!(decode(json), Err(WitnessError::DuplicateInput { .. })),
                "{json}"
            );
        }
        assert!(matches!(
            decode(r#"{"n":{"x":1}}"#),
            Err(WitnessError::InvalidInputValue { name }) if name == "n"
        ));
        assert!(matches!(
            decode(r#"{"n":[1,2,3,4,5]}"#),
            Err(WitnessError::InputLength {
                expected: 3,
                actual: 5,
                ..
            })
        ));
        assert!(matches!(decode("[1]"), Err(WitnessError::InputNotObject)));
        assert!(matches!(
            decode(r#"{"n":[1,2,}"#),
            Err(WitnessError::InvalidInputJson(_))
        ));
        // In malformed text a value can stand where a name would.
        for malformed in [
            r#"{"n":["31337":1.5]}"#,
            r#"{"n":"31337":1.5}"#,
            r#"{"n":["31337",1.5"#,
        ] {
            let error = decode(malformed).unwrap_err();
            assert!(
                matches!(error, WitnessError::InvalidInputJson(_)),
                "{malformed}: {error:?}"
            );
            assert!(!error.to_string().contains("31337"), "{error}");
        }
    }

    fn length_errors_redact_oversized_keys_matched_by_hash<F: GraphField>() {
        // A long key only reaches a mapping through an FNV-1a collision; model
        // that by pinning the mapping to the long key's own hash.
        let long = format!("PRIVATE_SENTINEL{}", "x".repeat(128));
        let mapping = [InputMapping {
            hash: fnv1a(&long),
            signal_id: 1,
            signal_size: 2,
        }];
        let json = format!(r#"{{"{long}":1}}"#);
        let error = build_input_buffer::<F>(&mapping, 3, &json, &Limits::client()).unwrap_err();
        assert!(
            matches!(&error, WitnessError::InputLength { name, expected: 2, actual: 1 }
                if name == "<oversized signal name>"),
            "{error:?}"
        );
        assert!(!error.to_string().contains("PRIVATE_SENTINEL"));
        let short = [InputMapping {
            hash: fnv1a("a"),
            ..mapping[0]
        }];
        assert!(matches!(
            build_input_buffer::<F>(&short, 3, r#"{"a":1}"#, &Limits::client()),
            Err(WitnessError::InputLength { name, .. }) if name == "a"
        ));
    }

    fn decimal_parser_matches_independent_bigint_reduction<F: GraphField>() {
        for len in [1, 18, 19, 20, 38, 77, 512, 4096] {
            let text: String = (0..len)
                .map(|i| char::from(b'0' + ((i * 7 + 3) % 10) as u8))
                .collect();
            let n = BigUint::parse_bytes(text.as_bytes(), 10).unwrap();
            let expected = F::from_le_bytes_mod_order(&n.to_bytes_le());
            assert_eq!(parse_field::<F>(&text), Some(expected));
            assert_eq!(parse_field::<F>(&format!("-{text}")), Some(-expected));
        }
        for value in ["", "-", "1e21", "secret123!", "1_000"] {
            assert_eq!(parse_field::<F>(value), None);
        }
    }

    for_each_field!(
        input_decoding_rejects_duplicates_overflow_and_redacts_values,
        json_integer_literals_cover_the_64_bit_range_including_negative_zero,
        errors_name_the_signal,
        length_errors_redact_oversized_keys_matched_by_hash,
        decimal_parser_matches_independent_bigint_reduction,
    );
}
