//! Encoding helpers for EdDSA and cipher boundaries.
//!
//! EdDSA uses little-endian integers; cipher inputs use big-endian bytes.

use core::str::FromStr;
use std::fmt;

use num_bigint::BigUint;
use zeroize::{Zeroize, Zeroizing};

/// Text that is no 256-bit decimal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecimalU256Error {
    /// The text is empty, or holds a character that is not a digit.
    InvalidDecimal,
    /// The integer is 2^256 or more.
    OutOfRange,
}

impl fmt::Display for DecimalU256Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidDecimal => "expected an unsigned decimal integer",
            Self::OutOfRange => "integer exceeds 256 bits",
        })
    }
}

impl std::error::Error for DecimalU256Error {}

/// Decodes an unsigned decimal integer into 32 little-endian bytes.
///
/// Leading zeroes are accepted within the 78-character limit. Conversion uses
/// 78 rounds; length checks and input copying are outside that timing model.
pub fn try_dec_to_le_32(s: &str) -> Result<Zeroizing<[u8; 32]>, DecimalU256Error> {
    try_decimal_bytes_to_le_32(s.as_bytes())
}

/// Decodes ASCII decimal digits into a raw 256-bit little-endian integer.
pub fn try_decimal_bytes_to_le_32(s: &[u8]) -> Result<Zeroizing<[u8; 32]>, DecimalU256Error> {
    let mut bytes = Zeroizing::new([0_u8; 32]);
    try_decimal_bytes_into_le_32(s, &mut bytes)?;
    Ok(bytes)
}

/// [`try_dec_to_le_32`] into `out`, which holds the integer on success and is
/// all zeroes on failure.
pub fn try_dec_into_le_32(s: &str, out: &mut [u8; 32]) -> Result<(), DecimalU256Error> {
    try_decimal_bytes_into_le_32(s.as_bytes(), out)
}

/// [`try_decimal_bytes_to_le_32`] into `out`, which holds the integer on
/// success and is all zeroes on failure. No copy of the integer is returned.
pub fn try_decimal_bytes_into_le_32(s: &[u8], out: &mut [u8; 32]) -> Result<(), DecimalU256Error> {
    out.fill(0);
    if s.is_empty() {
        return Err(DecimalU256Error::InvalidDecimal);
    }
    if s.len() > 78 {
        return Err(if s.iter().all(u8::is_ascii_digit) {
            DecimalU256Error::OutOfRange
        } else {
            DecimalU256Error::InvalidDecimal
        });
    }
    let mut padded = Zeroizing::new([b'0'; 78]);
    padded[78 - s.len()..].copy_from_slice(s);
    let mut invalid = 0_u8;
    let mut overflow = 0_u16;
    for character in padded.iter() {
        let digit = character.wrapping_sub(b'0');
        invalid |= u8::from(digit > 9);
        let mut carry = u16::from(digit);
        for byte in out.iter_mut() {
            carry += u16::from(*byte) * 10;
            *byte = carry as u8;
            carry >>= 8;
        }
        overflow |= carry;
    }
    let invalid = invalid != 0;
    let overflow = overflow != 0;
    #[cfg(feature = "leakage")]
    let (invalid, overflow) = (
        crate::leakage::public_flag(invalid),
        crate::leakage::public_flag(overflow),
    );
    if invalid || overflow {
        out.zeroize();
        return Err(if invalid {
            DecimalU256Error::InvalidDecimal
        } else {
            DecimalU256Error::OutOfRange
        });
    }
    Ok(())
}

/// The decimal digits of a 256-bit little-endian integer, without leading zeroes. Every
/// intermediate value is erased.
#[cfg(feature = "bn254")]
pub(crate) fn le_32_to_dec(value: &[u8; 32]) -> Zeroizing<String> {
    let mut digits = Zeroizing::new([0_u8; 78]);
    for byte in value.iter().rev() {
        let mut carry = u16::from(*byte);
        for digit in digits.iter_mut().rev() {
            carry += u16::from(*digit) * 256;
            *digit = (carry % 10) as u8;
            carry /= 10;
        }
    }
    let first = digits.iter().position(|digit| *digit != 0).unwrap_or(77);
    let mut text = Zeroizing::new(String::with_capacity(78));
    text.extend(digits[first..].iter().map(|digit| char::from(b'0' + digit)));
    text
}

/// Parses a non-negative decimal integer without field reduction.
pub fn dec_to_biguint(s: &str) -> BigUint {
    BigUint::from_str(s).unwrap_or_else(|_| panic!("invalid decimal integer"))
}

/// Parse raw 256-bit key/message material without reduction or unbounded bigint work.
pub fn try_dec_to_u256(s: &str) -> Result<BigUint, &'static str> {
    if s.is_empty() || s.len() > 78 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected an unsigned decimal integer of at most 256 bits");
    }
    let value = BigUint::parse_bytes(s.as_bytes(), 10).ok_or("invalid unsigned decimal integer")?;
    if value.bits() > 256 {
        return Err("integer exceeds 256 bits");
    }
    Ok(value)
}

/// Decodes ASCII text as Node's `Buffer.from(text, "hex")` does.
///
/// Stops at the first invalid pair and drops a trailing nibble. Does not strip `0x`.
/// For other text the two differ: Node reads the low byte of each UTF-16 unit, so `aı`
/// (U+0131) is `a1` there and nothing here.
pub fn from_hex_lossy(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        match (hex_nibble(bytes[i]), hex_nibble(bytes[i + 1])) {
            (Some(hi), Some(lo)) => {
                out.push((hi << 4) | lo);
                i += 2;
            }
            _ => break, // Node stops at the first invalid pair.
        }
    }
    out
}

/// Text that is not the hexadecimal digits of the expected bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HexDecodeError {
    /// The text has an odd number of digits.
    OddLength {
        /// The number of digits.
        actual: usize,
    },
    /// A character is not a hexadecimal digit.
    InvalidCharacter {
        /// The character.
        character: char,
        /// Its position.
        index: usize,
    },
    /// The text gives another number of bytes than expected.
    WrongLength {
        /// The expected number of bytes.
        expected: usize,
        /// The number of bytes given.
        actual: usize,
    },
}

impl fmt::Display for HexDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OddLength { actual } => {
                write!(
                    f,
                    "hex must contain complete byte pairs; received {actual} characters"
                )
            }
            Self::InvalidCharacter {
                character: 'x' | 'X',
                index: 1,
            } => f.write_str(
                "hex must be unprefixed; remove the leading 0x before passing private key material",
            ),
            Self::InvalidCharacter { index, .. } => {
                write!(f, "invalid hex character at index {index}")
            }
            Self::WrongLength { expected, actual } => {
                write!(
                    f,
                    "hex must decode to exactly {expected} bytes; received {actual}"
                )
            }
        }
    }
}

impl std::error::Error for HexDecodeError {}

/// Decodes exactly `N` bytes of unprefixed hex.
pub fn from_hex_exact<const N: usize>(s: &str) -> Result<[u8; N], HexDecodeError> {
    let mut decoded = zeroize::Zeroizing::new([0u8; N]);
    from_hex_exact_into(s, &mut decoded)?;
    Ok(*decoded)
}

/// [`from_hex_exact`] into `out`, which holds the bytes on success and is all
/// zeroes on failure. No copy of the bytes is returned.
pub fn from_hex_exact_into<const N: usize>(
    s: &str,
    out: &mut [u8; N],
) -> Result<(), HexDecodeError> {
    out.fill(0);
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(HexDecodeError::OddLength {
            actual: bytes.len(),
        });
    }

    if s.starts_with("0x") || s.starts_with("0X") {
        return Err(HexDecodeError::InvalidCharacter {
            character: 'x',
            index: 1,
        });
    }
    if bytes.len() != N * 2 {
        return Err(HexDecodeError::WrongLength {
            expected: N,
            actual: bytes.len() / 2,
        });
    }
    for (pair_index, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let index = pair_index * 2;
        let decoded = hex_nibble(pair[0])
            .ok_or(HexDecodeError::InvalidCharacter {
                character: pair[0] as char,
                index,
            })
            .and_then(|hi| {
                hex_nibble(pair[1])
                    .ok_or(HexDecodeError::InvalidCharacter {
                        character: pair[1] as char,
                        index: index + 1,
                    })
                    .map(|lo| (hi << 4) | lo)
            });
        match decoded {
            Ok(byte) => out[pair_index] = byte,
            Err(error) => {
                out.zeroize();
                return Err(error);
            }
        }
    }
    Ok(())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes a little-endian integer (`leBufferToBigInt`).
pub fn le_bytes_to_biguint(bytes: &[u8]) -> BigUint {
    BigUint::from_bytes_le(bytes)
}

/// Encodes a raw integer as 32 big-endian bytes without field reduction.
///
/// Panics when the value is at least `2^256`.
pub fn biguint_to_be_32(value: &BigUint) -> [u8; 32] {
    let be = value.to_bytes_be();
    assert!(
        be.len() <= 32,
        "biguint_to_be_32: value exceeds 32 bytes (>= 2^256)"
    );
    let mut out = [0u8; 32];
    out[32 - be.len()..].copy_from_slice(&be);
    out
}

/// Encodes an integer as fixed-length little-endian bytes.
///
/// Panics when the value does not fit in `len` bytes.
pub fn biguint_to_le_bytes(value: &BigUint, len: usize) -> Vec<u8> {
    let mut out = value.to_bytes_le();
    assert!(
        out.len() <= len,
        "biguint_to_le_bytes: value exceeds {len} bytes"
    );
    out.resize(len, 0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "bn254")]
    #[test]
    fn little_endian_bytes_to_decimal_round_trips() {
        let max = (BigUint::from(1_u8) << 256) - BigUint::from(1_u8);
        let mut values = vec![BigUint::from(0_u8), BigUint::from(10_u8), max];
        values.extend((0..256).map(|bit| BigUint::from(1_u8) << bit));
        for value in values {
            let mut bytes = biguint_to_be_32(&value);
            bytes.reverse();
            assert_eq!(*le_32_to_dec(&bytes), value.to_string());
        }
    }

    #[test]
    fn fixed_decimal_matches_biguint_across_u256_boundaries() {
        let max = (BigUint::from(1_u8) << 256) - BigUint::from(1_u8);
        let mut values = vec![BigUint::from(0_u8), max];
        for bit in 0..256 {
            values.push(BigUint::from(1_u8) << bit);
        }
        for value in values {
            let decimal = value.to_string();
            for input in [decimal.clone(), format!("{decimal:0>78}")] {
                let bytes = try_dec_to_le_32(&input).unwrap();
                assert_eq!(BigUint::from_bytes_le(&*bytes), value);
            }
        }
    }

    #[test]
    fn fixed_decimal_rejects_invalid_and_overflowing_inputs() {
        for input in ["", "+1", "-1", "1_0", " 1", "1 ", "1e2", "\u{0661}"] {
            assert_eq!(
                try_dec_to_le_32(input).unwrap_err(),
                DecimalU256Error::InvalidDecimal
            );
        }
        for input in [
            (BigUint::from(1_u8) << 256_usize).to_string(),
            "9".repeat(78),
            "0".repeat(79),
        ] {
            assert_eq!(
                try_dec_to_le_32(&input).unwrap_err(),
                DecimalU256Error::OutOfRange
            );
        }
        for position in 0..78 {
            let mut input = vec![b'0'; 78];
            input[position] = b'x';
            assert_eq!(
                try_dec_to_le_32(std::str::from_utf8(&input).unwrap()).unwrap_err(),
                DecimalU256Error::InvalidDecimal
            );
        }
    }

    #[test]
    fn decimal_and_hex_decode_in_place() {
        let mut out = [0xaa_u8; 32];
        try_dec_into_le_32("123456789", &mut out).unwrap();
        assert_eq!(out, *try_dec_to_le_32("123456789").unwrap());
        for (input, error) in [
            ("12x", DecimalU256Error::InvalidDecimal),
            ("", DecimalU256Error::InvalidDecimal),
            (&"9".repeat(78), DecimalU256Error::OutOfRange),
            (&"1".repeat(79), DecimalU256Error::OutOfRange),
        ] {
            out = [0xaa; 32];
            assert_eq!(try_dec_into_le_32(input, &mut out), Err(error));
            assert_eq!(out, [0; 32], "a refused decimal leaves zeroes");
        }

        let mut bytes = [0xaa_u8; 4];
        from_hex_exact_into("00ff10ab", &mut bytes).unwrap();
        assert_eq!(bytes, from_hex_exact::<4>("00ff10ab").unwrap());
        for hex in ["00ff10zz", "00ff", "00ff10a", "0x00ff10"] {
            bytes = [0xaa; 4];
            assert_eq!(
                from_hex_exact_into(hex, &mut bytes),
                from_hex_exact::<4>(hex).map(|_| ())
            );
            assert!(from_hex_exact_into(hex, &mut bytes).is_err());
            assert_eq!(bytes, [0; 4], "refused hex leaves zeroes");
        }
    }

    #[test]
    fn hex_matches_node_buffer_from() {
        assert_eq!(from_hex_lossy("00ff10"), vec![0x00, 0xff, 0x10]);
        assert_eq!(from_hex_lossy("abc"), vec![0xab]); // odd: trailing nibble dropped
        assert_eq!(from_hex_lossy("zz"), Vec::<u8>::new()); // invalid: stop immediately
        assert_eq!(from_hex_lossy("0xab"), Vec::<u8>::new()); // no 0x strip (stops at 'x')
        assert_eq!(from_hex_lossy(""), Vec::<u8>::new());
    }

    #[test]
    fn exact_hex_rejects_lossy_inputs() {
        assert_eq!(from_hex_exact::<2>("00ff").unwrap(), [0x00, 0xff]);
        assert_eq!(
            from_hex_exact::<1>("0xab").unwrap_err().to_string(),
            "hex must be unprefixed; remove the leading 0x before passing private key material"
        );
        assert_eq!(
            from_hex_exact::<2>("abc").unwrap_err(),
            HexDecodeError::OddLength { actual: 3 }
        );
        assert_eq!(
            from_hex_exact::<2>("ab").unwrap_err(),
            HexDecodeError::WrongLength {
                expected: 2,
                actual: 1
            }
        );
    }

    #[test]
    fn le_conversions() {
        // 0x0102 little-endian = bytes [0x02, 0x01, 0, 0]
        let v = BigUint::from(0x0102u32);
        assert_eq!(biguint_to_le_bytes(&v, 4), vec![0x02, 0x01, 0x00, 0x00]);
        assert_eq!(le_bytes_to_biguint(&[0x02, 0x01, 0x00, 0x00]), v);
    }
}
