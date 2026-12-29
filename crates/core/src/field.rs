//! BN254 scalar field (`Fr`) - the SNARK scalar field shared by circom, snarkjs,
//! poseidon-lite, and @zk-kit:
//!
//! ```text
//! 21888242871839275222246405745257275088548364400416034343698204186575808495617
//! ```
//!
//! The public API speaks **decimal strings** at the boundary; internally we use
//! `ark_bn254::Fr`. These helpers are the single conversion point, the BN254
//! instances of [`crate::protocol::field`]. For BLS12-381 see
//! `crate::bls12_381::field` (feature `poseidon-bls12-381`).

use num_bigint::BigUint;

use crate::protocol::field as generic;
use crate::protocol::field::ProtocolField;

pub use generic::PackedFieldsError;

/// The BN254 scalar field element.
#[deprecated(note = "BN254 is removed in a future release")]
pub type Fr = ark_bn254::Fr;

/// Decimal string of the field modulus (`SNARK_SCALAR_FIELD`).
pub const FIELD_MODULUS_DEC: &str =
    "21888242871839275222246405745257275088548364400416034343698204186575808495617";

/// A canonically parsed BN254 field element for untrusted protocol boundaries.
///
/// Unlike [`fr_from_dec`], this type rejects non-canonical encodings instead of
/// reducing them modulo the field. Internally trusted arithmetic can continue to
/// use [`Fr`] directly.
pub type Bn254Fr = generic::CanonicalFr<Fr>;

/// Failure to parse a canonical BN254 field element.
pub type Bn254FrError = generic::CanonicalFieldError;

/// Parse a decimal string into a field element, **reducing modulo the field
/// modulus** (`modulus + 5` → `5`, `-1` → `modulus − 1`).
///
/// This is deliberate: it mirrors how poseidon-lite / circom coerce inputs, so it
/// is the correct boundary for *field-element* values (Poseidon inputs, amounts,
/// commitments). For *raw 256-bit* integers that must NOT be reduced - the cipher
/// key material, `sha256BigInt` inputs, and the EdDSA signing message - use the
/// checked raw encodings in [`crate::encoding`], such as
/// [`crate::encoding::try_dec_to_le_32`].
///
/// Panics only if `s` is not a valid (optionally signed) decimal integer.
pub fn fr_from_dec(s: &str) -> Fr {
    generic::from_dec(s)
}

/// Fallible reducing decimal parser. Uses bounded-size arithmetic, including for
/// long inputs, and never includes input contents in an error.
/// Work depends on digit count; sign and validation status remain observable.
pub fn try_fr_from_dec(s: &str) -> Result<Fr, Bn254FrError> {
    try_fr_from_decimal_bytes(s.as_bytes())
}

pub(crate) fn try_fr_from_decimal_bytes(s: &[u8]) -> Result<Fr, Bn254FrError> {
    Fr::from_decimal_bytes(s)
}

/// Reduce a non-negative integer modulo the field modulus into an `Fr`.
pub fn fr_from_biguint(v: &BigUint) -> Fr {
    generic::from_biguint(v)
}

/// Render a field element as a canonical non-negative decimal string.
pub fn fr_to_dec(x: &Fr) -> String {
    generic::to_dec(x)
}

/// Field element as a `BigUint` of its canonical representative in `[0, modulus)`.
pub fn fr_to_biguint(x: &Fr) -> BigUint {
    generic::to_biguint(x)
}

/// 32-byte **big-endian** packing of a field element's canonical representative.
/// This is the wire encoding used by the note cipher and `sha256BigInt`.
pub fn fr_to_be_32(x: &Fr) -> [u8; 32] {
    generic::to_be_32(x)
}

/// Interpret big-endian bytes as an integer reduced into the field (`mod modulus`).
pub fn fr_from_be_bytes_mod(bytes: &[u8]) -> Fr {
    generic::from_be_bytes_mod(bytes)
}

/// Decode one canonical 32-byte big-endian field element.
///
/// Unlike [`fr_from_be_bytes_mod`], this rejects encodings greater than or equal
/// to the modulus instead of silently reducing them. Use it for persisted or
/// network-supplied tree data where non-canonical encodings indicate corruption.
pub fn fr_from_be_32_checked(bytes: &[u8]) -> Option<Fr> {
    generic::from_be_32_checked(bytes)
}

/// Decode concatenated canonical 32-byte big-endian field elements, the encoding
/// of bulk tree data at the binding boundaries. Like [`fr_from_be_32_checked`],
/// an element at or above the modulus is rejected, not reduced.
pub fn fr_from_be_32_packed(bytes: &[u8]) -> Result<Vec<Fr>, PackedFieldsError> {
    generic::from_be_32_packed(bytes)
}

/// Concatenate field elements as canonical 32-byte big-endian values, the
/// inverse of [`fr_from_be_32_packed`].
pub fn fr_to_be_32_packed(fields: &[Fr]) -> Vec<u8> {
    generic::to_be_32_packed(fields)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::{BigInteger, PrimeField};

    #[test]
    fn fixed_field_decimal_reduction_matches_integer_oracle() {
        let modulus = BigUint::parse_bytes(FIELD_MODULUS_DEC.as_bytes(), 10).unwrap();
        for length in [1, 18, 19, 20, 38, 76, 77, 78, 256, 4096] {
            for digit in ['0', '1', '5', '9'] {
                let decimal = digit.to_string().repeat(length);
                let integer = BigUint::parse_bytes(decimal.as_bytes(), 10).unwrap();
                let expected = fr_from_biguint(&(&integer % &modulus));
                assert_eq!(try_fr_from_dec(&decimal).unwrap(), expected);
                assert_eq!(try_fr_from_dec(&format!("-{decimal}")).unwrap(), -expected);
            }
        }
        for invalid in ["", "-", "+5", "5_", "1e2", "１２", " 5", "5 "] {
            assert!(try_fr_from_dec(invalid).is_err());
        }
        for index in 0..78 {
            let mut malformed = [b'9'; 78];
            malformed[index] = 0xff;
            assert!(try_fr_from_decimal_bytes(&malformed).is_err());
        }
    }

    #[test]
    fn decimal_roundtrip() {
        for s in [
            "0",
            "1",
            "42",
            "21888242871839275222246405745257275088548364400416034343698204186575808495616",
        ] {
            assert_eq!(fr_to_dec(&fr_from_dec(s)), s);
        }
    }

    #[test]
    fn from_dec_reduces_out_of_range() {
        // Documents the boundary contract: fr_from_dec reduces mod modulus rather
        // than rejecting (matching poseidon-lite/circom coercion).
        let p_plus_5 =
            "21888242871839275222246405745257275088548364400416034343698204186575808495622";
        assert_eq!(fr_from_dec(p_plus_5), Fr::from(5u64));
        assert_eq!(fr_from_dec("-1"), -Fr::from(1u64));
    }

    #[test]
    fn field_modulus_constant_matches_arkworks() {
        // Catch any off-by-one in FIELD_MODULUS_DEC against arkworks' own modulus.
        let be = <Fr as PrimeField>::MODULUS.to_bytes_be();
        let dec = BigUint::from_bytes_be(&be).to_str_radix(10);
        assert_eq!(dec, FIELD_MODULUS_DEC);
    }

    #[test]
    fn canonical_binary_decoder_rejects_reduction_and_wrong_lengths() {
        let five = fr_to_be_32(&Fr::from(5u64));
        assert_eq!(fr_from_be_32_checked(&five), Some(Fr::from(5u64)));
        assert_eq!(fr_from_be_32_checked(&five[..31]), None);

        let modulus = <Fr as PrimeField>::MODULUS.to_bytes_be();
        assert_eq!(fr_from_be_32_checked(&modulus), None);
    }

    #[test]
    fn packed_fields_roundtrip_and_reject_reduction_and_partial_elements() {
        use ark_ff::AdditiveGroup;

        let fields = [Fr::ZERO, Fr::from(5u64), -Fr::from(1u64)];
        let packed = fr_to_be_32_packed(&fields);
        assert_eq!(packed.len(), 96);
        assert_eq!(fr_from_be_32_packed(&packed), Ok(fields.to_vec()));
        assert_eq!(fr_from_be_32_packed(&[]), Ok(Vec::new()));
        assert_eq!(
            fr_from_be_32_packed(&packed[..95]),
            Err(PackedFieldsError::Length(95))
        );

        let mut with_modulus = packed.clone();
        with_modulus[32..64].copy_from_slice(&<Fr as PrimeField>::MODULUS.to_bytes_be());
        assert_eq!(
            fr_from_be_32_packed(&with_modulus),
            Err(PackedFieldsError::NonCanonical(1))
        );
    }

    #[test]
    fn checked_field_parser_rejects_reduction_and_noncanonical_decimal() {
        assert_eq!(Bn254Fr::try_from_dec("42").unwrap().to_dec(), "42");
        assert_eq!(
            Bn254Fr::try_from_dec("00"),
            Err(Bn254FrError::NonCanonicalDecimal)
        );
        assert_eq!(
            Bn254Fr::try_from_dec("-1"),
            Err(Bn254FrError::InvalidDecimal)
        );
        assert_eq!(
            Bn254Fr::try_from_dec(FIELD_MODULUS_DEC),
            Err(Bn254FrError::OutOfRange)
        );
    }
}
