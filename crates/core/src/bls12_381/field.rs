//! The BLS12-381 scalar field `Fr` and the boundary between its elements and
//! their decimal and byte encodings.
//!
//! ```text
//! 52435875175126190479447740508185965837690552500527637822603658699938581184513
//! ```
//!
//! `Fr` is the field Curvy's BLS12-381 circuits compile over and the base field
//! of Jubjub. The functions are the BLS12-381 instances of
//! [`crate::protocol::field`].
//!
//! | Boundary | Function | Out-of-range input |
//! |---|---|---|
//! | decimal, trusted | [`fr_from_dec`], [`try_fr_from_dec`] | reduced modulo the field; a leading `-` negates |
//! | decimal, untrusted | [`Bls12381Fr::try_from_dec`] | rejected |
//! | 32-byte big-endian | [`fr_from_be_32_checked`], [`fr_from_be_32_packed`] | rejected |
//! | big-endian bytes of any length | [`fr_from_be_bytes_mod`] | reduced modulo the field |

use num_bigint::BigUint;

use crate::protocol::field as generic;
use crate::protocol::field::ProtocolField;

pub use generic::PackedFieldsError;

/// A BLS12-381 scalar field element.
pub type Fr = ark_ed_on_bls12_381::Fq;

/// Decimal string of the field modulus.
pub const FIELD_MODULUS_DEC: &str =
    "52435875175126190479447740508185965837690552500527637822603658699938581184513";

/// A canonically parsed BLS12-381 field element for untrusted protocol
/// boundaries.
///
/// Unlike [`fr_from_dec`], [`Bls12381Fr::try_from_dec`] rejects non-canonical
/// encodings instead of reducing them modulo the field. Trusted arithmetic uses
/// [`Fr`] directly.
pub type Bls12381Fr = generic::CanonicalFr<Fr>;

/// Failure to parse a canonical BLS12-381 field element.
pub type Bls12381FrError = generic::CanonicalFieldError;

/// Parse a decimal string into a field element, reducing modulo the field
/// modulus (`modulus + 5` becomes `5`, `-1` becomes `modulus - 1`).
///
/// This is the boundary for field-element values: Poseidon inputs, amounts and
/// commitments. For raw 256-bit integers that must not be reduced use the
/// checked encodings in [`crate::encoding`].
///
/// Panics if `s` is not a (optionally signed) decimal integer.
pub fn fr_from_dec(s: &str) -> Fr {
    generic::from_dec(s)
}

/// Fallible reducing decimal parser. Work depends on the digit count; the sign
/// and whether the input is valid remain observable. An error never includes the
/// input.
pub fn try_fr_from_dec(s: &str) -> Result<Fr, Bls12381FrError> {
    Fr::from_decimal_bytes(s.as_bytes())
}

/// Reduce a non-negative integer modulo the field modulus.
pub fn fr_from_biguint(v: &BigUint) -> Fr {
    generic::from_biguint(v)
}

/// The canonical non-negative decimal string of a field element.
pub fn fr_to_dec(x: &Fr) -> String {
    generic::to_dec(x)
}

/// The canonical representative in `[0, modulus)` as a `BigUint`.
pub fn fr_to_biguint(x: &Fr) -> BigUint {
    generic::to_biguint(x)
}

/// The 32-byte big-endian encoding of a field element's canonical
/// representative: the encoding of tree snapshots, the calldata binding and
/// `sha256BigInt`.
pub fn fr_to_be_32(x: &Fr) -> [u8; 32] {
    generic::to_be_32(x)
}

/// Interpret big-endian bytes of any length as an integer reduced into the
/// field.
pub fn fr_from_be_bytes_mod(bytes: &[u8]) -> Fr {
    generic::from_be_bytes_mod(bytes)
}

/// Decode one canonical 32-byte big-endian field element.
///
/// An encoding at or above the modulus, or of another length, is rejected. Use
/// it for persisted or network-supplied data.
pub fn fr_from_be_32_checked(bytes: &[u8]) -> Option<Fr> {
    generic::from_be_32_checked(bytes)
}

/// Decode concatenated canonical 32-byte big-endian field elements, the
/// encoding of bulk tree data at the binding boundaries. An element at or above
/// the modulus is rejected.
pub fn fr_from_be_32_packed(bytes: &[u8]) -> Result<Vec<Fr>, PackedFieldsError> {
    generic::from_be_32_packed(bytes)
}

/// Concatenate field elements as canonical 32-byte big-endian values, the
/// inverse of [`fr_from_be_32_packed`].
pub fn fr_to_be_32_packed(fields: &[Fr]) -> Vec<u8> {
    generic::to_be_32_packed(fields)
}
