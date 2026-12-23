//! The scalar fields the protocol layer runs over, and the boundary between
//! field elements and their decimal and byte encodings.
//!
//! [`ProtocolField`] is implemented for the BN254 scalar field and, with the
//! `poseidon-bls12-381` feature, for the BLS12-381 scalar field. It fixes the
//! field's Poseidon, its modulus and its canonical encodings. Every generic
//! item in [`crate::protocol`] takes a [`ProtocolField`].
//!
//! Values cross the boundary in one of three ways:
//!
//! | Boundary | Function | Out-of-range input |
//! |---|---|---|
//! | decimal, trusted | [`from_dec`], [`try_from_dec`] | reduced modulo the field; a leading `-` negates |
//! | decimal, untrusted | [`CanonicalFr::try_from_dec`] | rejected |
//! | 32-byte big-endian | [`from_be_32_checked`], [`from_be_32_packed`] | rejected |
//! | big-endian bytes of any length | [`from_be_bytes_mod`] | reduced modulo the field |
//! | 32 big-endian secret bytes | [`ProtocolField::from_be_32_reduced`] | reduced modulo the field, in fixed width |

use core::fmt;

use ark_ff::{BigInt, BigInteger, PrimeField};
use num_bigint::BigUint;

use crate::encoding::{DecimalU256Error, try_dec_to_le_32};

mod sealed {
    pub trait Sealed {}
}

/// A scalar field the protocol layer is defined over.
///
/// Implemented for [`ark_bn254::Fr`] and, with the `poseidon-bls12-381`
/// feature, for the BLS12-381 scalar field. Both are canonical integers of at
/// most 255 bits in four 64-bit limbs, encoded as 32 bytes. The trait is
/// sealed.
pub trait ProtocolField: PrimeField<BigInt = BigInt<4>> + sealed::Sealed {
    /// The field's name in error messages.
    const NAME: &'static str;
    /// The modulus as a decimal string.
    const MODULUS_DEC: &'static str;
    /// The byte that marks a persisted snapshot as this field's. A reader of
    /// another field refuses it.
    const SNAPSHOT_FIELD_ID: u8;

    /// Poseidon of `1..=16` field elements, the field's tree and note hash.
    ///
    /// Panics on `0` or more than `16` inputs.
    fn poseidon(inputs: &[Self]) -> Self;

    /// Decode 32 little-endian bytes, `None` for an integer at or above the
    /// modulus. Fixed-width: the work does not depend on the value.
    fn from_le_bytes_canonical(bytes: &[u8; 32]) -> Option<Self>;

    /// The canonical 32-byte little-endian encoding.
    fn to_le_bytes_canonical(self) -> [u8; 32];

    /// Read 32 big-endian bytes as an integer reduced modulo the field.
    /// Fixed-width: the work does not depend on the value.
    fn from_be_32_reduced(bytes: &[u8; 32]) -> Self;

    /// Parse ASCII decimal digits with an optional leading `-`, reducing modulo
    /// the field. Fixed-width: the work depends on the digit count only.
    fn from_decimal_bytes(digits: &[u8]) -> Result<Self, CanonicalFieldError>;

    /// The roots of the all-empty subtrees `Z[0..=64]` of a tree whose empty
    /// leaf is zero.
    #[doc(hidden)]
    fn zero_root_table() -> &'static [Self];

    /// The five hash-ownership domain tags of this field.
    #[doc(hidden)]
    fn hash_ownership_tags() -> &'static super::hash_ownership::DomainTags<Self>;
}

/// Failure to parse a decimal field element.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CanonicalFieldError {
    /// Not an unsigned decimal integer (or, for the reducing parsers, a signed
    /// one).
    InvalidDecimal,
    /// Leading zeros.
    NonCanonicalDecimal,
    /// At or above the field modulus.
    OutOfRange,
}

impl fmt::Display for CanonicalFieldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDecimal => f.write_str("invalid unsigned decimal field element"),
            Self::NonCanonicalDecimal => f.write_str("non-canonical decimal field element"),
            Self::OutOfRange => {
                f.write_str("field element is greater than or equal to the field modulus")
            }
        }
    }
}

impl std::error::Error for CanonicalFieldError {}

/// A canonically parsed field element for untrusted protocol boundaries.
///
/// Unlike [`from_dec`], [`CanonicalFr::try_from_dec`] rejects non-canonical
/// encodings instead of reducing them modulo the field. Trusted arithmetic uses
/// the field type directly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CanonicalFr<F: ProtocolField>(F);

impl<F: ProtocolField> CanonicalFr<F> {
    /// Parse a canonical unsigned decimal integer in `[0, p)`: digits only, no
    /// leading zeros except `"0"` itself.
    pub fn try_from_dec(s: &str) -> Result<Self, CanonicalFieldError> {
        if s.len() > F::MODULUS_DEC.len() {
            return Err(CanonicalFieldError::OutOfRange);
        }
        let bytes = try_dec_to_le_32(s).map_err(|error| match error {
            DecimalU256Error::InvalidDecimal => CanonicalFieldError::InvalidDecimal,
            DecimalU256Error::OutOfRange => CanonicalFieldError::OutOfRange,
        })?;
        if s.len() > 1 && s.starts_with('0') {
            return Err(CanonicalFieldError::NonCanonicalDecimal);
        }
        F::from_le_bytes_canonical(&bytes)
            .map(Self)
            .ok_or(CanonicalFieldError::OutOfRange)
    }

    /// Wrap an element that is already a field element.
    #[inline]
    pub fn from_fr(value: F) -> Self {
        Self(value)
    }

    #[inline]
    pub fn as_fr(&self) -> &F {
        &self.0
    }

    #[inline]
    pub fn into_inner(self) -> F {
        self.0
    }

    /// The canonical decimal string.
    pub fn to_dec(self) -> String {
        to_dec(&self.0)
    }

    /// The canonical 32-byte little-endian encoding.
    pub fn to_le_32(self) -> [u8; 32] {
        self.0.to_le_bytes_canonical()
    }
}

/// Parse a decimal string into a field element, **reducing modulo the field
/// modulus** (`modulus + 5` becomes `5`, `-1` becomes `modulus - 1`).
///
/// This is the boundary for field-element values: Poseidon inputs, amounts and
/// commitments. For raw 256-bit integers that must not be reduced use the
/// checked encodings in [`crate::encoding`].
///
/// Panics if `s` is not a (optionally signed) decimal integer.
pub fn from_dec<F: ProtocolField>(s: &str) -> F {
    try_from_dec(s).expect("invalid field decimal")
}

/// Fallible [`from_dec`]. Work depends on the digit count; the sign and
/// whether the input is valid remain observable. An error never includes the
/// input.
pub fn try_from_dec<F: ProtocolField>(s: &str) -> Result<F, CanonicalFieldError> {
    F::from_decimal_bytes(s.as_bytes())
}

/// Reduce a non-negative integer modulo the field modulus.
pub fn from_biguint<F: ProtocolField>(v: &BigUint) -> F {
    F::from_be_bytes_mod_order(&v.to_bytes_be())
}

/// The canonical non-negative decimal string of a field element.
pub fn to_dec<F: ProtocolField>(x: &F) -> String {
    to_biguint(x).to_str_radix(10)
}

/// The canonical representative in `[0, modulus)` as a `BigUint`.
pub fn to_biguint<F: ProtocolField>(x: &F) -> BigUint {
    BigUint::from_bytes_be(&x.into_bigint().to_bytes_be())
}

/// The 32-byte **big-endian** encoding of a field element's canonical
/// representative: the encoding of the note cipher, `sha256BigInt`, tree
/// snapshots and the calldata binding.
pub fn to_be_32<F: ProtocolField>(x: &F) -> [u8; 32] {
    let mut bytes = x.to_le_bytes_canonical();
    bytes.reverse();
    bytes
}

/// Interpret big-endian bytes of any length as an integer reduced into the
/// field.
pub fn from_be_bytes_mod<F: ProtocolField>(bytes: &[u8]) -> F {
    F::from_be_bytes_mod_order(bytes)
}

/// Decode one canonical 32-byte big-endian field element.
///
/// Unlike [`from_be_bytes_mod`], an encoding at or above the modulus, or of
/// another length, is rejected. Use it for persisted or network-supplied data.
pub fn from_be_32_checked<F: ProtocolField>(bytes: &[u8]) -> Option<F> {
    let mut encoded = zeroize::Zeroizing::new(<[u8; 32]>::try_from(bytes).ok()?);
    encoded.reverse();
    F::from_le_bytes_canonical(&encoded)
}

/// Failure to decode concatenated canonical 32-byte field elements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PackedFieldsError {
    /// The byte length is not a multiple of 32.
    Length(usize),
    /// The element at this position is not below the modulus.
    NonCanonical(usize),
}

impl fmt::Display for PackedFieldsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length(length) => {
                write!(f, "packed length {length} is not a multiple of 32 bytes")
            }
            Self::NonCanonical(index) => write!(
                f,
                "packed element {index} is not canonical: it is at or above the field modulus"
            ),
        }
    }
}

impl std::error::Error for PackedFieldsError {}

/// Decode concatenated canonical 32-byte big-endian field elements, the
/// encoding of bulk tree data at the binding boundaries. Like
/// [`from_be_32_checked`], an element at or above the modulus is rejected.
pub fn from_be_32_packed<F: ProtocolField>(bytes: &[u8]) -> Result<Vec<F>, PackedFieldsError> {
    let (elements, rest) = bytes.as_chunks::<32>();
    if !rest.is_empty() {
        return Err(PackedFieldsError::Length(bytes.len()));
    }
    elements
        .iter()
        .enumerate()
        .map(|(index, element)| {
            from_be_32_checked(element).ok_or(PackedFieldsError::NonCanonical(index))
        })
        .collect()
}

/// Concatenate field elements as canonical 32-byte big-endian values, the
/// inverse of [`from_be_32_packed`].
pub fn to_be_32_packed<F: ProtocolField>(fields: &[F]) -> Vec<u8> {
    let mut packed = Vec::with_capacity(fields.len() * 32);
    for field in fields {
        packed.extend_from_slice(&to_be_32(field));
    }
    packed
}

/// Fixed-width Montgomery arithmetic behind the secret-handling parsers.
mod fixed {
    use crypto_bigint::{
        U256,
        ctutils::CtSelect,
        modular::{ConstMontyForm, ConstMontyParams},
    };
    use zeroize::Zeroizing;

    use super::{CanonicalFieldError, ProtocolField};

    pub(super) type Residue<P> = ConstMontyForm<P, { U256::LIMBS }>;

    /// A field with fixed-width residue arithmetic. Residues are Montgomery
    /// forms of [`Fixed::Params`]; arkworks and `crypto-bigint` both use radix
    /// `2^256` for these fields, so conversion copies the residue.
    pub(super) trait Fixed: ProtocolField {
        type Params: ConstMontyParams<{ U256::LIMBS }>;

        fn from_residue(value: Residue<Self::Params>) -> Self;
        fn add_residues(
            left: Residue<Self::Params>,
            right: Residue<Self::Params>,
        ) -> Residue<Self::Params>;
        fn negate_residue(value: Residue<Self::Params>) -> Residue<Self::Params>;
    }

    /// A 32-byte big-endian integer reduced into the field in fixed width.
    pub(super) fn from_be_32_reduced<F: Fixed>(bytes: &[u8; 32]) -> F {
        let integer = Zeroizing::new(U256::from_be_slice(bytes));
        F::from_residue(Residue::<F::Params>::new(&integer))
    }

    /// Decimal digits with an optional leading `-`, reduced into the field in
    /// fixed width: the work depends on the digit count only.
    pub(super) fn from_decimal_bytes<F: Fixed>(s: &[u8]) -> Result<F, CanonicalFieldError> {
        let negative = s.first() == Some(&b'-');
        #[cfg(feature = "leakage")]
        let negative = crate::leakage::public_flag(negative);
        let digits = &s[usize::from(negative)..];
        if digits.is_empty() {
            return Err(CanonicalFieldError::InvalidDecimal);
        }
        let mut invalid = 0_u8;
        let mut value = Zeroizing::new(Residue::<F::Params>::ZERO);
        for chunk in digits.chunks(19) {
            let mut word = Zeroizing::new(0_u64);
            for character in chunk {
                let digit = character.wrapping_sub(b'0');
                invalid |= u8::from(digit > 9);
                *word = word.wrapping_mul(10).wrapping_add(u64::from(digit));
            }
            let scale = Residue::<F::Params>::new(&U256::from(10_u64.pow(chunk.len() as u32)));
            *value = F::add_residues(
                *value * scale,
                Residue::<F::Params>::new(&U256::from(*word)),
            );
        }
        let invalid = invalid != 0;
        #[cfg(feature = "leakage")]
        let invalid = crate::leakage::public_flag(invalid);
        if invalid {
            return Err(CanonicalFieldError::InvalidDecimal);
        }
        let negated = Zeroizing::new(F::negate_residue(*value));
        Ok(F::from_residue(Residue::<F::Params>::from_montgomery(
            value
                .as_montgomery()
                .ct_select(negated.as_montgomery(), u8::from(negative).into()),
        )))
    }
}

use fixed::Fixed;

// ── BN254 ───────────────────────────────────────────────────────────────────────

impl sealed::Sealed for ark_bn254::Fr {}

impl Fixed for ark_bn254::Fr {
    type Params = crate::secret_field::BaseModulus;

    fn from_residue(value: fixed::Residue<Self::Params>) -> Self {
        crate::secret_field::into_ark(value)
    }

    fn add_residues(
        left: fixed::Residue<Self::Params>,
        right: fixed::Residue<Self::Params>,
    ) -> fixed::Residue<Self::Params> {
        crate::secret_field::add(left, right)
    }

    fn negate_residue(value: fixed::Residue<Self::Params>) -> fixed::Residue<Self::Params> {
        crate::secret_field::negate(value)
    }
}

static BN254_ZERO_ROOTS: std::sync::LazyLock<Vec<ark_bn254::Fr>> = std::sync::LazyLock::new(|| {
    super::tree::zero_roots_from(super::tree::MAX_CACHED_ZERO_DEPTH, ark_ff::Zero::zero())
});

#[allow(deprecated)]
impl ProtocolField for ark_bn254::Fr {
    const NAME: &'static str = "BN254";
    const MODULUS_DEC: &'static str =
        "21888242871839275222246405745257275088548364400416034343698204186575808495617";
    const SNAPSHOT_FIELD_ID: u8 = 0;

    fn poseidon(inputs: &[Self]) -> Self {
        crate::poseidon::poseidon(inputs)
    }

    fn from_le_bytes_canonical(bytes: &[u8; 32]) -> Option<Self> {
        crate::secret_field::from_le_bytes(bytes)
    }

    fn to_le_bytes_canonical(self) -> [u8; 32] {
        crate::secret_field::to_le_bytes(self)
    }

    fn from_be_32_reduced(bytes: &[u8; 32]) -> Self {
        fixed::from_be_32_reduced(bytes)
    }

    fn from_decimal_bytes(digits: &[u8]) -> Result<Self, CanonicalFieldError> {
        fixed::from_decimal_bytes(digits)
    }

    fn zero_root_table() -> &'static [Self] {
        &BN254_ZERO_ROOTS
    }

    fn hash_ownership_tags() -> &'static super::hash_ownership::DomainTags<Self> {
        static TAGS: std::sync::LazyLock<super::hash_ownership::DomainTags<ark_bn254::Fr>> =
            std::sync::LazyLock::new(super::hash_ownership::DomainTags::compute);
        &TAGS
    }
}

// ── BLS12-381 ───────────────────────────────────────────────────────────────────

#[cfg(feature = "poseidon-bls12-381")]
mod bls12_381 {
    use ark_ed_on_bls12_381::Fq;

    use super::{CanonicalFieldError, Fixed, ProtocolField, fixed, sealed};
    use crate::secret_field_bls12_381 as secret;

    impl sealed::Sealed for Fq {}

    impl Fixed for Fq {
        type Params = secret::BaseModulus;

        fn from_residue(value: fixed::Residue<Self::Params>) -> Self {
            secret::into_ark(value)
        }

        fn add_residues(
            left: fixed::Residue<Self::Params>,
            right: fixed::Residue<Self::Params>,
        ) -> fixed::Residue<Self::Params> {
            secret::add(left, right)
        }

        fn negate_residue(value: fixed::Residue<Self::Params>) -> fixed::Residue<Self::Params> {
            secret::negate(value)
        }
    }

    static ZERO_ROOTS: std::sync::LazyLock<Vec<Fq>> = std::sync::LazyLock::new(|| {
        crate::protocol::tree::zero_roots_from(
            crate::protocol::tree::MAX_CACHED_ZERO_DEPTH,
            ark_ff::Zero::zero(),
        )
    });

    impl ProtocolField for Fq {
        const NAME: &'static str = "BLS12-381";
        const MODULUS_DEC: &'static str =
            "52435875175126190479447740508185965837690552500527637822603658699938581184513";
        const SNAPSHOT_FIELD_ID: u8 = 1;

        fn poseidon(inputs: &[Self]) -> Self {
            crate::poseidon_bls12_381::poseidon(inputs)
        }

        fn from_le_bytes_canonical(bytes: &[u8; 32]) -> Option<Self> {
            secret::from_le_bytes(bytes)
        }

        fn to_le_bytes_canonical(self) -> [u8; 32] {
            secret::to_le_bytes(self)
        }

        fn from_be_32_reduced(bytes: &[u8; 32]) -> Self {
            fixed::from_be_32_reduced(bytes)
        }

        fn from_decimal_bytes(digits: &[u8]) -> Result<Self, CanonicalFieldError> {
            fixed::from_decimal_bytes(digits)
        }

        fn zero_root_table() -> &'static [Self] {
            &ZERO_ROOTS
        }

        fn hash_ownership_tags() -> &'static crate::protocol::hash_ownership::DomainTags<Self> {
            static TAGS: std::sync::LazyLock<crate::protocol::hash_ownership::DomainTags<Fq>> =
                std::sync::LazyLock::new(crate::protocol::hash_ownership::DomainTags::compute);
            &TAGS
        }
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    fn modulus_matches<F: ProtocolField>() {
        let be = F::MODULUS.to_bytes_be();
        assert_eq!(BigUint::from_bytes_be(&be).to_str_radix(10), F::MODULUS_DEC);
    }

    fn decimal_reduction_matches_integer_oracle<F: ProtocolField>() {
        let modulus = BigUint::parse_bytes(F::MODULUS_DEC.as_bytes(), 10).unwrap();
        for length in [1, 18, 19, 20, 38, 76, 77, 78, 256, 4096] {
            for digit in ['0', '1', '5', '9'] {
                let decimal = digit.to_string().repeat(length);
                let integer = BigUint::parse_bytes(decimal.as_bytes(), 10).unwrap();
                let expected: F = from_biguint(&(&integer % &modulus));
                assert_eq!(try_from_dec::<F>(&decimal).unwrap(), expected);
                assert_eq!(
                    try_from_dec::<F>(&format!("-{decimal}")).unwrap(),
                    -expected
                );
            }
        }
        for invalid in ["", "-", "+5", "5_", "1e2", "１２", " 5", "5 "] {
            assert!(try_from_dec::<F>(invalid).is_err());
        }
    }

    fn byte_encodings_round_trip<F: ProtocolField>() {
        let fields = [F::ZERO, F::from(5u64), -F::from(1u64)];
        for field in fields {
            assert_eq!(
                F::from_le_bytes_canonical(&field.to_le_bytes_canonical()),
                Some(field)
            );
            assert_eq!(
                field.to_le_bytes_canonical().as_slice(),
                field.into_bigint().to_bytes_le()
            );
            assert_eq!(from_dec::<F>(&to_dec(&field)), field);
        }
        let packed = to_be_32_packed(&fields);
        assert_eq!(from_be_32_packed::<F>(&packed), Ok(fields.to_vec()));
        assert_eq!(
            from_be_32_packed::<F>(&packed[..95]),
            Err(PackedFieldsError::Length(95))
        );
        let mut with_modulus = packed.clone();
        with_modulus[32..64].copy_from_slice(&F::MODULUS.to_bytes_be());
        assert_eq!(
            from_be_32_packed::<F>(&with_modulus),
            Err(PackedFieldsError::NonCanonical(1))
        );
        assert!(F::from_le_bytes_canonical(&[0xff; 32]).is_none());
        let mut around_the_modulus = [0_u8; 32];
        around_the_modulus.copy_from_slice(&F::MODULUS.to_bytes_be());
        for last in [0x00, 0x01, 0x02] {
            around_the_modulus[31] = last;
            for bytes in [around_the_modulus, [0; 32], [0x3f; 32], [0xff; 32]] {
                assert_eq!(
                    F::from_be_32_reduced(&bytes),
                    from_biguint(&BigUint::from_bytes_be(&bytes))
                );
            }
        }
    }

    fn canonical_parser_rejects_reduction<F: ProtocolField>() {
        assert_eq!(CanonicalFr::<F>::try_from_dec("42").unwrap().to_dec(), "42");
        assert_eq!(
            CanonicalFr::<F>::try_from_dec("00"),
            Err(CanonicalFieldError::NonCanonicalDecimal)
        );
        assert_eq!(
            CanonicalFr::<F>::try_from_dec("-1"),
            Err(CanonicalFieldError::InvalidDecimal)
        );
        assert_eq!(
            CanonicalFr::<F>::try_from_dec(F::MODULUS_DEC),
            Err(CanonicalFieldError::OutOfRange)
        );
        let below = (-F::from(1u64)).into_bigint().to_string();
        assert_eq!(
            CanonicalFr::<F>::try_from_dec(&below).unwrap().to_dec(),
            below
        );
    }

    #[test]
    fn bn254_field() {
        modulus_matches::<ark_bn254::Fr>();
        decimal_reduction_matches_integer_oracle::<ark_bn254::Fr>();
        byte_encodings_round_trip::<ark_bn254::Fr>();
        canonical_parser_rejects_reduction::<ark_bn254::Fr>();
    }

    #[cfg(feature = "poseidon-bls12-381")]
    #[test]
    fn bls12_381_field() {
        type F = ark_ed_on_bls12_381::Fq;
        modulus_matches::<F>();
        decimal_reduction_matches_integer_oracle::<F>();
        byte_encodings_round_trip::<F>();
        canonical_parser_rejects_reduction::<F>();
    }

    #[cfg(feature = "poseidon-bls12-381")]
    #[test]
    fn fixed_width_decimal_agrees_with_arkworks_for_bls12_381() {
        use std::str::FromStr;
        type B = ark_ed_on_bls12_381::Fq;
        for decimal in [
            "0",
            "1",
            "52435875175126190479447740508185965837690552500527637822603658699938581184512",
            "21888242871839275222246405745257275088548364400416034343698204186575808495616",
        ] {
            assert_eq!(from_dec::<B>(decimal), B::from_str(decimal).unwrap());
        }
    }
}
