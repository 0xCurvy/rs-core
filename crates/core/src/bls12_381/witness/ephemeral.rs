//! The ephemeral key of a BLS12-381 note: the stealth announcement `R`, a G1
//! point whose coordinates are 381-bit integers, carried in the two scalar-field
//! slots of a witness.

use core::fmt;

use ark_bls12_381::{Fq, G1Affine};
use ark_ec::AffineRepr;
use ark_ff::{BigInt, BigInteger, Field, PrimeField};

use super::Fr;

/// Width in bytes of each limb of an encoded ephemeral key.
pub const EPHEMERAL_LIMB_BYTES: usize = 24;

const COMPRESSED_BYTES: usize = 2 * EPHEMERAL_LIMB_BYTES;
const COMPRESSED_FLAG: u8 = 0x80;
const INFINITY_FLAG: u8 = 0x40;
const LARGEST_Y_FLAG: u8 = 0x20;
const FLAGS: u8 = COMPRESSED_FLAG | INFINITY_FLAG | LARGEST_Y_FLAG;

/// An ephemeral key that cannot be encoded, or limbs that do not decode to one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EphemeralKeyError {
    /// A limb is at or above `2^192`.
    LimbOutOfRange,
    /// The compression flag, bit 7 of the first byte, is clear.
    NotCompressed,
    /// The point is the identity: the infinity flag is set, or the point to
    /// encode is the point at infinity.
    Identity,
    /// The x coordinate is at or above the base field modulus `q`.
    CoordinateOutOfRange,
    /// No point of `y² = x³ + 4` has this x coordinate and y sign.
    NotOnCurve,
    /// The point is on the curve but outside the prime-order subgroup.
    NotInSubgroup,
}

impl fmt::Display for EphemeralKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::LimbOutOfRange => "ephemeral key limb is at least 2^192",
            Self::NotCompressed => "ephemeral key is not a compressed G1 point",
            Self::Identity => "ephemeral key is the G1 identity",
            Self::CoordinateOutOfRange => {
                "ephemeral key x coordinate is at least the base field modulus"
            }
            Self::NotOnCurve => "ephemeral key is not a point of BLS12-381 G1",
            Self::NotInSubgroup => "ephemeral key is outside the prime-order subgroup of G1",
        })
    }
}

impl std::error::Error for EphemeralKeyError {}

/// Whether `y` is the larger of `y` and `-y`, the Zcash "lexicographically
/// largest" rule: `y > (q - 1) / 2`.
fn is_largest(y: &Fq) -> bool {
    y.into_bigint() > (-*y).into_bigint()
}

fn limb_to_field(bytes: &[u8]) -> Fr {
    debug_assert_eq!(bytes.len(), EPHEMERAL_LIMB_BYTES);
    Fr::from_be_bytes_mod_order(bytes)
}

fn limb_to_bytes(limb: &Fr) -> Result<[u8; EPHEMERAL_LIMB_BYTES], EphemeralKeyError> {
    let be = limb.into_bigint().to_bytes_be();
    let (high, low) = be.split_at(be.len() - EPHEMERAL_LIMB_BYTES);
    if high.iter().any(|byte| *byte != 0) {
        return Err(EphemeralKeyError::LimbOutOfRange);
    }
    Ok(low.try_into().expect("split at the limb width"))
}

/// Encode a stealth announcement `R` as the two witness slots `(hi, lo)`.
///
/// The 48-byte compressed encoding of `R` (arkworks and Zcash format) is
///
/// ```text
/// bytes = BE48(R.x) | 0x80 | (0x20 if R.y > q - R.y)
/// ```
///
/// where `BE48` is the 48-byte big-endian encoding of a coordinate, `q` the base
/// field modulus, and the flags are OR-ed into the top three bits of the first
/// byte, which are zero because `R.x < q < 2^381`. The slots are its two halves
/// as 24-byte big-endian integers:
///
/// ```text
/// hi = BE(bytes[0..24])        lo = BE(bytes[24..48])
/// ```
///
/// Each is below `2^192`, so it is a canonical element of the BLS12-381 scalar
/// field. `hi` is the slot of the BN254 `eph.x` and `lo` that of `eph.y`.
///
/// The generator of G1, `R = G1`, encodes as the bytes
/// `97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb`.
///
/// Refuses the point at infinity, a point off the curve and a point outside the
/// prime-order subgroup, so every encoding [`decode_ephemeral_key`] accepts
/// round-trips.
pub fn encode_ephemeral_key(point: &G1Affine) -> Result<(Fr, Fr), EphemeralKeyError> {
    if point.is_zero() {
        return Err(EphemeralKeyError::Identity);
    }
    if !point.is_on_curve() {
        return Err(EphemeralKeyError::NotOnCurve);
    }
    if !point.is_in_correct_subgroup_assuming_on_curve() {
        return Err(EphemeralKeyError::NotInSubgroup);
    }
    let mut bytes = [0_u8; COMPRESSED_BYTES];
    bytes.copy_from_slice(&point.x.into_bigint().to_bytes_be());
    bytes[0] |= COMPRESSED_FLAG;
    if is_largest(&point.y) {
        bytes[0] |= LARGEST_Y_FLAG;
    }
    let (hi, lo) = bytes.split_at(EPHEMERAL_LIMB_BYTES);
    Ok((limb_to_field(hi), limb_to_field(lo)))
}

/// Decode the witness slots `(hi, lo)` of [`encode_ephemeral_key`] to the
/// announcement `R`.
///
/// `bytes = BE24(hi) ‖ BE24(lo)` must be a compressed G1 encoding of a
/// non-identity point of the prime-order subgroup:
///
/// - each limb is below `2^192`;
/// - bit 7 of `bytes[0]` is set and bit 6 is clear (bit 5 selects the larger `y`);
/// - `x`, the integer of `bytes` without its flag bits, is below `q`;
/// - `x³ + 4` is a square, and `y` is its root whose size matches bit 5;
/// - `(x, y)` is in the subgroup of prime order `ℓ`.
///
/// Anything else is refused with the [`EphemeralKeyError`] of the first check
/// that fails.
pub fn decode_ephemeral_key(limbs: (Fr, Fr)) -> Result<G1Affine, EphemeralKeyError> {
    let mut bytes = [0_u8; COMPRESSED_BYTES];
    bytes[..EPHEMERAL_LIMB_BYTES].copy_from_slice(&limb_to_bytes(&limbs.0)?);
    bytes[EPHEMERAL_LIMB_BYTES..].copy_from_slice(&limb_to_bytes(&limbs.1)?);

    let flags = bytes[0] & FLAGS;
    if flags & COMPRESSED_FLAG == 0 {
        return Err(EphemeralKeyError::NotCompressed);
    }
    if flags & INFINITY_FLAG != 0 {
        return Err(EphemeralKeyError::Identity);
    }
    let largest = flags & LARGEST_Y_FLAG != 0;
    bytes[0] &= !FLAGS;

    let mut words = [0_u64; 6];
    for (word, chunk) in words.iter_mut().rev().zip(bytes.as_chunks::<8>().0) {
        *word = u64::from_be_bytes(*chunk);
    }
    let x = Fq::from_bigint(BigInt::new(words)).ok_or(EphemeralKeyError::CoordinateOutOfRange)?;
    let mut y = (x.square() * x + Fq::from(4_u8))
        .sqrt()
        .ok_or(EphemeralKeyError::NotOnCurve)?;
    if is_largest(&y) != largest {
        y = -y;
    }
    if is_largest(&y) != largest {
        return Err(EphemeralKeyError::NotOnCurve);
    }
    let point = G1Affine::new_unchecked(x, y);
    if !point.is_in_correct_subgroup_assuming_on_curve() {
        return Err(EphemeralKeyError::NotInSubgroup);
    }
    Ok(point)
}
