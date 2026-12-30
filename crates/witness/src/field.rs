//! Scalar fields a witness graph can be evaluated over.
//!
//! The graph header's field identifier names the field. [`GraphField`] is
//! sealed: it fixes the identifier, the circom semantics that depend on the
//! modulus and the SAGE program magic for each supported field.

use ark_ff::{BigInt, PrimeField};

mod sealed {
    pub trait Sealed {}
}

/// A prime field Circom witness graphs are compiled for.
///
/// Implemented, with the `bn254` feature, for BN254's scalar field and, with
/// `bls12-381`, BLS12-381's. Both are canonical integers of at most 255 bits in four
/// 64-bit limbs, encoded in graphs as 32 little-endian bytes.
pub trait GraphField: PrimeField<BigInt = BigInt<4>> + sealed::Sealed {
    /// The graph header's field identifier.
    const FIELD_ID: u16;
    /// Magic of a compiled SAGE program over this field.
    const SAGE_PROGRAM_MAGIC: [u8; 8];
    /// The field's name in errors and tool output.
    const NAME: &'static str;
}

#[cfg(feature = "bn254")]
impl sealed::Sealed for ark_bn254::Fr {}

#[cfg(feature = "bn254")]
#[allow(deprecated)]
impl GraphField for ark_bn254::Fr {
    const FIELD_ID: u16 = crate::wire::FIELD_BN254_FR;
    const SAGE_PROGRAM_MAGIC: [u8; 8] = *b"SAGEPC01";
    const NAME: &'static str = "BN254";
}

#[cfg(feature = "bls12-381")]
impl sealed::Sealed for ark_bls12_381::Fr {}

#[cfg(feature = "bls12-381")]
impl GraphField for ark_bls12_381::Fr {
    const FIELD_ID: u16 = crate::wire::FIELD_BLS12_381_FR;
    const SAGE_PROGRAM_MAGIC: [u8; 8] = *b"SAGEPB01";
    const NAME: &'static str = "BLS12-381";
}

/// Keep the low `F::MODULUS_BIT_SIZE` bits, as circom masks a left shift
/// before reducing it into the field.
pub(crate) fn mask_to_field_bits<F: GraphField>(value: &mut BigInt<4>) {
    let bits = F::MODULUS_BIT_SIZE as usize;
    let limb = bits / 64;
    let keep = bits % 64;
    if limb < 4 {
        value.0[limb] &= (1_u64 << keep) - 1;
        for higher in &mut value.0[limb + 1..] {
            *higher = 0;
        }
    }
}
