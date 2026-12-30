//! The BN254 exports, `curvy_*` without `bls12_381` in the name. All are deprecated.
#![allow(deprecated)]

mod crypto;
mod prover;
mod signers;
mod trees;

pub use crypto::*;
pub use prover::*;
pub use signers::*;
pub use trees::*;

use curvy_core::field::{Fr, try_fr_from_dec};

use crate::curve::Curve;
use crate::ops::prover::ProverRegistries;

/// The BN254 curve: the scalar field of the BN254 circuits, whose pairing
/// proves them.
pub(crate) struct Bn254;

static PROVERS: ProverRegistries<ark_bn254::Bn254> = ProverRegistries::new();

/// Longest decimal accepted for a field-element argument.
const MAX_FIELD_DECIMAL_LEN: usize = 4096;

impl Curve for Bn254 {
    type Field = Fr;
    type Pairing = ark_bn254::Bn254;

    /// A signed decimal of at most 4096 characters, reduced modulo the field.
    fn field_input(s: &str) -> Result<Fr, String> {
        if s.len() > MAX_FIELD_DECIMAL_LEN {
            return Err("field decimal exceeds 4096 characters".to_string());
        }
        try_fr_from_dec(s).map_err(|_| "invalid decimal field element".to_string())
    }

    fn provers() -> &'static ProverRegistries<ark_bn254::Bn254> {
        &PROVERS
    }
}
