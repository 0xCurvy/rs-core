//! The BN254 exports: the deprecated `curvy_*` functions that have a
//! `curvy_bls12_381_*` counterpart. Each is a thin wrapper over the bodies in
//! [`crate::ops`]; deleting this module removes the BN254 surface.
#![allow(deprecated)]

mod crypto;

mod hash_ownership;

mod signers;

mod prover;

mod trees;

pub use crypto::*;
pub use hash_ownership::*;
pub use prover::*;
pub use signers::*;
pub use trees::*;

use curvy_core::bls12_381::stealth::{ScanMatch, SendOutput, StealthError, ViewerMatch};
use curvy_core::field::{Fr, try_fr_from_dec};
use curvy_core::stealth;

use crate::curve::{Curve, Stealth};
use crate::ops::hash_ownership::HashOwnershipRegistries;
use crate::ops::prover::ProverRegistries;
use crate::ops::trees::TreeRegistries;

/// The BN254 curve: the scalar field of the BN254 circuits, whose pairing
/// proves them.
pub(crate) struct Bn254;

static TREES: TreeRegistries<Fr> = TreeRegistries::new();
static PROVERS: ProverRegistries<ark_bn254::Bn254> = ProverRegistries::new();
static HASH_OWNERSHIP: HashOwnershipRegistries<Fr> = HashOwnershipRegistries::new();

/// Longest decimal accepted for a field-element argument.
const MAX_FIELD_DECIMAL_LEN: usize = 4096;

impl Curve for Bn254 {
    type Field = Fr;
    type Pairing = ark_bn254::Bn254;
    const NAME: &'static str = "BN254";

    /// A signed decimal of at most 4096 characters, reduced modulo the field.
    fn field_input(s: &str) -> Result<Fr, String> {
        if s.len() > MAX_FIELD_DECIMAL_LEN {
            return Err("field decimal exceeds 4096 characters".to_string());
        }
        try_fr_from_dec(s).map_err(|_| "invalid decimal field element".to_string())
    }

    fn trees() -> &'static TreeRegistries<Fr> {
        &TREES
    }

    fn provers() -> &'static ProverRegistries<ark_bn254::Bn254> {
        &PROVERS
    }
    fn hash_ownership() -> &'static HashOwnershipRegistries<Fr> {
        &HASH_OWNERSHIP
    }
}

impl Stealth for Bn254 {
    fn new_meta() -> Result<(String, String, String, String), StealthError> {
        stealth::new_meta()
    }

    fn get_meta(k: &str, v: &str) -> Result<(String, String), StealthError> {
        stealth::get_meta(k, v)
    }

    fn send(big_k: &str, big_v: &str) -> Result<(String, SendOutput), StealthError> {
        stealth::send(big_k, big_v)
    }

    fn scan(
        k: &str,
        v: &str,
        rs: &[String],
        view_tags: &[String],
    ) -> Result<Vec<ScanMatch>, StealthError> {
        stealth::scan(k, v, rs, view_tags)
    }

    fn viewer_scan(
        v: &str,
        big_k: &str,
        rs: &[String],
        view_tags: &[String],
    ) -> Result<Vec<ViewerMatch>, StealthError> {
        stealth::viewer_scan(v, big_k, rs, view_tags)
    }

    fn is_valid_view_key(point: &str) -> bool {
        stealth::is_valid_bn254_point(point)
    }
}
