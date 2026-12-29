//! The BLS12-381 exports: the `curvy_bls12_381_*` counterparts of the BN254
//! functions, with strict field inputs, and the functions only BLS12-381 has.
//! Each is a thin wrapper over the bodies in [`crate::ops`].

mod crypto;
mod hash_ownership;
mod prover;
mod signers;
mod trees;

pub use crypto::*;
pub use hash_ownership::*;
pub use prover::*;
pub use signers::*;
pub use trees::*;

use curvy_core::bls12_381::field::{Bls12381Fr, Fr};
use curvy_core::bls12_381::stealth::{self, ScanMatch, SendOutput, StealthError, ViewerMatch};
use curvy_prover::bls12_381::Bls12_381;

use crate::curve::{Curve, Stealth};
use crate::ops::hash_ownership::HashOwnershipRegistries;
use crate::ops::prover::ProverRegistries;
use crate::ops::trees::TreeRegistries;

/// The BLS12-381 curve: the scalar field of the BLS12-381 circuits, whose
/// pairing proves them.
pub(crate) struct Bls12381;

static TREES: TreeRegistries<Fr> = TreeRegistries::new();
static PROVERS: ProverRegistries<Bls12_381> = ProverRegistries::new();
static HASH_OWNERSHIP: HashOwnershipRegistries<Fr> = HashOwnershipRegistries::new();

impl Curve for Bls12381 {
    type Field = Fr;
    type Pairing = Bls12_381;
    const NAME: &'static str = "BLS12-381";

    /// A canonical unsigned decimal below the scalar modulus. Nothing is reduced.
    fn field_input(s: &str) -> Result<Fr, String> {
        Bls12381Fr::try_from_dec(s)
            .map(Bls12381Fr::into_inner)
            .map_err(|error| error.to_string())
    }

    fn trees() -> &'static TreeRegistries<Fr> {
        &TREES
    }

    fn provers() -> &'static ProverRegistries<Bls12_381> {
        &PROVERS
    }
    fn hash_ownership() -> &'static HashOwnershipRegistries<Fr> {
        &HASH_OWNERSHIP
    }
}

impl Stealth for Bls12381 {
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
        stealth::is_valid_bls12_381_g1_point(point)
    }
}
