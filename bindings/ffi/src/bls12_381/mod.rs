//! The v4 pool's exports, `curvy_bls12_381_*`. A field element is a canonical
//! decimal below the scalar-field modulus; nothing is reduced.

mod delivery;
mod hash;
mod hash_ownership;
mod notes_mmr;
mod prover;
mod received;
mod spend;

pub use delivery::*;
pub use hash::*;
pub use hash_ownership::*;
pub use notes_mmr::*;
pub use prover::*;
pub use received::*;
pub use spend::*;

use curvy_core::bls12_381::field::{Bls12381Fr, Fr};
use curvy_prover::bls12_381::Bls12_381;

use crate::curve::Curve;
use crate::ops::prover::ProverRegistries;

/// The BLS12-381 curve: the scalar field of the BLS12-381 circuits, whose
/// pairing proves them.
pub(crate) struct Bls12381;

static PROVERS: ProverRegistries<Bls12_381> = ProverRegistries::new();

impl Curve for Bls12381 {
    type Field = Fr;
    type Pairing = Bls12_381;

    /// A canonical unsigned decimal below the scalar modulus. Nothing is reduced.
    fn field_input(s: &str) -> Result<Fr, String> {
        Bls12381Fr::try_from_dec(s)
            .map(Bls12381Fr::into_inner)
            .map_err(|error| error.to_string())
    }

    fn provers() -> &'static ProverRegistries<Bls12_381> {
        &PROVERS
    }
}
