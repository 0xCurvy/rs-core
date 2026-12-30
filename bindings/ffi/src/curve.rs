//! The per-curve parameters of the field-generic exports.
//!
//! [`Curve`] names one scalar field and pairing together with the handle
//! registries of that curve and the parse rule for its field-element arguments.
//! The generic bodies in [`crate::ops`] run over a [`Curve`]; the exports of
//! `bn254` and `bls12_381` are thin wrappers that pick the marker type.
//! Registries are per curve, so a handle of one curve is unknown to the other.

use curvy_core::protocol::field::ProtocolField;
use curvy_prover::CircomCurve;
use curvy_witness::GraphField;

use crate::ops::prover::ProverRegistries;

/// A scalar field of the protocol with the pairing its circuits are proven
/// over.
pub trait Curve: 'static {
    /// The scalar field of [`Self::Pairing`], and the field of the calldata words.
    type Field: ProtocolField + GraphField;
    /// The pairing of the Groth16 artifacts.
    type Pairing: CircomCurve<ScalarField = Self::Field>;

    /// Parses a field-element argument of the hashing functions.
    fn field_input(s: &str) -> Result<Self::Field, String>;

    /// The registries of the witness-graph and prover handles.
    fn provers() -> &'static ProverRegistries<Self::Pairing>;
}
