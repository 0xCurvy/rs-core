//! The per-curve parameters of the field-generic exports.
//!
//! [`Curve`] names one scalar field and pairing together with the handle
//! registries of that curve and the parse rule for its field-element arguments.
//! The generic bodies in [`crate::ops`] run over a [`Curve`]; the exports of
//! `bn254` and `bls12_381` are thin wrappers that pick the marker type.
//! Registries are per curve, so a handle of one curve is unknown to the other.

use curvy_core::bls12_381::stealth::{ScanMatch, SendOutput, StealthError, ViewerMatch};
use curvy_core::protocol::field::ProtocolField;
use curvy_prover::CircomCurve;
use curvy_witness::GraphField;

use crate::ops::hash_ownership::HashOwnershipRegistries;
use crate::ops::prover::ProverRegistries;
use crate::ops::trees::TreeRegistries;

/// A scalar field of the protocol with the pairing its circuits are proven
/// over.
pub trait Curve: 'static {
    /// The scalar field: the field of note commitments, trees and calldata
    /// words, and the scalar field of [`Self::Pairing`].
    type Field: ProtocolField + GraphField;
    /// The pairing of the Groth16 artifacts.
    type Pairing: CircomCurve<ScalarField = Self::Field>;
    /// The curve's name in error messages: `BN254` or `BLS12-381`.
    const NAME: &'static str;

    /// Parses a field-element argument of the hashing functions.
    fn field_input(s: &str) -> Result<Self::Field, String>;

    /// The registries of the notes-tree handles.
    fn trees() -> &'static TreeRegistries<Self::Field>;

    /// The registries of the witness-graph and prover handles.
    fn provers() -> &'static ProverRegistries<Self::Pairing>;
    /// The registries of the spend-secret and nullifier-key handles.
    fn hash_ownership() -> &'static HashOwnershipRegistries<Self::Field>;
}

/// The stealth-addressing functions of one curve. Spending keys are on
/// secp256k1 for every curve; viewing keys, ephemeral keys and announcements
/// are on the curve's pairing group.
pub trait Stealth {
    fn new_meta() -> Result<(String, String, String, String), StealthError>;

    fn get_meta(k: &str, v: &str) -> Result<(String, String), StealthError>;

    /// A fresh ephemeral scalar and the announcement for `(K, V)`.
    fn send(big_k: &str, big_v: &str) -> Result<(String, SendOutput), StealthError>;

    fn scan(
        k: &str,
        v: &str,
        rs: &[String],
        view_tags: &[String],
    ) -> Result<Vec<ScanMatch>, StealthError>;

    fn viewer_scan(
        v: &str,
        big_k: &str,
        rs: &[String],
        view_tags: &[String],
    ) -> Result<Vec<ViewerMatch>, StealthError>;

    /// Whether `point` is a valid viewing public key of this curve.
    fn is_valid_view_key(point: &str) -> bool;
}
