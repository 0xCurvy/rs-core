//! BLS12-381 witness graphs (feature `bls12-381`).
//!
//! A graph whose header names field identifier
//! [`wire::FIELD_BLS12_381_FR`](crate::wire::FIELD_BLS12_381_FR) evaluates over
//! BLS12-381's scalar field. It loads only through these types, and a BN254
//! graph only through [`crate::WitnessGraph`]. Authentication, limits, input
//! JSON and the operations are the BN254 graph's; comparisons, shifts and
//! integer division follow circom's semantics for the BLS12-381 modulus.

/// A BLS12-381 witness graph.
pub type WitnessGraph = crate::FieldGraph<ark_bls12_381::Fr>;

/// Retained buffers for BLS12-381 witness graphs.
pub type WitnessWorkspace = crate::FieldWorkspace<ark_bls12_381::Fr>;

/// SAGE over a BLS12-381 graph.
#[cfg(feature = "sage")]
pub type SageGraph = crate::sage::FieldSageGraph<ark_bls12_381::Fr>;
