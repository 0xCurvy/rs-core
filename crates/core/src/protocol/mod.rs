//! The field boundary and the calldata binding, generic over a [`ProtocolField`]:
//! the BN254 scalar field (feature `bn254`) and the BLS12-381 scalar field
//! (feature `bls12-381`).
//!
//! | Module | Contents |
//! |---|---|
//! | [`field`] | [`ProtocolField`], the canonical boundary type [`field::CanonicalFr`], decimal and byte codecs |
//! | [`calldata`] | the calldata binding of the pool's circuits |
//!
//! `curvy_core::bls12_381` names these items at the BLS12-381 field and the BN254
//! modules `field` and `calldata` at the BN254 field.

pub mod calldata;
pub mod field;

pub use field::ProtocolField;
