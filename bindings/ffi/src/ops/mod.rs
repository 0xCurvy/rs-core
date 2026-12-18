//! The bodies of the exports, generic over the curve.
//!
//! Each curve's wrappers call these with their [`crate::curve::Curve`] marker.
//! The bodies hold the argument parsing, the validate-before-mutate order, the
//! handle registries' use and the output encoding; the wrappers hold the
//! `extern "C"` signatures and their documentation.

pub(crate) mod handles;
pub(crate) mod hash;
pub(crate) mod hash_ownership;
pub(crate) mod prover;
pub(crate) mod signers;
pub(crate) mod stealth;
pub(crate) mod trees;
