//! BLS12-381 Groth16 proving from snarkjs artifacts (feature `bls12-381`).
//!
//! A circuit compiled with `circom --prime bls12381` and set up with snarkjs
//! over BLS12-381 yields a zkey and `.wtns` witnesses that [`Prover`] loads
//! and proves:
//!
//! ```no_run
//! # fn run(zkey: &[u8], zkey_sha256: &str, wtns: &[u8]) -> Result<(), curvy_prover::ProverError> {
//! let prover = curvy_prover::bls12_381::Prover::from_zkey_bytes(zkey, zkey_sha256)?;
//! let proof = prover.prove_wtns(wtns)?;
//! // `"curve":"bls12381"`, verifiable by `snarkjs groth16 verify`.
//! println!("{}", proof.proof_json);
//! println!("{}", proof.public_signals_json);
//! # Ok(())
//! # }
//! ```
//!
//! [`Prover`] is [`crate::Groth16Prover`] over [`Bls12_381`], so it has the BN254
//! [`crate::Prover`]'s whole-key loaders, assignment checks and
//! self-verification, and proves with the same batch-affine G1/G2 MSM, Circom
//! QAP reduction and host Rayon pool. Scalars and points are
//! [`ark_bls12_381`] types.
//!
//! BLS12-381 artifacts work with every zkey loader (whole keys,
//! `zkey-single-pass`, zkey manifests and `CVYZKB01` compact zkeys), `.wtns`
//! witnesses, direct assignments, witness graphs over
//! `curvy_witness::bls12_381` ([`ResidentProver`]) and, with `sparrow`,
//! `StreamingProver`, which the WASM module exports as
//! `WasmBls12381StreamingProver`. The Node.js binding proves with
//! `Bls12381ResidentProver` and the C ABI with `curvy_bls12_381_prover_*` and
//! `curvy_bls12_381_resident_prover_*`. The opt-in WASM SIMD kernels
//! (`wasm-simd-msm`, `wasm-simd-fft`) serve both curves.

use std::io::{Read, Seek};

pub use ark_bls12_381::Bls12_381;
use ark_bls12_381::Fr;
use ark_groth16::ProvingKey;
use ark_serialize::SerializationError;

use crate::wtns::WtnsError;
use crate::zkey::ZkeyMatrices;

/// The BLS12-381 prover for one circuit.
pub type Prover = crate::Groth16Prover<Bls12_381>;

/// The BLS12-381 HAWK resident prover: a BLS12-381 zkey with a witness graph
/// over BLS12-381's scalar field (`curvy_witness::bls12_381`).
pub type ResidentProver = crate::ResidentGroth16Prover<Bls12_381>;

/// The BLS12-381 SPARROW streaming prover.
#[cfg(feature = "sparrow")]
pub type StreamingProver = crate::sparrow::StreamingGroth16Prover<Bls12_381>;

/// SPARROW's BLS12-381 proof builder for externally framed zkey streams.
#[cfg(feature = "sparrow")]
pub type StreamingProofBuilder = crate::sparrow::StreamingGroth16ProofBuilder<Bls12_381>;

/// A BLS12-381 zkey stream authenticated chunk by chunk against a manifest.
#[cfg(feature = "sparrow")]
pub type ManifestProofStream = crate::sparrow::manifest::ManifestGroth16ProofStream<Bls12_381>;

/// Read a snarkjs BLS12-381 zkey into an arkworks proving key.
///
/// Like [`crate::zkey::read_zkey`], this performs **no authentication** and
/// constructs points unchecked; authenticate the bytes first, or validate the
/// key with [`crate::zkey::validate_proving_key`].
pub fn read_zkey<R: Read + Seek>(
    reader: &mut R,
) -> Result<(ProvingKey<Bls12_381>, ZkeyMatrices<Fr>), SerializationError> {
    crate::zkey::read_zkey_for::<Bls12_381, R>(reader)
}

/// Decode a complete snarkjs BLS12-381 witness, including the leading constant
/// signal at index zero.
pub fn read_wtns(bytes: &[u8]) -> Result<Vec<Fr>, WtnsError> {
    crate::wtns::read_wtns_for::<Fr>(bytes)
}

#[cfg(feature = "bench")]
#[doc(hidden)]
pub mod bench;
