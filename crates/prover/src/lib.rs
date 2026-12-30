// Without a curve feature the shared code has no user.
#![cfg_attr(
    not(any(feature = "bn254", feature = "bls12-381")),
    allow(dead_code, unused)
)]
#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
// Unit tests exercise the deprecated BN254 API.
#![cfg_attr(test, allow(deprecated))]
//!
//! ## Security model
//!
//! The proving key parser is the committed `rs-core` implementation vendored
//! from `ark-circom` without its Wasmer witness calculator. Bulk query points are
//! constructed unchecked for fast startup, so every caller must provide a pinned
//! SHA-256 digest for the zkey. Whole-key native loads authenticate before parsing;
//! seekable readers also authenticate every buffered chunk before exposing it
//! to the parser, so concurrent writes cannot substitute bytes after hashing.
//! The one-pass parser (`zkey-single-pass`) uses the same authenticated chunk view.
//! One-pass manifest loads authenticate each chunk before parsing. The browser
//! two-response adapter records private chunk hashes during authentication and
//! checks each second-response chunk before exposing its bytes to the parser.
//!
//! ### Where a pin must come from
//!
//! Every check here reduces to the digests the caller supplies, so those values
//! are the trust boundary. A pin fetched from the same place as the artifact it
//! describes proves nothing: an attacker who controls that host serves a
//! matched pair and every check in this crate passes. Pins must be compiled
//! into the application, or read from something the artifact host does not
//! control - the deployed verifier contract being the natural source.
//!
//! On the one-pass manifest paths (`zkey-manifest`), the manifest pin is the
//! sole trust root. `ZkeyChunkManifest::from_bytes` authenticates the manifest
//! against it, and every zkey chunk is then checked against the manifest's
//! chunk table before parsing. The zkey pin passed alongside it is only a
//! consistency check: it is compared with the whole-file digest the manifest
//! *claims*, and that digest is not recomputed while loading or proving -
//! avoiding that second pass is the manifest's purpose. Only
//! `ZkeyChunkManifest::verify_reader` recomputes it, so release tooling must
//! run it before publishing a manifest pin.
//!
//! The zkey pin (or the manifest pin) must always come from a trusted source.
//! `Prover::verifying_key_digest` does not replace it: the digest covers the
//! verifying key only, not the proving points, so a key with altered proving
//! points has the genuine digest and can make proving succeed or fail
//! depending on a private witness value. Comparing the digest with a constant
//! taken from the deployed verifier is an additional check against a key for
//! another circuit or ceremony.
//!
//! Note that an attacker able to change a pin can usually change the code that
//! reads it, and code that computes the witness can exfiltrate it directly. The
//! artifact-substitution paths below therefore matter most where artifacts are
//! distributed separately from the application. The witness graph deserves the
//! same care as the proving key: public signals are taken straight from the
//! assignment the graph produces, so a substituted graph can place a secret in
//! a published signal, and no proof needs to verify for that to leak.
//!
//! Pinning fixes *which* artifact is used, not whether that artifact is well
//! formed. A crafted CRS can keep proofs verifying while leaking witness data
//! through them, and valid curve points are not evidence against that. Release
//! tooling should therefore gate a pin on [`zkey::validate_proving_key`] plus
//! [`zkey::validate_crs_consistency`], and on `snarkjs zkey verify` against the
//! ceremony PTAU and the circuit's R1CS - see `examples/artifact_manifest_check`.
//!
//! Every build uses Curvy's ark-groth16 0.6-compatible proof assembly and its
//! batch-affine MSM. Native builds enable `std` and prove on one thread by
//! default; the opt-in `parallel` feature schedules the same proof on the
//! host's global Rayon pool. Portable WASM uses the `wasm` feature; threaded
//! browser builds use `wasm-threads` and export `initThreadPool(n)` so the host
//! selects the worker count explicitly. The prototype `compact-matrix` feature
//! keeps CSR constraints, which never need conversion to arkworks' nested
//! matrix type.

/// Runs each generic test over every curve the build has.
#[cfg(test)]
macro_rules! for_each_curve {
    ($($(#[$meta:meta])* $name:ident),+ $(,)?) => {
        #[cfg(feature = "bn254")]
        mod bn254 {
            $($(#[$meta])* #[test] fn $name() { super::$name::<ark_bn254::Bn254>(); })+
        }
        #[cfg(feature = "bls12-381")]
        mod bls12_381 {
            $($(#[$meta])* #[test] fn $name() { super::$name::<ark_bls12_381::Bls12_381>(); })+
        }
    };
}
#[cfg(test)]
mod test_curves;

pub mod artifacts;
#[cfg(feature = "bls12-381")]
pub mod bls12_381;
#[cfg(feature = "compact-zkey")]
pub mod compact_zkey;
mod curve;
pub use curve::CircomCurve;
#[doc(hidden)]
pub mod phase_timing;
#[cfg(all(feature = "bn254", feature = "bench", feature = "parallel"))]
#[deprecated(note = "BN254 is removed in a future release")]
#[allow(deprecated)]
pub mod proof_bench;
pub mod qap;
#[cfg(all(
    feature = "wasm-simd-fft",
    target_arch = "wasm32",
    target_feature = "simd128"
))]
mod simd_fft;
#[cfg(all(feature = "bn254", feature = "scratch"))]
#[allow(deprecated)]
mod workspace;
#[cfg(all(feature = "bn254", feature = "scratch"))]
#[allow(deprecated)]
pub use workspace::ProofWorkspace;
#[cfg(feature = "sparrow")]
pub mod sparrow;
#[cfg(feature = "sparrow")]
pub use sparrow::{StreamingAuthenticator, StreamingConfig, StreamingError};
#[cfg(feature = "sparrow")]
#[allow(deprecated)]
#[cfg(feature = "bn254")]
pub use sparrow::{StreamingProofBuilder, StreamingProver};
pub mod wtns;
// The derive of the deprecated `ZVerifyingKey` expands outside the struct.
#[allow(deprecated)]
pub mod zkey;
pub use zkey::ZkeyError;
mod zkey_format;

mod authenticated_reader;
mod groth16_prover;
mod msm;
#[cfg(all(
    feature = "wasm-simd-msm",
    target_arch = "wasm32",
    target_feature = "simd128"
))]
mod msm_simd;

use std::io::{Cursor, Read, Seek};

use phase_timing::phase;

#[cfg(feature = "bn254")]
use ark_bn254::Bn254;
#[cfg(all(feature = "bn254", feature = "scratch"))]
use ark_bn254::Fr;
use ark_ec::AffineRepr;
use ark_ec::short_weierstrass::{Affine, SWCurveConfig};
use ark_ff::{BigInteger, One, PrimeField, UniformRand};
use ark_groth16::{
    Groth16, PreparedVerifyingKey, Proof, ProvingKey, VerifyingKey, prepare_verifying_key,
};
use ark_relations::gr1cs::SynthesisError;
use curvy_witness::WitnessError;
use num_bigint::BigUint;
use sha2::{Digest, Sha256};
use thiserror::Error;

use wtns::WtnsError;
use zkey::ZkeyMatrices;

/// Stable developer-facing execution modes for the two proving architectures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProverMode {
    /// Keep the authenticated proving key and matrices in memory for reuse.
    Resident,
    /// Process the authenticated proving key incrementally with bounded memory.
    Streaming,
}

impl ProverMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Resident => "resident",
            Self::Streaming => "streaming",
        }
    }

    pub const fn profile(self) -> &'static str {
        match self {
            Self::Resident => HAWK_PROFILE,
            Self::Streaming => SPARROW_PROFILE,
        }
    }
}

impl std::fmt::Display for ProverMode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// HAWK: High-throughput Authenticated Whole-Key prover.
pub const HAWK_PROFILE: &str = "HAWK";

/// SPARROW: Streaming Prover Architecture for Resource-Restricted One-pass Workflows.
pub const SPARROW_PROFILE: &str = "SPARROW";

#[derive(Debug, Error)]
pub enum ProverError {
    #[error("expected zkey SHA-256 must be exactly 64 hexadecimal characters")]
    InvalidExpectedHash,
    #[error("zkey SHA-256 mismatch: expected {expected}, got {actual}")]
    ZkeyHashMismatch { expected: String, actual: String },
    #[error("failed to read zkey: {0}")]
    ZkeyIo(#[from] std::io::Error),
    #[error("invalid zkey: {0}")]
    InvalidZkey(ZkeyError),
    #[error(transparent)]
    InvalidWitness(#[from] WtnsError),
    #[error(transparent)]
    InvalidWitnessGraph(#[from] WitnessError),
    #[error("witness assignment length mismatch: expected {expected}, got {actual}")]
    AssignmentLength { expected: usize, actual: usize },
    #[error("witness assignment must start with the constant one signal")]
    AssignmentConstant,
    #[error("Groth16 proof generation failed: {0}")]
    ProofGeneration(SynthesisError),
    #[error("Groth16 verification failed: {0}")]
    Verification(SynthesisError),
    #[error(
        "generated Groth16 proof did not verify: the inputs probably do not satisfy the circuit"
    )]
    SelfVerificationFailed,
    #[error("generated Groth16 proof has a point outside the prime-order subgroup")]
    ProofNotInSubgroup,
}

/// Parsed, reusable proving key and constraint matrices for one circuit over
/// the pairing `E`.
///
/// `Prover` is the BN254 prover. With the `bls12-381` feature,
/// `bls12_381::Prover` is the BLS12-381 one. Both prove with the same
/// batch-affine MSM and Circom QAP reduction.
pub struct Groth16Prover<E: CircomCurve> {
    pk: ProvingKey<E>,
    matrices: ZkeyMatrices<E::ScalarField>,
    pvk: PreparedVerifyingKey<E>,
    assignment_size: usize,
}

#[cfg(feature = "bn254")]
/// The BN254 prover for one circuit.
#[deprecated(note = "BN254 is removed in a future release; use `curvy_prover::bls12_381::Prover`")]
pub type Prover = Groth16Prover<Bn254>;

impl<E: CircomCurve> Groth16Prover<E> {
    /// Authenticate and parse one zkey. Hash verification happens before the
    /// unchecked point parser sees any artifact-controlled curve coordinates.
    pub fn from_zkey_bytes(bytes: &[u8], expected_sha256: &str) -> Result<Self, ProverError> {
        phase!("load.sha256", verify_sha256(bytes, expected_sha256))?;
        let mut cursor = Cursor::new(bytes);
        Self::from_authenticated_zkey_reader(&mut cursor)
    }

    /// Authenticate and parse a seekable zkey without retaining the complete
    /// artifact in memory.
    ///
    /// The reader is rewound and hashed to EOF while recording a digest for
    /// each 64 KiB chunk. Once the whole-artifact pin matches, every parser
    /// read is served from a private chunk buffer checked against those
    /// digests. This also authenticates rereads after seeks, so a backing store
    /// rewritten during parsing cannot substitute bytes. Besides the parsed
    /// key and point conversion buffer, this retains 64 KiB plus 32 bytes per
    /// chunk, rather than a full artifact snapshot.
    pub fn from_zkey_reader<R: Read + Seek>(
        reader: &mut R,
        expected_sha256: &str,
    ) -> Result<Self, ProverError> {
        let mut authenticated =
            authenticated_reader::AuthenticatedReader::new(reader, expected_sha256)?;
        Self::from_authenticated_zkey_reader(&mut authenticated)
    }

    /// [`Self::from_zkey_reader`], parsing in one forward walk over the same
    /// authenticated chunk view. The Groth16 header must precede the sections
    /// it sizes.
    #[cfg(feature = "zkey-single-pass")]
    pub fn from_zkey_reader_single_pass<R: Read + Seek>(
        reader: &mut R,
        expected_sha256: &str,
    ) -> Result<Self, ProverError> {
        let mut authenticated =
            authenticated_reader::AuthenticatedReader::new(reader, expected_sha256)?;
        let (pk, matrices, digest) =
            zkey::read_zkey_sequential_for::<E, _>(&mut authenticated).map_err(zkey_error)?;
        // Nothing parsed above has been handed to a caller yet, so a
        // mismatch here drops the key material entirely.
        verify_digest(digest, expected_sha256)?;
        Ok(Self::from_parsed(pk, matrices))
    }

    /// Authenticate, decode and parse a compact zkey (see [`compact_zkey`]).
    ///
    /// `expected_sha256` pins the compact file itself. It is checked before zstd
    /// or the compact decoder see any byte, as for a compressed witness graph.
    /// The decoded zkey must then hash to the digest the compact file's header
    /// records - the original zkey's - before the raw parser runs, so this loads exactly
    /// the key [`Self::from_zkey_bytes`] would load from the original file.
    ///
    /// Decoding computes one square root per curve point, which is most of the
    /// load time. The decoded zkey is held in memory while it is parsed.
    #[cfg(feature = "compact-zkey")]
    pub fn from_compact_zkey_bytes(
        compact: &[u8],
        expected_sha256: &str,
    ) -> Result<Self, ProverError> {
        phase!("load.sha256", verify_sha256(compact, expected_sha256))?;
        let zkey = phase!(
            "load.zkey.inflate",
            compact_zkey::inflate(compact, compact_zkey::DEFAULT_MAX_ZKEY_BYTES)
        )
        .map_err(compact_zkey_error)?;
        Self::from_authenticated_zkey_reader(&mut Cursor::new(zkey.as_slice()))
    }

    /// Seekable-reader counterpart to [`Self::from_compact_zkey_bytes`].
    ///
    /// The compact file is authenticated the way [`Self::from_zkey_reader`]
    /// authenticates a zkey: hashed to EOF, then read back through chunks
    /// checked against that pass. It is never held in memory as a whole; the
    /// decoded zkey is.
    #[cfg(feature = "compact-zkey")]
    pub fn from_compact_zkey_reader<R: Read + Seek>(
        reader: &mut R,
        expected_sha256: &str,
    ) -> Result<Self, ProverError> {
        let mut authenticated =
            authenticated_reader::AuthenticatedReader::new(reader, expected_sha256)?;
        let zkey = phase!(
            "load.zkey.inflate",
            compact_zkey::inflate(&mut authenticated, compact_zkey::DEFAULT_MAX_ZKEY_BYTES)
        )
        .map_err(compact_zkey_error)?;
        Self::from_authenticated_zkey_reader(&mut Cursor::new(zkey.as_slice()))
    }

    /// Load a resident key in one forward pass using an independently pinned
    /// manifest. Each chunk authenticates against the manifest before point
    /// decoding. The manifest pin is the trust root here: the zkey pin given to
    /// [`artifacts::manifest::ZkeyChunkManifest::from_bytes`] is only compared
    /// with the digest the manifest claims, which this load does not recompute.
    /// Release tooling must check that claim with
    /// [`artifacts::manifest::ZkeyChunkManifest::verify_reader`] before
    /// publishing the manifest pin.
    ///
    /// The source starts at byte zero and does not need Seek. As with the
    /// sequential parser, the Groth16 header must precede the query sections.
    #[cfg(feature = "zkey-manifest")]
    pub fn from_zkey_manifest_reader<R: Read>(
        reader: &mut R,
        manifest: &artifacts::manifest::ZkeyChunkManifest,
    ) -> Result<Self, artifacts::manifest::ArtifactError> {
        use artifacts::manifest::ArtifactError;

        let mut authenticated = artifacts::manifest::ManifestReader::new(reader, manifest);
        // The manifest reader reports a changed chunk as an `io::Error` wrapping
        // its typed error; surface that rather than a generic I/O failure.
        let parsed = zkey::read_zkey_forward(&mut authenticated, manifest.zkey_bytes(), false);
        let (pk, matrices, _) = parsed.map_err(|error| match error {
            ZkeyError::Io(error) => error
                .downcast::<ArtifactError>()
                .unwrap_or_else(ArtifactError::Io),
            error => ArtifactError::InvalidZkey(error),
        })?;
        authenticated.finish()?;
        Ok(Self::from_parsed(pk, matrices))
    }

    fn from_authenticated_zkey_reader<R: Read + Seek>(reader: &mut R) -> Result<Self, ProverError> {
        let (pk, matrices) = zkey::read_zkey_for::<E, _>(reader).map_err(zkey_error)?;
        Ok(Self::from_parsed(pk, matrices))
    }

    fn from_parsed(pk: ProvingKey<E>, matrices: ZkeyMatrices<E::ScalarField>) -> Self {
        let pvk = phase!("load.prepare_vk", prepare_verifying_key(&pk.vk));
        let assignment_size = pk.a_query.len();
        Self {
            pk,
            matrices,
            pvk,
            assignment_size,
        }
    }

    pub fn num_constraints(&self) -> usize {
        self.matrices.num_constraints
    }

    pub fn num_public(&self) -> usize {
        self.matrices.num_instance_variables.saturating_sub(1)
    }

    /// SHA-256 over this key's verifying key, as 64 lowercase hex characters.
    ///
    /// The zkey digest pins the artifact; this pins the thing a verifier
    /// actually encodes. Self-verification cannot make that distinction,
    /// because the verifying key it uses comes from the same artifact - so a
    /// zkey from a different setup, carried with its own matching pin, passes
    /// every other check in this crate. Compare this against a constant taken
    /// from the deployed verifier to reject that case:
    ///
    /// ```ignore
    /// if prover.verifying_key_digest() != DEPLOYED_VERIFIER_VK {
    ///     return Err(/* wrong circuit or wrong ceremony */);
    /// }
    /// ```
    ///
    /// It is also stable across artifact churn: rebuilding a zkey with a new
    /// contributions section changes the zkey digest but not this one.
    ///
    /// It covers no proving point, so it does not replace the zkey pin, which
    /// must come from a trusted source.
    ///
    /// The exact bytes hashed are documented on the private
    /// `verifying_key_digest` helper in this module, and are stable by design:
    /// the encoding is defined here rather than delegated to a dependency.
    pub fn verifying_key_digest(&self) -> String {
        hex(&verifying_key_digest::<E>(&self.pk.vk))
    }

    /// Exact retained constraint-array payload for benchmark instrumentation.
    #[cfg(feature = "bench")]
    #[doc(hidden)]
    pub fn matrix_storage_bytes(&self) -> usize {
        self.matrices.storage_bytes()
    }

    /// Generate a proof without verifying it. Use [`Self::prove_assignment`] to
    /// reject unsatisfied witnesses before returning a proof bundle.
    ///
    /// A proof with a point outside the prime-order subgroup is
    /// [`ProverError::ProofNotInSubgroup`].
    pub fn prove(&self, full_assignment: &[E::ScalarField]) -> Result<Proof<E>, ProverError> {
        self.validate_assignment(full_assignment)?;
        let mut rng = ark_std::rand::rngs::OsRng;
        let r = zeroize::Zeroizing::new(E::ScalarField::rand(&mut rng));
        let s = zeroize::Zeroizing::new(E::ScalarField::rand(&mut rng));
        #[cfg(feature = "compact-matrix")]
        let proof = groth16_prover::create_proof_with_compact_matrices(
            &self.pk,
            *r,
            *s,
            &self.matrices.matrices,
            self.matrices.num_instance_variables,
            self.matrices.num_constraints,
            full_assignment,
        );

        #[cfg(not(feature = "compact-matrix"))]
        let proof = groth16_prover::create_proof_with_matrices(
            &self.pk,
            *r,
            *s,
            &self.matrices.matrices,
            self.matrices.num_instance_variables,
            self.matrices.num_constraints,
            full_assignment,
        );

        checked_proof::<E>(proof)
    }

    pub fn public_inputs<'a>(
        &self,
        full_assignment: &'a [E::ScalarField],
    ) -> Result<&'a [E::ScalarField], ProverError> {
        self.validate_assignment(full_assignment)?;
        Ok(&full_assignment[1..self.matrices.num_instance_variables])
    }

    pub fn verify(
        &self,
        proof: &Proof<E>,
        public_inputs: &[E::ScalarField],
    ) -> Result<bool, ProverError> {
        Groth16::<E>::verify_proof(&self.pvk, proof, public_inputs)
            .map_err(ProverError::Verification)
    }

    /// Decode, prove, and self-verify one snarkjs witness before returning it.
    /// The witness must be over this curve's scalar field.
    pub fn prove_wtns(&self, bytes: &[u8]) -> Result<ProofBundle, ProverError> {
        let assignment = zeroize::Zeroizing::new(wtns::read_wtns_for::<E::ScalarField>(bytes)?);
        self.prove_assignment(&assignment)
    }

    /// Prove and self-verify one direct arkworks witness assignment.
    pub fn prove_assignment(
        &self,
        assignment: &[E::ScalarField],
    ) -> Result<ProofBundle, ProverError> {
        let proof = phase!("proof.prove", self.prove(assignment))?;
        let public_inputs = self.public_inputs(assignment)?;
        if !phase!("proof.verify", self.verify(&proof, public_inputs))? {
            return Err(ProverError::SelfVerificationFailed);
        }
        Ok(phase!(
            "proof.json",
            ProofBundle {
                proof_json: proof_to_snarkjs_json(&proof),
                public_signals_json: publics_to_json(public_inputs),
                verifying_key_digest: self.verifying_key_digest(),
            }
        ))
    }

    fn validate_assignment(&self, full_assignment: &[E::ScalarField]) -> Result<(), ProverError> {
        self.validate_assignment_size(full_assignment.len())?;
        if full_assignment.first() != Some(&E::ScalarField::one()) {
            return Err(ProverError::AssignmentConstant);
        }
        Ok(())
    }

    fn validate_assignment_size(&self, actual: usize) -> Result<(), ProverError> {
        if actual != self.assignment_size {
            return Err(ProverError::AssignmentLength {
                expected: self.assignment_size,
                actual,
            });
        }
        Ok(())
    }
}

#[cfg(feature = "bn254")]
/// Buffers only the BN254 prover has.
impl Groth16Prover<Bn254> {
    /// Experimental buffer reuse. A mutable workspace cannot serve concurrent proofs.
    #[cfg(feature = "scratch")]
    #[deprecated(note = "BN254 is removed in a future release")]
    #[allow(deprecated)]
    pub fn prove_with_workspace(
        &self,
        full_assignment: &[Fr],
        workspace: &mut ProofWorkspace,
    ) -> Result<Proof<Bn254>, ProverError> {
        let lease = workspace::Lease(workspace);
        self.validate_assignment(full_assignment)?;
        let mut rng = ark_std::rand::rngs::OsRng;
        checked_proof::<Bn254>(groth16_prover::create_proof_with_workspace(
            self,
            Fr::rand(&mut rng),
            Fr::rand(&mut rng),
            full_assignment,
            lease.0,
        ))
    }
}

/// HAWK resident prover over the pairing `E`: an authenticated graph and fully
/// loaded proving key.
///
/// `ResidentProver` is the BN254 prover; with `bls12-381`,
/// `bls12_381::ResidentProver` is the BLS12-381 one. The graph must be over
/// `E`'s scalar field.
pub struct ResidentGroth16Prover<E: CircomCurve> {
    prover: Groth16Prover<E>,
    witness_graph: ResidentWitness<E::ScalarField>,
}

#[cfg(feature = "bn254")]
/// HAWK resident BN254 prover.
#[deprecated(
    note = "BN254 is removed in a future release; use `curvy_prover::bls12_381::ResidentProver`"
)]
pub type ResidentProver = ResidentGroth16Prover<Bn254>;

enum ResidentWitness<F: curvy_witness::GraphField> {
    Graph(curvy_witness::FieldGraph<F>),
    #[cfg(feature = "sage")]
    Sage(curvy_witness::sage::FieldSageGraph<F>),
}

impl<E: CircomCurve> ResidentGroth16Prover<E> {
    pub const MODE: ProverMode = ProverMode::Resident;
    pub const PROFILE: &'static str = HAWK_PROFILE;

    /// Combine independently authenticated key and graph artifacts. Dimensions
    /// are checked before this reusable prover is returned.
    pub fn with_graph(
        prover: Groth16Prover<E>,
        graph: curvy_witness::FieldGraph<E::ScalarField>,
    ) -> Result<Self, ProverError> {
        prover.validate_assignment_size(graph.assignment_size())?;
        Ok(Self {
            prover,
            witness_graph: ResidentWitness::Graph(graph),
        })
    }

    /// Use SAGE's live-value slots with a resident proving key.
    #[cfg(feature = "sage")]
    pub fn with_sage(
        prover: Groth16Prover<E>,
        graph: curvy_witness::sage::FieldSageGraph<E::ScalarField>,
    ) -> Result<Self, ProverError> {
        prover.validate_assignment_size(graph.assignment_size())?;
        Ok(Self {
            prover,
            witness_graph: ResidentWitness::Sage(graph),
        })
    }

    /// Load an authenticated compiled SAGE program, binding it to the expected
    /// source graph. This avoids compiling the graph at every process start.
    #[cfg(feature = "sage")]
    pub fn from_compiled_sage(
        prover: Groth16Prover<E>,
        program: &[u8],
        expected_program_sha256: &str,
        expected_graph_sha256: &str,
        limits: curvy_witness::Limits,
    ) -> Result<Self, ProverError> {
        let graph = curvy_witness::sage::FieldSageGraph::from_compiled_bytes_with_limits(
            program,
            expected_program_sha256,
            expected_graph_sha256,
            limits,
        )?;
        Self::with_sage(prover, graph)
    }

    pub fn witness_backend(&self) -> &'static str {
        match &self.witness_graph {
            ResidentWitness::Graph(_) => "graph",
            #[cfg(feature = "sage")]
            ResidentWitness::Sage(_) => "sage",
        }
    }

    pub const fn mode(&self) -> ProverMode {
        Self::MODE
    }

    pub const fn profile(&self) -> &'static str {
        Self::PROFILE
    }

    /// SHA-256 over the loaded key's verifying key. See
    /// `Prover::verifying_key_digest`.
    pub fn verifying_key_digest(&self) -> String {
        self.prover.verifying_key_digest()
    }

    pub fn from_artifacts(
        zkey: &[u8],
        expected_zkey_sha256: &str,
        witness_graph: &[u8],
        expected_graph_sha256: &str,
    ) -> Result<Self, ProverError> {
        Self::from_artifacts_with_limits(
            zkey,
            expected_zkey_sha256,
            witness_graph,
            expected_graph_sha256,
            curvy_witness::Limits::client(),
        )
    }

    /// Construct with an explicit witness-graph resource budget.
    ///
    /// Keep client-facing callers on [`Self::from_artifacts`]. Native batch
    /// provers that deliberately accept larger circuit profiles can opt into
    /// [`curvy_witness::Limits::batch_prover`] here.
    pub fn from_artifacts_with_limits(
        zkey: &[u8],
        expected_zkey_sha256: &str,
        witness_graph: &[u8],
        expected_graph_sha256: &str,
        limits: curvy_witness::Limits,
    ) -> Result<Self, ProverError> {
        let prover = phase!(
            "load.zkey",
            Groth16Prover::from_zkey_bytes(zkey, expected_zkey_sha256)
        )?;
        let witness_graph = phase!(
            "load.graph",
            curvy_witness::FieldGraph::from_bytes_with_limits(
                witness_graph,
                expected_graph_sha256,
                limits
            )
        )?;
        Self::with_graph(prover, witness_graph)
    }

    /// [`Self::from_artifacts`] with a compact zkey; see
    /// [`Prover::from_compact_zkey_bytes`]. `expected_compact_zkey_sha256` pins
    /// the compact file.
    #[cfg(feature = "compact-zkey")]
    pub fn from_compact_artifacts(
        compact_zkey: &[u8],
        expected_compact_zkey_sha256: &str,
        witness_graph: &[u8],
        expected_graph_sha256: &str,
    ) -> Result<Self, ProverError> {
        Self::from_compact_artifacts_with_limits(
            compact_zkey,
            expected_compact_zkey_sha256,
            witness_graph,
            expected_graph_sha256,
            curvy_witness::Limits::client(),
        )
    }

    /// [`Self::from_compact_artifacts`] with an explicit witness-graph budget.
    #[cfg(feature = "compact-zkey")]
    pub fn from_compact_artifacts_with_limits(
        compact_zkey: &[u8],
        expected_compact_zkey_sha256: &str,
        witness_graph: &[u8],
        expected_graph_sha256: &str,
        limits: curvy_witness::Limits,
    ) -> Result<Self, ProverError> {
        let prover = phase!(
            "load.zkey",
            Groth16Prover::from_compact_zkey_bytes(compact_zkey, expected_compact_zkey_sha256)
        )?;
        let witness_graph = phase!(
            "load.graph",
            curvy_witness::FieldGraph::from_bytes_with_limits(
                witness_graph,
                expected_graph_sha256,
                limits
            )
        )?;
        Self::with_graph(prover, witness_graph)
    }

    /// Construct from a seekable zkey source and an in-memory witness graph.
    /// This is the native file-backed counterpart to [`Self::from_artifacts`].
    pub fn from_artifacts_reader<R: Read + Seek>(
        zkey: &mut R,
        expected_zkey_sha256: &str,
        witness_graph: &[u8],
        expected_graph_sha256: &str,
    ) -> Result<Self, ProverError> {
        Self::from_artifacts_reader_with_limits(
            zkey,
            expected_zkey_sha256,
            witness_graph,
            expected_graph_sha256,
            curvy_witness::Limits::client(),
        )
    }

    /// Seekable-reader counterpart to [`Self::from_artifacts_with_limits`].
    pub fn from_artifacts_reader_with_limits<R: Read + Seek>(
        zkey: &mut R,
        expected_zkey_sha256: &str,
        witness_graph: &[u8],
        expected_graph_sha256: &str,
        limits: curvy_witness::Limits,
    ) -> Result<Self, ProverError> {
        let prover = Groth16Prover::from_zkey_reader(zkey, expected_zkey_sha256)?;
        let witness_graph = curvy_witness::FieldGraph::from_bytes_with_limits(
            witness_graph,
            expected_graph_sha256,
            limits,
        )?;
        Self::with_graph(prover, witness_graph)
    }

    pub fn num_constraints(&self) -> usize {
        self.prover.num_constraints()
    }

    pub fn num_public(&self) -> usize {
        self.prover.num_public()
    }

    pub fn r1cs_sha256(&self) -> [u8; 32] {
        match &self.witness_graph {
            ResidentWitness::Graph(graph) => graph.r1cs_sha256(),
            #[cfg(feature = "sage")]
            ResidentWitness::Sage(graph) => graph.r1cs_sha256(),
        }
    }

    /// Exact retained constraint-array payload for benchmark instrumentation.
    #[cfg(feature = "bench")]
    #[doc(hidden)]
    pub fn matrix_storage_bytes(&self) -> usize {
        self.prover.matrix_storage_bytes()
    }

    /// Evaluate authenticated `curvy-graph-v1` inputs without proving yet.
    ///
    /// This split is useful to native operators that report witness and proof
    /// timings separately. Most callers should use [`Self::prove_json`].
    pub fn calculate_witness_json(
        &self,
        input_json: &str,
    ) -> Result<Vec<E::ScalarField>, ProverError> {
        Ok(match &self.witness_graph {
            ResidentWitness::Graph(graph) => graph.calculate_json(input_json)?,
            #[cfg(feature = "sage")]
            ResidentWitness::Sage(graph) => graph.calculate_json(input_json)?,
        })
    }

    /// Prove and self-verify an assignment produced by this circuit's graph.
    pub fn prove_assignment(
        &self,
        assignment: &[E::ScalarField],
    ) -> Result<ProofBundle, ProverError> {
        self.prover.prove_assignment(assignment)
    }

    pub fn prove_json(&self, input_json: &str) -> Result<ProofBundle, ProverError> {
        let assignment = zeroize::Zeroizing::new(phase!(
            "proof.witness",
            self.calculate_witness_json(input_json)
        )?);
        self.prove_assignment(&assignment)
    }
}

#[cfg(feature = "bn254")]
/// Buffers only the BN254 resident prover has.
impl ResidentGroth16Prover<Bn254> {
    /// Optional bounded witness, FFT, and MSM-scalar reuse, with self-verification.
    #[cfg(feature = "scratch")]
    #[deprecated(note = "BN254 is removed in a future release")]
    #[allow(deprecated)]
    pub fn prove_json_with_workspace(
        &self,
        input_json: &str,
        witness: &mut curvy_witness::WitnessWorkspace,
        proof: &mut ProofWorkspace,
    ) -> Result<ProofBundle, ProverError> {
        let consume = |assignment: &[Fr]| {
            let generated = self.prover.prove_with_workspace(assignment, proof)?;
            let publics = self.prover.public_inputs(assignment)?;
            if !self.prover.verify(&generated, publics)? {
                return Err(ProverError::SelfVerificationFailed);
            }
            Ok(ProofBundle {
                proof_json: proof_to_snarkjs_json(&generated),
                public_signals_json: publics_to_json(publics),
                verifying_key_digest: self.prover.verifying_key_digest(),
            })
        };
        match &self.witness_graph {
            ResidentWitness::Graph(graph) => {
                graph.with_witness_json(input_json, witness, consume)?
            }
            #[cfg(feature = "sage")]
            ResidentWitness::Sage(graph) => {
                graph.with_witness_json(input_json, witness, consume)?
            }
        }
    }
}

/// Whether `A`, `B` and `C` are on their curves and in the prime-order
/// subgroups. Every proof this crate returns passes: the pairing equation
/// ignores a cofactor component of `A` or `C`, so verification alone does not
/// show that a proof carries none.
fn in_subgroup<E: CircomCurve>(proof: &Proof<E>) -> bool {
    fn member<P: SWCurveConfig>(point: &Affine<P>) -> bool {
        point.is_zero() || (point.is_on_curve() && point.is_in_correct_subgroup_assuming_on_curve())
    }
    member(&proof.a) && member(&proof.b) && member(&proof.c)
}

fn checked_proof<E: CircomCurve>(
    proof: Result<Proof<E>, SynthesisError>,
) -> Result<Proof<E>, ProverError> {
    let proof = proof.map_err(ProverError::ProofGeneration)?;
    if !phase!("proof.subgroup", in_subgroup::<E>(&proof)) {
        return Err(ProverError::ProofNotInSubgroup);
    }
    Ok(proof)
}

/// A self-verified proof in snarkjs JSON.
pub struct ProofBundle {
    pub proof_json: String,
    pub public_signals_json: String,
    /// The proving key's verifying key digest, as
    /// `Prover::verifying_key_digest` gives it.
    pub verifying_key_digest: String,
}

/// A failed read is [`ProverError::ZkeyIo`]; every other refusal is about the
/// key itself.
fn zkey_error(error: ZkeyError) -> ProverError {
    match error {
        ZkeyError::Io(error) => ProverError::ZkeyIo(error),
        error => ProverError::InvalidZkey(error),
    }
}

#[cfg(feature = "compact-zkey")]
fn compact_zkey_error(error: compact_zkey::CompactZkeyError) -> ProverError {
    use compact_zkey::CompactZkeyError;
    zkey_error(match error {
        CompactZkeyError::Io(error) => ZkeyError::Io(error),
        CompactZkeyError::AllocationFailed { .. } => ZkeyError::Allocation,
        error => ZkeyError::CompactZkey(error),
    })
}

fn verify_sha256(bytes: &[u8], expected_sha256: &str) -> Result<(), ProverError> {
    // Many 1 MiB updates, not one call over the whole artifact: V8 runs a WASM
    // call to completion in the tier it started in, so a single digest of a
    // freshly loaded module hashed 90-230 MB zkeys in baseline code, 6x slower.
    let mut hasher = Sha256::new();
    for chunk in bytes.chunks(1 << 20) {
        hasher.update(chunk);
    }
    verify_digest(hasher.finalize().into(), expected_sha256)
}

/// SHA-256 over a Groth16 verifying key, in an encoding this crate defines.
///
/// Deliberately not `CanonicalSerialize`: a pinned digest must not move when a
/// dependency changes its wire format. The bytes hashed are, in order:
///
/// - the 8-byte domain tag and format version: `CVYVK\0\0\0` for BN254,
///   `CVYVK381` for BLS12-381;
/// - `alpha_g1`, then `beta_g2`, `gamma_g2`, `delta_g2`;
/// - the `gamma_abc_g1` length as a little-endian `u32`, then its points.
///
/// A G1 point is `x` then `y`; a G2 point is `x.c0, x.c1, y.c0, y.c1`. Every
/// coordinate is the canonical integer in big-endian bytes, 32 for BN254 and
/// 48 for BLS12-381 - the same value snarkjs prints in decimal - and the
/// point at infinity is all zeroes.
fn verifying_key_digest<E: CircomCurve>(vk: &VerifyingKey<E>) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(E::VK_DIGEST_TAG);
    digest.update(encode_g1::<E>(&vk.alpha_g1));
    digest.update(encode_g2::<E>(&vk.beta_g2));
    digest.update(encode_g2::<E>(&vk.gamma_g2));
    digest.update(encode_g2::<E>(&vk.delta_g2));
    digest.update(
        u32::try_from(vk.gamma_abc_g1.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for point in &vk.gamma_abc_g1 {
        digest.update(encode_g1::<E>(point));
    }
    digest.finalize().into()
}

fn encode_g1<E: CircomCurve>(point: &Affine<E::G1Config>) -> Vec<u8> {
    let mut encoded = vec![0_u8; E::G1_BYTES];
    if let Some((x, y)) = point.xy() {
        for (out, coordinate) in encoded.chunks_exact_mut(E::FQ_BYTES).zip([x, y]) {
            out.copy_from_slice(&coordinate.into_bigint().to_bytes_be());
        }
    }
    encoded
}

fn encode_g2<E: CircomCurve>(point: &Affine<E::G2Config>) -> Vec<u8> {
    let mut encoded = vec![0_u8; E::G2_BYTES];
    if let Some((x, y)) = point.xy() {
        let [x0, x1] = E::g2_components(&x);
        let [y0, y1] = E::g2_components(&y);
        for (out, coordinate) in encoded.chunks_exact_mut(E::FQ_BYTES).zip([x0, x1, y0, y1]) {
            out.copy_from_slice(&coordinate.into_bigint().to_bytes_be());
        }
    }
    encoded
}

fn verify_digest(actual: [u8; 32], expected_sha256: &str) -> Result<(), ProverError> {
    let expected_bytes = decode_sha256(expected_sha256)?;
    if actual != expected_bytes {
        return Err(ProverError::ZkeyHashMismatch {
            expected: hex(&expected_bytes),
            actual: hex(&actual),
        });
    }
    Ok(())
}

fn decode_sha256(value: &str) -> Result<[u8; 32], ProverError> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ProverError::InvalidExpectedHash);
    }
    let mut decoded = [0_u8; 32];
    for (index, byte) in decoded.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|_| ProverError::InvalidExpectedHash)?;
    }
    Ok(decoded)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;

    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut encoded, "{byte:02x}").expect("writing to a String cannot fail");
    }
    encoded
}

fn field_dec<F: PrimeField>(value: &F) -> String {
    BigUint::from_bytes_le(&value.into_bigint().to_bytes_le()).to_str_radix(10)
}

/// Serialize a proof with the same coordinate order and shape as snarkjs,
/// including its `curve` name (`bn128` or `bls12381`).
pub fn proof_to_snarkjs_json<E: CircomCurve>(proof: &Proof<E>) -> String {
    let g1 = |point: &Affine<E::G1Config>| match point.xy() {
        None => "[\"0\",\"1\",\"0\"]".to_string(),
        Some((x, y)) => format!("[\"{}\",\"{}\",\"1\"]", field_dec(&x), field_dec(&y)),
    };
    let fq2 = |value| {
        let [c0, c1] = E::g2_components(value);
        format!("[\"{}\",\"{}\"]", field_dec(&c0), field_dec(&c1))
    };
    let b = match proof.b.xy() {
        None => "[[\"0\",\"0\"],[\"1\",\"0\"],[\"0\",\"0\"]]".to_string(),
        Some((x, y)) => format!("[{}, {},[\"1\",\"0\"]]", fq2(&x), fq2(&y)),
    };
    format!(
        "{{\"pi_a\":{},\"pi_b\":{},\"pi_c\":{},\"protocol\":\"groth16\",\"curve\":\"{}\"}}",
        g1(&proof.a),
        b,
        g1(&proof.c),
        E::SNARKJS_NAME,
    )
}

/// Public signals as snarkjs writes them: a JSON array of decimal strings.
pub fn publics_to_json<F: PrimeField>(publics: &[F]) -> String {
    let items = publics
        .iter()
        .map(|public| format!("\"{}\"", field_dec(public)))
        .collect::<Vec<_>>();
    format!("[{}]", items.join(","))
}

/// Pack a witness assignment as concatenated canonical 32-byte big-endian
/// scalar-field elements.
pub fn assignment_to_packed_be<F: PrimeField<BigInt = ark_ff::BigInt<4>>>(
    assignment: &[F],
) -> Vec<u8> {
    let mut packed = Vec::with_capacity(assignment.len().saturating_mul(32));
    for scalar in assignment {
        // Wiped: the assignment is secret, and on WASM the stack is memory
        // that outlives the call.
        let mut bigint = scalar.into_bigint();
        for limb in bigint.as_ref().iter().rev() {
            packed.extend_from_slice(&limb.to_be_bytes());
        }
        zeroize::Zeroize::zeroize(&mut bigint);
    }
    packed
}

#[cfg(feature = "wasm-threads")]
pub use wasm_bindgen_rayon::init_thread_pool;

#[cfg(feature = "wasm")]
#[allow(deprecated)]
mod wasm_api;

#[cfg(test)]
mod tests {
    fn identity_proof_elements_use_snarkjs_projective_zero<E: TestCurve>() {
        let proof = ark_groth16::Proof::<E>::default();
        let encoded: serde_json::Value =
            serde_json::from_str(&super::proof_to_snarkjs_json::<E>(&proof)).unwrap();
        assert_eq!(encoded["pi_a"], serde_json::json!(["0", "1", "0"]));
        assert_eq!(encoded["pi_c"], encoded["pi_a"]);
        assert_eq!(
            encoded["pi_b"],
            serde_json::json!([["0", "0"], ["1", "0"], ["0", "0"]])
        );
    }

    use std::io::{Cursor, Read, Seek, SeekFrom};

    use sha2::{Digest, Sha256};

    use super::{Groth16Prover, ProverError, verify_sha256};
    use crate::test_curves::{TestCurve, header_points};

    #[test]
    fn rejects_an_untrusted_zkey_before_parsing() {
        let error = verify_sha256(b"not a zkey", &"00".repeat(32)).expect_err("hash must mismatch");
        assert!(matches!(error, ProverError::ZkeyHashMismatch { .. }));
    }

    #[test]
    fn rejects_a_malformed_expected_hash() {
        assert!(matches!(
            verify_sha256(b"anything", "not-a-digest"),
            Err(ProverError::InvalidExpectedHash)
        ));
    }

    fn rejects_malformed_zkey_after_its_digest_matches<E: TestCurve>() {
        let bytes = b"not a zkey";
        let digest = Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let error = Groth16Prover::<E>::from_zkey_bytes(bytes, &digest)
            .err()
            .expect("zkey parser must reject junk");
        assert!(matches!(error, ProverError::InvalidZkey(_)));
    }

    /// Every field a Groth16 verifier encodes must reach the digest, including
    /// the length and the order of the input commitments.
    fn verifying_key_digest_covers_every_verifier_field<E: TestCurve>() {
        let expected = Sha256::digest(E::ZKEY)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let prover = Groth16Prover::<E>::from_zkey_bytes(E::ZKEY, &expected).expect("fixture zkey");
        let vk = &prover.pk.vk;
        let base = super::verifying_key_digest::<E>(vk);

        let mut alpha = vk.clone();
        alpha.alpha_g1 = -alpha.alpha_g1;
        let mut beta = vk.clone();
        beta.beta_g2 = -beta.beta_g2;
        let mut gamma = vk.clone();
        gamma.gamma_g2 = -gamma.gamma_g2;
        let mut delta = vk.clone();
        delta.delta_g2 = -delta.delta_g2;
        let mut longer = vk.clone();
        longer.gamma_abc_g1.push(longer.gamma_abc_g1[0]);
        let mut reordered = vk.clone();
        reordered.gamma_abc_g1.swap(0, 1);

        for (label, mutated) in [
            ("alpha_g1", alpha),
            ("beta_g2", beta),
            ("gamma_g2", gamma),
            ("delta_g2", delta),
            ("gamma_abc_g1 length", longer),
            ("gamma_abc_g1 order", reordered),
        ] {
            assert_ne!(
                super::verifying_key_digest(&mutated),
                base,
                "{label} must reach the verifying-key digest",
            );
        }

        // Stable across repeated loads of the same artifact.
        let again = Groth16Prover::<E>::from_zkey_bytes(E::ZKEY, &expected).expect("fixture zkey");
        assert_eq!(super::verifying_key_digest(&again.pk.vk), base);
    }

    fn seekable_reader_authenticates_then_parses_the_same_zkey<E: TestCurve>() {
        let digest = Sha256::digest(E::ZKEY)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let prover = Groth16Prover::<E>::from_zkey_reader(&mut Cursor::new(E::ZKEY), &digest)
            .expect("fixture reader must parse");
        assert_eq!(prover.num_constraints(), E::CONSTRAINTS);
        assert_eq!(prover.num_public(), E::PUBLIC_INPUTS);
    }

    /// A backing store that serves one artifact for its first `switch_after`
    /// delivered bytes and a different one after that. This is the shape of a
    /// file rewritten while a reader is still consuming it.
    struct MutatingReader {
        first: Vec<u8>,
        second: Vec<u8>,
        switch_after: u64,
        delivered: u64,
        position: u64,
    }

    impl MutatingReader {
        fn source(&self) -> &[u8] {
            if self.delivered >= self.switch_after {
                &self.second
            } else {
                &self.first
            }
        }
    }

    impl Read for MutatingReader {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let start = usize::try_from(self.position).expect("fixture offsets fit in usize");
            let source = self.source();
            let count = source.len().saturating_sub(start).min(buffer.len());
            buffer[..count].copy_from_slice(&source[start..start + count]);
            self.position += count as u64;
            self.delivered += count as u64;
            Ok(count)
        }
    }

    impl Seek for MutatingReader {
        fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
            let length = self.source().len() as u64;
            self.position = match position {
                SeekFrom::Start(offset) => offset,
                SeekFrom::End(offset) => length.saturating_add_signed(offset),
                SeekFrom::Current(offset) => self.position.saturating_add_signed(offset),
            };
            Ok(self.position)
        }
    }

    fn seekable_reader_rejects_a_zkey_that_changes_under_the_parser<E: TestCurve>() {
        let digest = Sha256::digest(E::ZKEY)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();

        // Swap after the authentication pass. The default reader must reject
        // the changed chunk before exposing any of it to the parser.
        let (switch_after, second) = {
            let mut swapped = E::ZKEY.to_vec();
            let last = swapped.len() - 1;
            swapped[last] ^= 0xff;
            (E::ZKEY.len() as u64, swapped)
        };

        let mut reader = MutatingReader {
            first: E::ZKEY.to_vec(),
            second,
            switch_after,
            delivered: 0,
            position: 0,
        };
        let error = Groth16Prover::<E>::from_zkey_reader(&mut reader, &digest)
            .err()
            .expect("a zkey that changed under the parser must be rejected");
        assert!(matches!(error, ProverError::ZkeyIo(_)));
    }

    /// Serves the trusted bytes to bulk hash passes, but a different valid key
    /// to smaller parser reads. Hashing before and after parsing accepts this
    /// reader; checking the bytes actually exposed to the parser must reject it.
    struct ParseOnlyMutatingReader {
        trusted: &'static [u8],
        changed: Vec<u8>,
        position: u64,
    }

    impl Read for ParseOnlyMutatingReader {
        fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
            let source = if output.len() >= 64 * 1024 {
                self.trusted
            } else {
                &self.changed
            };
            let mut cursor = Cursor::new(source);
            cursor.set_position(self.position);
            let count = cursor.read(output)?;
            self.position = cursor.position();
            Ok(count)
        }
    }

    impl Seek for ParseOnlyMutatingReader {
        fn seek(&mut self, target: SeekFrom) -> std::io::Result<u64> {
            let mut cursor = Cursor::new(self.trusted);
            cursor.set_position(self.position);
            self.position = cursor.seek(target)?;
            Ok(self.position)
        }
    }

    fn seekable_reader_rejects_a_transient_valid_key_substitution<E: TestCurve>() {
        let mut changed = E::ZKEY.to_vec();
        let mut offset = 12;
        loop {
            let id = u32::from_le_bytes(E::ZKEY[offset..offset + 4].try_into().unwrap());
            let length =
                u64::from_le_bytes(E::ZKEY[offset + 4..offset + 12].try_into().unwrap()) as usize;
            offset += 12;
            if id == 2 {
                // Replace alpha1 with the distinct, valid beta1 point.
                let alpha = offset + header_points::<E>();
                let beta = alpha + E::G1_BYTES;
                changed[alpha..beta].copy_from_slice(&E::ZKEY[beta..beta + E::G1_BYTES]);
                break;
            }
            offset += length;
        }
        let digest = |bytes: &[u8]| {
            Sha256::digest(bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        let expected = digest(E::ZKEY);
        let trusted = Groth16Prover::<E>::from_zkey_bytes(E::ZKEY, &expected).unwrap();
        let substituted = Groth16Prover::<E>::from_zkey_bytes(&changed, &digest(&changed)).unwrap();
        assert_ne!(
            trusted.verifying_key_digest(),
            substituted.verifying_key_digest()
        );
        let mut reader = ParseOnlyMutatingReader {
            trusted: E::ZKEY,
            changed,
            position: 0,
        };
        assert!(Groth16Prover::<E>::from_zkey_reader(&mut reader, &expected).is_err());
    }

    /// Re-emit the fixture with its sections in a different order.
    #[cfg(feature = "zkey-single-pass")]
    fn reordered_zkey<E: TestCurve>(reorder: impl Fn(&mut Vec<(u32, Vec<u8>)>)) -> Vec<u8> {
        let count = u32::from_le_bytes(E::ZKEY[8..12].try_into().expect("section count"));
        let mut sections = Vec::new();
        let mut offset = 12;
        for _ in 0..count {
            let id =
                u32::from_le_bytes(E::ZKEY[offset..offset + 4].try_into().expect("section id"));
            let length = u64::from_le_bytes(
                E::ZKEY[offset + 4..offset + 12]
                    .try_into()
                    .expect("section length"),
            ) as usize;
            let start = offset + 12;
            sections.push((id, E::ZKEY[start..start + length].to_vec()));
            offset = start + length;
        }
        reorder(&mut sections);

        let mut out = E::ZKEY[..12].to_vec();
        for (id, body) in sections {
            out.extend_from_slice(&id.to_le_bytes());
            out.extend_from_slice(&(body.len() as u64).to_le_bytes());
            out.extend_from_slice(&body);
        }
        out
    }

    /// The fixture's sections are not in ascending id order (1, 2, 4, 3, 9, 8,
    /// 5, 6, 7, 10), so the streaming walk must not assume they are. What it
    /// does need is the Groth header before the queries it sizes.
    #[cfg(feature = "zkey-single-pass")]
    fn streaming_reader_refuses_a_zkey_whose_header_follows_its_queries<E: TestCurve>() {
        let bytes = reordered_zkey::<E>(|sections| {
            let header = sections
                .iter()
                .position(|(id, _)| *id == 2)
                .expect("fixture has a Groth header");
            let entry = sections.remove(header);
            sections.push(entry);
        });
        let digest = Sha256::digest(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();

        Groth16Prover::<E>::from_zkey_reader(&mut Cursor::new(&bytes), &digest)
            .expect("the seeking reader takes any section order");
        let error =
            Groth16Prover::<E>::from_zkey_reader_single_pass(&mut Cursor::new(bytes), &digest)
                .err()
                .expect("a query cannot be sized before its header has been read");
        assert!(matches!(
            error,
            ProverError::InvalidZkey(crate::ZkeyError::SectionOrder { requires: 2, .. })
        ));
    }

    for_each_curve!(
        identity_proof_elements_use_snarkjs_projective_zero,
        rejects_malformed_zkey_after_its_digest_matches,
        verifying_key_digest_covers_every_verifier_field,
        seekable_reader_authenticates_then_parses_the_same_zkey,
        seekable_reader_rejects_a_zkey_that_changes_under_the_parser,
        seekable_reader_rejects_a_transient_valid_key_substitution,
        #[cfg(feature = "zkey-single-pass")]
        streaming_reader_refuses_a_zkey_whose_header_follows_its_queries,
    );
}
