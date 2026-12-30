//! SPARROW (Streaming Prover Architecture for Resource-Restricted One-pass
//! Workflows), Curvy's bounded-memory Groth16 prover over a sequential snarkjs
//! zkey. The developer-facing entry point is [`StreamingProver`].
//!
//! The preferred protocol authenticates a small pinned manifest first, then
//! authenticates each zkey chunk before feeding it to the parser in a single
//! pass. A compatible whole-file-digest protocol authenticates and rewinds the
//! zkey and rechecks each chunk before exposing it during the proof pass. Constraint coefficients are
//! evaluated as they arrive and every query is reduced into persistent
//! Pippenger buckets, so no zkey section and no vector of query points is
//! retained.

pub mod manifest;
#[cfg(feature = "bench")]
#[doc(hidden)]
pub mod phase_bench;
#[cfg(all(
    feature = "wasm-simd-selftest",
    feature = "wasm-simd-msm",
    target_arch = "wasm32",
    target_feature = "simd128"
))]
pub(crate) mod simd_self_test;

use zeroize::{Zeroize, Zeroizing};

use std::{
    io::{Read, Seek, SeekFrom},
    sync::Arc,
};

use std::marker::PhantomData;

#[cfg(feature = "bn254")]
use ark_bn254::{Bn254, Fr};
use ark_ec::{
    AffineRepr, CurveConfig, CurveGroup, PrimeGroup,
    short_weierstrass::{Affine, Projective},
};
use ark_ff::{BigInt, One, PrimeField, UniformRand, Zero};
use ark_groth16::{Groth16, Proof, VerifyingKey, prepare_verifying_key};
use ark_poly::EvaluationDomain;
use curvy_witness::{Limits, WitnessError, sage::FieldSageGraph};
#[cfg(feature = "parallel")]
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{
    CircomCurve, ProofBundle, ProverMode, SPARROW_PROFILE, ZkeyError,
    msm::WindowBuckets,
    proof_to_snarkjs_json, publics_to_json,
    qap::WipeOnDrop,
    zkey_format::{
        COEFFICIENT_BYTES, FILE_HEADER_BYTES, GrothHeader, SECTION_HEADER_BYTES, SECTIONS, Walk,
        check_groth_header_length, check_protocol, u64_at, valid_point,
    },
};

#[cfg(all(feature = "bn254", feature = "bench"))]
/// BN254's persistent G1 and G2 query buckets (see [`CircomCurve`]).
#[cfg(any(feature = "bench", test))]
type G1Windows = <Bn254 as CircomCurve>::SparrowG1;
#[cfg(all(feature = "bn254", feature = "bench"))]
#[cfg(any(feature = "bench", test))]
type G2Windows = <Bn254 as CircomCurve>::SparrowG2;

/// Witness-derived scalars shared by the sections that use them, wiped when the
/// last owner drops.
type Secret<F> = Arc<WipeOnDrop<F>>;

/// A query's scalar field.
type Scalar<W> = <<W as WindowBuckets>::Curve as CurveConfig>::ScalarField;

#[cfg(all(feature = "bn254", feature = "bench"))]
/// BN254 point widths.
#[cfg(any(feature = "bench", test))]
const G1_BYTES: usize = Bn254::G1_BYTES;
#[cfg(all(feature = "bn254", feature = "bench"))]
#[cfg(any(feature = "bench", test))]
const G2_BYTES: usize = Bn254::G2_BYTES;
const MAX_PUBLIC_INPUTS: usize = 65_536;
// A hard resource ceiling also applies to the low-level externally authenticated
// builder: two initial QAP arrays total at most 256 MiB, not 128 GiB.
const MAX_DOMAIN_SIZE: usize = 1 << 22;

#[derive(Debug, Error)]
pub enum StreamingError {
    #[error("expected zkey SHA-256 must be exactly 64 hexadecimal characters")]
    InvalidExpectedHash,
    #[error("zkey SHA-256 mismatch: expected {expected}, got {actual}")]
    ZkeyHashMismatch { expected: String, actual: String },
    #[error("zkey manifest SHA-256 mismatch: expected {expected}, got {actual}")]
    ManifestHashMismatch { expected: String, actual: String },
    #[error("zkey manifest identifies {actual}, but protocol metadata pins {expected}")]
    ManifestZkeyHashMismatch { expected: String, actual: String },
    #[error("zkey chunk {index} SHA-256 mismatch: expected {expected}, got {actual}")]
    ZkeyChunkHashMismatch {
        index: usize,
        expected: String,
        actual: String,
    },
    #[error("invalid zkey: {0}")]
    InvalidZkey(#[from] ZkeyError),
    #[error("invalid zkey chunk manifest: {0}")]
    InvalidManifest(&'static str),
    #[error("invalid streaming configuration: {0}")]
    InvalidConfig(&'static str),
    /// The framing methods were called in the wrong order or with the wrong
    /// sizes.
    #[error("invalid streaming state: {0}")]
    InvalidState(&'static str),
    #[error("witness assignment length mismatch: expected {expected}, got {actual}")]
    AssignmentLength { expected: usize, actual: usize },
    #[error("witness assignment must start with the constant one signal")]
    AssignmentConstant,
    #[error("zkey stream ended early")]
    UnexpectedEof,
    #[error("zkey I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Witness(#[from] WitnessError),
    #[error("Groth16 verification failed: {0}")]
    Verification(String),
    #[error(
        "generated Groth16 proof did not verify: the inputs probably do not satisfy the circuit"
    )]
    SelfVerificationFailed,
    #[error("generated Groth16 proof has a point outside the prime-order subgroup")]
    ProofNotInSubgroup,
}

impl From<crate::artifacts::manifest::ArtifactError> for StreamingError {
    fn from(error: crate::artifacts::manifest::ArtifactError) -> Self {
        use crate::artifacts::manifest::ArtifactError as A;
        match error {
            A::InvalidExpectedHash => Self::InvalidExpectedHash,
            A::ZkeyHashMismatch { expected, actual } => Self::ZkeyHashMismatch { expected, actual },
            A::ManifestHashMismatch { expected, actual } => {
                Self::ManifestHashMismatch { expected, actual }
            }
            A::ManifestZkeyHashMismatch { expected, actual } => {
                Self::ManifestZkeyHashMismatch { expected, actual }
            }
            A::ZkeyChunkHashMismatch {
                index,
                expected,
                actual,
            } => Self::ZkeyChunkHashMismatch {
                index,
                expected,
                actual,
            },
            A::InvalidZkey(error) => error.into(),
            A::InvalidManifest(message) => Self::InvalidManifest(message),
            A::UnexpectedEof => Self::UnexpectedEof,
            A::Io(error) => Self::Io(error),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct StreamingConfig {
    /// Signed-Pippenger window width. Use [`Self::ADAPTIVE_WINDOW_BITS`] to
    /// select the query-size policy; explicit widths remain available for
    /// WASM/device-specific tuning.
    pub window_bits: usize,
    /// Decoded bases retained before they are folded into the persistent
    /// buckets. This is a speed/memory knob, not an artifact chunk requirement.
    pub msm_chunk_points: usize,
    /// I/O buffer used by the native `Read + Seek` adapter.
    pub io_chunk_bytes: usize,
}

/// First-pass digest state for hosts whose artifact source is itself a stream
/// (for example a cached browser `Response`).
pub struct StreamingAuthenticator {
    expected_sha256: String,
    hasher: Sha256,
    bytes: u64,
}

impl StreamingAuthenticator {
    pub fn new(expected_sha256: &str) -> Result<Self, StreamingError> {
        Ok(Self {
            expected_sha256: normalize_hash(expected_sha256)?,
            hasher: Sha256::new(),
            bytes: 0,
        })
    }

    pub fn update(&mut self, bytes: &[u8]) -> Result<(), StreamingError> {
        self.bytes = self
            .bytes
            .checked_add(bytes.len() as u64)
            .ok_or(StreamingError::InvalidState("artifact byte count overflow"))?;
        self.hasher.update(bytes);
        Ok(())
    }

    pub fn finish(self) -> Result<u64, StreamingError> {
        let actual = hex_digest(self.hasher.finalize());
        if actual != self.expected_sha256 {
            return Err(StreamingError::ZkeyHashMismatch {
                expected: self.expected_sha256,
                actual,
            });
        }
        Ok(self.bytes)
    }
}

impl Default for StreamingConfig {
    fn default() -> Self {
        // Use a stable cross-target baseline. Native hosts can select the
        // query-size policy with `native_adaptive`; browser and mobile hosts
        // can pin values established on their deployment devices.
        Self {
            window_bits: 13,
            msm_chunk_points: 65_536,
            io_chunk_bytes: 1024 * 1024,
        }
    }
}

impl StreamingConfig {
    /// Sentinel selecting a window from the number of points in each query.
    ///
    /// Window choice changes only the MSM execution schedule. It does not
    /// change the witness, proving key, curve operations, or resulting proof.
    pub const ADAPTIVE_WINDOW_BITS: usize = 0;

    /// Starting policy for native hosts with enough memory for larger batches.
    ///
    /// The MSM window is resolved independently for each query from its point
    /// count. Hosts with a device-specific profile can still override either
    /// knob explicitly.
    pub fn native_adaptive() -> Self {
        Self {
            window_bits: Self::ADAPTIVE_WINDOW_BITS,
            msm_chunk_points: 524_288,
            ..Self::default()
        }
    }

    /// Whether each query will select its window from its authenticated size.
    pub fn uses_adaptive_window(self) -> bool {
        self.window_bits == Self::ADAPTIVE_WINDOW_BITS
    }

    fn validate(self) -> Result<Self, StreamingError> {
        if !self.uses_adaptive_window() && !(4..=16).contains(&self.window_bits) {
            return Err(StreamingError::InvalidConfig(
                "MSM window bits must be 0 (adaptive) or in 4..=16",
            ));
        }
        if !(1..=1_048_576).contains(&self.msm_chunk_points) {
            return Err(StreamingError::InvalidConfig(
                "MSM chunk points must be in 1..=1048576",
            ));
        }
        if !(FILE_HEADER_BYTES..=8 * 1024 * 1024).contains(&self.io_chunk_bytes) {
            return Err(StreamingError::InvalidConfig(
                "I/O chunk bytes must be in 12..=8388608",
            ));
        }
        Ok(self)
    }
}

/// SPARROW streaming prover over the pairing `E` whose large proving key is
/// never materialized.
///
/// [`StreamingProver`] is the BN254 prover; with `bls12-381`,
/// [`crate::bls12_381::StreamingProver`] is the BLS12-381 one.
pub struct StreamingGroth16Prover<E: CircomCurve> {
    graph: FieldSageGraph<E::ScalarField>,
    expected_zkey_sha256: String,
    config: StreamingConfig,
    curve: PhantomData<fn() -> E>,
}

#[cfg(feature = "bn254")]
/// SPARROW streaming BN254 prover.
#[deprecated(
    note = "BN254 is removed in a future release; use `curvy_prover::bls12_381::StreamingProver`"
)]
pub type StreamingProver = StreamingGroth16Prover<Bn254>;

impl<E: CircomCurve> StreamingGroth16Prover<E> {
    pub const MODE: ProverMode = ProverMode::Streaming;
    pub const PROFILE: &'static str = SPARROW_PROFILE;

    pub const fn mode(&self) -> ProverMode {
        Self::MODE
    }

    pub const fn profile(&self) -> &'static str {
        Self::PROFILE
    }

    pub fn from_signet_bytes(
        graph: &[u8],
        expected_graph_sha256: &str,
        expected_zkey_sha256: &str,
        limits: Limits,
        config: StreamingConfig,
    ) -> Result<Self, StreamingError> {
        let expected_zkey_sha256 = normalize_hash(expected_zkey_sha256)?;
        let graph = FieldSageGraph::from_bytes_with_limits(graph, expected_graph_sha256, limits)?;
        Ok(Self {
            graph,
            expected_zkey_sha256,
            config: config.validate()?,
            curve: PhantomData,
        })
    }

    pub fn from_compiled_sage_bytes(
        program: &[u8],
        expected_program_sha256: &str,
        expected_source_graph_sha256: &str,
        expected_zkey_sha256: &str,
        limits: Limits,
        config: StreamingConfig,
    ) -> Result<Self, StreamingError> {
        let expected_zkey_sha256 = normalize_hash(expected_zkey_sha256)?;
        let graph = FieldSageGraph::from_compiled_bytes_with_limits(
            program,
            expected_program_sha256,
            expected_source_graph_sha256,
            limits,
        )?;
        Ok(Self {
            graph,
            expected_zkey_sha256,
            config: config.validate()?,
            curve: PhantomData,
        })
    }

    pub fn assignment_size(&self) -> usize {
        self.graph.assignment_size()
    }

    pub fn sage_slot_count(&self) -> usize {
        self.graph.slot_count()
    }

    /// Serialize the SAGE program derived from the already authenticated graph.
    ///
    /// Browser hosts use this once to populate a versioned, origin-local cache.
    /// Loading that cache still validates its digest and embedded source-graph
    /// digest through [`Self::from_compiled_sage_bytes`].
    pub fn compiled_sage_bytes(&self) -> Result<Vec<u8>, StreamingError> {
        Ok(self.graph.to_compiled_bytes()?)
    }

    pub fn calculate_witness_json(
        &self,
        input_json: &str,
    ) -> Result<Vec<E::ScalarField>, StreamingError> {
        Ok(self.graph.calculate_json(input_json)?)
    }

    /// Authenticate, rewind, stream-prove, and self-verify one input.
    pub fn prove_json<R: Read + Seek>(
        &self,
        input_json: &str,
        zkey: &mut R,
    ) -> Result<ProofBundle, StreamingError> {
        let assignment = self.calculate_witness_json(input_json)?;
        prove_reader_owned_for::<E, _>(zkey, assignment, &self.expected_zkey_sha256, self.config)
    }

    /// Authenticate a pinned chunk manifest, then prove while reading the zkey
    /// exactly once. Every chunk is authenticated before its bytes reach the
    /// zkey parser.
    pub fn prove_json_with_manifest<R: Read>(
        &self,
        input_json: &str,
        zkey: &mut R,
        manifest_bytes: &[u8],
        expected_manifest_sha256: &str,
    ) -> Result<ProofBundle, StreamingError> {
        let manifest = manifest::ZkeyChunkManifest::from_bytes(
            manifest_bytes,
            expected_manifest_sha256,
            &self.expected_zkey_sha256,
        )?;
        let assignment = self.calculate_witness_json(input_json)?;
        manifest::prove_reader_with_manifest_owned_for::<E, _>(
            zkey,
            assignment,
            manifest,
            self.config,
        )
    }

    pub fn prove_assignment<R: Read + Seek>(
        &self,
        assignment: &[E::ScalarField],
        zkey: &mut R,
    ) -> Result<ProofBundle, StreamingError> {
        prove_reader_owned_for::<E, _>(
            zkey,
            assignment.to_vec(),
            &self.expected_zkey_sha256,
            self.config,
        )
    }
}

/// Incremental proof state used by both native files and browser `Response.body`
/// streams. Headers are supplied separately so the JavaScript adapter only has
/// to frame 12 bytes at a time; all zkey semantics stay in Rust.
///
/// # Artifact authentication
///
/// Bulk query points use unchecked arkworks construction after their bytes have
/// crossed the artifact-authentication boundary. Callers must therefore either
/// authenticate the complete zkey before feeding this builder or use the
/// manifest adapter, which authenticates every complete chunk first. The hash
/// accumulated by [`Self::new`] checks final equality but does not by itself
/// authorize bytes before they are processed.
///
/// [`StreamingProofBuilder`] is the BN254 builder; with `bls12-381`,
/// [`crate::bls12_381::StreamingProofBuilder`] is the BLS12-381 one.
pub struct StreamingGroth16ProofBuilder<E: CircomCurve> {
    assignment: Option<Secret<E::ScalarField>>,
    public_inputs: Option<Vec<E::ScalarField>>,
    expected_sha256: String,
    config: StreamingConfig,
    hasher: Option<Sha256>,
    walk: Walk,
    /// The file length, where the zkey was authenticated as a whole.
    authenticated_length: Option<u64>,
    seen_sections: [bool; (SECTIONS + 1) as usize],
    active: Option<ActiveSection<E>>,
    header: Option<GrothHeader<E>>,
    ic: Option<Vec<Affine<E::G1Config>>>,
    h: Option<Secret<E::ScalarField>>,
    num_constraints: Option<usize>,
    a_msm: Option<Projective<E::G1Config>>,
    b1_msm: Option<Projective<E::G1Config>>,
    b2_msm: Option<Projective<E::G2Config>>,
    l_msm: Option<Projective<E::G1Config>>,
    h_msm: Option<Projective<E::G1Config>>,
}

#[cfg(feature = "bn254")]
/// SPARROW's BN254 proof builder.
#[deprecated(
    note = "BN254 is removed in a future release; use `curvy_prover::bls12_381::StreamingProofBuilder`"
)]
pub type StreamingProofBuilder = StreamingGroth16ProofBuilder<Bn254>;

impl<E: CircomCurve> StreamingGroth16ProofBuilder<E> {
    /// Low-level framing API. Authenticate all bytes before supplying them,
    /// using an immutable snapshot or pinned chunk manifest. The final digest
    /// is only an equality check; it cannot authorize prior allocations.
    /// Domains above 2^22 are rejected before QAP allocation.
    pub fn new(
        assignment: Vec<E::ScalarField>,
        expected_sha256: &str,
        config: StreamingConfig,
    ) -> Result<Self, StreamingError> {
        Self::new_with_hashing(assignment, expected_sha256, config, true)
    }

    /// The manifest stream authenticates each complete chunk before it reaches
    /// this builder. Re-hashing the complete zkey here would authenticate the
    /// same bytes twice without strengthening that trust boundary.
    fn new_manifest_authenticated(
        assignment: Vec<E::ScalarField>,
        expected_sha256: &str,
        config: StreamingConfig,
    ) -> Result<Self, StreamingError> {
        Self::new_with_hashing(assignment, expected_sha256, config, false)
    }

    /// Bound the sections and dimensions by a length obtained from
    /// authentication.
    pub(crate) fn with_authenticated_length(mut self, bytes: u64) -> Self {
        self.walk.set_length(bytes);
        self.authenticated_length = Some(bytes);
        self
    }

    fn new_with_hashing(
        assignment: Vec<E::ScalarField>,
        expected_sha256: &str,
        config: StreamingConfig,
        hash_zkey: bool,
    ) -> Result<Self, StreamingError> {
        let assignment = WipeOnDrop(assignment);
        if assignment.first() != Some(&E::ScalarField::one()) {
            return Err(StreamingError::AssignmentConstant);
        }
        Ok(Self {
            assignment: Some(Arc::new(assignment)),
            public_inputs: None,
            expected_sha256: normalize_hash(expected_sha256)?,
            config: config.validate()?,
            hasher: hash_zkey.then(Sha256::new),
            walk: Walk::new(None),
            authenticated_length: None,
            seen_sections: [false; (SECTIONS + 1) as usize],
            active: None,
            header: None,
            ic: None,
            h: None,
            num_constraints: None,
            a_msm: None,
            b1_msm: None,
            b2_msm: None,
            l_msm: None,
            h_msm: None,
        })
    }

    pub fn begin_zkey(&mut self, header: &[u8]) -> Result<(), StreamingError> {
        if self.walk.position() != 0 || header.len() != FILE_HEADER_BYTES {
            return Err(StreamingError::InvalidState(
                "invalid or duplicate zkey file header",
            ));
        }
        self.walk.file_header(header)?;
        if let Some(hasher) = &mut self.hasher {
            hasher.update(header);
        }
        Ok(())
    }

    pub fn begin_section(&mut self, section_header: &[u8]) -> Result<(), StreamingError> {
        let header: &[u8; SECTION_HEADER_BYTES] = section_header
            .try_into()
            .map_err(|_| StreamingError::InvalidState("invalid section header width"))?;
        if self.walk.position() == 0 || self.active.is_some() || self.walk.is_complete() {
            return Err(StreamingError::InvalidState(
                "section began in an invalid stream state",
            ));
        }
        let (id, length) = self.walk.section(header)?;
        let processor = self.processor_for(id, length)?;
        if let Some(hasher) = &mut self.hasher {
            hasher.update(section_header);
        }
        self.active = Some(ActiveSection {
            id,
            length,
            received: 0,
            processor,
        });
        Ok(())
    }

    pub fn push_section_chunk(&mut self, bytes: &[u8]) -> Result<(), StreamingError> {
        let active = self
            .active
            .as_mut()
            .ok_or(StreamingError::InvalidState("no active zkey section"))?;
        let next = active
            .received
            .checked_add(bytes.len() as u64)
            .filter(|next| *next <= active.length)
            .ok_or(StreamingError::InvalidState(
                "zkey section exceeded its declared size",
            ))?;
        active.processor.push(bytes)?;
        active.received = next;
        if let Some(hasher) = &mut self.hasher {
            hasher.update(bytes);
        }
        Ok(())
    }

    pub fn end_section(&mut self) -> Result<(), StreamingError> {
        let active = self
            .active
            .take()
            .ok_or(StreamingError::InvalidState("no active zkey section"))?;
        if active.received != active.length {
            self.active = Some(active);
            return Err(StreamingError::InvalidState(
                "zkey section ended before its declared size",
            ));
        }

        match (active.id, active.processor) {
            (1, SectionProcessor::Small(bytes)) => check_protocol(&bytes)?,
            (2, SectionProcessor::Small(bytes)) => {
                let header = GrothHeader::<E>::parse(&bytes)?;
                if let Some(length) = self.authenticated_length {
                    header.check_fits(length)?;
                }
                if header.domain_size > MAX_DOMAIN_SIZE {
                    return Err(ZkeyError::Limit("SPARROW domain size").into());
                }
                let assignment = self.assignment()?;
                if header.n_vars != assignment.len() {
                    return Err(StreamingError::AssignmentLength {
                        expected: header.n_vars,
                        actual: assignment.len(),
                    });
                }
                let public_end = header.n_public + 1;
                let public_inputs = assignment[1..public_end].to_vec();
                self.public_inputs = Some(public_inputs);
                self.header = Some(header);
            }
            (3, SectionProcessor::Small(bytes)) => {
                let points = bytes
                    .chunks_exact(E::G1_BYTES)
                    .map(|bytes| decode_g1::<E>(bytes, 3))
                    .collect::<Result<Vec<_>, _>>()?;
                if !points.iter().all(valid_point) {
                    return Err(ZkeyError::InvalidPoint { section: 3 }.into());
                }
                self.ic = Some(points);
            }
            (4, SectionProcessor::Coefficients(coefficients)) => {
                let (h, num_constraints) = coefficients.finish()?;
                self.h = Some(Arc::new(WipeOnDrop(h)));
                self.num_constraints = Some(num_constraints);
            }
            (5, SectionProcessor::G1(query)) => self.a_msm = Some(query.finish()?),
            (6, SectionProcessor::G1(query)) => self.b1_msm = Some(query.finish()?),
            (7, SectionProcessor::G2(query)) => self.b2_msm = Some(query.finish()?),
            (8, SectionProcessor::G1(query)) => self.l_msm = Some(query.finish()?),
            (9, SectionProcessor::G1(query)) => self.h_msm = Some(query.finish()?),
            (10, SectionProcessor::Ignore) => {}
            _ => return Err(StreamingError::InvalidState("section processor mismatch")),
        }
        self.seen_sections[active.id as usize] = true;
        if (4..=8).all(|id| self.seen_sections[id]) {
            self.assignment = None;
        }
        if active.id == 9 {
            self.h = None;
        }
        Ok(())
    }

    pub fn finish(self) -> Result<ProofBundle, StreamingError> {
        if self.active.is_some() || !self.walk.is_complete() {
            return Err(StreamingError::InvalidState("incomplete zkey stream"));
        }
        self.walk.finish()?;
        if let Some(hasher) = self.hasher {
            let actual = hex_digest(hasher.finalize());
            if actual != self.expected_sha256 {
                return Err(StreamingError::ZkeyHashMismatch {
                    expected: self.expected_sha256,
                    actual,
                });
            }
        }

        let header = self
            .header
            .ok_or(StreamingError::InvalidState("missing Groth16 header"))?;
        let ic = self
            .ic
            .ok_or(StreamingError::InvalidState("missing IC query"))?;
        let vk = VerifyingKey::<E> {
            alpha_g1: header.alpha_g1,
            beta_g2: header.beta_g2,
            gamma_g2: header.gamma_g2,
            delta_g2: header.delta_g2,
            gamma_abc_g1: ic,
        };

        let mut rng = ark_std::rand::rngs::OsRng;
        let r = Zeroizing::new(E::ScalarField::rand(&mut rng));
        let s = Zeroizing::new(E::ScalarField::rand(&mut rng));
        let mut g_a = self
            .a_msm
            .ok_or(StreamingError::InvalidState("missing A query"))?;
        g_a += header.alpha_g1;
        g_a += header.delta_g1.mul_bigint(r.into_bigint());

        let mut g1_b = self
            .b1_msm
            .ok_or(StreamingError::InvalidState("missing B1 query"))?;
        g1_b += header.beta_g1;
        g1_b += header.delta_g1.mul_bigint(s.into_bigint());

        let mut g2_b = self
            .b2_msm
            .ok_or(StreamingError::InvalidState("missing B2 query"))?;
        g2_b += header.beta_g2;
        g2_b += header.delta_g2.mul_bigint(s.into_bigint());

        let mut c = g_a.mul_bigint(s.into_bigint());
        c += g1_b.mul_bigint(r.into_bigint());
        c -= header.delta_g1.mul_bigint((*r * *s).into_bigint());
        c += self
            .l_msm
            .ok_or(StreamingError::InvalidState("missing L query"))?;
        c += self
            .h_msm
            .ok_or(StreamingError::InvalidState("missing H query"))?;

        let proof = Proof::<E> {
            a: g_a.into_affine(),
            b: g2_b.into_affine(),
            c: c.into_affine(),
        };
        if !crate::in_subgroup::<E>(&proof) {
            return Err(StreamingError::ProofNotInSubgroup);
        }
        let public_inputs = self
            .public_inputs
            .as_deref()
            .ok_or(StreamingError::InvalidState("missing public inputs"))?;
        let verified =
            Groth16::<E>::verify_proof(&prepare_verifying_key(&vk), &proof, public_inputs)
                .map_err(|error| StreamingError::Verification(error.to_string()))?;
        if !verified {
            return Err(StreamingError::SelfVerificationFailed);
        }

        Ok(ProofBundle {
            proof_json: proof_to_snarkjs_json(&proof),
            public_signals_json: publics_to_json(public_inputs),
            verifying_key_digest: crate::hex(&crate::verifying_key_digest::<E>(&vk)),
        })
    }

    fn header(&self, section: u32) -> Result<&GrothHeader<E>, StreamingError> {
        self.header.as_ref().ok_or_else(|| {
            ZkeyError::SectionOrder {
                section,
                requires: 2,
            }
            .into()
        })
    }

    fn assignment(&self) -> Result<&Secret<E::ScalarField>, StreamingError> {
        self.assignment.as_ref().ok_or(StreamingError::InvalidState(
            "assignment was released before dependent query",
        ))
    }

    fn processor_for(&self, id: u32, length: u64) -> Result<SectionProcessor<E>, StreamingError> {
        match id {
            1 => {
                if length != 4 {
                    return Err(ZkeyError::SectionSize {
                        section: 1,
                        expected: 4,
                        actual: length,
                    }
                    .into());
                }
                Ok(SectionProcessor::Small(Vec::with_capacity(4)))
            }
            2 => {
                check_groth_header_length::<E>(length)?;
                Ok(SectionProcessor::Small(Vec::with_capacity(length as usize)))
            }
            10 => Ok(SectionProcessor::Ignore),
            _ => {
                let header = self.header(id)?;
                header.check_section(id, length)?;
                match id {
                    3 => {
                        if header.n_public > MAX_PUBLIC_INPUTS {
                            return Err(ZkeyError::Limit("SPARROW public input").into());
                        }
                        Ok(SectionProcessor::Small(Vec::with_capacity(length as usize)))
                    }
                    4 => Ok(SectionProcessor::Coefficients(Box::new(
                        CoefficientAccumulator::new(
                            header.clone(),
                            Arc::clone(self.assignment()?),
                            length,
                            self.config.msm_chunk_points,
                        )?,
                    ))),
                    5 | 6 => query_g1::<E>(
                        id,
                        Arc::clone(self.assignment()?),
                        0,
                        header.n_vars,
                        self.config,
                    ),
                    7 => query_g2::<E>(
                        id,
                        Arc::clone(self.assignment()?),
                        0,
                        header.n_vars,
                        self.config,
                    ),
                    8 => query_g1::<E>(
                        id,
                        Arc::clone(self.assignment()?),
                        header.n_public + 1,
                        header.n_vars - header.n_public - 1,
                        self.config,
                    ),
                    _ => {
                        let h = self.h.as_ref().ok_or(ZkeyError::SectionOrder {
                            section: 9,
                            requires: 4,
                        })?;
                        query_g1::<E>(id, Arc::clone(h), 0, header.domain_size, self.config)
                    }
                }
            }
        }
    }
}

struct ActiveSection<E: CircomCurve> {
    id: u32,
    length: u64,
    received: u64,
    processor: SectionProcessor<E>,
}

enum SectionProcessor<E: CircomCurve> {
    Small(Vec<u8>),
    Coefficients(Box<CoefficientAccumulator<E>>),
    G1(Box<QueryAccumulator<E::SparrowG1>>),
    G2(Box<QueryAccumulator<E::SparrowG2>>),
    Ignore,
}

impl<E: CircomCurve> SectionProcessor<E> {
    fn push(&mut self, bytes: &[u8]) -> Result<(), StreamingError> {
        match self {
            Self::Small(value) => {
                value.extend_from_slice(bytes);
                Ok(())
            }
            Self::Coefficients(value) => value.push(bytes),
            Self::G1(value) => value.push(bytes),
            Self::G2(value) => value.push(bytes),
            Self::Ignore => Ok(()),
        }
    }
}

fn query_g1<E: CircomCurve>(
    section: u32,
    scalars: Secret<E::ScalarField>,
    scalar_offset: usize,
    count: usize,
    config: StreamingConfig,
) -> Result<SectionProcessor<E>, StreamingError> {
    Ok(SectionProcessor::G1(Box::new(QueryAccumulator::new(
        section,
        scalars,
        scalar_offset,
        count,
        E::G1_BYTES,
        decode_g1::<E>,
        config,
    )?)))
}

fn query_g2<E: CircomCurve>(
    section: u32,
    scalars: Secret<E::ScalarField>,
    scalar_offset: usize,
    count: usize,
    config: StreamingConfig,
) -> Result<SectionProcessor<E>, StreamingError> {
    Ok(SectionProcessor::G2(Box::new(QueryAccumulator::new(
        section,
        scalars,
        scalar_offset,
        count,
        E::G2_BYTES,
        decode_g2::<E>,
        config,
    )?)))
}

struct CoefficientAccumulator<E: CircomCurve> {
    header: GrothHeader<E>,
    assignment: Secret<E::ScalarField>,
    a: WipeOnDrop<E::ScalarField>,
    b: WipeOnDrop<E::ScalarField>,
    carry: Vec<u8>,
    batch: Vec<u8>,
    batch_records: usize,
    section_size: u64,
    declared: Option<usize>,
    seen: usize,
    max_constraint: Option<u32>,
    /// One batch of decoded terms, reused between batches.
    #[cfg(feature = "parallel")]
    terms: WipeOnDrop<CoefficientTerm<E::ScalarField>>,
}

impl<E: CircomCurve> CoefficientAccumulator<E> {
    fn new(
        header: GrothHeader<E>,
        assignment: Secret<E::ScalarField>,
        section_size: u64,
        batch_records: usize,
    ) -> Result<Self, StreamingError> {
        let mut a = WipeOnDrop(Vec::new());
        a.try_reserve_exact(header.domain_size)
            .map_err(|_| ZkeyError::Allocation)?;
        a.resize(header.domain_size, E::ScalarField::zero());
        let mut b = WipeOnDrop(Vec::new());
        b.try_reserve_exact(header.domain_size)
            .map_err(|_| ZkeyError::Allocation)?;
        b.resize(header.domain_size, E::ScalarField::zero());
        Ok(Self {
            header,
            assignment,
            a,
            b,
            carry: Vec::with_capacity(COEFFICIENT_BYTES),
            batch: Vec::with_capacity(batch_records * COEFFICIENT_BYTES),
            batch_records,
            section_size,
            declared: None,
            seen: 0,
            max_constraint: None,
            #[cfg(feature = "parallel")]
            terms: WipeOnDrop(Vec::new()),
        })
    }

    fn push(&mut self, mut bytes: &[u8]) -> Result<(), StreamingError> {
        if self.declared.is_none() {
            let needed = 4 - self.carry.len();
            let take = needed.min(bytes.len());
            self.carry.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            if self.carry.len() == 4 {
                let count = le_u32(&self.carry)?;
                let expected = 4 + u64::from(count) * COEFFICIENT_BYTES as u64;
                if expected != self.section_size {
                    return Err(ZkeyError::SectionSize {
                        section: 4,
                        expected,
                        actual: self.section_size,
                    }
                    .into());
                }
                self.declared = Some(count as usize);
                self.carry.clear();
            } else {
                return Ok(());
            }
        }

        if !self.carry.is_empty() {
            let needed = COEFFICIENT_BYTES - self.carry.len();
            let take = needed.min(bytes.len());
            self.carry.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            if self.carry.len() == COEFFICIENT_BYTES {
                let record = std::mem::take(&mut self.carry);
                self.queue_record(&record)?;
                self.carry = Vec::with_capacity(COEFFICIENT_BYTES);
            }
        }
        let (records, remainder) = bytes.as_chunks::<COEFFICIENT_BYTES>();
        for record in records {
            self.queue_record(record)?;
        }
        self.carry.extend_from_slice(remainder);
        Ok(())
    }

    fn queue_record(&mut self, record: &[u8]) -> Result<(), StreamingError> {
        self.batch.extend_from_slice(record);
        if self.batch.len() == self.batch_records * COEFFICIENT_BYTES {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), StreamingError> {
        if self.batch.is_empty() {
            return Ok(());
        }
        let header = &self.header;
        let assignment = &self.assignment;
        let decode = |record: &[u8]| decode_coefficient::<E>(record, header, assignment);
        let records = self.batch.len() / COEFFICIENT_BYTES;
        let (a, b) = (&mut self.a, &mut self.b);
        let max_constraint = &mut self.max_constraint;
        let mut add = |term: &CoefficientTerm<E::ScalarField>| {
            if term.matrix == 0 {
                a[term.constraint] += term.value;
            } else {
                b[term.constraint] += term.value;
            }
            *max_constraint = (*max_constraint).max(Some(term.constraint as u32));
        };
        #[cfg(feature = "parallel")]
        {
            // Written in place: collecting would free unwiped buffers.
            if self.terms.len() < records {
                self.terms
                    .try_reserve_exact(self.batch_records)
                    .map_err(|_| ZkeyError::Allocation)?;
                self.terms
                    .resize(self.batch_records, CoefficientTerm::zero());
            }
            let terms = &mut self.terms[..records];
            terms
                .par_iter_mut()
                .zip(self.batch.par_chunks_exact(COEFFICIENT_BYTES))
                .try_for_each(|(term, record)| {
                    *term = decode(record)?;
                    Ok::<_, StreamingError>(())
                })?;
            terms.iter().for_each(&mut add);
        }
        #[cfg(not(feature = "parallel"))]
        for record in self.batch.as_chunks::<COEFFICIENT_BYTES>().0 {
            add(&decode(record)?);
        }
        self.seen += records;
        self.batch.clear();
        Ok(())
    }

    fn finish(mut self) -> Result<(Vec<E::ScalarField>, usize), StreamingError> {
        self.flush()?;
        if !self.carry.is_empty() || self.declared != Some(self.seen) {
            return Err(StreamingError::InvalidState(
                "coefficient record count mismatch",
            ));
        }
        let num_constraints = self.header.num_constraints(self.max_constraint)?;
        let num_inputs = self.header.n_public + 1;
        let domain =
            E::QapDomain::new(num_constraints + num_inputs).ok_or(ZkeyError::DomainSize)?;

        self.a[num_constraints..].fill(E::ScalarField::zero());
        self.b[num_constraints..].fill(E::ScalarField::zero());
        self.a[num_constraints..num_constraints + num_inputs]
            .copy_from_slice(&self.assignment[..num_inputs]);
        let h = circom_witness_map::<E>(domain, self.a, self.b, num_constraints)?;
        Ok((h, num_constraints))
    }
}

#[derive(Clone, Copy)]
struct CoefficientTerm<F> {
    matrix: usize,
    constraint: usize,
    value: F,
}

#[cfg(feature = "parallel")]
impl<F: PrimeField> CoefficientTerm<F> {
    fn zero() -> Self {
        Self {
            matrix: 0,
            constraint: 0,
            value: F::zero(),
        }
    }
}

#[cfg(feature = "parallel")]
impl<F: Zeroize> Zeroize for CoefficientTerm<F> {
    fn zeroize(&mut self) {
        self.value.zeroize();
    }
}

fn decode_coefficient<E: CircomCurve>(
    record: &[u8],
    header: &GrothHeader<E>,
    assignment: &[E::ScalarField],
) -> Result<CoefficientTerm<E::ScalarField>, StreamingError> {
    let matrix = le_u32(&record[..4])? as usize;
    let constraint = le_u32(&record[4..8])? as usize;
    let signal = le_u32(&record[8..12])? as usize;
    if matrix > 1 || constraint >= header.domain_size || signal >= assignment.len() {
        return Err(ZkeyError::Coefficient.into());
    }
    let value = crate::zkey::coefficient_value::<E, _>(&mut &record[12..44])?;
    Ok(CoefficientTerm {
        matrix,
        constraint,
        value: value * assignment[signal],
    })
}

fn circom_witness_map<E: CircomCurve>(
    domain: E::QapDomain,
    mut a: WipeOnDrop<E::ScalarField>,
    mut b: WipeOnDrop<E::ScalarField>,
    num_constraints: usize,
) -> Result<Vec<E::ScalarField>, StreamingError> {
    let mut c = WipeOnDrop(Vec::new());
    crate::qap::finish_evaluations(domain, &mut a, &mut b, &mut c, num_constraints)
        .map_err(|_| ZkeyError::DomainSize)?;
    Ok(a.into_inner())
}

/// A query point decoder (`decode_g1` or `decode_g2`).
type DecodePoint<P> = fn(&[u8], u32) -> Result<Affine<P>, StreamingError>;

/// Bounded-memory signed-Pippenger scheduling over arkworks group types.
///
/// This layer controls batching, scalar recoding, and bucket reduction. Field
/// arithmetic, curve addition/doubling, and the final Groth16 verification stay
/// in arkworks; this is not a separate curve implementation (except for BN254
/// under `wasm-simd-msm`, whose buckets use the SIMD kernel's field
/// arithmetic; see `crate::msm_simd`).
/// Buckets persist across chunks in affine form; each chunk's additions are
/// applied in batch-affine form (see `crate::msm`), so every bucket is final
/// before the next chunk starts. Bases are converted to the buckets'
/// representation as they are decoded.
/// `(base, scalar)` pairs awaiting accumulation. The scalars are witness values
/// and are wiped.
struct Pairs<B>(Vec<(B, BigInt<4>)>);

impl<B> Pairs<B> {
    /// Wipe the scalars and empty the buffer, keeping its allocation.
    fn wipe(&mut self) {
        for (_, scalar) in &mut self.0 {
            scalar.zeroize();
        }
        self.0.clear();
    }
}

impl<B> Drop for Pairs<B> {
    fn drop(&mut self) {
        self.wipe();
    }
}

struct QueryAccumulator<W: WindowBuckets> {
    section: u32,
    scalars: Secret<Scalar<W>>,
    scalar_offset: usize,
    expected: usize,
    seen: usize,
    record_bytes: usize,
    decode: DecodePoint<W::Curve>,
    carry: Vec<u8>,
    pairs: Pairs<W::Base>,
    buckets: Vec<W>,
    window_bits: usize,
    chunk_points: usize,
    first: Option<Affine<W::Curve>>,
    last: Option<Affine<W::Curve>>,
    /// Shortest run of whole records decoded on the Rayon pool.
    #[cfg(feature = "parallel")]
    parallel_min_records: usize,
}

/// Runs of fewer whole records are decoded on the calling thread. Manifest
/// and reader pushes carry 1 MiB (16,384 G1 or 8,192 G2 records).
#[cfg(feature = "parallel")]
const PARALLEL_DECODE_MIN_RECORDS: usize = 256;
/// Records per Rayon task when decoding a run.
#[cfg(feature = "parallel")]
const DECODE_TASK_RECORDS: usize = 256;

impl<W: WindowBuckets> QueryAccumulator<W> {
    fn new(
        section: u32,
        scalars: Secret<Scalar<W>>,
        scalar_offset: usize,
        expected: usize,
        record_bytes: usize,
        decode: DecodePoint<W::Curve>,
        config: StreamingConfig,
    ) -> Result<Self, StreamingError> {
        let scalar_end = scalar_offset
            .checked_add(expected)
            .ok_or(ZkeyError::Dimensions)?;
        if scalar_end > scalars.len() {
            return Err(ZkeyError::Dimensions.into());
        }
        let window_bits = resolve_window_bits(config.window_bits, expected);
        // Enough windows that the top one absorbs the final carry of every
        // canonical scalar (see `msm::signed_windows`).
        let windows = crate::msm::signed_windows::<Scalar<W>>(window_bits);
        let mut buckets = Vec::new();
        buckets
            .try_reserve_exact(windows)
            .map_err(|_| ZkeyError::Allocation)?;
        for _ in 0..windows {
            buckets.push(W::try_new(window_bits).ok_or(ZkeyError::Allocation)?);
        }
        Ok(Self {
            section,
            scalars,
            scalar_offset,
            expected,
            seen: 0,
            record_bytes,
            decode,
            carry: Vec::with_capacity(record_bytes),
            pairs: Pairs(Vec::with_capacity(config.msm_chunk_points)),
            buckets,
            window_bits,
            chunk_points: config.msm_chunk_points,
            first: None,
            last: None,
            #[cfg(feature = "parallel")]
            parallel_min_records: PARALLEL_DECODE_MIN_RECORDS,
        })
    }

    fn push(&mut self, mut bytes: &[u8]) -> Result<(), StreamingError> {
        if !self.carry.is_empty() {
            let needed = self.record_bytes - self.carry.len();
            let take = needed.min(bytes.len());
            self.carry.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            if self.carry.len() == self.record_bytes {
                let record = std::mem::take(&mut self.carry);
                self.process_record(&record)?;
                self.carry = Vec::with_capacity(self.record_bytes);
            }
        }
        let whole = bytes.len() - bytes.len() % self.record_bytes;
        self.process_records(&bytes[..whole])?;
        self.carry.extend_from_slice(&bytes[whole..]);
        Ok(())
    }

    /// Decode whole records in order. Under `parallel`, runs of records are
    /// decoded and converted to the buckets' representation on the Rayon
    /// pool. A run never extends past the free space of the current chunk,
    /// so every chunk holds the same pairs in the same order, and is
    /// accumulated at the same point, as with the serial loop.
    fn process_records(&mut self, mut bytes: &[u8]) -> Result<(), StreamingError> {
        while !bytes.is_empty() {
            let records = bytes.len() / self.record_bytes;
            #[cfg(feature = "parallel")]
            let run = records.min(self.chunk_points - self.pairs.0.len());
            #[cfg(not(feature = "parallel"))]
            let run = records;
            let (head, tail) = bytes.split_at(run * self.record_bytes);
            #[cfg(feature = "parallel")]
            if run >= self.parallel_min_records {
                self.process_run(head)?;
                bytes = tail;
                continue;
            }
            for record in head.chunks_exact(self.record_bytes) {
                self.process_record(record)?;
            }
            bytes = tail;
        }
        Ok(())
    }

    /// [`Self::process_record`] for a run of whole records that fits in the
    /// current chunk, decoded in parallel.
    #[cfg(feature = "parallel")]
    fn process_run(&mut self, bytes: &[u8]) -> Result<(), StreamingError> {
        let count = bytes.len() / self.record_bytes;
        if count > self.expected - self.seen {
            return Err(StreamingError::InvalidState(
                "query contains too many points",
            ));
        }
        if self.first.is_none() {
            self.first = Some((self.decode)(&bytes[..self.record_bytes], self.section)?);
        }
        self.last = Some((self.decode)(
            &bytes[bytes.len() - self.record_bytes..],
            self.section,
        )?);
        let start = self.scalar_offset + self.seen;
        let scalars = &self.scalars[start..start + count];
        let (decode, record_bytes, section) = (self.decode, self.record_bytes, self.section);
        let parts = bytes
            .par_chunks(DECODE_TASK_RECORDS * record_bytes)
            .zip(scalars.par_chunks(DECODE_TASK_RECORDS))
            .map(|(records, scalars)| {
                let mut pairs = Pairs(Vec::with_capacity(scalars.len()));
                for (record, scalar) in records.chunks_exact(record_bytes).zip(scalars) {
                    let point = decode(record, section)?;
                    if !point.is_zero() && !scalar.is_zero() {
                        pairs.0.push((W::base(&point), scalar.into_bigint()));
                    }
                }
                Ok(pairs)
            })
            .collect::<Result<Vec<_>, StreamingError>>()?;
        self.seen += count;
        for pairs in parts {
            self.pairs.0.extend_from_slice(&pairs.0);
        }
        if self.pairs.0.len() == self.chunk_points {
            self.flush();
        }
        Ok(())
    }

    fn process_record(&mut self, record: &[u8]) -> Result<(), StreamingError> {
        if self.seen >= self.expected {
            return Err(StreamingError::InvalidState(
                "query contains too many points",
            ));
        }
        let point = (self.decode)(record, self.section)?;
        if self.first.is_none() {
            self.first = Some(point);
        }
        self.last = Some(point);
        let scalar = self.scalars[self.scalar_offset + self.seen];
        self.seen += 1;
        if !point.is_zero() && !scalar.is_zero() {
            self.pairs.0.push((W::base(&point), scalar.into_bigint()));
            if self.pairs.0.len() == self.chunk_points {
                self.flush();
            }
        }
        Ok(())
    }

    fn flush(&mut self) {
        if self.pairs.0.is_empty() {
            return;
        }
        accumulate_affine_windows(&mut self.buckets, &self.pairs.0, self.window_bits);
        self.pairs.wipe();
    }

    fn finish(mut self) -> Result<Projective<W::Curve>, StreamingError> {
        if !self.carry.is_empty() || self.seen != self.expected {
            return Err(StreamingError::InvalidState("query point count mismatch"));
        }
        if self.first.as_ref().is_some_and(|point| !valid_point(point))
            || self.last.as_ref().is_some_and(|point| !valid_point(point))
        {
            return Err(ZkeyError::InvalidPoint {
                section: self.section,
            }
            .into());
        }
        self.flush();
        Ok(crate::msm::reduce_affine_windows(
            &self.buckets,
            self.window_bits,
        ))
    }
}

/// Stream a zkey-encoded G1 query section through SPARROW's bucket
/// accumulator, `push_bytes` at a time, exactly as `StreamingProofBuilder`
/// does. Benchmark support only.
#[cfg(all(feature = "bn254", feature = "bench"))]
#[doc(hidden)]
#[deprecated(note = "BN254 is removed in a future release")]
pub fn bench_query_msm_g1(
    section: &[u8],
    scalars: Arc<[Fr]>,
    config: StreamingConfig,
    push_bytes: usize,
) -> Result<ark_bn254::G1Projective, StreamingError> {
    let count = section.len() / G1_BYTES;
    let query = QueryAccumulator::<G1Windows>::new(
        5,
        Arc::new(WipeOnDrop(scalars.to_vec())),
        0,
        count,
        G1_BYTES,
        decode_g1::<Bn254>,
        config.validate()?,
    )?;
    bench_stream_query(query, section, push_bytes)
}

/// G2 counterpart of [`bench_query_msm_g1`].
#[cfg(all(feature = "bn254", feature = "bench"))]
#[doc(hidden)]
#[deprecated(note = "BN254 is removed in a future release")]
pub fn bench_query_msm_g2(
    section: &[u8],
    scalars: Arc<[Fr]>,
    config: StreamingConfig,
    push_bytes: usize,
) -> Result<ark_bn254::G2Projective, StreamingError> {
    let count = section.len() / G2_BYTES;
    let query = QueryAccumulator::<G2Windows>::new(
        7,
        Arc::new(WipeOnDrop(scalars.to_vec())),
        0,
        count,
        G2_BYTES,
        decode_g2::<Bn254>,
        config.validate()?,
    )?;
    bench_stream_query(query, section, push_bytes)
}

#[cfg(all(feature = "bn254", feature = "bench"))]
fn bench_stream_query<W: WindowBuckets>(
    mut query: QueryAccumulator<W>,
    section: &[u8],
    push_bytes: usize,
) -> Result<Projective<W::Curve>, StreamingError> {
    for chunk in section.chunks(push_bytes.max(1)) {
        query.push(chunk)?;
    }
    query.finish()
}

/// Fold one chunk of `(base, scalar)` pairs into every signed window's affine
/// buckets, leaving only the buckets resident. Shared by the streaming prover
/// and `phase_bench`, so the benchmark times the production kernel.
fn accumulate_affine_windows<W: WindowBuckets>(
    buckets: &mut [W],
    pairs: &[(W::Base, BigInt<4>)],
    window_bits: usize,
) {
    #[cfg(feature = "parallel")]
    buckets
        .par_iter_mut()
        .enumerate()
        .for_each(|(window, buckets)| {
            for (base, scalar) in pairs {
                buckets.add_digit(signed_window_digit(scalar, window_bits, window), base);
            }
            buckets.finish();
            buckets.release_scratch();
        });
    #[cfg(not(feature = "parallel"))]
    {
        let windows = buckets.len();
        let mut signed_digits = (0..windows)
            .map(|_| Vec::with_capacity(pairs.len()))
            .collect::<Vec<_>>();
        for (_, scalar) in pairs {
            for_each_signed_window(scalar, window_bits, windows, |window, digit| {
                signed_digits[window].push(digit);
            });
        }
        for (buckets, digits) in buckets.iter_mut().zip(&signed_digits) {
            for ((base, _), &digit) in pairs.iter().zip(digits) {
                buckets.add_digit(digit, base);
            }
            buckets.finish();
            buckets.release_scratch();
        }
        for digits in &mut signed_digits {
            digits.zeroize();
        }
    }
}

fn resolve_window_bits(configured: usize, points: usize) -> usize {
    if configured != StreamingConfig::ADAPTIVE_WINDOW_BITS {
        return configured;
    }

    crate::msm::adaptive_window_bits(points)
}

#[cfg(any(not(feature = "parallel"), test))]
fn for_each_signed_window(
    scalar: &BigInt<4>,
    width: usize,
    windows: usize,
    emit: impl FnMut(usize, i16),
) {
    crate::msm::for_each_signed_window(scalar, width, windows, emit);
}

#[cfg(any(feature = "parallel", test))]
fn signed_window_digit(scalar: &BigInt<4>, width: usize, window: usize) -> i16 {
    crate::msm::signed_window_digit(scalar, width, window)
}

// These decoders deliberately avoid a subgroup check for every bulk query
// point. They must only be reached after the caller has established the pinned
// zkey/manifest trust boundary documented on `StreamingProofBuilder`; query
// endpoints and the verification key still receive explicit curve/subgroup
// checks, and no proof is returned without arkworks Groth16 verification.
fn decode_g1<E: CircomCurve>(
    bytes: &[u8],
    section: u32,
) -> Result<Affine<E::G1Config>, StreamingError> {
    if bytes.len() != E::G1_BYTES {
        return Err(StreamingError::InvalidState("invalid G1 point width"));
    }
    crate::zkey::deserialize_g1_for::<E, _>(&mut &bytes[..])
        .map_err(|_| ZkeyError::NonCanonical { section }.into())
}

fn decode_g2<E: CircomCurve>(
    bytes: &[u8],
    section: u32,
) -> Result<Affine<E::G2Config>, StreamingError> {
    if bytes.len() != E::G2_BYTES {
        return Err(StreamingError::InvalidState("invalid G2 point width"));
    }
    crate::zkey::deserialize_g2_for::<E, _>(&mut &bytes[..])
        .map_err(|_| ZkeyError::NonCanonical { section }.into())
}

fn le_u32(bytes: &[u8]) -> Result<u32, StreamingError> {
    bytes
        .try_into()
        .map(u32::from_le_bytes)
        .map_err(|_| StreamingError::InvalidState("invalid u32 width"))
}

fn normalize_hash(value: &str) -> Result<String, StreamingError> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(StreamingError::InvalidExpectedHash);
    }
    Ok(value.to_ascii_lowercase())
}

fn hex_digest(value: impl AsRef<[u8]>) -> String {
    value
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(feature = "bn254")]
/// Authenticate the whole BN254 zkey and each subsequently exposed chunk before
/// parsing. Non-seekable sources must use the independently pinned manifest
/// adapter.
#[deprecated(note = "BN254 is removed in a future release")]
pub fn prove_reader<R: Read + Seek>(
    reader: &mut R,
    assignment: &[Fr],
    expected_sha256: &str,
    config: StreamingConfig,
) -> Result<ProofBundle, StreamingError> {
    prove_reader_owned_for::<Bn254, R>(reader, assignment.to_vec(), expected_sha256, config)
}

#[cfg(feature = "bn254")]
/// Owned-assignment variant that avoids retaining and copying a large witness.
#[deprecated(note = "BN254 is removed in a future release")]
pub fn prove_reader_owned<R: Read + Seek>(
    reader: &mut R,
    assignment: Vec<Fr>,
    expected_sha256: &str,
    config: StreamingConfig,
) -> Result<ProofBundle, StreamingError> {
    prove_reader_owned_for::<Bn254, R>(reader, assignment, expected_sha256, config)
}

/// [`prove_reader_owned`] for any [`CircomCurve`].
pub(crate) fn prove_reader_owned_for<E: CircomCurve, R: Read + Seek>(
    reader: &mut R,
    assignment: Vec<E::ScalarField>,
    expected_sha256: &str,
    config: StreamingConfig,
) -> Result<ProofBundle, StreamingError> {
    let mut assignment = WipeOnDrop(assignment);
    let config = config.validate()?;
    let mut authenticated =
        crate::authenticated_reader::AuthenticatedReader::new(reader, expected_sha256)
            .map_err(authentication_error)?;
    let length = authenticated.seek(SeekFrom::End(0))?;
    authenticated.seek(SeekFrom::Start(0))?;
    let reader = &mut authenticated;
    let mut builder = StreamingGroth16ProofBuilder::<E>::new_manifest_authenticated(
        std::mem::take(&mut assignment.0),
        expected_sha256,
        config,
    )?
    .with_authenticated_length(length);
    let mut file_header = [0_u8; FILE_HEADER_BYTES];
    let available = length.min(FILE_HEADER_BYTES as u64) as usize;
    read_exact_stream(reader, &mut file_header[..available])?;
    if available < FILE_HEADER_BYTES {
        if file_header.starts_with(b"zkey") {
            builder.walk.expect_header(FILE_HEADER_BYTES)?;
        }
        builder.walk.file_header(&file_header[..available])?;
    }
    builder.begin_zkey(&file_header)?;

    let mut buffer = vec![0_u8; config.io_chunk_bytes];
    for _ in 0..SECTIONS {
        builder.walk.expect_header(SECTION_HEADER_BYTES)?;
        let mut section_header = [0_u8; SECTION_HEADER_BYTES];
        read_exact_stream(reader, &mut section_header)?;
        let mut remaining = u64_at(&section_header, 4);
        builder.begin_section(&section_header)?;
        while remaining != 0 {
            let wanted = remaining.min(buffer.len() as u64) as usize;
            read_exact_stream(reader, &mut buffer[..wanted])?;
            builder.push_section_chunk(&buffer[..wanted])?;
            remaining -= wanted as u64;
        }
        builder.end_section()?;
    }
    builder.finish()
}

fn read_exact_stream<R: Read>(reader: &mut R, mut bytes: &mut [u8]) -> Result<(), StreamingError> {
    while !bytes.is_empty() {
        let count = reader.read(bytes)?;
        if count == 0 {
            return Err(StreamingError::UnexpectedEof);
        }
        bytes = &mut bytes[count..];
    }
    Ok(())
}

/// Preserve the typed pin and I/O failures of the shared whole-file pass.
fn authentication_error(error: crate::ProverError) -> StreamingError {
    use crate::ProverError as P;
    match error {
        P::InvalidExpectedHash => StreamingError::InvalidExpectedHash,
        P::ZkeyHashMismatch { expected, actual } => {
            StreamingError::ZkeyHashMismatch { expected, actual }
        }
        P::ZkeyIo(error) => StreamingError::Io(error),
        P::InvalidZkey(error) => error.into(),
        // The authenticated reader fails only as matched above.
        error => StreamingError::Io(std::io::Error::other(error)),
    }
}

#[cfg(test)]
mod tests {
    use crate::test_curves::{TestCurve, domain_size_offset, header_points};
    use ark_ff::{BigInteger, Field, PrimeField, UniformRand};
    use num_bigint::{BigInt as NumBigInt, Sign};

    use super::{
        StreamingConfig, for_each_signed_window, resolve_window_bits, signed_window_digit,
    };

    fn rejects_non_one_assignments_before_streaming<E: TestCurve>() {
        for assignment in [
            vec![],
            vec![E::ScalarField::from(0_u64)],
            vec![E::ScalarField::from(2_u64)],
        ] {
            assert!(
                super::StreamingGroth16ProofBuilder::<E>::new(
                    assignment,
                    &"00".repeat(32),
                    StreamingConfig::default()
                )
                .is_err()
            );
        }
    }

    /// The whole-file pass must surface the same typed pin and I/O errors that
    /// callers matched before it moved into the shared authenticated reader.
    fn whole_file_authentication_keeps_typed_errors<E: TestCurve>() {
        use std::io::{Cursor, Read, Seek, SeekFrom};

        use super::{StreamingError, prove_reader_owned_for};

        let key = E::ZKEY;
        let assignment = E::assignment;
        let prove = |pin: &str| {
            prove_reader_owned_for::<E, _>(
                &mut Cursor::new(key),
                assignment(),
                pin,
                StreamingConfig::default(),
            )
        };
        assert!(matches!(
            prove(&"00".repeat(32)),
            Err(StreamingError::ZkeyHashMismatch { .. })
        ));
        assert!(matches!(
            prove("not-a-digest"),
            Err(StreamingError::InvalidExpectedHash)
        ));

        struct Failing;
        impl Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("disk failed"))
            }
        }
        impl Seek for Failing {
            fn seek(&mut self, _: SeekFrom) -> std::io::Result<u64> {
                Ok(0)
            }
        }
        assert!(matches!(
            prove_reader_owned_for::<E, _>(
                &mut Failing,
                assignment(),
                &"00".repeat(32),
                StreamingConfig::default(),
            ),
            Err(StreamingError::Io(_))
        ));
    }

    fn untrusted_domain_is_rejected_before_allocation<E: TestCurve>() {
        let key = E::ZKEY;
        let mut cursor = 12;
        while cursor < key.len() {
            let id = u32::from_le_bytes(key[cursor..cursor + 4].try_into().unwrap());
            let size =
                u64::from_le_bytes(key[cursor + 4..cursor + 12].try_into().unwrap()) as usize;
            if id == 2 {
                let original = &key[cursor + 12..cursor + 12 + size];
                let (g1, g2) = (E::G1_BYTES, E::G2_BYTES);
                let mut offset = header_points::<E>();
                for count in [g1, g1, g2, g2, g1, g2] {
                    let mut identity = original.to_vec();
                    identity[offset..offset + count].fill(0);
                    assert!(super::GrothHeader::<E>::parse(&identity).is_err());
                    offset += count;
                }
                // A domain that the file cannot hold, and one over the
                // ceiling, are refused when the header section ends.
                for (domain, expected) in [(1_u32 << 20, "Dimensions"), (1 << 31, "Dimensions")] {
                    let mut header = original.to_vec();
                    let at = domain_size_offset::<E>();
                    header[at..at + 4].copy_from_slice(&domain.to_le_bytes());
                    let mut builder = super::StreamingGroth16ProofBuilder::<E>::new(
                        vec![E::ScalarField::from(1_u64); 4],
                        &"00".repeat(32),
                        StreamingConfig::default(),
                    )
                    .unwrap()
                    .with_authenticated_length(key.len() as u64);
                    builder.begin_zkey(&key[..12]).unwrap();
                    builder.begin_section(&key[12..24]).unwrap();
                    builder.push_section_chunk(&key[24..28]).unwrap();
                    builder.end_section().unwrap();
                    builder.begin_section(&key[cursor..cursor + 12]).unwrap();
                    builder.push_section_chunk(&header).unwrap();
                    let error = builder.end_section().unwrap_err();
                    assert!(format!("{error:?}").contains(expected), "{error:?}");
                }
                return;
            }
            cursor += 12 + size;
        }
        panic!("missing fixture header");
    }

    /// Streamed affine buckets equal arkworks' MSM across chunk boundaries,
    /// with record-splitting push sizes, a scalar offset, repeated bases,
    /// P and -P, identity bases, zero scalars, and repeated scalars.
    fn streamed_query_msm_matches_arkworks_for_g1_and_g2<E: TestCurve>() {
        use ark_ff::Zero;
        use std::sync::Arc;

        use ark_ec::{
            CurveGroup, VariableBaseMSM,
            short_weierstrass::{Affine, SWCurveConfig},
        };

        use super::{QueryAccumulator, decode_g1, decode_g2};
        use ark_ec::short_weierstrass::Projective;

        fn adversarial_bases<P: SWCurveConfig>(
            size: usize,
            rng: &mut impl ark_std::rand::Rng,
        ) -> Vec<Affine<P>> {
            let p = Affine::<P>::rand(rng);
            let double = (p + p).into_affine();
            (0..size)
                .map(|index| match index % 7 {
                    0 | 4 => p,
                    1 => -p,
                    3 => Affine::identity(),
                    6 => double,
                    _ => Affine::rand(rng),
                })
                .collect()
        }

        let mut rng = ark_std::test_rng();
        let (offset, size) = (3, 240);
        let mut scalars = (0..offset + size)
            .map(|_| E::ScalarField::rand(&mut rng))
            .collect::<Vec<_>>();
        for index in offset..offset + size {
            match index % 5 {
                0 => scalars[index] = E::ScalarField::from(0_u64),
                1 => scalars[index] = E::ScalarField::from(1_u64),
                2 => scalars[index] = scalars[index - 1],
                _ => {}
            }
        }
        let bigints = scalars[offset..]
            .iter()
            .map(|scalar| scalar.into_bigint())
            .collect::<Vec<_>>();
        let scalars = Arc::new(crate::qap::WipeOnDrop(scalars));

        let g1 = adversarial_bases::<E::G1Config>(size, &mut rng);
        let g2 = adversarial_bases::<E::G2Config>(size, &mut rng);
        // zkey points are Montgomery limbs: `value * 2^(8 * width)`.
        let montgomery = |value: E::BaseField| {
            let two = E::BaseField::from(2_u64);
            (value * two.pow([8 * E::FQ_BYTES as u64]))
                .into_bigint()
                .to_bytes_le()
        };
        let g1_bytes = g1
            .iter()
            .flat_map(|point| [point.x, point.y])
            .flat_map(&montgomery)
            .collect::<Vec<_>>();
        let g2_bytes = g2
            .iter()
            .flat_map(|point| [E::g2_components(&point.x), E::g2_components(&point.y)])
            .flatten()
            .flat_map(&montgomery)
            .collect::<Vec<_>>();
        let expected_g1 = Projective::<E::G1Config>::msm_bigint(&g1, &bigints);
        let expected_g2 = Projective::<E::G2Config>::msm_bigint(&g2, &bigints);
        assert!(!expected_g1.is_zero() && !expected_g2.is_zero());

        let adaptive = StreamingConfig::ADAPTIVE_WINDOW_BITS;
        // Pushes that split records, that carry runs of whole records (with
        // and without a split record), and the whole section at once; with
        // `parallel`, runs of 1 and 3 records already decode on the pool.
        for (pushed_records, extra_bytes) in [(1, 33), (13, 5), (size, 0)] {
            for parallel_min_records in [1, 3, usize::MAX] {
                for (window_bits, msm_chunk_points) in
                    [(4, 7), (8, 64), (13, 1_000), (16, 33), (adaptive, 5)]
                {
                    let config = StreamingConfig {
                        window_bits,
                        msm_chunk_points,
                        ..StreamingConfig::default()
                    };
                    let label = format!(
                        "{config:?}, {pushed_records} records + {extra_bytes} bytes per push, runs from {parallel_min_records}"
                    );
                    let mut query = QueryAccumulator::<E::SparrowG1>::new(
                        5,
                        Arc::clone(&scalars),
                        offset,
                        size,
                        E::G1_BYTES,
                        decode_g1::<E>,
                        config,
                    )
                    .unwrap();
                    #[cfg(feature = "parallel")]
                    {
                        query.parallel_min_records = parallel_min_records;
                    }
                    for chunk in g1_bytes.chunks(pushed_records * E::G1_BYTES + extra_bytes) {
                        query.push(chunk).unwrap();
                    }
                    assert_eq!(query.finish().unwrap(), expected_g1, "G1 {label}");

                    let mut query = QueryAccumulator::<E::SparrowG2>::new(
                        7,
                        Arc::clone(&scalars),
                        offset,
                        size,
                        E::G2_BYTES,
                        decode_g2::<E>,
                        config,
                    )
                    .unwrap();
                    #[cfg(feature = "parallel")]
                    {
                        query.parallel_min_records = parallel_min_records;
                    }
                    for chunk in g2_bytes.chunks(pushed_records * E::G2_BYTES + extra_bytes) {
                        query.push(chunk).unwrap();
                    }
                    assert_eq!(query.finish().unwrap(), expected_g2, "G2 {label}");
                }
            }
        }

        // A noncanonical coordinate and an excess record are rejected on
        // either decode path.
        let mut bad = g1_bytes.clone();
        bad[E::G1_BYTES * 100..E::G1_BYTES * 100 + E::FQ_BYTES].fill(0xff);
        for parallel_min_records in [1, usize::MAX] {
            let config = StreamingConfig::default();
            let new_query = |count| {
                QueryAccumulator::<E::SparrowG1>::new(
                    5,
                    Arc::clone(&scalars),
                    offset,
                    count,
                    E::G1_BYTES,
                    decode_g1::<E>,
                    config,
                )
                .unwrap()
            };
            let mut query = new_query(size);
            #[cfg(feature = "parallel")]
            {
                query.parallel_min_records = parallel_min_records;
            }
            assert!(
                query.push(&bad).is_err(),
                "noncanonical, runs from {parallel_min_records}"
            );
            let mut query = new_query(size - 1);
            #[cfg(feature = "parallel")]
            {
                query.parallel_min_records = parallel_min_records;
            }
            assert!(
                query.push(&g1_bytes).is_err(),
                "excess, runs from {parallel_min_records}"
            );
        }
    }

    #[test]
    fn adaptive_window_tracks_query_size() {
        let adaptive = StreamingConfig::ADAPTIVE_WINDOW_BITS;
        assert_eq!(resolve_window_bits(adaptive, 4_095), 8);
        assert_eq!(resolve_window_bits(adaptive, 4_096), 10);
        assert_eq!(resolve_window_bits(adaptive, 16_384), 12);
        assert_eq!(resolve_window_bits(adaptive, 65_536), 12);
        assert_eq!(resolve_window_bits(adaptive, 65_537), 12);
        assert_eq!(resolve_window_bits(adaptive, 524_288), 12);
        assert_eq!(resolve_window_bits(adaptive, 524_289), 14);
        assert_eq!(resolve_window_bits(adaptive, usize::MAX), 14);
        assert_eq!(resolve_window_bits(7, usize::MAX), 7);

        let native = StreamingConfig::native_adaptive();
        assert!(native.uses_adaptive_window());
        assert_eq!(native.msm_chunk_points, 524_288);
    }

    fn signed_window_recoding_reconstructs_scalars<E: TestCurve>() {
        let mut rng = ark_std::rand::rngs::OsRng;
        let mut scalars = vec![
            E::ScalarField::from(0_u64),
            E::ScalarField::from(1_u64),
            E::ScalarField::from(4_095_u64),
            E::ScalarField::from(4_096_u64),
            -E::ScalarField::from(1_u64),
        ];
        scalars.extend((0..128).map(|_| E::ScalarField::rand(&mut rng)));

        // Width 3 is reachable through the adaptive policy for tiny queries.
        for width in 3..=16 {
            let windows = crate::msm::signed_windows::<E::ScalarField>(width);
            for scalar in &scalars {
                let mut reconstructed = NumBigInt::from(0);
                let mut sequential = Vec::with_capacity(windows);
                for_each_signed_window(&scalar.into_bigint(), width, windows, |_, digit| {
                    sequential.push(digit)
                });
                for (window, sequential_digit) in sequential.iter().copied().enumerate() {
                    let digit = signed_window_digit(&scalar.into_bigint(), width, window);
                    assert_eq!(digit, sequential_digit, "width {width}, window {window}");
                    reconstructed += NumBigInt::from(digit) << (window * width);
                }

                let mut bytes = Vec::with_capacity(32);
                for word in scalar.into_bigint().0 {
                    bytes.extend_from_slice(&word.to_le_bytes());
                }
                let expected = NumBigInt::from_bytes_le(Sign::Plus, &bytes);
                assert_eq!(reconstructed, expected, "width {width}");
            }
        }
    }

    for_each_curve!(
        rejects_non_one_assignments_before_streaming,
        whole_file_authentication_keeps_typed_errors,
        untrusted_domain_is_rejected_before_allocation,
        streamed_query_msm_matches_arkworks_for_g1_and_g2,
        signed_window_recoding_reconstructs_scalars,
    );
}
