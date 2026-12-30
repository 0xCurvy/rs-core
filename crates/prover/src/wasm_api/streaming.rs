//! The SPARROW streaming prover class of the prover WASM module (feature
//! `sparrow`), written once for every curve.
//!
//! [`StreamingSession`] is the whole state machine over a [`CircomCurve`]: the
//! compiled SAGE graph, the zkey authentication pass and the framed, one-shot
//! and manifest proof streams. Its methods return `Result<_, String>`, so the
//! session runs and is tested on native targets. [`streaming_class!`] declares
//! the wasm-bindgen class of one curve as a thin wrapper over a session; each
//! class has its own name, which the one-shot release message quotes.

use super::errors::Failure;
use crate::sparrow::{
    StreamingAuthenticator, StreamingConfig, StreamingGroth16ProofBuilder, StreamingGroth16Prover,
    manifest::{ManifestGroth16ProofStream, ZkeyChunkManifest},
};
use crate::{CircomCurve, ProofBundle, ProverMode, SPARROW_PROFILE};

type Outcome<T> = Result<T, Failure>;

const AUTHENTICATION_COMPLETE: &str = "zkey authentication pass is already complete; call resetZkeyAuthentication to authenticate again";
const NO_PROOF: &str = "no SPARROW proof is active";
const NO_MANIFEST_PROOF: &str = "no manifest-authenticated proof is active";

/// The state of one streaming prover over the pairing `E`.
pub(super) struct StreamingSession<E: CircomCurve> {
    class: &'static str,
    prover: Option<StreamingGroth16Prover<E>>,
    assignment_size: usize,
    sage_slots: usize,
    expected_zkey_sha256: String,
    config: StreamingConfig,
    authenticator: Option<StreamingAuthenticator>,
    authenticated: bool,
    authenticated_bytes: u64,
    proof: Option<StreamingGroth16ProofBuilder<E>>,
    manifest_proof: Option<ManifestGroth16ProofStream<E>>,
    /// The verifying key digest of the last finished proof.
    verifying_key_digest: Option<String>,
}

impl<E: CircomCurve> StreamingSession<E> {
    /// Compile an authenticated SIGNET graph. `class` names the JavaScript
    /// class the session backs.
    pub(super) fn from_signet(
        class: &'static str,
        witness_graph: &[u8],
        expected_graph_sha256: &str,
        expected_zkey_sha256: &str,
        batch_profile: bool,
        config: StreamingConfig,
    ) -> Outcome<Self> {
        let prover = StreamingGroth16Prover::<E>::from_signet_bytes(
            witness_graph,
            expected_graph_sha256,
            expected_zkey_sha256,
            limits(batch_profile),
            config,
        )?;
        Self::new(class, prover, expected_zkey_sha256, config)
    }

    /// Load a SAGE program a session derived earlier from an authenticated
    /// source graph.
    pub(super) fn from_compiled_sage(
        class: &'static str,
        sage_program: &[u8],
        expected_program_sha256: &str,
        expected_source_graph_sha256: &str,
        expected_zkey_sha256: &str,
        batch_profile: bool,
        config: StreamingConfig,
    ) -> Outcome<Self> {
        let prover = StreamingGroth16Prover::<E>::from_compiled_sage_bytes(
            sage_program,
            expected_program_sha256,
            expected_source_graph_sha256,
            expected_zkey_sha256,
            limits(batch_profile),
            config,
        )?;
        Self::new(class, prover, expected_zkey_sha256, config)
    }

    fn new(
        class: &'static str,
        prover: StreamingGroth16Prover<E>,
        expected_zkey_sha256: &str,
        config: StreamingConfig,
    ) -> Outcome<Self> {
        let authenticator = StreamingAuthenticator::new(expected_zkey_sha256)?;
        Ok(Self {
            assignment_size: prover.assignment_size(),
            sage_slots: prover.sage_slot_count(),
            prover: Some(prover),
            class,
            expected_zkey_sha256: expected_zkey_sha256.to_ascii_lowercase(),
            config,
            authenticator: Some(authenticator),
            authenticated: false,
            authenticated_bytes: 0,
            proof: None,
            manifest_proof: None,
            verifying_key_digest: None,
        })
    }

    pub(super) fn assignment_size(&self) -> usize {
        self.assignment_size
    }

    pub(super) fn sage_slots(&self) -> usize {
        self.sage_slots
    }

    pub(super) fn mode() -> &'static str {
        ProverMode::Streaming.as_str()
    }

    pub(super) fn profile() -> &'static str {
        SPARROW_PROFILE
    }

    /// Whether a whole-file zkey authentication pass has completed and has not
    /// been reset since.
    pub(super) fn zkey_authenticated(&self) -> bool {
        self.authenticated
    }

    /// Whether a framed or manifest-authenticated proof is in progress.
    pub(super) fn proof_active(&self) -> bool {
        self.proof.is_some() || self.manifest_proof.is_some()
    }

    /// Whether a one-shot proof has released the compiled SAGE graph.
    pub(super) fn graph_released(&self) -> bool {
        self.prover.is_none()
    }

    /// The SAGE program derived from the authenticated source graph.
    pub(super) fn compiled_sage_program(&self) -> Outcome<Vec<u8>> {
        self.prover
            .as_ref()
            .ok_or_else(|| self.graph_released_message())?
            .compiled_sage_bytes()
            .map_err(Failure::from)
    }

    pub(super) fn authenticate_zkey_chunk(&mut self, bytes: &[u8]) -> Outcome<()> {
        self.authenticator
            .as_mut()
            .ok_or_else(|| Failure::state(AUTHENTICATION_COMPLETE.to_owned()))?
            .update(bytes)
            .map_err(Failure::from)
    }

    /// Finish the whole-file authentication pass. On a digest mismatch the
    /// pass restarts: the complete zkey is fed again from byte 0.
    pub(super) fn finish_zkey_authentication(&mut self) -> Outcome<u64> {
        let authenticator = self
            .authenticator
            .take()
            .ok_or_else(|| Failure::state(AUTHENTICATION_COMPLETE.to_owned()))?;
        match authenticator.finish() {
            Ok(bytes) => {
                self.authenticated = true;
                self.authenticated_bytes = bytes;
                Ok(bytes)
            }
            Err(error) => {
                self.authenticator = Some(self.fresh_authenticator()?);
                let mut failure = Failure::from(error);
                failure
                    .message
                    .push_str("; zkey authentication restarted, feed the zkey again from byte 0");
                Err(failure)
            }
        }
    }

    /// Discard a partial or completed authentication pass. Refused while a
    /// proof is active.
    pub(super) fn reset_zkey_authentication(&mut self) -> Outcome<()> {
        if self.proof_active() {
            return Err(Failure::state(
                "cannot reset zkey authentication while a SPARROW proof is active; call abortProof first"
                    .to_owned(),
            ));
        }
        self.authenticator = Some(self.fresh_authenticator()?);
        self.authenticated = false;
        self.authenticated_bytes = 0;
        Ok(())
    }

    /// Drop any active framed or manifest-authenticated proof. Idempotent.
    pub(super) fn abort_proof(&mut self) {
        self.proof = None;
        self.manifest_proof = None;
    }

    pub(super) fn begin_proof(&mut self, input_json: &str) -> Outcome<()> {
        self.check_can_begin(true)?;
        let assignment = self
            .prover
            .as_ref()
            .ok_or_else(|| self.graph_released_message())?
            .calculate_witness_json(input_json)?;
        self.proof = Some(
            StreamingGroth16ProofBuilder::new(assignment, &self.expected_zkey_sha256, self.config)?
                .with_authenticated_length(self.authenticated_bytes),
        );
        Ok(())
    }

    /// Evaluate once and release the compiled SAGE program before the QAP and
    /// MSM phases.
    pub(super) fn begin_one_shot_proof(&mut self, input_json: &str) -> Outcome<()> {
        self.check_can_begin(true)?;
        let proof = build_then_release(&mut self.prover, |prover| {
            let assignment = prover.calculate_witness_json(input_json)?;
            StreamingGroth16ProofBuilder::new(assignment, &self.expected_zkey_sha256, self.config)
                .map(|proof| proof.with_authenticated_length(self.authenticated_bytes))
        })
        .ok_or_else(|| self.graph_released_message())??;
        self.proof = Some(proof);
        Ok(())
    }

    /// Begin a one-pass proof against a pinned chunk manifest.
    pub(super) fn begin_one_shot_manifest_proof(
        &mut self,
        input_json: &str,
        manifest_bytes: &[u8],
        expected_manifest_sha256: &str,
    ) -> Outcome<()> {
        self.check_can_begin(false)?;
        let manifest = ZkeyChunkManifest::from_bytes(
            manifest_bytes,
            expected_manifest_sha256,
            &self.expected_zkey_sha256,
        )?;
        let manifest_proof = build_then_release(&mut self.prover, |prover| {
            let assignment = prover.calculate_witness_json(input_json)?;
            ManifestGroth16ProofStream::new(assignment, manifest, self.config)
        })
        .ok_or_else(|| self.graph_released_message())??;
        self.manifest_proof = Some(manifest_proof);
        Ok(())
    }

    pub(super) fn push_manifest_zkey_chunk(&mut self, bytes: Vec<u8>) -> Outcome<()> {
        self.manifest_proof
            .as_mut()
            .ok_or_else(|| Failure::state(NO_MANIFEST_PROOF.to_owned()))?
            .push_complete_chunk(bytes)
            .map_err(Failure::from)
    }

    /// `bundle`, keeping its verifying key digest.
    fn finished(&mut self, bundle: ProofBundle) -> ProofBundle {
        self.verifying_key_digest = Some(bundle.verifying_key_digest.clone());
        bundle
    }

    pub(super) fn verifying_key_digest(&self) -> Option<String> {
        self.verifying_key_digest.clone()
    }

    pub(super) fn finish_manifest_proof(&mut self) -> Outcome<ProofBundle> {
        let bundle = self
            .manifest_proof
            .take()
            .ok_or_else(|| Failure::state(NO_MANIFEST_PROOF.to_owned()))?
            .finish()?;
        Ok(self.finished(bundle))
    }

    pub(super) fn begin_zkey(&mut self, header: &[u8]) -> Outcome<()> {
        self.proof_mut()?.begin_zkey(header).map_err(Failure::from)
    }

    pub(super) fn begin_zkey_section(&mut self, header: &[u8]) -> Outcome<()> {
        self.proof_mut()?
            .begin_section(header)
            .map_err(Failure::from)
    }

    pub(super) fn push_zkey_section_chunk(&mut self, bytes: &[u8]) -> Outcome<()> {
        self.proof_mut()?
            .push_section_chunk(bytes)
            .map_err(Failure::from)
    }

    pub(super) fn end_zkey_section(&mut self) -> Outcome<()> {
        self.proof_mut()?.end_section().map_err(Failure::from)
    }

    pub(super) fn finish_proof(&mut self) -> Outcome<ProofBundle> {
        let bundle = self
            .proof
            .take()
            .ok_or_else(|| Failure::state(NO_PROOF.to_owned()))?
            .finish()?;
        Ok(self.finished(bundle))
    }

    /// Begin-time preconditions, ordered so a released one-shot graph is
    /// always reported as such and not as a missing authentication.
    fn check_can_begin(&self, requires_authentication: bool) -> Outcome<()> {
        if self.proof_active() {
            return Err(Failure::state(
                "a SPARROW proof is already active; finish it or call abortProof".to_owned(),
            ));
        }
        if self.prover.is_none() {
            return Err(self.graph_released_message());
        }
        if requires_authentication && !self.authenticated {
            return Err(Failure::state(
                "authenticate the zkey before beginning a proof".to_owned(),
            ));
        }
        Ok(())
    }

    fn graph_released_message(&self) -> Failure {
        Failure::state(format!(
            "the one-shot SAGE graph has already been released; construct a new {}",
            self.class
        ))
    }

    fn fresh_authenticator(&self) -> Outcome<StreamingAuthenticator> {
        StreamingAuthenticator::new(&self.expected_zkey_sha256).map_err(Failure::from)
    }

    fn proof_mut(&mut self) -> Outcome<&mut StreamingGroth16ProofBuilder<E>> {
        self.proof
            .as_mut()
            .ok_or_else(|| Failure::state(NO_PROOF.to_owned()))
    }
}

fn limits(batch_profile: bool) -> curvy_witness::Limits {
    if batch_profile {
        curvy_witness::Limits::batch_prover()
    } else {
        curvy_witness::Limits::client()
    }
}

/// The default configuration with explicit MSM tuning.
pub(super) fn tuning(window_bits: u32, msm_chunk_points: u32) -> StreamingConfig {
    StreamingConfig {
        window_bits: window_bits as usize,
        msm_chunk_points: msm_chunk_points as usize,
        ..StreamingConfig::default()
    }
}

/// Runs `build` on `source` and drops `source` only if `build` succeeds, so a
/// one-shot begin with invalid input leaves the compiled SAGE evaluator in
/// place without cloning it. `None` if `source` is already empty.
fn build_then_release<T, U, E>(
    source: &mut Option<T>,
    build: impl FnOnce(&T) -> Result<U, E>,
) -> Option<Result<U, E>> {
    let result = build(source.as_ref()?);
    if result.is_ok() {
        drop(source.take());
    }
    Some(result)
}

/// Declares the wasm-bindgen streaming prover class `$name` over the pairing
/// `$curve`: the constructors, getters and proof methods of
/// `WasmStreamingProver`, each delegating to a [`StreamingSession`].
/// `$curve_doc` leads the class documentation; further attributes (such as a
/// deprecation) follow it.
macro_rules! streaming_class {
    (
        $curve_doc:literal
        $(#[$meta:meta])*
        pub struct $name:ident($curve:ty);
    ) => {
        #[doc = $curve_doc]
        ///
        /// SPARROW's SAGE witness evaluation and bounded-memory zkey processing.
        ///
        /// Browser flow: feed the first cached `Response.body` to
        /// `authenticateZkeyChunk`, call `finishZkeyAuthentication`, reopen the
        /// response through the checked browser adapter, then frame its headers.
        /// Raw framing methods require pre-authenticated bytes; a final digest alone
        /// does not prevent malformed input from reaching arithmetic or allocations.
        ///
        /// A failed digest check restarts the authentication pass, and
        /// `resetZkeyAuthentication` discards a partial one. A failed proof stream
        /// must call `abortProof` before the next begin; a reusable prover can then
        /// prove again, while a one-shot begin has already released its graph.
        $(#[$meta])*
        #[::wasm_bindgen::prelude::wasm_bindgen]
        pub struct $name(
            $crate::wasm_api::streaming::StreamingSession<$curve>,
        );

        impl $name {
            fn from_signet_session(
                witness_graph: &[u8],
                expected_graph_sha256: &str,
                expected_zkey_sha256: &str,
                batch_profile: bool,
                config: $crate::StreamingConfig,
            ) -> Result<$name, ::wasm_bindgen::JsValue> {
                $crate::wasm_api::streaming::StreamingSession::from_signet(
                    stringify!($name),
                    witness_graph,
                    expected_graph_sha256,
                    expected_zkey_sha256,
                    batch_profile,
                    config,
                )
                .map($name)
                .map_err(::wasm_bindgen::JsValue::from)
            }

            fn from_compiled_sage_session(
                sage_program: &[u8],
                expected_program_sha256: &str,
                expected_source_graph_sha256: &str,
                expected_zkey_sha256: &str,
                batch_profile: bool,
                config: $crate::StreamingConfig,
            ) -> Result<$name, ::wasm_bindgen::JsValue> {
                $crate::wasm_api::streaming::StreamingSession::from_compiled_sage(
                    stringify!($name),
                    sage_program,
                    expected_program_sha256,
                    expected_source_graph_sha256,
                    expected_zkey_sha256,
                    batch_profile,
                    config,
                )
                .map($name)
                .map_err(::wasm_bindgen::JsValue::from)
            }
        }

        #[::wasm_bindgen::prelude::wasm_bindgen]
        impl $name {
            #[wasm_bindgen(constructor)]
            pub fn new(
                witness_graph: &$crate::wasm_api::args::BytesParam,
                expected_graph_sha256: &$crate::wasm_api::args::StringParam,
                expected_zkey_sha256: &$crate::wasm_api::args::StringParam,
                batch_profile: &$crate::wasm_api::args::BoolParam,
            ) -> Result<$name, ::wasm_bindgen::JsValue> {
                $crate::wasm_api::args::byte_inputs!(witness_graph);
                $crate::wasm_api::args::strings!(expected_graph_sha256, expected_zkey_sha256);
                Self::from_signet_session(
                    &witness_graph,
                    &expected_graph_sha256,
                    &expected_zkey_sha256,
                    batch_profile.bool("batch_profile")?,
                    $crate::StreamingConfig::default(),
                )
            }

            /// Compile an authenticated SIGNET graph with explicit MSM tuning.
            #[wasm_bindgen(js_name = fromSignetWithConfig)]
            pub fn from_signet_with_config(
                witness_graph: &$crate::wasm_api::args::BytesParam,
                expected_graph_sha256: &$crate::wasm_api::args::StringParam,
                expected_zkey_sha256: &$crate::wasm_api::args::StringParam,
                batch_profile: &$crate::wasm_api::args::BoolParam,
                window_bits: &$crate::wasm_api::args::NumberParam,
                msm_chunk_points: &$crate::wasm_api::args::NumberParam,
            ) -> Result<$name, ::wasm_bindgen::JsValue> {
                $crate::wasm_api::args::byte_inputs!(witness_graph);
                $crate::wasm_api::args::strings!(expected_graph_sha256, expected_zkey_sha256);
                Self::from_signet_session(
                    &witness_graph,
                    &expected_graph_sha256,
                    &expected_zkey_sha256,
                    batch_profile.bool("batch_profile")?,
                    $crate::wasm_api::streaming::tuning(
                        window_bits.u32("window_bits")?,
                        msm_chunk_points.u32("msm_chunk_points")?,
                    ),
                )
            }

            /// Load a SAGE program that `compiledSageProgram` produced earlier.
            /// Take `expectedProgramSha256` from the release or other trusted
            /// metadata, never from the store that holds the program.
            #[wasm_bindgen(js_name = fromCompiledSage)]
            pub fn from_compiled_sage(
                sage_program: &$crate::wasm_api::args::BytesParam,
                expected_program_sha256: &$crate::wasm_api::args::StringParam,
                expected_source_graph_sha256: &$crate::wasm_api::args::StringParam,
                expected_zkey_sha256: &$crate::wasm_api::args::StringParam,
                batch_profile: &$crate::wasm_api::args::BoolParam,
            ) -> Result<$name, ::wasm_bindgen::JsValue> {
                $crate::wasm_api::args::strings!(
                    expected_program_sha256,
                    expected_source_graph_sha256,
                    expected_zkey_sha256
                );
                $crate::wasm_api::args::byte_inputs!(sage_program);
                Self::from_compiled_sage_session(
                    &sage_program,
                    &expected_program_sha256,
                    &expected_source_graph_sha256,
                    &expected_zkey_sha256,
                    batch_profile.bool("batch_profile")?,
                    $crate::StreamingConfig::default(),
                )
            }

            /// Benchmark/advanced constructor for target-specific MSM tuning.
            ///
            /// `window_bits` accepts 0 for the query-size adaptive policy or an
            /// explicit width in `4..=16`. Browser deployments should prefer a
            /// fixed value measured on their target devices.
            #[wasm_bindgen(js_name = fromCompiledSageWithConfig)]
            pub fn from_compiled_sage_with_config(
                sage_program: &$crate::wasm_api::args::BytesParam,
                expected_program_sha256: &$crate::wasm_api::args::StringParam,
                expected_source_graph_sha256: &$crate::wasm_api::args::StringParam,
                expected_zkey_sha256: &$crate::wasm_api::args::StringParam,
                batch_profile: &$crate::wasm_api::args::BoolParam,
                window_bits: &$crate::wasm_api::args::NumberParam,
                msm_chunk_points: &$crate::wasm_api::args::NumberParam,
            ) -> Result<$name, ::wasm_bindgen::JsValue> {
                $crate::wasm_api::args::strings!(
                    expected_program_sha256,
                    expected_source_graph_sha256,
                    expected_zkey_sha256
                );
                $crate::wasm_api::args::byte_inputs!(sage_program);
                Self::from_compiled_sage_session(
                    &sage_program,
                    &expected_program_sha256,
                    &expected_source_graph_sha256,
                    &expected_zkey_sha256,
                    batch_profile.bool("batch_profile")?,
                    $crate::wasm_api::streaming::tuning(
                        window_bits.u32("window_bits")?,
                        msm_chunk_points.u32("msm_chunk_points")?,
                    ),
                )
            }

            #[wasm_bindgen(getter, js_name = assignmentSize)]
            pub fn assignment_size(&self) -> usize {
                self.0.assignment_size()
            }

            #[wasm_bindgen(getter, js_name = sageSlots)]
            pub fn sage_slots(&self) -> usize {
                self.0.sage_slots()
            }

            #[wasm_bindgen(getter)]
            pub fn mode(&self) -> String {
                $crate::wasm_api::streaming::StreamingSession::<$curve>::mode().to_owned()
            }

            #[wasm_bindgen(getter)]
            pub fn profile(&self) -> String {
                $crate::wasm_api::streaming::StreamingSession::<$curve>::profile().to_owned()
            }

            /// SHA-256 of the verifying key of the last finished proof, `undefined`
            /// before the first. Compare it against the deployed verifier before
            /// submitting the proof. It covers no proving point, so the zkey pin
            /// must still come from a trusted source.
            #[wasm_bindgen(getter, js_name = verifyingKeyDigest)]
            pub fn verifying_key_digest(&self) -> Option<String> {
                self.0.verifying_key_digest()
            }

            /// Serialize the program produced from an authenticated source graph.
            /// A warm load must pin its digest from a trusted source; one
            /// computed and stored beside the cached bytes authenticates nothing.
            /// JavaScript should cache it under `sageCacheVersion()` plus that source
            /// digest, then load it through `fromCompiledSageWithConfig`.
            #[wasm_bindgen(js_name = compiledSageProgram)]
            pub fn compiled_sage_program(&self) -> Result<Vec<u8>, ::wasm_bindgen::JsValue> {
                self.0
                    .compiled_sage_program()
                    .map_err(::wasm_bindgen::JsValue::from)
            }

            /// Whether a whole-file zkey authentication pass has completed and has not
            /// been reset since.
            #[wasm_bindgen(getter, js_name = zkeyAuthenticated)]
            pub fn zkey_authenticated(&self) -> bool {
                self.0.zkey_authenticated()
            }

            /// Whether a framed or manifest-authenticated proof is in progress.
            #[wasm_bindgen(getter, js_name = proofActive)]
            pub fn proof_active(&self) -> bool {
                self.0.proof_active()
            }

            /// Whether a one-shot proof has released the compiled SAGE graph. A
            /// released prover cannot begin another proof; construct a new one.
            #[wasm_bindgen(getter, js_name = graphReleased)]
            pub fn graph_released(&self) -> bool {
                self.0.graph_released()
            }

            #[wasm_bindgen(js_name = authenticateZkeyChunk)]
            pub fn authenticate_zkey_chunk(
                &mut self,
                bytes: &$crate::wasm_api::args::BytesParam,
            ) -> Result<(), ::wasm_bindgen::JsValue> {
                $crate::wasm_api::args::byte_inputs!(bytes);
                self.0
                    .authenticate_zkey_chunk(&bytes)
                    .map_err(::wasm_bindgen::JsValue::from)
            }

            /// Finish the whole-file authentication pass. On a digest mismatch the
            /// pass restarts: feed the complete zkey again from byte 0.
            #[wasm_bindgen(js_name = finishZkeyAuthentication)]
            pub fn finish_zkey_authentication(&mut self) -> Result<u64, ::wasm_bindgen::JsValue> {
                self.0
                    .finish_zkey_authentication()
                    .map_err(::wasm_bindgen::JsValue::from)
            }

            /// Discard a partial or completed whole-file authentication pass so the
            /// zkey can be authenticated again from byte 0. Refused while a proof is
            /// active; abort it first.
            #[wasm_bindgen(js_name = resetZkeyAuthentication)]
            pub fn reset_zkey_authentication(&mut self) -> Result<(), ::wasm_bindgen::JsValue> {
                self.0
                    .reset_zkey_authentication()
                    .map_err(::wasm_bindgen::JsValue::from)
            }

            /// Drop any active framed or manifest-authenticated proof. Idempotent.
            ///
            /// A reusable prover can begin another proof afterwards. A one-shot begin
            /// has already released the SAGE graph, so after aborting it every begin
            /// method reports that release; construct a new prover to retry.
            #[wasm_bindgen(js_name = abortProof)]
            pub fn abort_proof(&mut self) {
                self.0.abort_proof();
            }

            #[wasm_bindgen(js_name = beginProof)]
            pub fn begin_proof(
                &mut self,
                input_json: &$crate::wasm_api::args::InputParam,
            ) -> Result<(), ::wasm_bindgen::JsValue> {
                let input_json = input_json.text()?;
                self.0
                    .begin_proof(&input_json)
                    .map_err(::wasm_bindgen::JsValue::from)
            }

            /// Evaluate once and release the compiled SAGE program before the QAP
            /// and MSM phases. Mobile callers that do not reuse a circuit should
            /// prefer this so the graph's instruction storage can be recycled.
            #[wasm_bindgen(js_name = beginOneShotProof)]
            pub fn begin_one_shot_proof(
                &mut self,
                input_json: &$crate::wasm_api::args::InputParam,
            ) -> Result<(), ::wasm_bindgen::JsValue> {
                let input_json = input_json.text()?;
                self.0
                    .begin_one_shot_proof(&input_json)
                    .map_err(::wasm_bindgen::JsValue::from)
            }

            /// Begin a one-pass proof. The small chunk manifest is authenticated
            /// up front; each zkey chunk is then checked before parsing.
            #[wasm_bindgen(js_name = beginOneShotManifestProof)]
            pub fn begin_one_shot_manifest_proof(
                &mut self,
                input_json: &$crate::wasm_api::args::InputParam,
                manifest_bytes: &$crate::wasm_api::args::BytesParam,
                expected_manifest_sha256: &$crate::wasm_api::args::StringParam,
            ) -> Result<(), ::wasm_bindgen::JsValue> {
                let input_json = input_json.text()?;
                $crate::wasm_api::args::byte_inputs!(manifest_bytes);
                $crate::wasm_api::args::strings!(expected_manifest_sha256);
                self.0
                    .begin_one_shot_manifest_proof(
                        &input_json,
                        &manifest_bytes,
                        &expected_manifest_sha256,
                    )
                    .map_err(::wasm_bindgen::JsValue::from)
            }

            #[wasm_bindgen(js_name = pushManifestZkeyChunk)]
            pub fn push_manifest_zkey_chunk(
                &mut self,
                bytes: &$crate::wasm_api::args::BytesParam,
            ) -> Result<(), ::wasm_bindgen::JsValue> {
                $crate::wasm_api::args::byte_inputs!(bytes);
                let mut bytes = bytes;
                self.0
                    .push_manifest_zkey_chunk(::std::mem::take(&mut *bytes))
                    .map_err(::wasm_bindgen::JsValue::from)
            }

            #[wasm_bindgen(js_name = finishManifestProof)]
            pub fn finish_manifest_proof(&mut self) -> Result<String, ::wasm_bindgen::JsValue> {
                self.0
                    .finish_manifest_proof()
                    .map($crate::wasm_api::streaming_bundle_json)
                    .map_err(::wasm_bindgen::JsValue::from)
            }

            #[wasm_bindgen(js_name = beginZkey)]
            pub fn begin_zkey(
                &mut self,
                header: &$crate::wasm_api::args::BytesParam,
            ) -> Result<(), ::wasm_bindgen::JsValue> {
                $crate::wasm_api::args::byte_inputs!(header);
                self.0
                    .begin_zkey(&header)
                    .map_err(::wasm_bindgen::JsValue::from)
            }

            #[wasm_bindgen(js_name = beginZkeySection)]
            pub fn begin_zkey_section(
                &mut self,
                header: &$crate::wasm_api::args::BytesParam,
            ) -> Result<(), ::wasm_bindgen::JsValue> {
                $crate::wasm_api::args::byte_inputs!(header);
                self.0
                    .begin_zkey_section(&header)
                    .map_err(::wasm_bindgen::JsValue::from)
            }

            #[wasm_bindgen(js_name = pushZkeySectionChunk)]
            pub fn push_zkey_section_chunk(
                &mut self,
                bytes: &$crate::wasm_api::args::BytesParam,
            ) -> Result<(), ::wasm_bindgen::JsValue> {
                $crate::wasm_api::args::byte_inputs!(bytes);
                self.0
                    .push_zkey_section_chunk(&bytes)
                    .map_err(::wasm_bindgen::JsValue::from)
            }

            #[wasm_bindgen(js_name = endZkeySection)]
            pub fn end_zkey_section(&mut self) -> Result<(), ::wasm_bindgen::JsValue> {
                self.0
                    .end_zkey_section()
                    .map_err(::wasm_bindgen::JsValue::from)
            }

            #[wasm_bindgen(js_name = finishProof)]
            pub fn finish_proof(&mut self) -> Result<String, ::wasm_bindgen::JsValue> {
                self.0
                    .finish_proof()
                    .map($crate::wasm_api::streaming_bundle_json)
                    .map_err(::wasm_bindgen::JsValue::from)
            }
        }
    };
}

pub(super) use streaming_class;

#[cfg(test)]
#[path = "../../tests/common/mod.rs"]
mod fixtures;

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    #[cfg(feature = "bn254")]
    use ark_bn254::Bn254;

    use super::*;

    #[cfg(feature = "bn254")]
    const BN254_ZKEY: &[u8] = include_bytes!("../../testdata/multiplier.zkey");
    #[cfg(feature = "bn254")]
    const BN254_INPUT: &str = r#"{"a":"3","b":"11"}"#;

    /// One curve's fixture: a circuit's key, graph, input and public signals.
    struct Case {
        class: &'static str,
        graph: Vec<u8>,
        zkey: &'static [u8],
        input: &'static str,
        publics: &'static str,
    }

    #[cfg(feature = "bn254")]
    fn bn254() -> Case {
        Case {
            class: "WasmStreamingProver",
            graph: fixtures::multiplier_graph(),
            zkey: BN254_ZKEY,
            input: BN254_INPUT,
            publics: r#"["33"]"#,
        }
    }

    #[cfg(feature = "bls12-381")]
    fn bls12_381() -> Case {
        Case {
            class: "WasmBls12381StreamingProver",
            graph: include_bytes!("../../testdata/bls12-381/fixture.graph.v1.bin").to_vec(),
            zkey: include_bytes!("../../testdata/bls12-381/fixture.zkey"),
            input: r#"{"x":"3","y":"11"}"#,
            publics: include_str!("../../testdata/bls12-381/snarkjs-public.json"),
        }
    }

    fn session<E: CircomCurve>(case: &Case, window_bits: u32, chunk: u32) -> StreamingSession<E> {
        StreamingSession::from_signet(
            case.class,
            &case.graph,
            &fixtures::digest(&case.graph),
            &fixtures::digest(case.zkey),
            false,
            tuning(window_bits, chunk),
        )
        .expect("session")
    }

    fn authenticate<E: CircomCurve>(session: &mut StreamingSession<E>, zkey: &[u8]) {
        for piece in zkey.chunks(1000) {
            session.authenticate_zkey_chunk(piece).unwrap();
        }
        assert_eq!(
            session.finish_zkey_authentication().unwrap(),
            zkey.len() as u64
        );
        assert!(session.zkey_authenticated());
    }

    /// Frame the whole zkey into the active proof in `piece`-byte pushes.
    fn frame<E: CircomCurve>(
        session: &mut StreamingSession<E>,
        zkey: &[u8],
        piece: usize,
    ) -> Outcome<ProofBundle> {
        session.begin_zkey(&zkey[..12])?;
        let mut offset = 12;
        while offset < zkey.len() {
            let header = &zkey[offset..offset + 12];
            let length = u64::from_le_bytes(header[4..12].try_into().unwrap()) as usize;
            session.begin_zkey_section(header)?;
            for chunk in zkey[offset + 12..offset + 12 + length].chunks(piece) {
                session.push_zkey_section_chunk(chunk)?;
            }
            session.end_zkey_section()?;
            offset += 12 + length;
        }
        session.finish_proof()
    }

    /// The message of an error result.
    fn refusal<T>(result: Outcome<T>) -> String {
        match result {
            Ok(_) => panic!("expected an error"),
            Err(error) => error.message,
        }
    }

    fn assert_publics(case: &Case, bundle: &ProofBundle) {
        let actual: serde_json::Value = serde_json::from_str(&bundle.public_signals_json).unwrap();
        let expected: serde_json::Value = serde_json::from_str(case.publics).unwrap();
        assert_eq!(actual, expected);
    }

    /// Every proof stream of a session over `E`; each proof self-verifies.
    fn exercise<E: CircomCurve>(case: &Case) {
        for (window_bits, chunk) in [(13, 65_536), (5, 3)] {
            let mut prover = session::<E>(case, window_bits, chunk);
            assert_eq!(StreamingSession::<E>::mode(), "streaming");
            assert_eq!(StreamingSession::<E>::profile(), "SPARROW");
            assert!(prover.assignment_size() > 0 && !prover.graph_released());

            let error = prover.begin_proof(case.input).unwrap_err().message;
            assert!(error.contains("authenticate the zkey"), "{error}");
            authenticate(&mut prover, case.zkey);
            let error = prover.authenticate_zkey_chunk(&[0]).unwrap_err().message;
            assert!(error.contains("resetZkeyAuthentication"), "{error}");

            // A reusable prover proves repeatedly and recovers from an abort.
            for _ in 0..2 {
                prover.begin_proof(case.input).unwrap();
                assert!(prover.proof_active());
                let error = prover.begin_proof(case.input).unwrap_err().message;
                assert!(error.contains("already active"), "{error}");
                let error = prover.reset_zkey_authentication().unwrap_err().message;
                assert!(error.contains("abortProof"), "{error}");
                assert_publics(case, &frame(&mut prover, case.zkey, 41).unwrap());
                assert!(!prover.proof_active());
            }
            prover.begin_proof(case.input).unwrap();
            prover.abort_proof();
            prover.abort_proof();
            assert!(!prover.proof_active() && !prover.graph_released());
            assert!(refusal(prover.finish_proof()).contains("no SPARROW"));
            assert!(prover.begin_zkey(&[]).is_err());
            prover.begin_proof(case.input).unwrap();
            assert_publics(case, &frame(&mut prover, case.zkey, 4096).unwrap());

            prover.reset_zkey_authentication().unwrap();
            assert!(!prover.zkey_authenticated());
            assert!(prover.begin_proof(case.input).is_err());
        }

        one_shot::<E>(case);
        manifest::<E>(case);
        compiled_sage::<E>(case);
        wrong_zkey_digest::<E>(case);
    }

    fn one_shot<E: CircomCurve>(case: &Case) {
        let mut prover = session::<E>(case, 13, 65_536);
        authenticate(&mut prover, case.zkey);
        // Invalid input leaves the graph in place and the begin retryable.
        assert!(prover.begin_one_shot_proof("{").is_err());
        assert!(!prover.graph_released() && !prover.proof_active());
        prover.begin_one_shot_proof(case.input).unwrap();
        assert!(prover.graph_released());
        assert_publics(case, &frame(&mut prover, case.zkey, 97).unwrap());

        let released = format!("construct a new {}", case.class);
        for error in [
            prover.begin_proof(case.input).unwrap_err().message,
            prover.begin_one_shot_proof(case.input).unwrap_err().message,
            prover.compiled_sage_program().unwrap_err().message,
            prover
                .begin_one_shot_manifest_proof(case.input, &[], &"0".repeat(64))
                .unwrap_err()
                .message,
        ] {
            assert!(error.contains(&released), "{error}");
        }
    }

    fn manifest<E: CircomCurve>(case: &Case) {
        let (manifest, manifest_sha256) =
            ZkeyChunkManifest::generate(&mut Cursor::new(case.zkey), 64 * 1024).unwrap();
        // The manifest pins the zkey: no whole-file pass is needed.
        let mut prover = session::<E>(case, 13, 65_536);
        assert!(prover.push_manifest_zkey_chunk(Vec::new()).is_err());
        assert!(prover.finish_manifest_proof().is_err());
        assert!(
            prover
                .begin_one_shot_manifest_proof(case.input, &manifest, &"0".repeat(64))
                .is_err()
        );
        assert!(!prover.graph_released());
        prover
            .begin_one_shot_manifest_proof(case.input, &manifest, &manifest_sha256)
            .unwrap();
        assert!(prover.graph_released() && prover.proof_active());
        for chunk in case.zkey.chunks(64 * 1024) {
            prover.push_manifest_zkey_chunk(chunk.to_vec()).unwrap();
        }
        let bundle = prover.finish_manifest_proof().unwrap();
        assert_publics(case, &bundle);
        assert!(!prover.proof_active());

        // A chunk that is not the manifest's is refused before it is parsed.
        let mut prover = session::<E>(case, 13, 65_536);
        prover
            .begin_one_shot_manifest_proof(case.input, &manifest, &manifest_sha256)
            .unwrap();
        let mut corrupted = case.zkey.to_vec();
        corrupted[100] ^= 1;
        let pushed = prover.push_manifest_zkey_chunk(corrupted);
        let finished = prover.finish_manifest_proof();
        assert!(pushed.is_err() || finished.is_err());
    }

    fn compiled_sage<E: CircomCurve>(case: &Case) {
        let graph_sha256 = fixtures::digest(&case.graph);
        let zkey_sha256 = fixtures::digest(case.zkey);
        let program = session::<E>(case, 13, 65_536)
            .compiled_sage_program()
            .unwrap();
        let program_sha256 = fixtures::digest(&program);
        let load = |program: &[u8], program_sha256: &str, source: &str| {
            StreamingSession::<E>::from_compiled_sage(
                case.class,
                program,
                program_sha256,
                source,
                &zkey_sha256,
                false,
                tuning(13, 65_536),
            )
        };
        let mut prover = load(&program, &program_sha256, &graph_sha256).unwrap();
        authenticate(&mut prover, case.zkey);
        prover.begin_one_shot_proof(case.input).unwrap();
        assert_publics(case, &frame(&mut prover, case.zkey, 4096).unwrap());

        assert!(load(&program, &"0".repeat(64), &graph_sha256).is_err());
        assert!(load(&program, &program_sha256, &"0".repeat(64)).is_err());
        let mut truncated = program.clone();
        truncated.pop();
        assert!(load(&truncated, &fixtures::digest(&truncated), &graph_sha256).is_err());
    }

    fn wrong_zkey_digest<E: CircomCurve>(case: &Case) {
        let mut prover = StreamingSession::<E>::from_signet(
            case.class,
            &case.graph,
            &fixtures::digest(&case.graph),
            &"0".repeat(64),
            false,
            tuning(13, 65_536),
        )
        .unwrap();
        // The pass restarts after each mismatch, so the zkey can be fed again.
        for _ in 0..2 {
            prover.authenticate_zkey_chunk(case.zkey).unwrap();
            let error = prover.finish_zkey_authentication().unwrap_err().message;
            assert!(error.contains("restarted"), "{error}");
            assert!(!prover.zkey_authenticated());
        }
        assert!(prover.begin_proof(case.input).is_err());
        assert!(
            StreamingSession::<E>::from_signet(
                case.class,
                &case.graph,
                &"0".repeat(64),
                &fixtures::digest(case.zkey),
                false,
                tuning(13, 65_536),
            )
            .is_err()
        );
        assert!(
            StreamingSession::<E>::from_signet(
                case.class,
                &case.graph,
                &fixtures::digest(&case.graph),
                &fixtures::digest(case.zkey),
                false,
                tuning(3, 65_536),
            )
            .is_err(),
            "a window below 4 bits"
        );
    }

    #[cfg(feature = "bn254")]
    #[test]
    fn bn254_session_runs_every_proof_stream() {
        exercise::<Bn254>(&bn254());
    }

    #[cfg(feature = "bls12-381")]
    #[test]
    fn bls12_381_session_runs_every_proof_stream() {
        exercise::<ark_bls12_381::Bls12_381>(&bls12_381());
    }

    /// Each curve's session refuses the other curve's graph, and its prover
    /// refuses the other curve's zkey even under a matching pin.
    #[cfg(all(feature = "bn254", feature = "bls12-381"))]
    #[test]
    fn sessions_refuse_the_other_curves_artifacts() {
        use ark_bls12_381::Bls12_381;

        let (bn, bls) = (bn254(), bls12_381());
        let refused = |case: &Case, zkey: &[u8], graph: &[u8]| -> bool {
            StreamingSession::<Bls12_381>::from_signet(
                case.class,
                graph,
                &fixtures::digest(graph),
                &fixtures::digest(zkey),
                false,
                tuning(13, 65_536),
            )
            .is_err()
        };
        assert!(refused(&bls, bls.zkey, &bn.graph));
        assert!(
            StreamingSession::<Bn254>::from_signet(
                bn.class,
                &bls.graph,
                &fixtures::digest(&bls.graph),
                &fixtures::digest(bn.zkey),
                false,
                tuning(13, 65_536),
            )
            .is_err()
        );

        // A BN254 zkey reaches the BLS12-381 builder and fails at its header.
        let mut prover = session::<Bls12_381>(
            &Case {
                zkey: bn.zkey,
                ..bls12_381()
            },
            13,
            65_536,
        );
        authenticate(&mut prover, bn.zkey);
        prover.begin_proof(bls.input).unwrap();
        assert!(frame(&mut prover, bn.zkey, 4096).is_err());
    }

    #[test]
    fn one_shot_state_is_released_only_after_successful_preparation() {
        let mut source = Some(7_u32);
        let failed = build_then_release(&mut source, |_| Err::<(), _>("invalid input"));
        assert_eq!(failed, Some(Err("invalid input")));
        assert_eq!(source, Some(7));

        let built = build_then_release(&mut source, |value| Ok::<_, &str>(value + 1));
        assert_eq!(built, Some(Ok(8)));
        assert_eq!(source, None);
    }
}
