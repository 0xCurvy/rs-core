use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

#[cfg(any(feature = "bls12-381", feature = "sparrow"))]
mod args;
#[cfg(feature = "sparrow")]
mod streaming;

/// Development only (`wasm-simd-selftest`): keep the message of the last
/// panic, which the trap of a failed assertion otherwise loses, for
/// [`simd_self_test_panic`]. Chains to the previous hook.
#[cfg(all(feature = "wasm-simd-selftest", target_arch = "wasm32"))]
#[wasm_bindgen(js_name = simdSelfTestInit)]
pub fn simd_self_test_init() {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if let Ok(mut last) = LAST_PANIC.lock() {
                *last = info.to_string();
            }
            previous(info);
        }));
    });
}

#[cfg(all(feature = "wasm-simd-selftest", target_arch = "wasm32"))]
static LAST_PANIC: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

/// The last panic message recorded since [`simd_self_test_init`] (empty if
/// none): what a self-test that trapped asserted.
#[cfg(all(feature = "wasm-simd-selftest", target_arch = "wasm32"))]
#[wasm_bindgen(js_name = simdSelfTestPanic)]
pub fn simd_self_test_panic() -> String {
    LAST_PANIC
        .lock()
        .map(|last| last.clone())
        .unwrap_or_default()
}

/// The curves whose SIMD kernels this build's self-tests cover: `"bn254"`
/// and, with `bls12-381`, `"bls12-381"`.
#[cfg(all(feature = "wasm-simd-selftest", target_arch = "wasm32"))]
#[wasm_bindgen(js_name = simdSelfTestCurves)]
pub fn simd_self_test_curves() -> Vec<String> {
    #[cfg(feature = "bls12-381")]
    return vec!["bn254".to_string(), "bls12-381".to_string()];
    #[cfg(not(feature = "bls12-381"))]
    vec!["bn254".to_string()]
}

/// Development check (`wasm-simd-selftest`) for `wasm-simd-msm`: compares the
/// SIMD MSM kernel with arkworks on random and adversarial G1/G2 inputs, for
/// BN254 and, with `bls12-381`, BLS12-381. Returns the number of MSMs
/// compared; traps on the first mismatch.
#[cfg(all(
    feature = "wasm-simd-selftest",
    feature = "wasm-simd-msm",
    target_arch = "wasm32",
    target_feature = "simd128"
))]
#[wasm_bindgen(js_name = simdMsmSelfTest)]
pub fn simd_msm_self_test(size: u32, seed: u32) -> u32 {
    crate::msm_simd::self_test::self_test(size as usize, u64::from(seed))
}

/// Development check (`wasm-simd-selftest`) for `wasm-simd-msm` with SPARROW:
/// streams zkey-encoded G1/G2 queries through SPARROW's query accumulator,
/// whose buckets are the SIMD kernel's in this build, and compares with
/// arkworks on random and adversarial inputs, widths and chunk sizes, for
/// BN254 and, with `bls12-381`, BLS12-381. `size` is the adversarial query
/// size. Returns the number of MSMs compared; throws on the first mismatch.
#[cfg(all(
    feature = "wasm-simd-selftest",
    feature = "sparrow",
    feature = "wasm-simd-msm",
    target_arch = "wasm32",
    target_feature = "simd128"
))]
#[wasm_bindgen(js_name = simdSparrowSelfTest)]
pub fn simd_sparrow_self_test(size: u32, seed: u32) -> Result<u32, JsError> {
    crate::sparrow::simd_self_test::self_test(size as usize, u64::from(seed))
        .map_err(|error| JsError::new(&error))
}

/// Stress round (`wasm-simd-selftest`): `rounds` randomized differential
/// checks of the kernel's Fq/Fq2 arithmetic, scalar and 4-lane, against
/// arkworks, for BN254 and, with `bls12-381`, BLS12-381. Returns the number
/// of operations compared; throws on a mismatch.
#[cfg(all(
    feature = "wasm-simd-selftest",
    feature = "wasm-simd-msm",
    target_arch = "wasm32",
    target_feature = "simd128"
))]
#[wasm_bindgen(js_name = simdFieldStress)]
pub fn simd_field_stress(seed: u32, rounds: u32) -> Result<u32, JsError> {
    crate::msm_simd::self_test::field_stress(u64::from(seed), rounds as usize)
        .map_err(|error| JsError::new(&error))
}

/// Stress round (`wasm-simd-selftest`): one randomized MSM (curve, group,
/// size up to `max_size`, width, batch size, base and scalar mix) through the
/// SIMD kernel, and with SPARROW one randomized streamed query, against
/// arkworks. The curves are BN254 and, with `bls12-381`, BLS12-381. Returns
/// the number of MSMs compared; throws on a mismatch.
#[cfg(all(
    feature = "wasm-simd-selftest",
    feature = "wasm-simd-msm",
    target_arch = "wasm32",
    target_feature = "simd128"
))]
#[wasm_bindgen(js_name = simdMsmStress)]
pub fn simd_msm_stress(seed: u32, max_size: u32) -> Result<u32, JsError> {
    let seed = u64::from(seed);
    let kernel = crate::msm_simd::self_test::msm_stress(seed, max_size as usize);
    #[cfg(feature = "sparrow")]
    let kernel = kernel.and_then(|n| {
        crate::sparrow::simd_self_test::stress_case(seed, max_size as usize).map(|m| n + m)
    });
    kernel.map_err(|error| JsError::new(&error))
}

/// Relative benchmark (`wasm-simd-selftest`): the SIMD MSM kernel and the
/// arkworks batch-affine path on one random input at the production window
/// width. Time `simd()` and `ark()` alternately; both return a checksum.
#[cfg(all(
    feature = "wasm-simd-selftest",
    feature = "wasm-simd-msm",
    target_arch = "wasm32",
    target_feature = "simd128"
))]
#[wasm_bindgen(js_name = SimdMsmBench)]
pub struct SimdMsmBench(crate::msm_simd::self_test::MsmBench);

#[cfg(all(
    feature = "wasm-simd-selftest",
    feature = "wasm-simd-msm",
    target_arch = "wasm32",
    target_feature = "simd128"
))]
#[wasm_bindgen(js_class = SimdMsmBench)]
impl SimdMsmBench {
    /// `curve` 1 is BN254 G1, 2 BN254 G2 and, with `bls12-381`, 3 BLS12-381
    /// G1 and 4 BLS12-381 G2; `2^log_size` points (4..=16).
    #[wasm_bindgen(constructor)]
    pub fn new(curve: u32, log_size: u32, seed: u32) -> Result<SimdMsmBench, JsError> {
        crate::msm_simd::self_test::MsmBench::new(curve, log_size, u64::from(seed))
            .map(SimdMsmBench)
            .map_err(|error| JsError::new(&error))
    }

    /// The window width both paths use.
    #[wasm_bindgen(getter)]
    pub fn width(&self) -> u32 {
        self.0.width() as u32
    }

    pub fn simd(&self) -> u32 {
        self.0.simd()
    }

    pub fn ark(&self) -> u32 {
        self.0.ark()
    }

    /// Both paths against arkworks' `VariableBaseMSM`; throws on a mismatch.
    pub fn check(&self) -> Result<(), JsError> {
        self.0.check().map_err(|error| JsError::new(&error))
    }
}

/// Invalidate origin-local SAGE caches when compiler semantics change.
#[cfg(feature = "sparrow")]
#[wasm_bindgen(js_name = sageCacheVersion)]
pub fn sage_cache_version() -> u32 {
    curvy_witness::sage::CACHE_VERSION
}

/// Identical kernels used by the native and browser phase benchmarks.
#[cfg(feature = "bench")]
#[wasm_bindgen(js_name = benchSha256)]
pub fn bench_sha256(bytes: u32, rounds: u32) -> Result<u32, JsError> {
    crate::sparrow::phase_bench::sha256(bytes as usize, rounds as usize).map_err(js_error)
}

/// @deprecated BN254 is removed in a future release; use `benchBls12381FieldArithmetic`
#[cfg(feature = "bench")]
#[deprecated(note = "BN254 is removed in a future release; use `benchBls12381FieldArithmetic`")]
#[wasm_bindgen(js_name = benchFieldArithmetic)]
pub fn bench_field_arithmetic(iterations: u32) -> Result<u32, JsError> {
    crate::sparrow::phase_bench::field_multiplication(iterations as usize).map_err(js_error)
}

/// @deprecated BN254 is removed in a future release; use `benchBls12381Fft`
#[cfg(feature = "bench")]
#[deprecated(note = "BN254 is removed in a future release; use `benchBls12381Fft`")]
#[wasm_bindgen(js_name = benchFft)]
pub fn bench_fft(log_size: u32, rounds: u32) -> Result<u32, JsError> {
    crate::sparrow::phase_bench::fft(log_size, rounds as usize).map_err(js_error)
}

/// @deprecated BN254 is removed in a future release; use `benchBls12381G1Msm`
#[cfg(feature = "bench")]
#[deprecated(note = "BN254 is removed in a future release; use `benchBls12381G1Msm`")]
#[wasm_bindgen(js_name = benchG1Msm)]
pub fn bench_g1_msm(log_size: u32, window_bits: u32) -> Result<u32, JsError> {
    crate::sparrow::phase_bench::g1_msm(log_size, window_bits as usize).map_err(js_error)
}

/// @deprecated BN254 is removed in a future release; use `benchBls12381G2Msm`
#[cfg(feature = "bench")]
#[deprecated(note = "BN254 is removed in a future release; use `benchBls12381G2Msm`")]
#[wasm_bindgen(js_name = benchG2Msm)]
pub fn bench_g2_msm(log_size: u32, window_bits: u32) -> Result<u32, JsError> {
    crate::sparrow::phase_bench::g2_msm(log_size, window_bits as usize).map_err(js_error)
}

/// Development-only phase spans recorded since the last call, as JSON
/// `[[name, ms], ...]` in completion order (see `phase_timing`).
#[cfg(feature = "bench")]
#[wasm_bindgen(js_name = takePhaseTimings)]
pub fn take_phase_timings() -> String {
    let spans: Vec<String> = crate::phase_timing::take()
        .into_iter()
        .map(|(name, ms)| format!("[\"{name}\",{ms}]"))
        .collect();
    format!("[{}]", spans.join(","))
}

/// @deprecated BN254 is removed in a future release; use `WasmBls12381WitnessGraph`
#[deprecated(note = "BN254 is removed in a future release; use `WasmBls12381WitnessGraph`")]
#[wasm_bindgen]
pub struct WasmWitnessGraph(curvy_witness::WitnessGraph);

#[wasm_bindgen]
impl WasmWitnessGraph {
    /// Authenticate and decode a witness graph without loading a proving key.
    ///
    /// This is also the cross-target conformance surface for SIGNET: the
    /// native and WebAssembly tests feed identical v1/v2 artifacts and inputs
    /// through the same `curvy-witness` implementation.
    #[wasm_bindgen(constructor)]
    pub fn new(
        witness_graph: &[u8],
        expected_graph_sha256: &str,
        batch_profile: bool,
    ) -> Result<WasmWitnessGraph, JsError> {
        let limits = if batch_profile {
            curvy_witness::Limits::batch_prover()
        } else {
            curvy_witness::Limits::client()
        };
        curvy_witness::WitnessGraph::from_bytes_with_limits(
            witness_graph,
            expected_graph_sha256,
            limits,
        )
        .map(WasmWitnessGraph)
        .map_err(|error| JsError::new(&error.to_string()))
    }

    #[wasm_bindgen(getter, js_name = assignmentSize)]
    pub fn assignment_size(&self) -> usize {
        self.0.assignment_size()
    }

    /// Return the complete assignment as decimal strings.
    pub fn calculate(&self, input_json: String) -> Result<String, JsError> {
        let input_json = Zeroizing::new(input_json);
        self.0
            .calculate_json(&input_json)
            .map(|assignment| crate::publics_to_json(&assignment))
            .map_err(|error| JsError::new(&error.to_string()))
    }

    /// Return the complete assignment as concatenated canonical 32-byte
    /// big-endian field elements, without decimal or JSON conversion.
    #[wasm_bindgen(js_name = calculatePacked)]
    pub fn calculate_packed(&self, input_json: String) -> Result<Vec<u8>, JsError> {
        let input_json = Zeroizing::new(input_json);
        self.0
            .calculate_json(&input_json)
            .map(|assignment| crate::assignment_to_packed_be(&assignment))
            .map_err(|error| JsError::new(&error.to_string()))
    }
}

/// @deprecated BN254 is removed in a future release; use `WasmBls12381ResidentProver`
#[deprecated(note = "BN254 is removed in a future release; use `WasmBls12381ResidentProver`")]
#[wasm_bindgen]
pub struct WasmResidentProver(crate::ResidentProver);

#[wasm_bindgen]
impl WasmResidentProver {
    /// Authenticate and load a proving key and a witness graph.
    ///
    /// `zkey` is a snarkjs zkey or, in a build with the `compact-zkey` feature
    /// (the npm package's), a compact zkey (`.czkey`), told apart by its first
    /// bytes. `expected_zkey_sha256` pins whichever file it is and is checked
    /// before anything is decoded.
    #[wasm_bindgen(constructor)]
    pub fn new(
        zkey: &[u8],
        expected_zkey_sha256: &str,
        witness_graph: &[u8],
        expected_graph_sha256: &str,
    ) -> Result<WasmResidentProver, JsError> {
        #[cfg(feature = "compact-zkey")]
        if crate::compact_zkey::is_compact(zkey) {
            return crate::ResidentProver::from_compact_artifacts(
                zkey,
                expected_zkey_sha256,
                witness_graph,
                expected_graph_sha256,
            )
            .map(WasmResidentProver)
            .map_err(|error| JsError::new(&error.to_string()));
        }
        crate::ResidentProver::from_artifacts(
            zkey,
            expected_zkey_sha256,
            witness_graph,
            expected_graph_sha256,
        )
        .map(WasmResidentProver)
        .map_err(|error| JsError::new(&error.to_string()))
    }

    #[wasm_bindgen(getter, js_name = numConstraints)]
    pub fn num_constraints(&self) -> usize {
        self.0.num_constraints()
    }

    #[wasm_bindgen(getter, js_name = numPublic)]
    pub fn num_public(&self) -> usize {
        self.0.num_public()
    }

    #[wasm_bindgen(getter)]
    pub fn mode(&self) -> String {
        self.0.mode().as_str().to_owned()
    }

    #[wasm_bindgen(getter)]
    pub fn profile(&self) -> String {
        self.0.profile().to_owned()
    }

    /// SHA-256 of the loaded key's verifying key. Compare it against the
    /// deployed verifier before submitting proofs.
    #[wasm_bindgen(getter, js_name = verifyingKeyDigest)]
    pub fn verifying_key_digest(&self) -> String {
        self.0.verifying_key_digest()
    }

    /// Calculate, prove, and self-verify directly from circuit input JSON.
    pub fn prove(&self, input_json: String) -> Result<String, JsError> {
        let input_json = Zeroizing::new(input_json);
        self.0
            .prove_json(&input_json)
            .map(bundle_json)
            .map_err(|error| JsError::new(&error.to_string()))
    }
}

#[cfg(feature = "sparrow")]
streaming::streaming_class! {
    "The BN254 SPARROW streaming prover."
    #[doc = ""]
    #[doc = " @deprecated BN254 is removed in a future release; use `WasmBls12381StreamingProver`"]
    #[deprecated(note = "BN254 is removed in a future release; use `WasmBls12381StreamingProver`")]
    pub struct WasmStreamingProver(ark_bn254::Bn254);
}

#[cfg(feature = "bench")]
fn js_error(error: impl std::fmt::Display) -> JsError {
    JsError::new(&error.to_string())
}

/// @deprecated BN254 is removed in a future release; use `WasmBls12381Prover`
#[deprecated(note = "BN254 is removed in a future release; use `WasmBls12381Prover`")]
#[wasm_bindgen]
pub struct WasmProver(crate::Prover);

#[wasm_bindgen]
impl WasmProver {
    #[wasm_bindgen(constructor)]
    pub fn new(zkey: &[u8], expected_sha256: &str) -> Result<WasmProver, JsError> {
        crate::Prover::from_zkey_bytes(zkey, expected_sha256)
            .map(WasmProver)
            .map_err(|error| JsError::new(&error.to_string()))
    }

    #[wasm_bindgen(getter, js_name = numConstraints)]
    pub fn num_constraints(&self) -> usize {
        self.0.num_constraints()
    }

    #[wasm_bindgen(getter, js_name = numPublic)]
    pub fn num_public(&self) -> usize {
        self.0.num_public()
    }

    /// Return `{"proof": ..., "publicSignals": [...]}` in snarkjs shape.
    pub fn prove(&self, wtns: &[u8]) -> Result<String, JsError> {
        self.0
            .prove_wtns(wtns)
            .map(bundle_json)
            .map_err(|error| JsError::new(&error.to_string()))
    }
}

#[cfg(feature = "bls12-381")]
mod bls12_381;

fn bundle_json(bundle: crate::ProofBundle) -> String {
    format!(
        "{{\"proof\":{},\"publicSignals\":{}}}",
        bundle.proof_json, bundle.public_signals_json
    )
}
