//! BLS12-381 classes of the prover WASM module (feature `bls12-381`): the
//! BN254 classes' behaviour over BLS12-381 keys and witness graphs.

use wasm_bindgen::prelude::*;

use super::args::{BoolParam, BytesParam, InputParam, StringParam, byte_inputs, strings};
use super::errors::Failure;
#[cfg(feature = "sparrow")]
use super::streaming::streaming_class;
use super::{StringValue, bundle_json, decimal_array, evaluate, limits, packed_array, resident};
use crate::bls12_381;

/// A BLS12-381 witness graph, as `WasmWitnessGraph` for BN254.
#[wasm_bindgen]
pub struct WasmBls12381WitnessGraph(curvy_witness::bls12_381::WitnessGraph);

#[wasm_bindgen]
impl WasmBls12381WitnessGraph {
    /// Authenticate and decode a graph whose header names BLS12-381.
    #[wasm_bindgen(constructor)]
    pub fn new(
        witness_graph: &BytesParam,
        expected_graph_sha256: &StringParam,
        batch_profile: &BoolParam,
    ) -> Result<WasmBls12381WitnessGraph, JsValue> {
        byte_inputs!(witness_graph);
        strings!(expected_graph_sha256);
        curvy_witness::bls12_381::WitnessGraph::from_bytes_with_limits(
            &witness_graph,
            &expected_graph_sha256,
            limits(batch_profile.bool("batch_profile")?),
        )
        .map(WasmBls12381WitnessGraph)
        .map_err(|error| Failure::from(error).into())
    }

    #[wasm_bindgen(getter, js_name = assignmentSize)]
    pub fn assignment_size(&self) -> usize {
        self.0.assignment_size()
    }

    /// Return the complete assignment as decimal strings.
    pub fn calculate(&self, input_json: &InputParam) -> Result<StringValue, JsValue> {
        let assignment = evaluate(&self.0, &input_json.text()?)?;
        Ok(decimal_array(&assignment))
    }

    /// Return the complete assignment as concatenated canonical 32-byte
    /// big-endian field elements.
    #[wasm_bindgen(js_name = calculatePacked)]
    pub fn calculate_packed(&self, input_json: &InputParam) -> Result<js_sys::Uint8Array, JsValue> {
        let assignment = evaluate(&self.0, &input_json.text()?)?;
        Ok(packed_array(&assignment))
    }
}

/// A BLS12-381 HAWK resident prover, as `WasmResidentProver` for BN254.
#[wasm_bindgen]
pub struct WasmBls12381ResidentProver(bls12_381::ResidentProver);

#[wasm_bindgen]
impl WasmBls12381ResidentProver {
    /// Authenticate and load a BLS12-381 proving key and witness graph. `zkey`
    /// is a snarkjs zkey or, with `compact-zkey`, a compact zkey; the pin is for
    /// whichever file it is.
    #[wasm_bindgen(constructor)]
    pub fn new(
        zkey: &BytesParam,
        expected_zkey_sha256: &StringParam,
        witness_graph: &BytesParam,
        expected_graph_sha256: &StringParam,
    ) -> Result<WasmBls12381ResidentProver, JsValue> {
        byte_inputs!(zkey, witness_graph);
        strings!(expected_zkey_sha256, expected_graph_sha256);
        Ok(resident(
            &zkey,
            &expected_zkey_sha256,
            &witness_graph,
            &expected_graph_sha256,
        )
        .map(WasmBls12381ResidentProver)?)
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

    /// SHA-256 of the loaded key's verifying key (tag `CVYVK381`).
    #[wasm_bindgen(getter, js_name = verifyingKeyDigest)]
    pub fn verifying_key_digest(&self) -> String {
        self.0.verifying_key_digest()
    }

    /// Calculate, prove, and self-verify directly from circuit input JSON.
    pub fn prove(&self, input_json: &InputParam) -> Result<String, JsValue> {
        self.0
            .prove_json(&input_json.text()?)
            .map(bundle_json)
            .map_err(|error| Failure::from(error).into())
    }
}

/// A BLS12-381 prover for snarkjs `.wtns` witnesses, as `WasmProver` for BN254.
#[wasm_bindgen]
pub struct WasmBls12381Prover(bls12_381::Prover);

#[wasm_bindgen]
impl WasmBls12381Prover {
    #[wasm_bindgen(constructor)]
    pub fn new(
        zkey: &BytesParam,
        expected_sha256: &StringParam,
    ) -> Result<WasmBls12381Prover, JsValue> {
        byte_inputs!(zkey);
        strings!(expected_sha256);
        bls12_381::Prover::from_zkey_bytes(&zkey, &expected_sha256)
            .map(WasmBls12381Prover)
            .map_err(|error| Failure::from(error).into())
    }

    #[wasm_bindgen(getter, js_name = numConstraints)]
    pub fn num_constraints(&self) -> usize {
        self.0.num_constraints()
    }

    #[wasm_bindgen(getter, js_name = numPublic)]
    pub fn num_public(&self) -> usize {
        self.0.num_public()
    }

    #[wasm_bindgen(getter, js_name = verifyingKeyDigest)]
    pub fn verifying_key_digest(&self) -> String {
        self.0.verifying_key_digest()
    }

    /// Return `{"proof": ..., "publicSignals": [...]}` in snarkjs shape, with
    /// `"curve":"bls12381"`.
    pub fn prove(&self, wtns: &BytesParam) -> Result<String, JsValue> {
        byte_inputs!(wtns);
        self.0
            .prove_wtns(&wtns)
            .map(bundle_json)
            .map_err(|error| Failure::from(error).into())
    }
}

// With `sparrow`: `WasmBls12381StreamingProver`, with every method and getter
// of `WasmStreamingProver`, over BLS12-381 keys and witness graphs.
#[cfg(feature = "sparrow")]
streaming_class! {
    "The BLS12-381 SPARROW streaming prover, as `WasmStreamingProver` for BN254."
    pub struct WasmBls12381StreamingProver(ark_bls12_381::Bls12_381);
}

// Development-only phase kernels (feature `bench`), over BLS12-381, as
// `benchFieldArithmetic`, `benchFft`, `benchG1Msm` and `benchG2Msm` for BN254.
#[cfg(feature = "bench")]
#[wasm_bindgen(js_name = benchBls12381FieldArithmetic)]
pub fn bench_bls12_381_field_arithmetic(iterations: u32) -> Result<u32, JsError> {
    crate::sparrow::phase_bench::bls12_381::field_multiplication(iterations as usize)
        .map_err(super::js_error)
}

#[cfg(feature = "bench")]
#[wasm_bindgen(js_name = benchBls12381Fft)]
pub fn bench_bls12_381_fft(log_size: u32, rounds: u32) -> Result<u32, JsError> {
    crate::sparrow::phase_bench::bls12_381::fft(log_size, rounds as usize).map_err(super::js_error)
}

#[cfg(feature = "bench")]
#[wasm_bindgen(js_name = benchBls12381G1Msm)]
pub fn bench_bls12_381_g1_msm(log_size: u32, window_bits: u32) -> Result<u32, JsError> {
    crate::sparrow::phase_bench::bls12_381::g1_msm(log_size, window_bits as usize)
        .map_err(super::js_error)
}

#[cfg(feature = "bench")]
#[wasm_bindgen(js_name = benchBls12381G2Msm)]
pub fn bench_bls12_381_g2_msm(log_size: u32, window_bits: u32) -> Result<u32, JsError> {
    crate::sparrow::phase_bench::bls12_381::g2_msm(log_size, window_bits as usize)
        .map_err(super::js_error)
}
