//! The errors the prover classes throw: a JavaScript `Error` with a `code`.

use curvy_witness::WitnessError;
use wasm_bindgen::prelude::*;

#[cfg(feature = "sparrow")]
use crate::sparrow::StreamingError;
use crate::{ProverError, ZkeyError};

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &'static str = r#"
/**
 * Error thrown by the prover classes. `code` names what a caller can act on:
 *
 * - `"invalid-argument"`: a parameter has the wrong type or value.
 * - `"artifact-mismatch"`: a zkey, graph, manifest, chunk or SAGE program
 *   does not have its expected digest.
 * - `"invalid-key"`: the zkey or its manifest cannot be used.
 * - `"invalid-graph"`: the witness graph or SAGE program cannot be used.
 * - `"invalid-input"`: the circuit input is refused.
 * - `"missing-input"`: an input value was not supplied; `signal` is the FNV-1a
 *   64 hash of the signal's name, as `0x` and 16 hexadecimal digits.
 * - `"invalid-witness"`: the witness does not fit the key.
 * - `"invalid-proof"`: the proof did not verify, so the inputs do not satisfy
 *   the circuit or the key is wrong, or it has a point outside the prime-order
 *   subgroup.
 * - `"invalid-state"`: a call out of order.
 * - `"out-of-memory"`: an allocation was refused.
 * - `"internal"`: any other failure.
 *
 * No message holds an input or witness value.
 */
export interface ProverError extends Error {
  code:
    | "invalid-argument"
    | "artifact-mismatch"
    | "invalid-key"
    | "invalid-graph"
    | "invalid-input"
    | "missing-input"
    | "invalid-witness"
    | "invalid-proof"
    | "invalid-state"
    | "out-of-memory"
    | "internal";
  signal?: string;
}
"#;

/// An error before it becomes a JavaScript value.
#[derive(Debug)]
pub(crate) struct Failure {
    pub(crate) code: &'static str,
    pub(crate) message: String,
    /// The name hash of a missing input.
    signal: Option<u64>,
}

impl Failure {
    pub(crate) fn new(code: &'static str, message: String) -> Self {
        Self {
            code,
            message,
            signal: None,
        }
    }

    pub(crate) fn argument(message: String) -> Self {
        Self::new("invalid-argument", message)
    }

    pub(crate) fn input(message: String) -> Self {
        Self::new("invalid-input", message)
    }

    #[cfg(feature = "sparrow")]
    pub(crate) fn state(message: String) -> Self {
        Self::new("invalid-state", message)
    }

    pub(crate) fn memory(name: &str) -> Self {
        Self::new("out-of-memory", format!("cannot allocate {name}"))
    }
}

impl From<Failure> for JsValue {
    fn from(failure: Failure) -> Self {
        let error = js_sys::Error::new(&failure.message);
        let set = |key: &str, value: &str| {
            js_sys::Reflect::set(&error, &JsValue::from_str(key), &JsValue::from_str(value))
                .expect("setting a property on a fresh Error");
        };
        set("code", failure.code);
        if let Some(signal) = failure.signal {
            set("signal", &format!("{signal:#018x}"));
        }
        error.into()
    }
}

impl From<WitnessError> for Failure {
    fn from(error: WitnessError) -> Self {
        use WitnessError as W;
        let mut signal = None;
        let code = match &error {
            W::MissingInput { signal_hash, .. } => {
                signal = Some(*signal_hash);
                "missing-input"
            }
            W::InvalidInputJson(_)
            | W::InputNotObject
            | W::UnknownInput(_)
            | W::InputLength { .. }
            | W::InvalidInputValue { .. }
            | W::DuplicateInput { .. }
            | W::InputTooLarge { .. }
            | W::DivisionByZero(_) => "invalid-input",
            W::HashMismatch { .. } | W::SageSourceHashMismatch { .. } => "artifact-mismatch",
            W::InvalidExpectedHash => "invalid-argument",
            W::AllocationFailed { .. } => "out-of-memory",
            W::Invariant(_) | W::CompiledIndex { .. } => "internal",
            _ => "invalid-graph",
        };
        Self {
            code,
            message: error.to_string(),
            signal,
        }
    }
}

fn zkey_code(error: &ZkeyError) -> &'static str {
    match error {
        ZkeyError::Allocation => "out-of-memory",
        ZkeyError::Io(_) => "internal",
        _ => "invalid-key",
    }
}

impl From<ProverError> for Failure {
    fn from(error: ProverError) -> Self {
        use ProverError as P;
        let code = match &error {
            P::InvalidWitnessGraph(_) => {
                let P::InvalidWitnessGraph(error) = error else {
                    unreachable!("matched above");
                };
                return error.into();
            }
            P::InvalidExpectedHash => "invalid-argument",
            P::ZkeyHashMismatch { .. } => "artifact-mismatch",
            P::InvalidZkey(error) => zkey_code(error),
            P::InvalidWitness(_) | P::AssignmentLength { .. } | P::AssignmentConstant => {
                "invalid-witness"
            }
            P::SelfVerificationFailed | P::ProofNotInSubgroup => "invalid-proof",
            P::ZkeyIo(_) | P::ProofGeneration(_) | P::Verification(_) => "internal",
        };
        Self::new(code, error.to_string())
    }
}

#[cfg(feature = "sparrow")]
impl From<StreamingError> for Failure {
    fn from(error: StreamingError) -> Self {
        use StreamingError as S;
        let code = match &error {
            S::Witness(_) => {
                let S::Witness(error) = error else {
                    unreachable!("matched above");
                };
                return error.into();
            }
            S::InvalidExpectedHash | S::InvalidConfig(_) => "invalid-argument",
            S::ZkeyHashMismatch { .. }
            | S::ManifestHashMismatch { .. }
            | S::ManifestZkeyHashMismatch { .. }
            | S::ZkeyChunkHashMismatch { .. } => "artifact-mismatch",
            S::InvalidZkey(error) => zkey_code(error),
            S::InvalidManifest(_) | S::UnexpectedEof => "invalid-key",
            S::InvalidState(_) => "invalid-state",
            S::AssignmentLength { .. } | S::AssignmentConstant => "invalid-witness",
            S::SelfVerificationFailed | S::ProofNotInSubgroup => "invalid-proof",
            S::Io(_) | S::Verification(_) => "internal",
        };
        Self::new(code, error.to_string())
    }
}

#[cfg(feature = "sparrow")]
impl From<crate::artifacts::manifest::ArtifactError> for Failure {
    fn from(error: crate::artifacts::manifest::ArtifactError) -> Self {
        StreamingError::from(error).into()
    }
}
