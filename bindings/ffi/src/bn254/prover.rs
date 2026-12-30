//! BN254 witness-evaluation and Groth16 prover exports.
//!
//! Calls are synchronous; hosts should run expensive proving work off the UI
//! thread. Constructors authenticate artifacts against the supplied SHA-256.

use std::ffi::c_char;

use super::Bn254;
use crate::abi::{CurvyBytes, CurvyStatus};
use crate::ops;

/// Selects client limits when false and batch-prover limits when true.
///
/// # Safety
/// `graph`/`len` must describe a readable region; `expected_sha256` must be a
/// NUL-terminated 64-character hex string.
#[deprecated(note = "BN254 is removed in a future release; use curvy_bls12_381_witness_graph_new")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_witness_graph_new(
    graph: *const u8,
    len: usize,
    expected_sha256: *const c_char,
    batch_profile: bool,
    out: *mut u64,
) -> CurvyStatus {
    // SAFETY: this function\'s contract is that of the body it calls.
    unsafe {
        ops::prover::witness_graph_new::<Bn254>(graph, len, expected_sha256, batch_profile, out)
    }
}

#[deprecated(note = "BN254 is removed in a future release; use curvy_bls12_381_witness_graph_free")]
#[unsafe(no_mangle)]
#[must_use]
pub extern "C" fn curvy_witness_graph_free(handle: u64) -> CurvyStatus {
    ops::prover::witness_graph_free::<Bn254>(handle)
}

#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_witness_graph_assignment_size"
)]
#[unsafe(no_mangle)]
#[must_use]
pub extern "C" fn curvy_witness_graph_assignment_size(handle: u64, out: *mut u32) -> CurvyStatus {
    ops::prover::witness_graph_assignment_size::<Bn254>(handle, out)
}

/// Evaluate the graph and return the assignment as a JSON array of decimal
/// strings.
///
/// # Safety
/// `input_json` must be a NUL-terminated UTF-8 JSON string.
#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_witness_graph_calculate"
)]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_witness_graph_calculate(
    handle: u64,
    input_json: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    // SAFETY: this function\'s contract is that of the body it calls.
    unsafe { ops::prover::witness_graph_calculate::<Bn254>(handle, input_json, out) }
}

/// Evaluate the graph and return concatenated canonical 32-byte big-endian
/// assignment field elements.
///
/// # Safety
/// `input_json` must be a NUL-terminated UTF-8 JSON string.
#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_witness_graph_calculate_packed"
)]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_witness_graph_calculate_packed(
    handle: u64,
    input_json: *const c_char,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    // SAFETY: this function\'s contract is that of the body it calls.
    unsafe { ops::prover::witness_graph_calculate_packed::<Bn254>(handle, input_json, out) }
}

/// # Safety
/// `zkey`/`len` must describe a readable region; `expected_sha256` must be a
/// NUL-terminated 64-character hex string.
#[deprecated(note = "BN254 is removed in a future release; use curvy_bls12_381_prover_new")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_prover_new(
    zkey: *const u8,
    len: usize,
    expected_sha256: *const c_char,
    out: *mut u64,
) -> CurvyStatus {
    // SAFETY: this function\'s contract is that of the body it calls.
    unsafe { ops::prover::prover_new::<Bn254>(zkey, len, expected_sha256, out) }
}

#[deprecated(note = "BN254 is removed in a future release; use curvy_bls12_381_prover_free")]
#[unsafe(no_mangle)]
#[must_use]
pub extern "C" fn curvy_prover_free(handle: u64) -> CurvyStatus {
    ops::prover::prover_free::<Bn254>(handle)
}

#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_prover_num_constraints"
)]
#[unsafe(no_mangle)]
#[must_use]
pub extern "C" fn curvy_prover_num_constraints(handle: u64, out: *mut u32) -> CurvyStatus {
    ops::prover::prover_num_constraints::<Bn254>(handle, out)
}

#[deprecated(note = "BN254 is removed in a future release; use curvy_bls12_381_prover_num_public")]
#[unsafe(no_mangle)]
#[must_use]
pub extern "C" fn curvy_prover_num_public(handle: u64, out: *mut u32) -> CurvyStatus {
    ops::prover::prover_num_public::<Bn254>(handle, out)
}

/// Prove from a serialised `.wtns` witness. Writes
/// `{"proof":{…},"publicSignals":["…"]}`: the snarkjs proof object and the public
/// signals as decimal strings.
///
/// # Safety
/// `wtns`/`len` must describe a readable region.
#[deprecated(note = "BN254 is removed in a future release; use curvy_bls12_381_prover_prove")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_prover_prove(
    handle: u64,
    wtns: *const u8,
    len: usize,
    out: *mut *mut c_char,
) -> CurvyStatus {
    // SAFETY: this function\'s contract is that of the body it calls.
    unsafe { ops::prover::prover_prove::<Bn254>(handle, wtns, len, out) }
}

/// # Safety
/// Both buffer pointers must describe readable regions; both sha256 pointers
/// must be NUL-terminated 64-character hex strings.
#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_resident_prover_new"
)]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_resident_prover_new(
    zkey: *const u8,
    zkey_len: usize,
    expected_zkey_sha256: *const c_char,
    graph: *const u8,
    graph_len: usize,
    expected_graph_sha256: *const c_char,
    out: *mut u64,
) -> CurvyStatus {
    // SAFETY: this function\'s contract is that of the body it calls.
    unsafe {
        ops::prover::resident_prover_new::<Bn254>(
            zkey,
            zkey_len,
            expected_zkey_sha256,
            graph,
            graph_len,
            expected_graph_sha256,
            out,
        )
    }
}

#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_resident_prover_free"
)]
#[unsafe(no_mangle)]
#[must_use]
pub extern "C" fn curvy_resident_prover_free(handle: u64) -> CurvyStatus {
    ops::prover::resident_prover_free::<Bn254>(handle)
}

/// Compile an authenticated witness graph to SAGE for resident proving.
///
/// # Safety
/// Buffer pointers must describe readable regions; hashes must be NUL-terminated
/// hex strings. `out` must be writable. Client artifact limits apply.
#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_resident_prover_new_sage"
)]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_resident_prover_new_sage(
    zkey: *const u8,
    zkey_len: usize,
    expected_zkey_sha256: *const c_char,
    graph: *const u8,
    graph_len: usize,
    expected_graph_sha256: *const c_char,
    out: *mut u64,
) -> CurvyStatus {
    // SAFETY: this function\'s contract is that of the body it calls.
    unsafe {
        ops::prover::resident_prover_new_sage::<Bn254>(
            zkey,
            zkey_len,
            expected_zkey_sha256,
            graph,
            graph_len,
            expected_graph_sha256,
            out,
        )
    }
}

/// Load a compiled SAGE cache pinned independently from its source graph.
/// The original graph file is unnecessary, but its trusted digest is required.
///
/// # Safety
/// Buffer pointers must describe readable regions; all three hashes must be
/// NUL-terminated hex strings. `out` must be writable. Client limits apply.
#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_resident_prover_new_compiled_sage"
)]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_resident_prover_new_compiled_sage(
    zkey: *const u8,
    zkey_len: usize,
    expected_zkey_sha256: *const c_char,
    program: *const u8,
    program_len: usize,
    expected_program_sha256: *const c_char,
    expected_graph_sha256: *const c_char,
    out: *mut u64,
) -> CurvyStatus {
    // SAFETY: this function\'s contract is that of the body it calls.
    unsafe {
        ops::prover::resident_prover_new_compiled_sage::<Bn254>(
            zkey,
            zkey_len,
            expected_zkey_sha256,
            program,
            program_len,
            expected_program_sha256,
            expected_graph_sha256,
            out,
        )
    }
}

#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_resident_prover_num_constraints"
)]
#[unsafe(no_mangle)]
#[must_use]
pub extern "C" fn curvy_resident_prover_num_constraints(handle: u64, out: *mut u32) -> CurvyStatus {
    ops::prover::resident_prover_num_constraints::<Bn254>(handle, out)
}

#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_resident_prover_num_public"
)]
#[unsafe(no_mangle)]
#[must_use]
pub extern "C" fn curvy_resident_prover_num_public(handle: u64, out: *mut u32) -> CurvyStatus {
    ops::prover::resident_prover_num_public::<Bn254>(handle, out)
}

/// Returns the stable developer-facing mode string (`resident`).
///
/// # Safety
/// `out` must be writable and the returned string must be released with
/// `curvy_string_free`.
#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_resident_prover_mode"
)]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_resident_prover_mode(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    // SAFETY: this function\'s contract is that of the body it calls.
    unsafe { ops::prover::resident_prover_mode::<Bn254>(handle, out) }
}

/// Returns the architecture profile string (`HAWK`).
///
/// # Safety
/// `out` must be writable and the returned string must be released with
/// `curvy_string_free`.
#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_resident_prover_profile"
)]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_resident_prover_profile(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    // SAFETY: this function\'s contract is that of the body it calls.
    unsafe { ops::prover::resident_prover_profile::<Bn254>(handle, out) }
}

/// Returns the SHA-256 of the loaded key's verifying key as 64 lowercase hex
/// characters. Compare it against the deployed verifier before submitting
/// proofs; the zkey digest pins the artifact, this pins the verifier.
///
/// # Safety
/// `out` must be writable and the returned string must be released with
/// `curvy_string_free`.
#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_resident_prover_verifying_key_digest"
)]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_resident_prover_verifying_key_digest(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    // SAFETY: this function\'s contract is that of the body it calls.
    unsafe { ops::prover::resident_prover_verifying_key_digest::<Bn254>(handle, out) }
}

/// Calculates, proves, and self-verifies without exporting the witness. Writes
/// `{"proof":{…},"publicSignals":["…"]}`: the snarkjs proof object and the public
/// signals as decimal strings.
///
/// # Safety
/// `input_json` must be a NUL-terminated UTF-8 JSON string.
#[deprecated(
    note = "BN254 is removed in a future release; use curvy_bls12_381_resident_prover_prove"
)]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_resident_prover_prove(
    handle: u64,
    input_json: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    // SAFETY: this function\'s contract is that of the body it calls.
    unsafe { ops::prover::resident_prover_prove::<Bn254>(handle, input_json, out) }
}
