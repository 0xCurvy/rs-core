//! Witness evaluation and Groth16 proving bodies over a curve's pairing.
//!
//! Calls are synchronous; hosts run expensive proving work off the UI thread.
//! Constructors authenticate artifacts against the supplied SHA-256.

use std::ffi::c_char;
use std::fmt::Write as _;

use curvy_prover::{CircomCurve, Groth16Prover, ProofBundle, ResidentGroth16Prover};
use curvy_witness::sage::FieldSageGraph;
use curvy_witness::{FieldGraph, Limits};
use zeroize::Zeroizing;

use ark_ff::PrimeField;

use super::handles::{construct, usize_out, with_handle};
use crate::abi::{
    CurvyBytes, CurvyStatus, bytes_in, bytes_out, failed, free_status, guard, invalid, str_in,
    string_out,
};
use crate::curve::Curve;
use crate::registry::Registry;

/// The handle registries of the witness graphs and provers of one pairing.
pub struct ProverRegistries<E: CircomCurve> {
    pub graphs: Registry<FieldGraph<E::ScalarField>>,
    pub provers: Registry<Groth16Prover<E>>,
    pub resident: Registry<ResidentGroth16Prover<E>>,
}

impl<E: CircomCurve> ProverRegistries<E> {
    pub const fn new() -> Self {
        Self {
            graphs: Registry::new(),
            provers: Registry::new(),
            resident: Registry::new(),
        }
    }
}

impl<E: CircomCurve> Default for ProverRegistries<E> {
    fn default() -> Self {
        Self::new()
    }
}

/// The snarkjs-compatible proof response.
fn bundle_json(bundle: &ProofBundle) -> String {
    format!(
        "{{\"proof\":{},\"publicSignals\":{}}}",
        bundle.proof_json, bundle.public_signals_json
    )
}

/// The values as a JSON array of decimal strings. A witness is private: every value
/// is formatted into one string that is allocated once and erased on drop.
fn decimals_json<F: PrimeField>(values: &[F]) -> Zeroizing<String> {
    /// The quotes, comma and 77 digits of the longest value.
    const VALUE_LEN: usize = 80;
    /// The largest power of 10 in a `u64`.
    const CHUNK: u128 = 10_000_000_000_000_000_000;
    let mut json = Zeroizing::new(String::with_capacity(values.len() * VALUE_LEN + 2));
    json.push('[');
    for (index, value) in values.iter().enumerate() {
        let mut limbs = Zeroizing::new([0_u64; 4]);
        limbs.copy_from_slice(value.into_bigint().as_ref());
        let mut chunks = Zeroizing::new([0_u64; 5]);
        let mut count = 0;
        loop {
            let mut remainder = 0_u128;
            for limb in limbs.iter_mut().rev() {
                let current = remainder << 64 | u128::from(*limb);
                *limb = (current / CHUNK) as u64;
                remainder = current % CHUNK;
            }
            chunks[count] = remainder as u64;
            count += 1;
            if *limbs == [0; 4] {
                break;
            }
        }
        if index > 0 {
            json.push(',');
        }
        json.push('"');
        write!(json, "{}", chunks[count - 1]).expect("writing to a String");
        for chunk in chunks[..count - 1].iter().rev() {
            write!(json, "{chunk:019}").expect("writing to a String");
        }
        json.push('"');
    }
    json.push(']');
    json
}

// FieldGraph

/// Selects client limits when `batch_profile` is false and batch-prover limits
/// when true.
///
/// # Safety
/// `graph`/`len` must describe a readable region; `expected_sha256` must be a
/// NUL-terminated 64-character hex string.
pub(crate) unsafe fn witness_graph_new<C: Curve>(
    graph: *const u8,
    len: usize,
    expected_sha256: *const c_char,
    batch_profile: bool,
    out: *mut u64,
) -> CurvyStatus {
    construct(
        &C::provers().graphs,
        || {
            // SAFETY: the caller's inputs, as `# Safety` states.
            let (bytes, expected) = unsafe {
                (
                    bytes_in(graph, len).map_err(|_| invalid("invalid graph buffer"))?,
                    str_in(expected_sha256)
                        .map_err(|_| invalid("invalid expected graph sha256"))?,
                )
            };
            let limits = if batch_profile {
                Limits::batch_prover()
            } else {
                Limits::client()
            };
            FieldGraph::from_bytes_with_limits(bytes, expected, limits).map_err(failed)
        },
        out,
    )
}

pub(crate) fn witness_graph_free<C: Curve>(handle: u64) -> CurvyStatus {
    guard((), || free_status(C::provers().graphs.remove(handle)))
}

pub(crate) fn witness_graph_assignment_size<C: Curve>(handle: u64, out: *mut u32) -> CurvyStatus {
    with_handle(
        out,
        &C::provers().graphs,
        handle,
        |graph| Ok(graph.assignment_size()),
        |value| usize_out(value, out),
    )
}

/// Evaluates the graph and returns the assignment as a JSON array of decimal
/// strings.
///
/// # Safety
/// `input_json` must be a NUL-terminated UTF-8 JSON string.
pub(crate) unsafe fn witness_graph_calculate<C: Curve>(
    handle: u64,
    input_json: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    with_handle(
        out,
        &C::provers().graphs,
        handle,
        |graph| {
            // SAFETY: the caller's pointers, valid as `# Safety` states.
            let input = unsafe { str_in(input_json) }.map_err(|_| invalid("invalid input json"))?;
            let assignment = Zeroizing::new(graph.calculate_json(input).map_err(failed)?);
            Ok(decimals_json(&assignment))
        },
        |mut json| string_out(std::mem::take(&mut *json), out),
    )
}

/// Evaluates the graph and returns concatenated canonical 32-byte big-endian
/// assignment field elements.
///
/// # Safety
/// `input_json` must be a NUL-terminated UTF-8 JSON string.
pub(crate) unsafe fn witness_graph_calculate_packed<C: Curve>(
    handle: u64,
    input_json: *const c_char,
    out: *mut CurvyBytes,
) -> CurvyStatus {
    with_handle(
        out,
        &C::provers().graphs,
        handle,
        |graph| {
            // SAFETY: the caller's pointers, valid as `# Safety` states.
            let input = unsafe { str_in(input_json) }.map_err(|_| invalid("invalid input json"))?;
            let assignment = Zeroizing::new(graph.calculate_json(input).map_err(failed)?);
            Ok(curvy_prover::assignment_to_packed_be(&assignment))
        },
        |packed| bytes_out(packed, out),
    )
}

// Prover for precomputed witnesses

/// # Safety
/// `zkey`/`len` must describe a readable region; `expected_sha256` must be a
/// NUL-terminated 64-character hex string.
pub(crate) unsafe fn prover_new<C: Curve>(
    zkey: *const u8,
    len: usize,
    expected_sha256: *const c_char,
    out: *mut u64,
) -> CurvyStatus {
    construct(
        &C::provers().provers,
        || {
            // SAFETY: the caller's inputs, as `# Safety` states.
            let (bytes, expected) = unsafe {
                (
                    bytes_in(zkey, len).map_err(|_| invalid("invalid zkey buffer"))?,
                    str_in(expected_sha256).map_err(|_| invalid("invalid expected zkey sha256"))?,
                )
            };
            Groth16Prover::from_zkey_bytes(bytes, expected).map_err(failed)
        },
        out,
    )
}

pub(crate) fn prover_free<C: Curve>(handle: u64) -> CurvyStatus {
    guard((), || free_status(C::provers().provers.remove(handle)))
}

pub(crate) fn prover_num_constraints<C: Curve>(handle: u64, out: *mut u32) -> CurvyStatus {
    with_handle(
        out,
        &C::provers().provers,
        handle,
        |prover| Ok(prover.num_constraints()),
        |value| usize_out(value, out),
    )
}

pub(crate) fn prover_num_public<C: Curve>(handle: u64, out: *mut u32) -> CurvyStatus {
    with_handle(
        out,
        &C::provers().provers,
        handle,
        |prover| Ok(prover.num_public()),
        |value| usize_out(value, out),
    )
}

pub(crate) unsafe fn prover_verifying_key_digest<C: Curve>(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    with_handle(
        out,
        &C::provers().provers,
        handle,
        |prover| Ok(prover.verifying_key_digest()),
        |digest| string_out(digest, out),
    )
}

/// Proves from a serialised `.wtns` witness.
///
/// # Safety
/// `wtns`/`len` must describe a readable region.
pub(crate) unsafe fn prover_prove<C: Curve>(
    handle: u64,
    wtns: *const u8,
    len: usize,
    out: *mut *mut c_char,
) -> CurvyStatus {
    with_handle(
        out,
        &C::provers().provers,
        handle,
        |prover| {
            // SAFETY: the caller's pointers, valid as `# Safety` states.
            let bytes =
                unsafe { bytes_in(wtns, len) }.map_err(|_| invalid("invalid wtns buffer"))?;
            let bundle = prover.prove_wtns(bytes).map_err(failed)?;
            Ok(bundle_json(&bundle))
        },
        |json| string_out(json, out),
    )
}

// ResidentGroth16Prover

/// # Safety
/// Both buffer pointers must describe readable regions; both sha256 pointers
/// must be NUL-terminated 64-character hex strings.
pub(crate) unsafe fn resident_prover_new<C: Curve>(
    zkey: *const u8,
    zkey_len: usize,
    expected_zkey_sha256: *const c_char,
    graph: *const u8,
    graph_len: usize,
    expected_graph_sha256: *const c_char,
    out: *mut u64,
) -> CurvyStatus {
    construct(
        &C::provers().resident,
        || {
            // SAFETY: the caller's inputs, as `# Safety` states.
            let (zkey_bytes, graph_bytes, zkey_hash, graph_hash) = unsafe {
                (
                    bytes_in(zkey, zkey_len).map_err(|_| invalid("invalid zkey buffer"))?,
                    bytes_in(graph, graph_len).map_err(|_| invalid("invalid graph buffer"))?,
                    str_in(expected_zkey_sha256)
                        .map_err(|_| invalid("invalid expected zkey sha256"))?,
                    str_in(expected_graph_sha256)
                        .map_err(|_| invalid("invalid expected graph sha256"))?,
                )
            };
            ResidentGroth16Prover::from_artifacts(zkey_bytes, zkey_hash, graph_bytes, graph_hash)
                .map_err(failed)
        },
        out,
    )
}

pub(crate) fn resident_prover_free<C: Curve>(handle: u64) -> CurvyStatus {
    guard((), || free_status(C::provers().resident.remove(handle)))
}

/// Compiles an authenticated witness graph to SAGE for resident proving.
///
/// # Safety
/// Buffer pointers must describe readable regions; hashes must be NUL-terminated
/// hex strings. `out` must be writable. Client artifact limits apply.
pub(crate) unsafe fn resident_prover_new_sage<C: Curve>(
    zkey: *const u8,
    zkey_len: usize,
    expected_zkey_sha256: *const c_char,
    graph: *const u8,
    graph_len: usize,
    expected_graph_sha256: *const c_char,
    out: *mut u64,
) -> CurvyStatus {
    construct(
        &C::provers().resident,
        || {
            // SAFETY: the caller's inputs, as `# Safety` states.
            let (zkey, graph, zkey_hash, graph_hash) = unsafe {
                (
                    bytes_in(zkey, zkey_len).map_err(|_| invalid("invalid zkey buffer"))?,
                    bytes_in(graph, graph_len).map_err(|_| invalid("invalid graph buffer"))?,
                    str_in(expected_zkey_sha256)
                        .map_err(|_| invalid("invalid expected zkey sha256"))?,
                    str_in(expected_graph_sha256)
                        .map_err(|_| invalid("invalid expected graph sha256"))?,
                )
            };
            let prover = Groth16Prover::from_zkey_bytes(zkey, zkey_hash).map_err(failed)?;
            let sage = FieldSageGraph::from_bytes(graph, graph_hash).map_err(failed)?;
            ResidentGroth16Prover::with_sage(prover, sage).map_err(failed)
        },
        out,
    )
}

/// Loads a compiled SAGE cache pinned independently from its source graph. The
/// original graph file is unnecessary, but its trusted digest is required.
///
/// # Safety
/// Buffer pointers must describe readable regions; all three hashes must be
/// NUL-terminated hex strings. `out` must be writable. Client limits apply.
// The parameters are those of the C signature.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn resident_prover_new_compiled_sage<C: Curve>(
    zkey: *const u8,
    zkey_len: usize,
    expected_zkey_sha256: *const c_char,
    program: *const u8,
    program_len: usize,
    expected_program_sha256: *const c_char,
    expected_graph_sha256: *const c_char,
    out: *mut u64,
) -> CurvyStatus {
    construct(
        &C::provers().resident,
        || {
            // SAFETY: the caller's inputs, as `# Safety` states.
            let (zkey, program, zkey_hash, program_hash, graph_hash) = unsafe {
                (
                    bytes_in(zkey, zkey_len).map_err(|_| invalid("invalid zkey buffer"))?,
                    bytes_in(program, program_len)
                        .map_err(|_| invalid("invalid program buffer"))?,
                    str_in(expected_zkey_sha256)
                        .map_err(|_| invalid("invalid expected zkey sha256"))?,
                    str_in(expected_program_sha256)
                        .map_err(|_| invalid("invalid expected program sha256"))?,
                    str_in(expected_graph_sha256)
                        .map_err(|_| invalid("invalid expected graph sha256"))?,
                )
            };
            let prover = Groth16Prover::from_zkey_bytes(zkey, zkey_hash).map_err(failed)?;
            ResidentGroth16Prover::from_compiled_sage(
                prover,
                program,
                program_hash,
                graph_hash,
                Limits::client(),
            )
            .map_err(failed)
        },
        out,
    )
}

pub(crate) fn resident_prover_num_constraints<C: Curve>(handle: u64, out: *mut u32) -> CurvyStatus {
    with_handle(
        out,
        &C::provers().resident,
        handle,
        |prover| Ok(prover.num_constraints()),
        |value| usize_out(value, out),
    )
}

pub(crate) fn resident_prover_num_public<C: Curve>(handle: u64, out: *mut u32) -> CurvyStatus {
    with_handle(
        out,
        &C::provers().resident,
        handle,
        |prover| Ok(prover.num_public()),
        |value| usize_out(value, out),
    )
}

/// The stable developer-facing mode string (`resident`).
pub(crate) unsafe fn resident_prover_mode<C: Curve>(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    with_handle(
        out,
        &C::provers().resident,
        handle,
        |prover| Ok(prover.mode().as_str().to_owned()),
        |mode| string_out(mode, out),
    )
}

/// The architecture profile string (`HAWK`).
pub(crate) unsafe fn resident_prover_profile<C: Curve>(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    with_handle(
        out,
        &C::provers().resident,
        handle,
        |prover| Ok(prover.profile().to_owned()),
        |profile| string_out(profile, out),
    )
}

/// The SHA-256 of the loaded key's verifying key as 64 lowercase hex characters.
pub(crate) unsafe fn resident_prover_verifying_key_digest<C: Curve>(
    handle: u64,
    out: *mut *mut c_char,
) -> CurvyStatus {
    with_handle(
        out,
        &C::provers().resident,
        handle,
        |prover| Ok(prover.verifying_key_digest()),
        |digest| string_out(digest, out),
    )
}

/// Calculates, proves and self-verifies without exporting the witness.
///
/// # Safety
/// `input_json` must be a NUL-terminated UTF-8 JSON string.
pub(crate) unsafe fn resident_prover_prove<C: Curve>(
    handle: u64,
    input_json: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    with_handle(
        out,
        &C::provers().resident,
        handle,
        |prover| {
            // SAFETY: the caller's pointers, valid as `# Safety` states.
            let input = unsafe { str_in(input_json) }.map_err(|_| invalid("invalid input json"))?;
            let bundle = prover.prove_json(input).map_err(failed)?;
            Ok(bundle_json(&bundle))
        },
        |json| string_out(json, out),
    )
}
