//! BLS12-381 witness evaluation and Groth16 proving through the C ABI: the
//! committed fixture is proven with both provers and every proof is verified
//! against snarkjs's verification key.

mod common;
#[path = "../../../crates/prover/tests/common/snarkjs_bls12_381.rs"]
mod snarkjs;

use std::ffi::c_char;

use ark_bls12_381::Bls12_381;
use ark_groth16::{Groth16, prepare_verifying_key};
use common::*;
use curvy_core::bls12_381::field::{fr_to_be_32, fr_to_dec};
use curvy_ffi::*;
use curvy_witness::wire::{FIELD_BLS12_381_FR, FORMAT_VERSION_V1, HEADER_SIZE, MAGIC};
use curvy_witness::{FieldGraph, Limits};
use serde_json::Value;

const OK: CurvyStatus = CurvyStatus::Ok;
const INVALID: CurvyStatus = CurvyStatus::InvalidArgument;
const ERROR: CurvyStatus = CurvyStatus::Error;
const BAD_HANDLE: CurvyStatus = CurvyStatus::InvalidHandle;

const ZKEY: &[u8] = include_bytes!("../../../crates/prover/testdata/bls12-381/fixture.zkey");
const ZKEY_SHA256: &str = "d68b16b09429c080600b98c00227476021b6fc1f6fa33d0c16baa1709dd51503";
const GRAPH: &[u8] =
    include_bytes!("../../../crates/prover/testdata/bls12-381/fixture.graph.v1.bin");
const GRAPH_SHA256: &str = "64b3aa3ffdfd48b8010418bdf151ad73d2a26313aa7f4526e03d03642210f6c5";
const GRAPH_V2: &[u8] =
    include_bytes!("../../../crates/prover/testdata/bls12-381/fixture.graph.v2.bin");
const GRAPH_V2_SHA256: &str = "03e1172abc10244307673b7c26fcd42c61f29f620a7c448529d46c24ab5fa531";
const WTNS: &[u8] = include_bytes!("../../../crates/prover/testdata/bls12-381/fixture.wtns");
const VK_JSON: &str = include_str!("../../../crates/prover/testdata/bls12-381/fixture.vk.json");
const SNARKJS_PUBLIC: &str =
    include_str!("../../../crates/prover/testdata/bls12-381/snarkjs-public.json");
const VERIFYING_KEY_DIGEST: &str =
    "b9a201f161c8c400a6a155c98728b83d0196702ba74ef4569a76057ef0ded688";
const INPUT: &str = r#"{"x":"3","y":"11"}"#;

const BN254_ZKEY: &[u8] = include_bytes!("../../../crates/prover/testdata/multiplier.zkey");
const BN254_ZKEY_SHA256: &str = "320819c1761ecd5edc2d0f6978889457ea402e28d984c42b29153d0f7e81b21f";

/// The BN254 multiplier circuit's witness graph.
fn bn254_graph() -> Vec<u8> {
    let fnv1a = |value: &str| {
        value.bytes().fold(0xCBF29CE484222325_u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x100000001B3)
        })
    };
    let mut graph = Vec::new();
    graph.extend_from_slice(b"CVYWIT01");
    graph.extend_from_slice(&1_u16.to_le_bytes());
    graph.extend_from_slice(&1_u16.to_le_bytes());
    graph.extend_from_slice(&64_u32.to_le_bytes());
    graph.extend_from_slice(&[0_u8; 32]);
    for count in [4_u32, 4, 2, 3] {
        graph.extend_from_slice(&count.to_le_bytes());
    }
    for input in 0_u32..=2 {
        graph.push(0);
        graph.extend_from_slice(&input.to_le_bytes());
    }
    graph.push(2);
    graph.push(0);
    graph.extend_from_slice(&1_u32.to_le_bytes());
    graph.extend_from_slice(&2_u32.to_le_bytes());
    for signal in [0_u32, 3, 1, 2] {
        graph.extend_from_slice(&signal.to_le_bytes());
    }
    for (name, signal) in [("a", 1_u32), ("b", 2_u32)] {
        graph.extend_from_slice(&fnv1a(name).to_le_bytes());
        graph.extend_from_slice(&signal.to_le_bytes());
        graph.extend_from_slice(&1_u32.to_le_bytes());
    }
    graph
}

fn pin(hex: &str) -> std::ffi::CString {
    c(hex)
}

fn graph_new(bytes: &[u8], sha: &std::ffi::CString, batch: bool) -> Result<u64, Refusal> {
    handle_call(|out| unsafe {
        curvy_bls12_381_witness_graph_new(bytes.as_ptr(), bytes.len(), sha.as_ptr(), batch, out)
    })
}

fn prover_new(zkey: &[u8], sha: &std::ffi::CString) -> Result<u64, Refusal> {
    handle_call(|out| unsafe {
        curvy_bls12_381_prover_new(zkey.as_ptr(), zkey.len(), sha.as_ptr(), out)
    })
}

fn resident_new(
    zkey: &[u8],
    zkey_sha: &std::ffi::CString,
    graph: &[u8],
    graph_sha: &std::ffi::CString,
) -> Result<u64, Refusal> {
    handle_call(|out| unsafe {
        curvy_bls12_381_resident_prover_new(
            zkey.as_ptr(),
            zkey.len(),
            zkey_sha.as_ptr(),
            graph.as_ptr(),
            graph.len(),
            graph_sha.as_ptr(),
            out,
        )
    })
}

fn resident_new_sage(
    zkey: &[u8],
    zkey_sha: &std::ffi::CString,
    graph: &[u8],
    graph_sha: &std::ffi::CString,
) -> Result<u64, Refusal> {
    handle_call(|out| unsafe {
        curvy_bls12_381_resident_prover_new_sage(
            zkey.as_ptr(),
            zkey.len(),
            zkey_sha.as_ptr(),
            graph.as_ptr(),
            graph.len(),
            graph_sha.as_ptr(),
            out,
        )
    })
}

fn resident_new_compiled_sage(
    zkey: &[u8],
    zkey_sha: &std::ffi::CString,
    program: &[u8],
    program_sha: &std::ffi::CString,
    graph_sha: &std::ffi::CString,
) -> Result<u64, Refusal> {
    handle_call(|out| unsafe {
        curvy_bls12_381_resident_prover_new_compiled_sage(
            zkey.as_ptr(),
            zkey.len(),
            zkey_sha.as_ptr(),
            program.as_ptr(),
            program.len(),
            program_sha.as_ptr(),
            graph_sha.as_ptr(),
            out,
        )
    })
}

fn resident_prove(handle: u64, input: &str) -> Result<String, Refusal> {
    let input = c(input);
    string_call(|out| unsafe { curvy_bls12_381_resident_prover_prove(handle, input.as_ptr(), out) })
}

/// Verifies a `{"proof", "publicSignals"}` response under snarkjs's verifying key
/// and checks its public signals are snarkjs's.
fn assert_verifies(response: &str) {
    let response: Value = json(response);
    assert_eq!(response["publicSignals"], json(SNARKJS_PUBLIC));
    let proof = snarkjs::proof(&response["proof"]);
    let signals = snarkjs::publics(&response["publicSignals"]);
    let pvk = prepare_verifying_key(&snarkjs::verifying_key(VK_JSON));
    assert!(Groth16::<Bls12_381>::verify_proof(&pvk, &proof, &signals).unwrap());
    // The same proof under another statement does not verify.
    let mut other = signals.clone();
    other[1] += ark_bls12_381::Fr::from(1_u64);
    assert!(!Groth16::<Bls12_381>::verify_proof(&pvk, &proof, &other).unwrap());
}

fn assignment() -> Vec<ark_bls12_381::Fr> {
    curvy_prover::bls12_381::read_wtns(WTNS).expect("fixture witness")
}

#[test]
fn a_witness_graph_evaluates_the_fixture_circuit() {
    let sha = pin(GRAPH_SHA256);
    let graph = graph_new(GRAPH, &sha, false).unwrap();
    assert_eq!(
        u32_call(|out| curvy_bls12_381_witness_graph_assignment_size(graph, out)).unwrap(),
        12
    );
    let input = c(INPUT);
    let decimals = string_call(|out| unsafe {
        curvy_bls12_381_witness_graph_calculate(graph, input.as_ptr(), out)
    })
    .unwrap();
    let expected: Vec<String> = assignment().iter().map(fr_to_dec).collect();
    assert_eq!(
        serde_json::from_str::<Vec<String>>(&decimals).unwrap(),
        expected
    );
    assert_eq!(expected[0], "1");
    assert_eq!(expected[2], "40");
    let packed = bytes_call(|out| unsafe {
        curvy_bls12_381_witness_graph_calculate_packed(graph, input.as_ptr(), out)
    })
    .unwrap();
    let expected_packed: Vec<u8> = assignment().iter().flat_map(fr_to_be_32).collect();
    assert_eq!(packed, expected_packed);

    // A failed evaluation neither writes its output nor echoes the input.
    let bad = c(r#"{"x":"PRIVATE_SENTINEL!","y":"11"}"#);
    let message = assert_refused(
        string_call(|out| unsafe {
            curvy_bls12_381_witness_graph_calculate(graph, bad.as_ptr(), out)
        }),
        ERROR,
    );
    assert!(!message.contains("PRIVATE_SENTINEL"));
    let missing = c("not json");
    assert_refused(
        bytes_call(|out| unsafe {
            curvy_bls12_381_witness_graph_calculate_packed(graph, missing.as_ptr(), out)
        }),
        ERROR,
    );
    assert_eq!(curvy_bls12_381_witness_graph_free(graph), OK);
}

#[test]
fn batch_profile_selects_the_wider_limit_budget() {
    let over_client = u32::try_from(Limits::client().nodes + 1).expect("fits u32");
    assert!((over_client as usize) <= Limits::batch_prover().nodes);
    let mut header = Vec::with_capacity(HEADER_SIZE as usize);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&FORMAT_VERSION_V1.to_le_bytes());
    header.extend_from_slice(&FIELD_BLS12_381_FR.to_le_bytes());
    header.extend_from_slice(&HEADER_SIZE.to_le_bytes());
    header.extend_from_slice(&[7_u8; 32]);
    header.extend_from_slice(&over_client.to_le_bytes());
    for count in [2_u32, 1, 2] {
        header.extend_from_slice(&count.to_le_bytes());
    }
    assert_eq!(header.len(), HEADER_SIZE as usize);
    let sha = sha256_hex(&header);

    let client = assert_refused(graph_new(&header, &sha, false), ERROR);
    let batch = assert_refused(graph_new(&header, &sha, true), ERROR);
    assert_ne!(client, batch, "batch_profile was ignored: {client}");
    assert!(
        client.contains(&Limits::client().nodes.to_string()),
        "{client}"
    );
    assert!(
        !batch.contains(&Limits::client().nodes.to_string()),
        "{batch}"
    );
}

/// A SIGNET version-2 graph loads exactly when the decoder it links accepts
/// version 2.
#[test]
fn version_2_graphs_load_only_with_the_signet_v2_feature() {
    let sha = pin(GRAPH_V2_SHA256);
    let decoder_accepts =
        FieldGraph::<ark_bls12_381::Fr>::from_bytes(GRAPH_V2, GRAPH_V2_SHA256).is_ok();
    if cfg!(feature = "signet-v2") {
        assert!(
            decoder_accepts,
            "the signet-v2 feature did not reach the decoder"
        );
    }
    let result = graph_new(GRAPH_V2, &sha, false);
    if decoder_accepts {
        let graph = result.unwrap();
        let input = c(INPUT);
        let decimals = string_call(|out| unsafe {
            curvy_bls12_381_witness_graph_calculate(graph, input.as_ptr(), out)
        })
        .unwrap();
        let expected: Vec<String> = assignment().iter().map(fr_to_dec).collect();
        assert_eq!(
            serde_json::from_str::<Vec<String>>(&decimals).unwrap(),
            expected
        );
        assert_eq!(curvy_bls12_381_witness_graph_free(graph), OK);
    } else {
        let message = assert_refused(result, ERROR);
        assert!(message.contains("format version 2"), "{message}");
    }
}

#[test]
fn the_prover_proves_a_snarkjs_witness_and_the_proof_verifies() {
    let prover = prover_new(ZKEY, &pin(ZKEY_SHA256)).unwrap();
    assert_eq!(
        u32_call(|out| curvy_bls12_381_prover_num_constraints(prover, out)).unwrap(),
        9
    );
    assert_eq!(
        u32_call(|out| curvy_bls12_381_prover_num_public(prover, out)).unwrap(),
        3
    );
    assert_eq!(
        string_call(|out| unsafe { curvy_bls12_381_prover_verifying_key_digest(prover, out) })
            .unwrap(),
        VERIFYING_KEY_DIGEST
    );
    let response = string_call(|out| unsafe {
        curvy_bls12_381_prover_prove(prover, WTNS.as_ptr(), WTNS.len(), out)
    })
    .unwrap();
    assert!(response.contains(r#""curve":"bls12381""#));
    assert_verifies(&response);

    // Proofs are randomised: a second proof differs and also verifies.
    let again = string_call(|out| unsafe {
        curvy_bls12_381_prover_prove(prover, WTNS.as_ptr(), WTNS.len(), out)
    })
    .unwrap();
    assert_ne!(response, again);
    assert_verifies(&again);

    // An unsatisfied witness, truncated witness and garbage are failures.
    let mut unsatisfied = WTNS.to_vec();
    let last = unsatisfied.len() - 1;
    unsatisfied[last - 8] ^= 1;
    for bad in [
        &unsatisfied[..],
        &WTNS[..WTNS.len() - 1],
        &[0_u8; 16][..],
        &[][..],
    ] {
        assert_refused(
            string_call(|out| unsafe {
                curvy_bls12_381_prover_prove(prover, bad.as_ptr(), bad.len(), out)
            }),
            ERROR,
        );
    }
    assert_refused(
        string_call(|out| unsafe {
            curvy_bls12_381_prover_prove(prover, std::ptr::null(), 12, out)
        }),
        INVALID,
    );
    assert_eq!(curvy_bls12_381_prover_free(prover), OK);
}

#[test]
fn resident_provers_prove_from_input_json_with_the_graph_and_with_sage() {
    let zkey_pin = pin(ZKEY_SHA256);
    let graph_pin = pin(GRAPH_SHA256);
    let sage = curvy_witness::bls12_381::SageGraph::from_bytes(GRAPH, GRAPH_SHA256).unwrap();
    let program = sage.to_compiled_bytes().unwrap();
    let program_pin = sha256_hex(&program);

    let provers = [
        (
            "graph",
            resident_new(ZKEY, &zkey_pin, GRAPH, &graph_pin).unwrap(),
        ),
        (
            "SAGE",
            resident_new_sage(ZKEY, &zkey_pin, GRAPH, &graph_pin).unwrap(),
        ),
        (
            "compiled SAGE",
            resident_new_compiled_sage(ZKEY, &zkey_pin, &program, &program_pin, &graph_pin)
                .unwrap(),
        ),
    ];
    for (name, prover) in provers {
        assert_eq!(
            string_call(|out| unsafe { curvy_bls12_381_resident_prover_mode(prover, out) })
                .unwrap(),
            "resident",
            "{name}"
        );
        assert_eq!(
            string_call(|out| unsafe { curvy_bls12_381_resident_prover_profile(prover, out) })
                .unwrap(),
            "HAWK"
        );
        assert_eq!(
            string_call(|out| unsafe {
                curvy_bls12_381_resident_prover_verifying_key_digest(prover, out)
            })
            .unwrap(),
            VERIFYING_KEY_DIGEST
        );
        assert_eq!(
            u32_call(|out| curvy_bls12_381_resident_prover_num_constraints(prover, out)).unwrap(),
            9
        );
        assert_eq!(
            u32_call(|out| curvy_bls12_381_resident_prover_num_public(prover, out)).unwrap(),
            3
        );
        assert_verifies(&resident_prove(prover, INPUT).unwrap());

        // A failed evaluation is an error, does not echo the input and leaves the
        // prover usable.
        let message = assert_refused(
            resident_prove(prover, r#"{"x":"PRIVATE_SENTINEL!","y":"11"}"#),
            ERROR,
        );
        assert!(!message.contains("PRIVATE_SENTINEL"), "{name}: {message}");
        assert_refused(resident_prove(prover, "not json"), ERROR);
        assert_verifies(&resident_prove(prover, INPUT).unwrap());
        assert_eq!(curvy_bls12_381_resident_prover_free(prover), OK, "{name}");
    }
}

/// Each loader checks its pins and refuses artifacts that are not its own.
#[test]
fn constructors_refuse_wrong_pins_and_malformed_artifacts() {
    let (zkey_pin, graph_pin, wrong) = (pin(ZKEY_SHA256), pin(GRAPH_SHA256), wrong_pin());
    let sage = curvy_witness::bls12_381::SageGraph::from_bytes(GRAPH, GRAPH_SHA256).unwrap();
    let program = sage.to_compiled_bytes().unwrap();
    let program_pin = sha256_hex(&program);

    // Pins: wrong, short, uppercase of the right digest is still the digest.
    assert_refused(prover_new(ZKEY, &wrong), ERROR);
    assert_refused(prover_new(ZKEY, &pin("abcd")), ERROR);
    assert_refused(graph_new(GRAPH, &wrong, false), ERROR);
    assert_refused(resident_new(ZKEY, &wrong, GRAPH, &graph_pin), ERROR);
    assert_refused(resident_new(ZKEY, &zkey_pin, GRAPH, &wrong), ERROR);
    assert_refused(resident_new_sage(ZKEY, &wrong, GRAPH, &graph_pin), ERROR);
    assert_refused(resident_new_sage(ZKEY, &zkey_pin, GRAPH, &wrong), ERROR);
    assert_refused(
        resident_new_compiled_sage(ZKEY, &zkey_pin, &program, &wrong, &graph_pin),
        ERROR,
    );
    assert_refused(
        resident_new_compiled_sage(ZKEY, &zkey_pin, &program, &program_pin, &wrong),
        ERROR,
    );
    assert_refused(
        resident_new_compiled_sage(ZKEY, &wrong, &program, &program_pin, &graph_pin),
        ERROR,
    );

    // BN254 artifacts under their own correct pins.
    let (bn_zkey_pin, bn254_graph) = (pin(BN254_ZKEY_SHA256), bn254_graph());
    let bn_graph_pin = sha256_hex(&bn254_graph);
    assert_refused(prover_new(BN254_ZKEY, &bn_zkey_pin), ERROR);
    assert_refused(graph_new(&bn254_graph, &bn_graph_pin, false), ERROR);
    assert_refused(graph_new(&bn254_graph, &bn_graph_pin, true), ERROR);
    assert_refused(
        resident_new(BN254_ZKEY, &bn_zkey_pin, GRAPH, &graph_pin),
        ERROR,
    );
    assert_refused(
        resident_new(ZKEY, &zkey_pin, &bn254_graph, &bn_graph_pin),
        ERROR,
    );
    assert_refused(
        resident_new(BN254_ZKEY, &bn_zkey_pin, &bn254_graph, &bn_graph_pin),
        ERROR,
    );
    assert_refused(
        resident_new_sage(BN254_ZKEY, &bn_zkey_pin, GRAPH, &graph_pin),
        ERROR,
    );
    assert_refused(
        resident_new_sage(ZKEY, &zkey_pin, &bn254_graph, &bn_graph_pin),
        ERROR,
    );
    // A BN254 program can only be compiled with that curve.
    #[cfg(feature = "bn254")]
    {
        let bn254_program = curvy_witness::sage::FieldSageGraph::<ark_bn254::Fr>::from_bytes(
            &bn254_graph,
            std::str::from_utf8(bn_graph_pin.as_bytes()).unwrap(),
        )
        .unwrap()
        .to_compiled_bytes()
        .unwrap();
        assert_refused(
            resident_new_compiled_sage(
                ZKEY,
                &zkey_pin,
                &bn254_program,
                &sha256_hex(&bn254_program),
                &bn_graph_pin,
            ),
            ERROR,
        );
    }
    // Garbage whose digest is pinned.
    let garbage = vec![0xa5_u8; 4096];
    assert_refused(prover_new(&garbage, &sha256_hex(&garbage)), ERROR);
    assert_refused(graph_new(&garbage, &sha256_hex(&garbage), false), ERROR);
    let truncated = &ZKEY[..ZKEY.len() / 2];
    assert_refused(prover_new(truncated, &sha256_hex(truncated)), ERROR);

    // Null buffers and null pins are the caller's mistake, and register nothing.
    assert_refused(
        handle_call(|out| unsafe {
            curvy_bls12_381_prover_new(std::ptr::null(), 64, zkey_pin.as_ptr(), out)
        }),
        INVALID,
    );
    assert_refused(
        handle_call(|out| unsafe {
            curvy_bls12_381_prover_new(ZKEY.as_ptr(), ZKEY.len(), std::ptr::null(), out)
        }),
        INVALID,
    );
    assert_refused(
        handle_call(|out| unsafe {
            curvy_bls12_381_witness_graph_new(
                GRAPH.as_ptr(),
                GRAPH.len(),
                std::ptr::null(),
                false,
                out,
            )
        }),
        INVALID,
    );
    assert_eq!(
        unsafe {
            curvy_bls12_381_prover_new(
                ZKEY.as_ptr(),
                ZKEY.len(),
                zkey_pin.as_ptr(),
                std::ptr::null_mut(),
            )
        },
        INVALID
    );
    assert_eq!(
        unsafe {
            curvy_bls12_381_resident_prover_new(
                ZKEY.as_ptr(),
                ZKEY.len(),
                zkey_pin.as_ptr(),
                GRAPH.as_ptr(),
                GRAPH.len(),
                graph_pin.as_ptr(),
                std::ptr::null_mut(),
            )
        },
        INVALID
    );
    assert_eq!(last_error(), "null output pointer");
}

/// A prover of one kind is unknown to the functions of the others, and a freed
/// one to all.
#[test]
fn prover_handles_belong_to_their_type_and_are_released_once() {
    let graph = graph_new(GRAPH, &pin(GRAPH_SHA256), false).unwrap();
    let prover = prover_new(ZKEY, &pin(ZKEY_SHA256)).unwrap();
    let resident = resident_new(ZKEY, &pin(ZKEY_SHA256), GRAPH, &pin(GRAPH_SHA256)).unwrap();
    let handles = [graph, prover, resident];
    let frees: [extern "C" fn(u64) -> CurvyStatus; 3] = [
        curvy_bls12_381_witness_graph_free,
        curvy_bls12_381_prover_free,
        curvy_bls12_381_resident_prover_free,
    ];
    for (owner, free) in frees.iter().enumerate() {
        for (position, handle) in handles.iter().enumerate() {
            if position != owner {
                assert_eq!(free(*handle), BAD_HANDLE);
            }
        }
    }
    assert_refused(
        u32_call(|out| curvy_bls12_381_prover_num_public(graph, out)),
        BAD_HANDLE,
    );
    assert_refused(
        u32_call(|out| curvy_bls12_381_resident_prover_num_public(prover, out)),
        BAD_HANDLE,
    );
    assert_refused(resident_prove(prover, INPUT), BAD_HANDLE);
    assert_refused(
        string_call(|out| unsafe {
            curvy_bls12_381_prover_prove(resident, WTNS.as_ptr(), WTNS.len(), out)
        }),
        BAD_HANDLE,
    );
    for (free, handle) in frees.iter().zip(handles) {
        assert_eq!(free(handle), OK);
        assert_eq!(free(handle), BAD_HANDLE);
    }
    assert_refused(resident_prove(resident, INPUT), BAD_HANDLE);
    assert_refused(
        u32_call(|out| curvy_bls12_381_witness_graph_assignment_size(graph, out)),
        BAD_HANDLE,
    );
    assert!(last_error().contains("unknown or freed handle"));
}

#[test]
fn a_rejected_constructor_strands_no_handle_and_outputs_support_unaligned_storage() {
    const REJECTED: u64 = 200;
    let first = graph_new(GRAPH, &pin(GRAPH_SHA256), false).unwrap();
    for _ in 0..REJECTED {
        assert_refused(graph_new(GRAPH, &wrong_pin(), false), ERROR);
        assert_eq!(
            unsafe {
                curvy_bls12_381_witness_graph_new(
                    GRAPH.as_ptr(),
                    GRAPH.len(),
                    pin(GRAPH_SHA256).as_ptr(),
                    false,
                    std::ptr::null_mut(),
                )
            },
            INVALID
        );
    }
    let second = graph_new(GRAPH, &pin(GRAPH_SHA256), false).unwrap();
    assert!(
        second - first < 100,
        "rejected constructors stranded handles"
    );

    let mut storage = [0_u8; 40];
    let base = storage.as_mut_ptr();
    let offset = usize::from((base as usize).is_multiple_of(8));
    let handle_out = unsafe { base.add(offset) }.cast::<u64>();
    assert!(!(handle_out as usize).is_multiple_of(8));
    assert_eq!(
        unsafe {
            curvy_bls12_381_witness_graph_new(
                GRAPH.as_ptr(),
                GRAPH.len(),
                pin(GRAPH_SHA256).as_ptr(),
                false,
                handle_out,
            )
        },
        OK
    );
    let graph = unsafe { std::ptr::read_unaligned(handle_out) };
    let count_offset = 17 + usize::from((base as usize + 17).is_multiple_of(4));
    let count_out = unsafe { base.add(count_offset) }.cast::<u32>();
    assert!(!(count_out as usize).is_multiple_of(4));
    assert_eq!(
        curvy_bls12_381_witness_graph_assignment_size(graph, count_out),
        OK
    );
    assert_eq!(unsafe { std::ptr::read_unaligned(count_out) }, 12);
    let string_out = unsafe { base.add(offset) }.cast::<*mut c_char>();
    let input = c(INPUT);
    assert_eq!(
        unsafe { curvy_bls12_381_witness_graph_calculate(graph, input.as_ptr(), string_out) },
        OK
    );
    unsafe { curvy_string_free(std::ptr::read_unaligned(string_out)) };
    for handle in [first, second, graph] {
        assert_eq!(curvy_bls12_381_witness_graph_free(handle), OK);
    }
}
