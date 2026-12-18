//! The BN254 and BLS12-381 exports side by side: handles, snapshots and
//! artifacts of one curve are refused by the other, and only the BN254 inputs are
//! reduced.
#![allow(deprecated)]

mod common;

use std::ffi::c_char;

use common::*;
use curvy_ffi::*;

const OK: CurvyStatus = CurvyStatus::Ok;
const INVALID: CurvyStatus = CurvyStatus::InvalidArgument;
const BAD_HANDLE: CurvyStatus = CurvyStatus::InvalidHandle;

const ZKEY: &[u8] = include_bytes!("../../../crates/prover/testdata/bls12-381/fixture.zkey");
const GRAPH: &[u8] =
    include_bytes!("../../../crates/prover/testdata/bls12-381/fixture.graph.v1.bin");
const BN254_ZKEY: &[u8] = include_bytes!("../../../crates/prover/testdata/multiplier.zkey");
const BN254_ZKEY_SHA256: &str = "320819c1761ecd5edc2d0f6978889457ea402e28d984c42b29153d0f7e81b21f";
const ZKEY_SHA256: &str = "d68b16b09429c080600b98c00227476021b6fc1f6fa33d0c16baa1709dd51503";

type Free = extern "C" fn(u64) -> CurvyStatus;
type Count = extern "C" fn(u64, *mut u32) -> CurvyStatus;

/// A BN254 handle of each type, a BLS12-381 handle of each, and the functions of
/// the two curves that release and read them.
struct Pair {
    name: &'static str,
    bn254: u64,
    bls12_381: u64,
    free_bn254: Free,
    free_bls12_381: Free,
}

fn count(call: Count, handle: u64) -> Result<u32, Refusal> {
    u32_call(|out| call(handle, out))
}

fn prover_new(bls: bool) -> u64 {
    let (zkey, pin) = if bls {
        (ZKEY, ZKEY_SHA256)
    } else {
        (BN254_ZKEY, BN254_ZKEY_SHA256)
    };
    let pin = c(pin);
    handle_call(|out| unsafe {
        if bls {
            curvy_bls12_381_prover_new(zkey.as_ptr(), zkey.len(), pin.as_ptr(), out)
        } else {
            curvy_prover_new(zkey.as_ptr(), zkey.len(), pin.as_ptr(), out)
        }
    })
    .unwrap()
}

fn pairs() -> Vec<Pair> {
    let graph_pin = sha256_hex(GRAPH);
    let seed = [4_u8; 32];
    vec![
        Pair {
            name: "merkle",
            bn254: handle_call(|out| curvy_merkle_new(8, out)).unwrap(),
            bls12_381: handle_call(|out| curvy_bls12_381_merkle_new(8, out)).unwrap(),
            free_bn254: curvy_merkle_free,
            free_bls12_381: curvy_bls12_381_merkle_free,
        },
        Pair {
            name: "ordered",
            bn254: handle_call(|out| curvy_ordered_new(8, out)).unwrap(),
            bls12_381: handle_call(|out| curvy_bls12_381_ordered_new(8, out)).unwrap(),
            free_bn254: curvy_ordered_free,
            free_bls12_381: curvy_bls12_381_ordered_free,
        },
        Pair {
            name: "sharded",
            bn254: handle_call(|out| curvy_sharded_new(8, 2, out)).unwrap(),
            bls12_381: handle_call(|out| curvy_bls12_381_sharded_new(8, 2, out)).unwrap(),
            free_bn254: curvy_sharded_free,
            free_bls12_381: curvy_bls12_381_sharded_free,
        },
        Pair {
            name: "frontier",
            bn254: handle_call(|out| curvy_frontier_new(8, 2, out)).unwrap(),
            bls12_381: handle_call(|out| curvy_bls12_381_frontier_new(8, 2, out)).unwrap(),
            free_bn254: curvy_frontier_free,
            free_bls12_381: curvy_bls12_381_frontier_free,
        },
        Pair {
            name: "proof",
            bn254: {
                let tree = handle_call(|out| curvy_merkle_new(8, out)).unwrap();
                let leaf = packed_u64([1]);
                assert_eq!(
                    u32_call(|out| unsafe { curvy_merkle_insert(tree, leaf.as_ptr(), 32, out) })
                        .unwrap(),
                    0
                );
                handle_call(|out| curvy_merkle_proof_at(tree, 0, out)).unwrap()
            },
            bls12_381: {
                let tree = handle_call(|out| curvy_bls12_381_merkle_new(8, out)).unwrap();
                let leaf = packed_u64([1]);
                assert_eq!(
                    u32_call(|out| unsafe {
                        curvy_bls12_381_merkle_insert(tree, leaf.as_ptr(), 32, out)
                    })
                    .unwrap(),
                    0
                );
                handle_call(|out| curvy_bls12_381_merkle_proof_at(tree, 0, out)).unwrap()
            },
            free_bn254: curvy_proof_free,
            free_bls12_381: curvy_bls12_381_proof_free,
        },
        Pair {
            name: "seed signer",
            bn254: handle_call(|out| unsafe { curvy_seed_signer_new(seed.as_ptr(), 32, out) })
                .unwrap(),
            bls12_381: handle_call(|out| unsafe {
                curvy_bls12_381_seed_signer_new(seed.as_ptr(), 32, out)
            })
            .unwrap(),
            free_bn254: curvy_seed_signer_free,
            free_bls12_381: curvy_bls12_381_seed_signer_free,
        },
        Pair {
            name: "scalar signer",
            bn254: handle_call(|out| unsafe {
                curvy_scalar_signer_new(decimal_le("7").as_ptr(), 32, out)
            })
            .unwrap(),
            bls12_381: handle_call(|out| unsafe {
                curvy_bls12_381_scalar_signer_new(decimal_le("7").as_ptr(), 32, out)
            })
            .unwrap(),
            free_bn254: curvy_scalar_signer_free,
            free_bls12_381: curvy_bls12_381_scalar_signer_free,
        },
        Pair {
            name: "spend secret",
            bn254: handle_call(|out| unsafe {
                curvy_spend_secret_from_bytes(field_be("7").as_ptr(), 32, out)
            })
            .unwrap(),
            bls12_381: handle_call(|out| unsafe {
                curvy_bls12_381_spend_secret_from_bytes(field_be("7").as_ptr(), 32, out)
            })
            .unwrap(),
            free_bn254: curvy_spend_secret_free,
            free_bls12_381: curvy_bls12_381_spend_secret_free,
        },
        Pair {
            name: "nullifier key",
            bn254: handle_call(|out| unsafe {
                curvy_nullifier_key_from_bytes(field_be("7").as_ptr(), 32, out)
            })
            .unwrap(),
            bls12_381: handle_call(|out| unsafe {
                curvy_bls12_381_nullifier_key_from_bytes(field_be("7").as_ptr(), 32, out)
            })
            .unwrap(),
            free_bn254: curvy_nullifier_key_free,
            free_bls12_381: curvy_bls12_381_nullifier_key_free,
        },
        Pair {
            name: "prover",
            bn254: prover_new(false),
            bls12_381: prover_new(true),
            free_bn254: curvy_prover_free,
            free_bls12_381: curvy_bls12_381_prover_free,
        },
        Pair {
            name: "witness graph",
            bn254: {
                // The BN254 multiplier graph of the boundary tests, by header.
                let graph = bn254_multiplier_graph();
                let pin = sha256_hex(&graph);
                handle_call(|out| unsafe {
                    curvy_witness_graph_new(graph.as_ptr(), graph.len(), pin.as_ptr(), false, out)
                })
                .unwrap()
            },
            bls12_381: handle_call(|out| unsafe {
                curvy_bls12_381_witness_graph_new(
                    GRAPH.as_ptr(),
                    GRAPH.len(),
                    graph_pin.as_ptr(),
                    false,
                    out,
                )
            })
            .unwrap(),
            free_bn254: curvy_witness_graph_free,
            free_bls12_381: curvy_bls12_381_witness_graph_free,
        },
    ]
}

fn bn254_multiplier_graph() -> Vec<u8> {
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

/// A handle one curve made is unknown to the other curve's release function, and
/// releasing it there changes nothing.
#[test]
fn a_handle_of_one_curve_is_unknown_to_the_other() {
    for pair in pairs() {
        assert_ne!(pair.bn254, pair.bls12_381, "{}", pair.name);
        assert_eq!(
            (pair.free_bls12_381)(pair.bn254),
            BAD_HANDLE,
            "{}",
            pair.name
        );
        assert_eq!(
            (pair.free_bn254)(pair.bls12_381),
            BAD_HANDLE,
            "{}",
            pair.name
        );
        assert!(last_error().contains("unknown, freed, or wrong-type handle"));
        // Both are still alive for their own curve.
        assert_eq!((pair.free_bn254)(pair.bn254), OK, "{}", pair.name);
        assert_eq!((pair.free_bls12_381)(pair.bls12_381), OK, "{}", pair.name);
    }
}

#[test]
fn reads_and_writes_through_a_handle_of_the_other_curve_are_refused() {
    let bn254_merkle = handle_call(|out| curvy_merkle_new(8, out)).unwrap();
    let bls_merkle = handle_call(|out| curvy_bls12_381_merkle_new(8, out)).unwrap();
    let leaf = packed_u64([1]);
    assert_refused(
        count(curvy_bls12_381_merkle_depth, bn254_merkle),
        BAD_HANDLE,
    );
    assert_refused(count(curvy_merkle_depth, bls_merkle), BAD_HANDLE);
    assert_refused(
        u32_call(|out| unsafe {
            curvy_bls12_381_merkle_insert(bn254_merkle, leaf.as_ptr(), 32, out)
        }),
        BAD_HANDLE,
    );
    assert_refused(
        u32_call(|out| unsafe { curvy_merkle_insert(bls_merkle, leaf.as_ptr(), 32, out) }),
        BAD_HANDLE,
    );
    assert_refused(
        bytes_call(|out| curvy_bls12_381_merkle_root(bn254_merkle, out)),
        BAD_HANDLE,
    );
    assert_refused(
        bytes_call(|out| curvy_merkle_root(bls_merkle, out)),
        BAD_HANDLE,
    );
    // Neither tree changed.
    assert_eq!(count(curvy_merkle_leaf_count, bn254_merkle).unwrap(), 0);
    assert_eq!(
        count(curvy_bls12_381_merkle_leaf_count, bls_merkle).unwrap(),
        0
    );

    let bn254_signer =
        handle_call(|out| unsafe { curvy_seed_signer_new([4_u8; 32].as_ptr(), 32, out) }).unwrap();
    let bls_signer =
        handle_call(|out| unsafe { curvy_bls12_381_seed_signer_new([4_u8; 32].as_ptr(), 32, out) })
            .unwrap();
    assert_refused(
        strings_call(|out| unsafe { curvy_bls12_381_seed_signer_public_key(bn254_signer, out) }),
        BAD_HANDLE,
    );
    assert_refused(
        strings_call(|out| unsafe { curvy_seed_signer_public_key(bls_signer, out) }),
        BAD_HANDLE,
    );

    let account = handle_call(|out| unsafe {
        curvy_account_secret_from_device_copy([9_u8; 32].as_ptr(), 32, out)
    })
    .unwrap();
    let bn254_secret =
        handle_call(|out| unsafe { curvy_spend_secret_from_account_secret(account, out) }).unwrap();
    let bls_secret = handle_call(|out| unsafe {
        curvy_bls12_381_spend_secret_from_account_secret(account, out)
    })
    .unwrap();
    assert_refused(
        string_call(|out| unsafe { curvy_bls12_381_spend_secret_pk_hash(bn254_secret, out) }),
        BAD_HANDLE,
    );
    assert_refused(
        string_call(|out| unsafe { curvy_spend_secret_pk_hash(bls_secret, out) }),
        BAD_HANDLE,
    );
    // One spend secret, two fields: the bytes agree, the hashes do not.
    assert_eq!(
        bytes_call(|out| unsafe { curvy_spend_secret_to_bytes(bn254_secret, out) }).unwrap(),
        bytes_call(|out| unsafe { curvy_bls12_381_spend_secret_to_bytes(bls_secret, out) })
            .unwrap()
    );
    assert_ne!(
        string_call(|out| unsafe { curvy_spend_secret_pk_hash(bn254_secret, out) }).unwrap(),
        string_call(|out| unsafe { curvy_bls12_381_spend_secret_pk_hash(bls_secret, out) })
            .unwrap()
    );
    let bn254_key =
        handle_call(|out| unsafe { curvy_spend_secret_nullifier_key(bn254_secret, out) }).unwrap();
    let bls_key =
        handle_call(|out| unsafe { curvy_bls12_381_spend_secret_nullifier_key(bls_secret, out) })
            .unwrap();
    let note_id = c("1");
    assert_refused(
        string_call(|out| unsafe {
            curvy_bls12_381_nullifier_key_nullifier(bn254_key, note_id.as_ptr(), out)
        }),
        BAD_HANDLE,
    );
    assert_refused(
        string_call(|out| unsafe { curvy_nullifier_key_nullifier(bls_key, note_id.as_ptr(), out) }),
        BAD_HANDLE,
    );

    assert_eq!(curvy_merkle_free(bn254_merkle), OK);
    assert_eq!(curvy_bls12_381_merkle_free(bls_merkle), OK);
    assert_eq!(curvy_seed_signer_free(bn254_signer), OK);
    assert_eq!(curvy_bls12_381_seed_signer_free(bls_signer), OK);
    assert_eq!(curvy_nullifier_key_free(bn254_key), OK);
    assert_eq!(curvy_bls12_381_nullifier_key_free(bls_key), OK);
    assert_eq!(curvy_spend_secret_free(bn254_secret), OK);
    assert_eq!(curvy_bls12_381_spend_secret_free(bls_secret), OK);
    assert_eq!(curvy_account_secret_free(account), OK);
}

/// A persisted snapshot carries its field: the other curve's restore refuses it.
#[test]
fn snapshots_of_the_other_field_are_refused() {
    let leaves = packed_u64(1..=5);
    let bn254 = handle_call(|out| curvy_sharded_new(8, 2, out)).unwrap();
    let bls = handle_call(|out| curvy_bls12_381_sharded_new(8, 2, out)).unwrap();
    assert_eq!(
        unsafe { curvy_sharded_append_many(bn254, leaves.as_ptr(), leaves.len()) },
        OK
    );
    assert_eq!(
        unsafe { curvy_bls12_381_sharded_append_many(bls, leaves.as_ptr(), leaves.len()) },
        OK
    );
    let bn254_snapshot = bytes_call(|out| curvy_sharded_snapshot(bn254, out)).unwrap();
    let bls_snapshot = bytes_call(|out| curvy_bls12_381_sharded_snapshot(bls, out)).unwrap();
    assert_ne!(bn254_snapshot, bls_snapshot);

    let restore_bls = |snapshot: &[u8]| {
        handle_call(|out| unsafe {
            curvy_bls12_381_sharded_restore(snapshot.as_ptr(), snapshot.len(), out)
        })
    };
    let restore_bn254 = |snapshot: &[u8]| {
        handle_call(|out| unsafe { curvy_sharded_restore(snapshot.as_ptr(), snapshot.len(), out) })
    };
    assert_refused(restore_bls(&bn254_snapshot), CurvyStatus::Error);
    assert_refused(restore_bn254(&bls_snapshot), CurvyStatus::Error);
    assert_eq!(
        curvy_bls12_381_sharded_free(restore_bls(&bls_snapshot).unwrap()),
        OK
    );
    assert_eq!(
        curvy_sharded_free(restore_bn254(&bn254_snapshot).unwrap()),
        OK
    );

    let bn254_frontier = handle_call(|out| curvy_frontier_new(8, 2, out)).unwrap();
    let bls_frontier = handle_call(|out| curvy_bls12_381_frontier_new(8, 2, out)).unwrap();
    let frontier_snapshots = [
        bytes_call(|out| curvy_frontier_snapshot(bn254_frontier, out)).unwrap(),
        bytes_call(|out| curvy_bls12_381_frontier_snapshot(bls_frontier, out)).unwrap(),
    ];
    assert_ne!(frontier_snapshots[0], frontier_snapshots[1]);
    assert_refused(
        handle_call(|out| unsafe {
            curvy_bls12_381_frontier_restore(
                frontier_snapshots[0].as_ptr(),
                frontier_snapshots[0].len(),
                out,
            )
        }),
        CurvyStatus::Error,
    );
    assert_refused(
        handle_call(|out| unsafe {
            curvy_frontier_restore(
                frontier_snapshots[1].as_ptr(),
                frontier_snapshots[1].len(),
                out,
            )
        }),
        CurvyStatus::Error,
    );
}

#[test]
fn proving_artifacts_of_the_other_curve_are_refused() {
    let (bn254_pin, bls_pin) = (c(BN254_ZKEY_SHA256), c(ZKEY_SHA256));
    assert_refused(
        handle_call(|out| unsafe {
            curvy_prover_new(ZKEY.as_ptr(), ZKEY.len(), bls_pin.as_ptr(), out)
        }),
        CurvyStatus::Error,
    );
    let graph_pin = sha256_hex(GRAPH);
    assert_refused(
        handle_call(|out| unsafe {
            curvy_witness_graph_new(GRAPH.as_ptr(), GRAPH.len(), graph_pin.as_ptr(), false, out)
        }),
        CurvyStatus::Error,
    );
    assert_refused(
        handle_call(|out| unsafe {
            curvy_resident_prover_new(
                BN254_ZKEY.as_ptr(),
                BN254_ZKEY.len(),
                bn254_pin.as_ptr(),
                GRAPH.as_ptr(),
                GRAPH.len(),
                graph_pin.as_ptr(),
                out,
            )
        }),
        CurvyStatus::Error,
    );
    assert_refused(
        handle_call(|out| unsafe {
            curvy_resident_prover_new_sage(
                BN254_ZKEY.as_ptr(),
                BN254_ZKEY.len(),
                bn254_pin.as_ptr(),
                GRAPH.as_ptr(),
                GRAPH.len(),
                graph_pin.as_ptr(),
                out,
            )
        }),
        CurvyStatus::Error,
    );
}

/// The BN254 functions reduce a field input and accept any signed decimal; the
/// BLS12-381 functions refuse every one of those.
#[test]
fn only_the_bn254_functions_reduce_their_inputs() {
    let bn254 = |inputs: &[&str]| {
        let inputs = json_array(inputs);
        string_call(|out| unsafe { curvy_poseidon(inputs.as_ptr(), out) })
    };
    let bls = |inputs: &[&str]| {
        let inputs = json_array(inputs);
        string_call(|out| unsafe { curvy_bls12_381_poseidon(inputs.as_ptr(), out) })
    };
    let bn254_plus_five =
        "21888242871839275222246405745257275088548364400416034343698204186575808495622";
    assert_eq!(bn254(&[bn254_plus_five]).unwrap(), bn254(&["5"]).unwrap());
    assert_eq!(
        bn254(&["-1"]).unwrap(),
        bn254(&["21888242871839275222246405745257275088548364400416034343698204186575808495616"])
            .unwrap()
    );
    assert_eq!(bn254(&["01"]).unwrap(), bn254(&["1"]).unwrap());
    // The BN254 modulus is a canonical BLS12-381 element, and is not zero there.
    assert_ne!(bls(&[BN254_R]).unwrap(), bls(&["0"]).unwrap());
    assert_eq!(bn254(&[BN254_R]).unwrap(), bn254(&["0"]).unwrap());
    let r_plus_five =
        "52435875175126190479447740508185965837690552500527637822603658699938581184518";
    for input in [r_plus_five, "-1", "01", R] {
        assert!(bn254(&[input]).is_ok(), "{input}");
        assert_refused(bls(&[input]), INVALID);
    }
    // The same function of the two curves hashes differently.
    assert_ne!(bn254(&["1", "2"]).unwrap(), bls(&["1", "2"]).unwrap());
}

#[test]
fn the_curve_independent_exports_do_not_depend_on_the_curve() {
    let one_two = json_array(&["1", "2"]);
    let hash = string_call(|out| unsafe { curvy_sha256_bigint(one_two.as_ptr(), out) }).unwrap();
    assert!(hash.len() >= 70);
    let secp = c(
        "55066263022277343669578718895168534326250603453777594175500187360389116729240.32670510020758816978083085130507043184471273380659243275938904335757337482424",
    );
    assert_eq!(unsafe { curvy_is_valid_secp256k1_point(secp.as_ptr()) }, 1);
    let mut version: *mut c_char = std::ptr::null_mut();
    assert_eq!(curvy_version(&mut version), OK);
    unsafe { curvy_string_free(version) };
    assert_eq!(curvy_init(), OK);
}
