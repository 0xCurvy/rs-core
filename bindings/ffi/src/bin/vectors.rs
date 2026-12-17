//! Emits C ABI golden vectors as JSON.
//!
//! `scripts/check.sh ffi` compares this output with the same calls
//! through `curvy-wasm`. The binary calls exported FFI functions directly so it
//! also covers marshalling and ownership. The `bls12_381_` entries are the
//! BLS12-381 functions; the others are the BN254 ones and the functions of both
//! curves.
#![allow(deprecated)]

use std::ffi::{CStr, CString, c_char, c_int};

use curvy_ffi::*;

/// Calls an FFI function and takes ownership of its string output.
fn take_string(call: impl FnOnce(*mut *mut c_char) -> CurvyStatus) -> String {
    let mut out: *mut c_char = std::ptr::null_mut();
    let status = call(&mut out);
    assert_eq!(status, CurvyStatus::Ok, "FFI call failed: {}", last_error());
    assert!(!out.is_null(), "FFI call returned OK with a null string");
    let value = unsafe { CStr::from_ptr(out) }
        .to_str()
        .expect("FFI returned non-UTF-8")
        .to_owned();
    unsafe { curvy_string_free(out) };
    value
}

fn last_error() -> String {
    let ptr = curvy_last_error();
    if ptr.is_null() {
        return "(no error message)".to_string();
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned()
}

fn c(value: &str) -> CString {
    CString::new(value).expect("test input contained a NUL")
}

fn json_array(values: &[&str]) -> CString {
    c(&serde_json::to_string(values).expect("could not encode inputs"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Encodes a small integer as one packed field element.
fn field_bytes(value: u64) -> [u8; 32] {
    let mut buffer = [0_u8; 32];
    buffer[24..].copy_from_slice(&value.to_be_bytes());
    buffer
}

fn take_bytes(call: impl FnOnce(*mut CurvyBytes) -> CurvyStatus) -> Vec<u8> {
    let mut out = CurvyBytes {
        ptr: std::ptr::null_mut(),
        len: 0,
    };
    let status = call(&mut out);
    assert_eq!(status, CurvyStatus::Ok, "FFI call failed: {}", last_error());
    let value = if out.ptr.is_null() {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(out.ptr, out.len) }.to_vec()
    };
    unsafe { curvy_bytes_free(out) };
    value
}

type Report = serde_json::Map<String, serde_json::Value>;

fn main() {
    let mut report = Report::new();

    // Hashing
    let one_two_three = json_array(&["1", "2", "3"]);
    report.insert(
        "poseidon_1_2_3".into(),
        take_string(|out| unsafe { curvy_poseidon(one_two_three.as_ptr(), out) }).into(),
    );

    let single = json_array(&["42"]);
    report.insert(
        "poseidon_42".into(),
        take_string(|out| unsafe { curvy_poseidon(single.as_ptr(), out) }).into(),
    );

    report.insert(
        "sha256_bigint_1_2".into(),
        take_string(|out| unsafe { curvy_sha256_bigint(json_array(&["1", "2"]).as_ptr(), out) })
            .into(),
    );

    let (x, y, secret) = (c("1"), c("2"), c("3"));
    report.insert(
        "owner_hash".into(),
        take_string(|out| unsafe {
            curvy_owner_hash(x.as_ptr(), y.as_ptr(), secret.as_ptr(), out)
        })
        .into(),
    );

    let (owner, amount, token) = (c("7"), c("1000000"), c("5"));
    report.insert(
        "note_id".into(),
        take_string(|out| unsafe {
            curvy_note_id(owner.as_ptr(), amount.as_ptr(), token.as_ptr(), out)
        })
        .into(),
    );

    report.insert(
        "nullifier".into(),
        take_string(|out| unsafe { curvy_nullifier(secret.as_ptr(), x.as_ptr(), y.as_ptr(), out) })
            .into(),
    );

    report.insert(
        "bind_calldata_1_2_3".into(),
        take_string(|out| unsafe { curvy_bind_calldata(one_two_three.as_ptr(), out) }).into(),
    );

    // BabyJubJub and EdDSA
    // Exact 32-byte key for cross-target account parity.
    let private_key = c("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef");
    report.insert(
        "pub_from_private_key".into(),
        take_string(|out| unsafe { curvy_pub_from_private_key(private_key.as_ptr(), out) }).into(),
    );

    // Canonical scalar below the BabyJubJub subgroup order.
    let scalar = c("2736030358979909402780800718157159386076813972158567259200215660948447373040");
    report.insert(
        "pub_from_scalar".into(),
        take_string(|out| unsafe { curvy_pub_from_scalar(scalar.as_ptr(), out) }).into(),
    );

    report.insert(
        "ephemeral_pub_key".into(),
        take_string(|out| unsafe { curvy_ephemeral_pub_key(c("12345").as_ptr(), out) }).into(),
    );

    let message = c("1234567890");
    report.insert(
        "sign".into(),
        take_string(|out| unsafe { curvy_sign(message.as_ptr(), private_key.as_ptr(), out) })
            .into(),
    );

    report.insert(
        "sign_with_scalar".into(),
        take_string(|out| unsafe {
            curvy_sign_with_scalar(message.as_ptr(), scalar.as_ptr(), out)
        })
        .into(),
    );

    // Note cipher
    let (enc_amount, enc_token, shared, ekx, eky) =
        (c("1000000"), c("5"), c("999"), c("111"), c("222"));
    let encrypted = take_string(|out| unsafe {
        curvy_encrypt_amount_token(
            enc_amount.as_ptr(),
            enc_token.as_ptr(),
            shared.as_ptr(),
            ekx.as_ptr(),
            eky.as_ptr(),
            out,
        )
    });
    report.insert("encrypt_amount_token".into(), encrypted.clone().into());

    // Round-trip through decrypt so a symmetric bug can't cancel itself out.
    let pair: Vec<String> = serde_json::from_str(&encrypted).expect("encrypt returned non-JSON");
    let (cipher_amount, cipher_token) = (c(&pair[0]), c(&pair[1]));
    report.insert(
        "decrypt_amount_token".into(),
        take_string(|out| unsafe {
            curvy_decrypt_amount_token(
                cipher_amount.as_ptr(),
                cipher_token.as_ptr(),
                shared.as_ptr(),
                ekx.as_ptr(),
                eky.as_ptr(),
                out,
            )
        })
        .into(),
    );

    // Stealth
    // Use fixed private keys because `new_meta` and `send` are randomized.
    let (k, v) = (
        c("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
        c("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"),
    );
    report.insert(
        "get_meta".into(),
        take_string(|out| unsafe { curvy_get_meta(k.as_ptr(), v.as_ptr(), out) }).into(),
    );

    // Notes-tree geometry
    report.insert("notes_tree_depth".into(), curvy_notes_tree_depth().into());
    report.insert(
        "notes_tree_version".into(),
        curvy_notes_tree_version().into(),
    );
    report.insert(
        "notes_shard_height".into(),
        curvy_notes_shard_height().into(),
    );
    report.insert("notes_shard_size".into(), curvy_notes_shard_size().into());

    // Merkle tree
    // Covers Poseidon, zero hashes, and packed field encoding.
    let mut tree: u64 = 0;
    assert_eq!(curvy_merkle_new(8, &mut tree), CurvyStatus::Ok);
    for leaf in 1_u64..=5 {
        let bytes = field_bytes(leaf);
        let mut index: u32 = 0;
        assert_eq!(
            unsafe { curvy_merkle_insert(tree, bytes.as_ptr(), bytes.len(), &mut index) },
            CurvyStatus::Ok,
            "merkle insert failed: {}",
            last_error()
        );
    }
    report.insert(
        "merkle_root_depth8_leaves1to5".into(),
        hex(&take_bytes(|out| curvy_merkle_root(tree, out))).into(),
    );

    let mut proof: u64 = 0;
    let leaf3 = field_bytes(3);
    assert_eq!(
        unsafe { curvy_merkle_proof(tree, leaf3.as_ptr(), leaf3.len(), &mut proof) },
        CurvyStatus::Ok
    );
    report.insert(
        "merkle_proof_leaf3_siblings".into(),
        hex(&take_bytes(|out| curvy_proof_siblings(proof, out))).into(),
    );

    // Verify the proof instead of comparing two self-consistent outputs.
    let siblings = take_bytes(|out| curvy_proof_siblings(proof, out));
    let root = take_bytes(|out| curvy_merkle_root(tree, out));
    let mut valid: c_int = 0;
    assert_eq!(
        unsafe {
            curvy_verify_merkle_proof(
                8,
                leaf3.as_ptr(),
                leaf3.len(),
                2,
                siblings.as_ptr(),
                siblings.len(),
                root.as_ptr(),
                root.len(),
                &mut valid,
            )
        },
        CurvyStatus::Ok
    );
    report.insert("merkle_proof_verifies".into(), (valid == 1).into());
    curvy_proof_free(proof);
    report.insert(
        "merkle_next_leaf_frontier_depth8_leaves1to5".into(),
        hex(&take_bytes(|out| {
            curvy_merkle_next_leaf_frontier(tree, out)
        }))
        .into(),
    );
    let pending: Vec<u8> = (6_u64..=7).flat_map(field_bytes).collect();
    report.insert(
        "merkle_bound_pending_commitment_batch4_ids6to7".into(),
        take_string(|out| unsafe {
            curvy_merkle_build_bound_pending_commitment(
                tree,
                4,
                pending.as_ptr(),
                pending.len(),
                out,
            )
        })
        .into(),
    );
    curvy_merkle_free(tree);

    // Sharded notes tree
    let mut sharded: u64 = 0;
    assert_eq!(curvy_sharded_new(10, 2, &mut sharded), CurvyStatus::Ok);
    let packed: Vec<u8> = (1_u64..=9).flat_map(field_bytes).collect();
    assert_eq!(
        unsafe { curvy_sharded_append_many(sharded, packed.as_ptr(), packed.len()) },
        CurvyStatus::Ok,
        "sharded append failed: {}",
        last_error()
    );
    report.insert(
        "sharded_root_depth10_shard2_9notes".into(),
        hex(&take_bytes(|out| curvy_sharded_root(sharded, out))).into(),
    );
    let mut completed: u32 = 0;
    assert_eq!(
        curvy_sharded_completed_shard_count(sharded, &mut completed),
        CurvyStatus::Ok
    );
    report.insert("sharded_completed_shard_count".into(), completed.into());
    curvy_sharded_free(sharded);

    // Frontier
    let mut frontier: u64 = 0;
    assert_eq!(curvy_frontier_new(10, 2, &mut frontier), CurvyStatus::Ok);
    let _ = take_bytes(|out| unsafe {
        curvy_frontier_append_many(frontier, packed.as_ptr(), packed.len(), out)
    });
    report.insert(
        "frontier_root_depth10_shard2_9notes".into(),
        hex(&take_bytes(|out| curvy_frontier_root(frontier, out))).into(),
    );
    report.insert(
        "frontier_next_leaf_frontier_depth10_shard2_9notes".into(),
        hex(&take_bytes(|out| {
            curvy_frontier_next_leaf_frontier(frontier, out)
        }))
        .into(),
    );
    let pending: Vec<u8> = (10_u64..=12).flat_map(field_bytes).collect();
    report.insert(
        "frontier_bound_pending_commitment_batch4_ids10to12".into(),
        take_string(|out| unsafe {
            curvy_frontier_build_bound_pending_commitment(
                frontier,
                4,
                pending.as_ptr(),
                pending.len(),
                out,
            )
        })
        .into(),
    );
    curvy_frontier_free(frontier);

    bls12_381(&mut report);

    report.insert(
        "version".into(),
        take_string(|out| curvy_version(out)).into(),
    );

    println!(
        "{}",
        serde_json::to_string_pretty(&report).expect("could not encode report")
    );
}

/// The BLS12-381 generator of G1.
const G1_X: &str = "3685416753713387016781088315183077757961620795782546409894578378688607592378376318836054947676345821548104185464507";
const G1_Y: &str = "1339506544944476473020471379941921221584933875938349620426543736416511423956333506472724655353366534992391756441569";
/// A point of `y^2 = x^3 + 4` outside the prime-order subgroup.
const G1_ORDER_3: &str = "0.2";
const STEALTH_VECTORS: &str =
    include_str!("../../../../crates/core/testdata/stealth_bls12_381_vectors.json");

fn flag(call: impl FnOnce(*mut c_int) -> CurvyStatus) -> bool {
    let mut valid: c_int = -1;
    assert_eq!(call(&mut valid), CurvyStatus::Ok, "{}", last_error());
    assert!(valid == 0 || valid == 1);
    valid == 1
}

/// The BLS12-381 entries of the report.
fn bls12_381(report: &mut Report) {
    // Hashing
    let one_two_three = json_array(&["1", "2", "3"]);
    report.insert(
        "bls12_381_poseidon_1_2_3".into(),
        take_string(|out| unsafe { curvy_bls12_381_poseidon(one_two_three.as_ptr(), out) }).into(),
    );
    let single = json_array(&["42"]);
    report.insert(
        "bls12_381_poseidon_42".into(),
        take_string(|out| unsafe { curvy_bls12_381_poseidon(single.as_ptr(), out) }).into(),
    );
    let (x, y, secret) = (c("1"), c("2"), c("3"));
    report.insert(
        "bls12_381_owner_hash".into(),
        take_string(|out| unsafe {
            curvy_bls12_381_owner_hash(x.as_ptr(), y.as_ptr(), secret.as_ptr(), out)
        })
        .into(),
    );
    let (owner, amount, token) = (c("7"), c("1000000"), c("5"));
    report.insert(
        "bls12_381_note_id".into(),
        take_string(|out| unsafe {
            curvy_bls12_381_note_id(owner.as_ptr(), amount.as_ptr(), token.as_ptr(), out)
        })
        .into(),
    );
    report.insert(
        "bls12_381_nullifier".into(),
        take_string(|out| unsafe {
            curvy_bls12_381_nullifier(secret.as_ptr(), x.as_ptr(), y.as_ptr(), out)
        })
        .into(),
    );
    report.insert(
        "bls12_381_bind_calldata_1_2_3".into(),
        take_string(|out| unsafe { curvy_bls12_381_bind_calldata(one_two_three.as_ptr(), out) })
            .into(),
    );

    // Jubjub and EdDSA
    let private_key = c("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef");
    report.insert(
        "bls12_381_pub_from_private_key".into(),
        take_string(|out| unsafe {
            curvy_bls12_381_pub_from_private_key(private_key.as_ptr(), out)
        })
        .into(),
    );
    let scalar = c("2736030358979909402780800718157159386076813972158567259200215660948447373040");
    let public =
        take_string(|out| unsafe { curvy_bls12_381_pub_from_scalar(scalar.as_ptr(), out) });
    report.insert("bls12_381_pub_from_scalar".into(), public.clone().into());
    let message = c("1234567890");
    report.insert(
        "bls12_381_sign".into(),
        take_string(|out| unsafe {
            curvy_bls12_381_sign(message.as_ptr(), private_key.as_ptr(), out)
        })
        .into(),
    );
    let signature = take_string(|out| unsafe {
        curvy_bls12_381_sign_with_scalar(message.as_ptr(), scalar.as_ptr(), out)
    });
    report.insert(
        "bls12_381_sign_with_scalar".into(),
        signature.clone().into(),
    );

    // Verify the signature with the public key the scalar derives, not a
    // value both sides print.
    let strings = |json: &str| -> Vec<CString> {
        serde_json::from_str::<Vec<String>>(json)
            .expect("a JSON array of strings")
            .iter()
            .map(|value| c(value))
            .collect()
    };
    let (public, signature) = (strings(&public), strings(&signature));
    let verify = |message: &CString| {
        flag(|out| unsafe {
            curvy_bls12_381_verify_signature(
                message.as_ptr(),
                public[0].as_ptr(),
                public[1].as_ptr(),
                signature[0].as_ptr(),
                signature[1].as_ptr(),
                signature[2].as_ptr(),
                out,
            )
        })
    };
    report.insert("bls12_381_verify_signature".into(), verify(&message).into());
    report.insert(
        "bls12_381_verify_signature_wrong_message".into(),
        verify(&c("1234567891")).into(),
    );

    // Note cipher
    let (enc_amount, enc_token, shared, ekx, eky) =
        (c("1000000"), c("5"), c("999"), c(G1_X), c(G1_Y));
    let encrypted = take_string(|out| unsafe {
        curvy_bls12_381_encrypt_amount_token(
            enc_amount.as_ptr(),
            enc_token.as_ptr(),
            shared.as_ptr(),
            ekx.as_ptr(),
            eky.as_ptr(),
            out,
        )
    });
    report.insert(
        "bls12_381_encrypt_amount_token".into(),
        encrypted.clone().into(),
    );
    let pair: Vec<String> = serde_json::from_str(&encrypted).expect("encrypt returned non-JSON");
    let (cipher_amount, cipher_token) = (c(&pair[0]), c(&pair[1]));
    report.insert(
        "bls12_381_decrypt_amount_token".into(),
        take_string(|out| unsafe {
            curvy_bls12_381_decrypt_amount_token(
                cipher_amount.as_ptr(),
                cipher_token.as_ptr(),
                shared.as_ptr(),
                ekx.as_ptr(),
                eky.as_ptr(),
                out,
            )
        })
        .into(),
    );

    // Stealth
    let (k, v) = (
        c("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
        c("0edcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"),
    );
    let meta = take_string(|out| unsafe { curvy_bls12_381_get_meta(k.as_ptr(), v.as_ptr(), out) });
    report.insert("bls12_381_get_meta".into(), meta.clone().into());
    let meta: Vec<String> = serde_json::from_str(&meta).expect("get_meta returned non-JSON");
    let spend_key = c(&meta[2]);
    report.insert(
        "bls12_381_shared_secret".into(),
        take_string(|out| unsafe { curvy_bls12_381_shared_secret(spend_key.as_ptr(), out) }).into(),
    );
    let generator = c(&format!("{G1_X}.{G1_Y}"));
    let order_3 = c(G1_ORDER_3);
    report.insert(
        "bls12_381_is_valid_g1_point_generator".into(),
        (unsafe { curvy_bls12_381_is_valid_g1_point(generator.as_ptr()) } == 1).into(),
    );
    report.insert(
        "bls12_381_is_valid_g1_point_order_3".into(),
        (unsafe { curvy_bls12_381_is_valid_g1_point(order_3.as_ptr()) } == 1).into(),
    );
    let (gx, gy) = (c(G1_X), c(G1_Y));
    let limbs = take_string(|out| unsafe {
        curvy_bls12_381_encode_ephemeral_key(gx.as_ptr(), gy.as_ptr(), out)
    });
    report.insert(
        "bls12_381_encode_ephemeral_key".into(),
        limbs.clone().into(),
    );
    let limbs: Vec<String> = serde_json::from_str(&limbs).expect("encode returned non-JSON");
    let (hi, lo) = (c(&limbs[0]), c(&limbs[1]));
    report.insert(
        "bls12_381_decode_ephemeral_key".into(),
        take_string(|out| unsafe {
            curvy_bls12_381_decode_ephemeral_key(hi.as_ptr(), lo.as_ptr(), out)
        })
        .into(),
    );

    // Scans of the committed announcements, which are not random.
    let vectors: serde_json::Value =
        serde_json::from_str(STEALTH_VECTORS).expect("the stealth vectors are JSON");
    let case = &vectors["scan"][0];
    let text = |value: &serde_json::Value| value.as_str().expect("a string").to_string();
    let list = |value: &serde_json::Value| c(&serde_json::to_string(value).expect("encodable"));
    let (scan_k, scan_v) = (c(&text(&case["k"])), c(&text(&case["v"])));
    let (rs, tags) = (list(&case["Rs"]), list(&case["viewTags"]));
    report.insert(
        "bls12_381_scan".into(),
        take_string(|out| unsafe {
            curvy_bls12_381_scan(
                scan_k.as_ptr(),
                scan_v.as_ptr(),
                rs.as_ptr(),
                tags.as_ptr(),
                out,
            )
        })
        .into(),
    );
    let scan_meta = take_string(|out| unsafe {
        curvy_bls12_381_get_meta(scan_k.as_ptr(), scan_v.as_ptr(), out)
    });
    let scan_meta: Vec<String> =
        serde_json::from_str(&scan_meta).expect("get_meta returned non-JSON");
    let scan_spend_key = c(&scan_meta[2]);
    report.insert(
        "bls12_381_viewer_scan".into(),
        take_string(|out| unsafe {
            curvy_bls12_381_viewer_scan(
                scan_v.as_ptr(),
                scan_spend_key.as_ptr(),
                rs.as_ptr(),
                tags.as_ptr(),
                out,
            )
        })
        .into(),
    );

    // Merkle tree
    let mut tree: u64 = 0;
    assert_eq!(curvy_bls12_381_merkle_new(8, &mut tree), CurvyStatus::Ok);
    for leaf in 1_u64..=5 {
        let bytes = field_bytes(leaf);
        let mut index: u32 = 0;
        assert_eq!(
            unsafe { curvy_bls12_381_merkle_insert(tree, bytes.as_ptr(), bytes.len(), &mut index) },
            CurvyStatus::Ok,
            "merkle insert failed: {}",
            last_error()
        );
    }
    report.insert(
        "bls12_381_merkle_root_depth8_leaves1to5".into(),
        hex(&take_bytes(|out| curvy_bls12_381_merkle_root(tree, out))).into(),
    );
    let mut proof: u64 = 0;
    let leaf3 = field_bytes(3);
    assert_eq!(
        unsafe { curvy_bls12_381_merkle_proof(tree, leaf3.as_ptr(), leaf3.len(), &mut proof) },
        CurvyStatus::Ok
    );
    let siblings = take_bytes(|out| curvy_bls12_381_proof_siblings(proof, out));
    report.insert(
        "bls12_381_merkle_proof_leaf3_siblings".into(),
        hex(&siblings).into(),
    );
    let root = take_bytes(|out| curvy_bls12_381_merkle_root(tree, out));
    let verifies = flag(|out| unsafe {
        curvy_bls12_381_verify_merkle_proof(
            8,
            leaf3.as_ptr(),
            leaf3.len(),
            2,
            siblings.as_ptr(),
            siblings.len(),
            root.as_ptr(),
            root.len(),
            out,
        )
    });
    report.insert("bls12_381_merkle_proof_verifies".into(), verifies.into());
    curvy_bls12_381_proof_free(proof);
    report.insert(
        "bls12_381_merkle_next_leaf_frontier_depth8_leaves1to5".into(),
        hex(&take_bytes(|out| {
            curvy_bls12_381_merkle_next_leaf_frontier(tree, out)
        }))
        .into(),
    );
    let pending: Vec<u8> = (6_u64..=7).flat_map(field_bytes).collect();
    report.insert(
        "bls12_381_merkle_bound_pending_commitment_batch4_ids6to7".into(),
        take_string(|out| unsafe {
            curvy_bls12_381_merkle_build_bound_pending_commitment(
                tree,
                4,
                pending.as_ptr(),
                pending.len(),
                out,
            )
        })
        .into(),
    );
    curvy_bls12_381_merkle_free(tree);

    // Sharded notes tree
    let mut sharded: u64 = 0;
    assert_eq!(
        curvy_bls12_381_sharded_new(10, 2, &mut sharded),
        CurvyStatus::Ok
    );
    let packed: Vec<u8> = (1_u64..=9).flat_map(field_bytes).collect();
    assert_eq!(
        unsafe { curvy_bls12_381_sharded_append_many(sharded, packed.as_ptr(), packed.len()) },
        CurvyStatus::Ok,
        "sharded append failed: {}",
        last_error()
    );
    report.insert(
        "bls12_381_sharded_root_depth10_shard2_9notes".into(),
        hex(&take_bytes(|out| {
            curvy_bls12_381_sharded_root(sharded, out)
        }))
        .into(),
    );
    let mut completed: u32 = 0;
    assert_eq!(
        curvy_bls12_381_sharded_completed_shard_count(sharded, &mut completed),
        CurvyStatus::Ok
    );
    report.insert(
        "bls12_381_sharded_completed_shard_count".into(),
        completed.into(),
    );
    curvy_bls12_381_sharded_free(sharded);

    // Frontier
    let mut frontier: u64 = 0;
    assert_eq!(
        curvy_bls12_381_frontier_new(10, 2, &mut frontier),
        CurvyStatus::Ok
    );
    let _ = take_bytes(|out| unsafe {
        curvy_bls12_381_frontier_append_many(frontier, packed.as_ptr(), packed.len(), out)
    });
    report.insert(
        "bls12_381_frontier_root_depth10_shard2_9notes".into(),
        hex(&take_bytes(|out| {
            curvy_bls12_381_frontier_root(frontier, out)
        }))
        .into(),
    );
    report.insert(
        "bls12_381_frontier_next_leaf_frontier_depth10_shard2_9notes".into(),
        hex(&take_bytes(|out| {
            curvy_bls12_381_frontier_next_leaf_frontier(frontier, out)
        }))
        .into(),
    );
    let pending: Vec<u8> = (10_u64..=12).flat_map(field_bytes).collect();
    report.insert(
        "bls12_381_frontier_bound_pending_commitment_batch4_ids10to12".into(),
        take_string(|out| unsafe {
            curvy_bls12_381_frontier_build_bound_pending_commitment(
                frontier,
                4,
                pending.as_ptr(),
                pending.len(),
                out,
            )
        })
        .into(),
    );
    curvy_bls12_381_frontier_free(frontier);
}
