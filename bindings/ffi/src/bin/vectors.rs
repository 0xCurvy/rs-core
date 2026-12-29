//! Emits C ABI golden vectors as JSON.
//!
//! `scripts/check.sh ffi` compares this output with the same calls
//! through `curvy-wasm`. The binary calls exported FFI functions directly so it
//! also covers marshalling and ownership. The `bls12_381_` entries are the
//! BLS12-381 functions; the others are the BN254 ones and the functions of both
//! curves.
#![allow(deprecated)]

use std::ffi::{CStr, CString, c_char, c_int};

use curvy_core::bls12_381::field::{Bls12381Fr, fr_to_be_32};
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

/// A payment and a withdrawal of two notes of an account in a tree of its own, and a
/// recovery of a portal of the account.
fn spend_vectors(report: &mut Report) {
    fn handle(call: impl FnOnce(*mut u64) -> CurvyStatus) -> u64 {
        let mut handle = 0;
        assert_eq!(call(&mut handle), CurvyStatus::Ok);
        handle
    }
    let ok = |status| assert_eq!(status, CurvyStatus::Ok);
    let proof = c(
        r#"{"pi_a":["1","2","1"],"pi_b":[["3","4"],["5","6"],["1","0"]],"pi_c":["7","8","1"],"protocol":"groth16","curve":"bls12381"}"#,
    );
    let (pool, to) = ([0x44_u8; 20], [0xc0_u8; 20]);
    let secrets = [[1_u8; 32], [2_u8; 32]];
    let amounts = [c("400"), c("600")];

    let account =
        handle(|out| unsafe { curvy_account_secret_from_device_copy([9; 32].as_ptr(), 32, out) });
    let key = handle(|out| unsafe { curvy_bls12_381_spend_key_from_account_secret(account, out) });
    let own = c(&take_string(|out| unsafe {
        curvy_bls12_381_spend_key_pk_hash(key, out)
    }));
    let tree = handle(|out| unsafe { curvy_bls12_381_notes_mmr_new(out) });
    for (secret, amount) in secrets.iter().zip(&amounts) {
        let owner = c(&take_string(|out| unsafe {
            curvy_bls12_381_hash_ownership_owner_hash(own.as_ptr(), secret.as_ptr(), 32, out)
        }));
        let note_id = take_string(|out| unsafe {
            curvy_bls12_381_hash_ownership_note_id(owner.as_ptr(), amount.as_ptr(), 7, out)
        });
        let note_id = Bls12381Fr::try_from_dec(&note_id).expect("a note id");
        let note_id = fr_to_be_32(note_id.as_fr());
        let mut first = 0;
        ok(unsafe { curvy_bls12_381_notes_mmr_append(tree, note_id.as_ptr(), 32, &mut first) });
    }
    let root = take_bytes(|out| unsafe { curvy_bls12_381_notes_mmr_root_at(tree, 2, out) });
    let build = |size| {
        let builder = handle(|out| unsafe {
            curvy_bls12_381_spend_builder_new(
                key,
                11_155_111,
                pool.as_ptr(),
                pool.len(),
                1,
                size,
                7,
                root.as_ptr(),
                root.len(),
                out,
            )
        });
        for ((secret, amount), leaf) in secrets.iter().zip(&amounts).zip(0..) {
            let path =
                take_bytes(|out| unsafe { curvy_bls12_381_notes_mmr_path(tree, leaf, 2, out) });
            ok(unsafe {
                curvy_bls12_381_spend_builder_add_input(
                    builder,
                    secret.as_ptr(),
                    secret.len(),
                    amount.as_ptr(),
                    path.as_ptr(),
                    path.len(),
                )
            });
        }
        builder
    };
    let described = |spend| {
        vec![
            hex(&take_bytes(|out| unsafe {
                curvy_bls12_381_spend_nullifiers(spend, out)
            })),
            hex(&take_bytes(|out| unsafe {
                curvy_bls12_381_spend_effects(spend, out)
            })),
            hex(&take_bytes(|out| unsafe {
                curvy_bls12_381_spend_id(spend, out)
            })),
            hex(&take_bytes(|out| unsafe {
                curvy_bls12_381_spend_public_signals(spend, out)
            })),
            hex(&take_bytes(|out| unsafe {
                curvy_bls12_381_spend_proof_bytes(spend, proof.as_ptr(), 1, 77, out)
            })),
            take_string(|out| unsafe { curvy_bls12_381_spend_circuit_input(spend, out) }),
        ]
    };
    let list = |values: Vec<String>| serde_json::to_string(&values).expect("encode strings");

    let payment = build(5);
    let payee = c("42");
    for (slot, owner, fill, amount) in [(0, &payee, 3_u8, "500"), (2, &own, 4, "499")] {
        let amount = c(amount);
        take_bytes(|out| unsafe {
            curvy_bls12_381_spend_builder_set_output(
                payment,
                slot,
                owner.as_ptr(),
                [fill; 32].as_ptr(),
                32,
                amount.as_ptr(),
                out,
            )
        });
    }
    ok(unsafe {
        curvy_bls12_381_spend_builder_set_fee_note(payment, [5; 32].as_ptr(), 32, c"1".as_ptr())
    });
    for (slot, len) in [(0_u32, 24), (2, 1592), (3, 1592)] {
        let record = vec![slot as u8; len];
        ok(unsafe {
            curvy_bls12_381_spend_builder_set_record(payment, slot, record.as_ptr(), len)
        });
    }
    let mut values = vec![take_string(|out| unsafe {
        curvy_bls12_381_spend_builder_protocol_fee(payment, 2, out)
    })];
    let fee_owner = c("43");
    values.extend(described(handle(|out| unsafe {
        curvy_bls12_381_spend_builder_aggregation(payment, 2, fee_owner.as_ptr(), out)
    })));
    report.insert("bls12_381_spend_payment".into(), list(values).into());

    let network_fee = c("5");
    let withdrawal = handle(|out| unsafe {
        curvy_bls12_381_spend_builder_withdrawal(
            build(2),
            to.as_ptr(),
            to.len(),
            network_fee.as_ptr(),
            50_000,
            out,
        )
    });
    report.insert(
        "bls12_381_spend_withdrawal".into(),
        list(described(withdrawal)).into(),
    );

    let recovery = handle(|out| unsafe {
        curvy_bls12_381_portal_recovery_new(
            key,
            [3; 32].as_ptr(),
            32,
            42161,
            [0x12; 20].as_ptr(),
            20,
            [0xee; 20].as_ptr(),
            20,
            [0xbe; 20].as_ptr(),
            20,
            out,
        )
    });
    let values = vec![
        take_string(|out| unsafe { curvy_bls12_381_portal_recovery_owner_hash(recovery, out) }),
        hex(&take_bytes(|out| unsafe {
            curvy_bls12_381_portal_recovery_public_signals(recovery, out)
        })),
        take_string(|out| unsafe { curvy_bls12_381_portal_recovery_circuit_input(recovery, out) }),
    ];
    report.insert("bls12_381_portal_recovery".into(), list(values).into());
}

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

    // Account secret
    report.insert(
        "account_secret_prf_input_derive".into(),
        hex(&take_bytes(|out| unsafe {
            curvy_account_secret_prf_input_derive(out)
        }))
        .into(),
    );
    report.insert(
        "account_secret_prf_input_wrap".into(),
        hex(&take_bytes(|out| unsafe {
            curvy_account_secret_prf_input_wrap(out)
        }))
        .into(),
    );
    let take_secret = |call: &dyn Fn(*mut u64) -> CurvyStatus| {
        let mut handle = 0_u64;
        assert_eq!(call(&mut handle), CurvyStatus::Ok, "{}", last_error());
        handle
    };
    let counting: [u8; 32] = std::array::from_fn(|i| i as u8);
    let derived = take_secret(&|out| unsafe {
        curvy_account_secret_from_passkey_prf(counting.as_ptr(), counting.len(), out)
    });
    report.insert(
        "account_secret_from_passkey_prf_0_to_31".into(),
        hex(&take_bytes(|out| unsafe {
            curvy_account_secret_export_for_device_copy(derived, out)
        }))
        .into(),
    );
    report.insert(
        "account_secret_check_id_from_passkey_prf_0_to_31".into(),
        hex(&take_bytes(|out| unsafe {
            curvy_account_secret_account_check_id(derived, out)
        }))
        .into(),
    );
    let wrap_prf = [0x42_u8; 32];
    report.insert(
        "account_secret_wrap_for_passkey_0x42".into(),
        hex(&take_bytes(|out| unsafe {
            curvy_account_secret_wrap_for_passkey(derived, wrap_prf.as_ptr(), wrap_prf.len(), out)
        }))
        .into(),
    );
    for key_version in [0_u32, u32::MAX] {
        report.insert(
            format!("account_secret_mlkem1024_view_key_seed_{key_version}"),
            hex(&take_bytes(|out| unsafe {
                curvy_account_secret_mlkem1024_view_key_seed(derived, key_version, out)
            }))
            .into(),
        );
    }
    report.insert(
        "account_secret_phrase_from_passkey_prf_0_to_31".into(),
        take_string(|out| unsafe { curvy_account_secret_phrase(derived, out) }).into(),
    );
    curvy_account_secret_free(derived);

    let copy = take_secret(&|out| unsafe {
        curvy_account_secret_from_device_copy(counting.as_ptr(), counting.len(), out)
    });
    report.insert(
        "account_secret_phrase_device_copy_0_to_31".into(),
        take_string(|out| unsafe { curvy_account_secret_phrase(copy, out) }).into(),
    );
    curvy_account_secret_free(copy);

    let phrase_outcome = |phrase: &str| -> String {
        let phrase = c(phrase);
        let mut handle = 0_u64;
        let mut error = CurvyPhraseError {
            code: CurvyPhraseErrorCode::None,
            value: 0,
        };
        let status =
            unsafe { curvy_account_secret_from_phrase(phrase.as_ptr(), &mut handle, &mut error) };
        if status == CurvyStatus::Ok {
            let secret = hex(&take_bytes(|out| unsafe {
                curvy_account_secret_export_for_device_copy(handle, out)
            }));
            curvy_account_secret_free(handle);
            return secret;
        }
        match error.code {
            CurvyPhraseErrorCode::WordCount => format!("word-count:{}", error.value),
            CurvyPhraseErrorCode::UnknownWord => format!("unknown-word:{}", error.value),
            CurvyPhraseErrorCode::Checksum => "checksum".into(),
            CurvyPhraseErrorCode::ZeroSecret => "zero-secret".into(),
            CurvyPhraseErrorCode::None => panic!("rejected phrase without a reason"),
        }
    };
    let zero_phrase = [vec!["abandon"; 23], vec!["art"]].concat();
    let mut unknown = zero_phrase.clone();
    unknown[6] = "bitcoin";
    let mut checksum = zero_phrase.clone();
    checksum[23] = "abandon";
    report.insert(
        "account_secret_from_phrase_outcomes".into(),
        serde_json::to_string(&[
            phrase_outcome(&zero_phrase.join(" ")),
            phrase_outcome(&format!("  {}\t", zero_phrase.join("  ").to_uppercase())),
            phrase_outcome(&zero_phrase[..12].join(" ")),
            phrase_outcome(&unknown.join(" ")),
            phrase_outcome(&checksum.join(" ")),
        ])
        .expect("could not encode outcomes")
        .into(),
    );

    let prefix = c("ab");
    report.insert(
        "account_secret_english_words_by_prefix_ab".into(),
        take_string(|out| unsafe {
            curvy_account_secret_english_words_by_prefix(prefix.as_ptr(), out)
        })
        .into(),
    );
    report.insert(
        "account_secret_english_wordlist".into(),
        take_string(|out| unsafe { curvy_account_secret_english_wordlist(out) }).into(),
    );

    // ML-KEM-1024 delivery: view keys and scans of the committed vectors.
    let delivery: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../crates/core/testdata/mlkem1024_delivery_vectors.json"
    ))
    .expect("could not parse the delivery vectors");
    let unhex = |text: &str| -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    };
    let seed = unhex(delivery["viewKeys"][0]["viewKeySeed"].as_str().unwrap());
    let view_key = take_secret(&|out| unsafe {
        curvy_mlkem1024_view_key_from_view_key_seed(seed.as_ptr(), seed.len(), out)
    });
    report.insert(
        "mlkem1024_view_public_key_vector_key_0".into(),
        hex(&take_bytes(|out| unsafe {
            curvy_mlkem1024_view_key_view_public_key(view_key, out)
        }))
        .into(),
    );
    report.insert(
        "mlkem1024_view_public_key_hash_vector_key_0".into(),
        hex(&take_bytes(|out| unsafe {
            curvy_mlkem1024_view_key_view_public_key_hash(view_key, out)
        }))
        .into(),
    );
    let other_key = unhex(delivery["viewKeys"][1]["viewPublicKey"].as_str().unwrap());
    report.insert(
        "mlkem1024_view_public_key_hash_of_vector_key_1".into(),
        hex(&take_bytes(|out| unsafe {
            curvy_mlkem1024_view_public_key_hash(other_key.as_ptr(), other_key.len(), out)
        }))
        .into(),
    );
    let secret = take_secret(&|out| unsafe {
        curvy_account_secret_from_passkey_prf(counting.as_ptr(), counting.len(), out)
    });
    let versioned =
        take_secret(&|out| unsafe { curvy_mlkem1024_view_key_from_account_secret(secret, 7, out) });
    report.insert(
        "mlkem1024_view_public_key_hash_from_passkey_prf_0_to_31_version_7".into(),
        hex(&take_bytes(|out| unsafe {
            curvy_mlkem1024_view_key_view_public_key_hash(versioned, out)
        }))
        .into(),
    );
    curvy_mlkem1024_view_key_free(versioned);
    curvy_account_secret_free(secret);

    let announcements: Vec<Vec<u8>> = delivery["payments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|payment| unhex(payment["announcement"].as_str().unwrap()))
        .collect();
    let scans: Vec<serde_json::Value> = announcements
        .iter()
        .map(|announcement| {
            let json = take_string(|out| unsafe {
                curvy_mlkem1024_view_key_scan_announcement(
                    view_key,
                    announcement.as_ptr(),
                    announcement.len(),
                    out,
                )
            });
            serde_json::from_str(&json).expect("scan output is JSON")
        })
        .collect();
    report.insert(
        "mlkem1024_scan_announcement_vector_payments_key_0".into(),
        serde_json::to_string(&scans).expect("encode scans").into(),
    );
    let mut page: Vec<Vec<u8>> = announcements.clone();
    page.push(vec![0_u8; 10]);
    let data = page.concat();
    let lengths: Vec<usize> = page.iter().map(Vec::len).collect();
    report.insert(
        "mlkem1024_scan_announcements_vector_page_key_0".into(),
        take_string(|out| unsafe {
            curvy_mlkem1024_view_key_scan_announcements(
                view_key,
                data.as_ptr(),
                data.len(),
                lengths.as_ptr(),
                lengths.len(),
                out,
            )
        })
        .into(),
    );
    let records: Vec<Vec<u8>> = delivery["portalRecords"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| unhex(record["portalRecord"].as_str().unwrap()))
        .collect();
    // The ciphertext of a portal record stands in for an account challenge.
    let challenge = &records[0][..1568];
    let context = b"service|login|record|id|expiry";
    report.insert(
        "mlkem1024_answer_account_challenge_vector_portal_record_0_key_0".into(),
        hex(&take_bytes(|out| unsafe {
            curvy_mlkem1024_view_key_answer_account_challenge(
                view_key,
                challenge.as_ptr(),
                challenge.len(),
                context.as_ptr(),
                context.len(),
                out,
            )
        }))
        .into(),
    );
    let record_lengths: Vec<usize> = records.iter().map(Vec::len).collect();
    let records = records.concat();
    report.insert(
        "mlkem1024_scan_portal_records_vector_page_key_0".into(),
        take_string(|out| unsafe {
            curvy_mlkem1024_view_key_scan_portal_records(
                view_key,
                records.as_ptr(),
                records.len(),
                record_lengths.as_ptr(),
                record_lengths.len(),
                out,
            )
        })
        .into(),
    );
    assert_eq!(
        curvy_mlkem1024_view_key_set_scan_mode(view_key, 1),
        CurvyStatus::Ok
    );
    report.insert(
        "mlkem1024_scan_announcements_vector_page_key_0_fast".into(),
        take_string(|out| unsafe {
            curvy_mlkem1024_view_key_scan_announcements(
                view_key,
                data.as_ptr(),
                data.len(),
                lengths.as_ptr(),
                lengths.len(),
                out,
            )
        })
        .into(),
    );

    // Short records of every kind: the tags, and each slot's note secret and
    // record of one output beside note id 0x5a….
    let pool = [0x11_u8; 20];
    let nullifiers: Vec<u8> = (0..96).collect();
    report.insert(
        "mlkem1024_self_record_tags_key_0_three_spends".into(),
        hex(&take_bytes(|out| unsafe {
            curvy_mlkem1024_view_key_self_record_tags(
                view_key,
                100,
                pool.as_ptr(),
                pool.len(),
                nullifiers.as_ptr(),
                nullifiers.len(),
                out,
            )
        }))
        .into(),
    );
    let payment_secret = unhex(delivery["payments"][0]["paymentSecret"].as_str().unwrap());
    let session_key = take_bytes(|out| unsafe {
        curvy_mlkem1024_session_key(payment_secret.as_ptr(), payment_secret.len(), out)
    });
    report.insert(
        "mlkem1024_session_key_vector_payment_0".into(),
        hex(&session_key).into(),
    );
    let kinds = [
        (
            "self",
            take_secret(&|out| unsafe {
                curvy_mlkem1024_view_key_self_records(
                    view_key,
                    100,
                    pool.as_ptr(),
                    pool.len(),
                    nullifiers.as_ptr(),
                    32,
                    out,
                )
            }),
        ),
        (
            "linked",
            take_secret(&|out| unsafe {
                curvy_mlkem1024_short_records_linked(
                    payment_secret.as_ptr(),
                    payment_secret.len(),
                    out,
                )
            }),
        ),
        (
            "session",
            take_secret(&|out| unsafe {
                curvy_mlkem1024_short_records_session(
                    session_key.as_ptr(),
                    session_key.len(),
                    7,
                    out,
                )
            }),
        ),
    ];
    let (amount, note_id) = (c("123456789"), [0x5a_u8; 32]);
    for (kind, records) in kinds {
        let mut made = vec![hex(&take_bytes(|out| unsafe {
            curvy_mlkem1024_short_records_tags(records, out)
        }))];
        for slot in 0..4 {
            made.push(hex(&take_bytes(|out| unsafe {
                curvy_mlkem1024_short_records_note_secret(records, slot, out)
            })));
            let record = take_bytes(|out| unsafe {
                curvy_mlkem1024_short_records_seal(
                    records,
                    slot,
                    amount.as_ptr(),
                    3,
                    note_id.as_ptr(),
                    note_id.len(),
                    out,
                )
            });
            made.push(hex(&record));
            made.push(take_string(|out| unsafe {
                curvy_mlkem1024_short_records_open(
                    records,
                    slot,
                    record.as_ptr(),
                    record.len(),
                    note_id.as_ptr(),
                    note_id.len(),
                    out,
                )
            }));
        }
        curvy_mlkem1024_short_records_free(records);
        report.insert(
            format!("mlkem1024_{kind}_records"),
            serde_json::to_string(&made).expect("encode records").into(),
        );
    }
    curvy_mlkem1024_view_key_free(view_key);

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

    // The delivery word and the published address record of the payee.
    let published: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../crates/core/testdata/v4_delivery.json"
    ))
    .expect("could not parse the delivery values");
    let record: Vec<u8> = (0..=255).collect();
    report.insert(
        "bls12_381_delivery_word_0_to_255".into(),
        take_string(|out| unsafe {
            curvy_bls12_381_delivery_word(record.as_ptr(), record.len(), out)
        })
        .into(),
    );
    let text = published["accounts"]["payee"]["addressRecord"]
        .as_str()
        .unwrap();
    let address_record: Vec<u8> = (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect();
    report.insert(
        "bls12_381_decode_address_record_payee".into(),
        take_string(|out| unsafe {
            curvy_bls12_381_decode_address_record(
                address_record.as_ptr(),
                address_record.len(),
                out,
            )
        })
        .into(),
    );
    let pk_hash = c("42");
    report.insert(
        "bls12_381_encode_address_record_version_7_pk_hash_42".into(),
        hex(&take_bytes(|out| unsafe {
            curvy_bls12_381_encode_address_record(
                7,
                pk_hash.as_ptr(),
                address_record[38..].as_ptr(),
                1568,
                out,
            )
        }))
        .into(),
    );

    // The notes tree of leaves 1 to 1500 at three counts, and a path to each root.
    let leaves: Vec<u8> = (1..=1500_u32)
        .flat_map(|leaf| [[0_u8; 28].as_slice(), &leaf.to_be_bytes()].concat())
        .collect();
    let mut notes = 0_u64;
    let mut first = 0_u32;
    unsafe {
        assert_eq!(curvy_bls12_381_notes_mmr_new(&mut notes), CurvyStatus::Ok);
        let status =
            curvy_bls12_381_notes_mmr_append(notes, leaves.as_ptr(), leaves.len(), &mut first);
        assert_eq!(status, CurvyStatus::Ok);
    }
    report.insert(
        "bls12_381_notes_mmr_block_roots_1500".into(),
        hex(&take_bytes(|out| unsafe {
            curvy_bls12_381_notes_mmr_block_roots(notes, out)
        }))
        .into(),
    );
    let roots_and_paths = [(700_u32, 3_u32), (1024, 1023), (1500, 1490)].map(|(count, leaf)| {
        let root =
            take_bytes(|out| unsafe { curvy_bls12_381_notes_mmr_root_at(notes, count, out) });
        let path =
            take_bytes(|out| unsafe { curvy_bls12_381_notes_mmr_path(notes, leaf, count, out) });
        let note_id = &leaves[32 * leaf as usize..][..32];
        let climbed = take_bytes(|out| unsafe {
            curvy_bls12_381_note_path_root(
                path.as_ptr(),
                path.len(),
                note_id.as_ptr(),
                note_id.len(),
                out,
            )
        });
        [hex(&root), hex(&path), hex(&climbed)]
    });
    report.insert(
        "bls12_381_notes_mmr_roots_and_paths_1500".into(),
        serde_json::to_string(&roots_and_paths)
            .expect("encode roots and paths")
            .into(),
    );
    curvy_bls12_381_notes_mmr_free(notes);
    spend_vectors(report);

    // Hash note ownership: the published test values.
    let ownership: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../crates/core/testdata/v4_ownership.json"
    ))
    .expect("could not parse the ownership values");
    let take_handle = |call: &dyn Fn(*mut u64) -> CurvyStatus| {
        let mut handle = 0_u64;
        assert_eq!(call(&mut handle), CurvyStatus::Ok, "{}", last_error());
        handle
    };
    report.insert(
        "bls12_381_hash_ownership_domain_tags".into(),
        take_string(|out| unsafe { curvy_bls12_381_hash_ownership_domain_tags(out) }).into(),
    );
    let counting: [u8; 32] = std::array::from_fn(|i| i as u8);
    let account = take_handle(&|out| unsafe {
        curvy_account_secret_from_passkey_prf(counting.as_ptr(), counting.len(), out)
    });
    let spend_key =
        take_handle(&|out| unsafe { curvy_bls12_381_spend_key_from_account_secret(account, out) });
    report.insert(
        "bls12_381_spend_key_pk_hash_from_passkey_prf_0_to_31".into(),
        take_string(|out| unsafe { curvy_bls12_381_spend_key_pk_hash(spend_key, out) }).into(),
    );
    let nullifier_key =
        take_handle(&|out| unsafe { curvy_bls12_381_spend_key_nullifier_key(spend_key, out) });
    let note_id = c("42");
    report.insert(
        "bls12_381_nullifier_key_nullifier_from_passkey_prf_0_to_31_note_42".into(),
        take_string(|out| unsafe {
            curvy_bls12_381_nullifier_key_nullifier(nullifier_key, note_id.as_ptr(), out)
        })
        .into(),
    );
    curvy_bls12_381_nullifier_key_free(nullifier_key);
    curvy_bls12_381_spend_key_free(spend_key);
    curvy_account_secret_free(account);
    let one = c("1");
    let secret = [0x2a_u8; 32];
    report.insert(
        "bls12_381_hash_ownership_owner_hash_1_0x2a".into(),
        take_string(|out| unsafe {
            curvy_bls12_381_hash_ownership_owner_hash(one.as_ptr(), secret.as_ptr(), 32, out)
        })
        .into(),
    );
    report.insert(
        "bls12_381_hash_ownership_note_id_1_1_3".into(),
        take_string(|out| unsafe {
            curvy_bls12_381_hash_ownership_note_id(one.as_ptr(), one.as_ptr(), 3, out)
        })
        .into(),
    );
    let delivered: Vec<serde_json::Value> = ownership["notes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|note| {
            let pk_hash = c(note["pkHash"].as_str().unwrap());
            let amount = c(note["amount"].as_str().unwrap());
            let token_id = note["token"].as_str().unwrap().parse().unwrap();
            serde_json::from_str(&take_string(|out| unsafe {
                curvy_bls12_381_hash_ownership_delivered_note(
                    pk_hash.as_ptr(),
                    secret.as_ptr(),
                    32,
                    amount.as_ptr(),
                    token_id,
                    out,
                )
            }))
            .expect("delivered note is JSON")
        })
        .collect();
    report.insert(
        "bls12_381_hash_ownership_delivered_notes_0x2a".into(),
        serde_json::to_string(&delivered)
            .expect("encode delivered notes")
            .into(),
    );
}
