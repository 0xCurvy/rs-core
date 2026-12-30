//! ML-KEM-1024 delivery through the C ABI: the WebCrypto vectors, every record of
//! the published v4 values, address records, round trips and the boundary.

mod common;

use std::ptr;

use common::*;
use curvy_ffi::*;
use serde_json::Value;

const OK: CurvyStatus = CurvyStatus::Ok;
const INVALID: CurvyStatus = CurvyStatus::InvalidArgument;
const BAD_HANDLE: CurvyStatus = CurvyStatus::InvalidHandle;

fn delivery_vectors() -> Value {
    json(include_str!(
        "../../../crates/core/testdata/mlkem1024_delivery_vectors.json"
    ))
}

fn published() -> Value {
    json(include_str!(
        "../../../crates/core/testdata/v4_delivery.json"
    ))
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn hex_field(value: &Value, key: &str) -> Vec<u8> {
    unhex(text(&value[key]))
}

fn view_key(seed: &[u8]) -> u64 {
    handle_call(|out| unsafe {
        curvy_mlkem1024_view_key_from_view_key_seed(seed.as_ptr(), seed.len(), out)
    })
    .unwrap()
}

/// The view key and `pkHash` of a published account.
fn account(v: &Value, name: &str, version: u32) -> (u64, String) {
    let secret = hex_field(&v["accounts"][name], "accountSecret");
    let secret = handle_call(|out| unsafe {
        curvy_account_secret_from_device_copy(secret.as_ptr(), secret.len(), out)
    })
    .unwrap();
    let key = handle_call(|out| unsafe {
        curvy_mlkem1024_view_key_from_account_secret(secret, version, out)
    })
    .unwrap();
    let spend_key =
        handle_call(|out| unsafe { curvy_bls12_381_spend_key_from_account_secret(secret, out) })
            .unwrap();
    let pk_hash =
        string_call(|out| unsafe { curvy_bls12_381_spend_key_pk_hash(spend_key, out) }).unwrap();
    assert_eq!(curvy_bls12_381_spend_key_free(spend_key), OK);
    assert_eq!(curvy_account_secret_free(secret), OK);
    (key, pk_hash)
}

fn view_public_key(key: u64) -> Vec<u8> {
    bytes_call(|out| unsafe { curvy_mlkem1024_view_key_view_public_key(key, out) }).unwrap()
}

/// `[amount, tokenId, noteSecretHex]` of a 52-byte opened output, or nothing.
fn opened(output: &[u8]) -> Vec<String> {
    if output.is_empty() {
        return Vec::new();
    }
    assert_eq!(output.len(), 52);
    let mut token_id = 0;
    let amount = string_call(|out| unsafe {
        curvy_mlkem1024_decode_opened_output(output.as_ptr(), output.len(), out, &mut token_id)
    })
    .unwrap();
    vec![amount, token_id.to_string(), hex(&output[20..])]
}

/// `[paymentSecretHex, amount, tokenId, noteSecretHex]` of a scanned payment, or
/// nothing.
fn payment(found: &[u8]) -> Vec<String> {
    if found.is_empty() {
        return Vec::new();
    }
    assert_eq!(found.len(), 84);
    [vec![hex(&found[..32])], opened(&found[32..])].concat()
}

fn scan(key: u64, announcement: &[u8]) -> Vec<String> {
    let found = bytes_call(|out| unsafe {
        curvy_mlkem1024_view_key_scan_announcement(
            key,
            announcement.as_ptr(),
            announcement.len(),
            out,
        )
    });
    payment(&found.unwrap())
}

fn scan_portal(key: u64, record: &[u8]) -> Vec<u8> {
    bytes_call(|out| unsafe {
        curvy_mlkem1024_view_key_scan_portal_record(key, record.as_ptr(), record.len(), out)
    })
    .unwrap()
}

/// The arguments of a challenge context.
#[derive(Clone, Copy)]
struct Context<'a> {
    service: &'a str,
    action: &'a str,
    id: &'a str,
    expires_at: u64,
    parameters: &'a [&'a [u8]],
}

const CONTEXT: Context<'static> = Context {
    service: "curvy.example",
    action: "login",
    id: "7c1f",
    expires_at: 1_900_000_000,
    parameters: &[b"record", b""],
};

fn challenge(public_key: &[u8], context: Context<'_>) -> (CurvyStatus, Vec<u8>, Vec<u8>) {
    let (mut sent, mut answer) = (empty(), empty());
    let (service, action, id) = (c(context.service), c(context.action), c(context.id));
    let data = context.parameters.concat();
    let lengths: Vec<usize> = context.parameters.iter().map(|p| p.len()).collect();
    let status = unsafe {
        curvy_mlkem1024_account_challenge(
            public_key.as_ptr(),
            public_key.len(),
            service.as_ptr(),
            action.as_ptr(),
            id.as_ptr(),
            context.expires_at,
            data.as_ptr(),
            data.len(),
            lengths.as_ptr(),
            lengths.len(),
            &mut sent,
            &mut answer,
        )
    };
    if status != OK {
        assert!(sent.ptr.is_null() && answer.ptr.is_null());
        return (status, Vec::new(), Vec::new());
    }
    (status, take(sent), take(answer))
}

fn answer(key: u64, sent: &[u8], context: Context<'_>) -> Result<Vec<u8>, Refusal> {
    let (service, action, id) = (c(context.service), c(context.action), c(context.id));
    let data = context.parameters.concat();
    let lengths: Vec<usize> = context.parameters.iter().map(|p| p.len()).collect();
    bytes_call(|out| unsafe {
        curvy_mlkem1024_view_key_answer_account_challenge(
            key,
            sent.as_ptr(),
            sent.len(),
            service.as_ptr(),
            action.as_ptr(),
            id.as_ptr(),
            context.expires_at,
            data.as_ptr(),
            data.len(),
            lengths.as_ptr(),
            lengths.len(),
            out,
        )
    })
}

fn self_records(key: u64, chain_id: u64, pool: &[u8], nullifier: &[u8]) -> Result<u64, Refusal> {
    handle_call(|out| unsafe {
        curvy_mlkem1024_view_key_self_records(
            key,
            chain_id,
            pool.as_ptr(),
            pool.len(),
            nullifier.as_ptr(),
            nullifier.len(),
            out,
        )
    })
}

fn linked(payment_secret: &[u8]) -> Result<u64, Refusal> {
    handle_call(|out| unsafe {
        curvy_mlkem1024_short_records_linked(payment_secret.as_ptr(), payment_secret.len(), out)
    })
}

fn session(key: &[u8], cycle: u32) -> Result<u64, Refusal> {
    handle_call(|out| unsafe {
        curvy_mlkem1024_short_records_session(key.as_ptr(), key.len(), cycle, out)
    })
}

fn seal(
    records: u64,
    slot: u32,
    amount: &str,
    token_id: u32,
    note_id: &[u8],
) -> Result<Vec<u8>, Refusal> {
    let amount = c(amount);
    bytes_call(|out| unsafe {
        curvy_mlkem1024_short_records_seal(
            records,
            slot,
            amount.as_ptr(),
            token_id,
            note_id.as_ptr(),
            note_id.len(),
            out,
        )
    })
}

fn open(records: u64, slot: u32, record: &[u8], note_id: &[u8]) -> Result<Vec<String>, Refusal> {
    let found = bytes_call(|out| unsafe {
        curvy_mlkem1024_short_records_open(
            records,
            slot,
            record.as_ptr(),
            record.len(),
            note_id.as_ptr(),
            note_id.len(),
            out,
        )
    });
    Ok(opened(&found?))
}

fn empty() -> CurvyBytes {
    CurvyBytes {
        ptr: ptr::null_mut(),
        len: 0,
    }
}

fn take(bytes: CurvyBytes) -> Vec<u8> {
    let copy = unsafe { std::slice::from_raw_parts(bytes.ptr, bytes.len) }.to_vec();
    unsafe { curvy_bytes_free(bytes) };
    copy
}

/// The announcement, note secret and payment secret of a payment.
fn send(key: &[u8], amount: &str, token_id: u32) -> Result<[Vec<u8>; 3], CurvyStatus> {
    let amount = c(amount);
    let mut out = [empty(), empty(), empty()];
    let [announcement, note_secret, payment_secret] = &mut out;
    let status = unsafe {
        curvy_mlkem1024_send_payment(
            key.as_ptr(),
            key.len(),
            amount.as_ptr(),
            token_id,
            announcement,
            note_secret,
            payment_secret,
        )
    };
    if status == OK {
        Ok(out.map(take))
    } else {
        assert!(out.iter().all(|bytes| bytes.ptr.is_null()));
        Err(status)
    }
}

/// The opened `[amount, tokenId, noteSecret]` is the published note's, and gives
/// the note id on chain.
fn assert_note(v: &Value, note: &Value, opened: &[String]) {
    let token = note["token"].as_u64().unwrap() as u32;
    assert_eq!(
        opened,
        [
            text(&note["amount"]),
            &token.to_string(),
            text(&note["noteSecret"])
        ]
    );
    let (key, pk_hash) = account(v, text(&note["owner"]), 0);
    assert_eq!(curvy_mlkem1024_view_key_free(key), OK);
    let (pk_hash, amount, secret) = (c(&pk_hash), c(&opened[0]), unhex(&opened[2]));
    let made = strings_call(|out| unsafe {
        curvy_bls12_381_hash_ownership_delivered_note(
            pk_hash.as_ptr(),
            secret.as_ptr(),
            secret.len(),
            amount.as_ptr(),
            token,
            out,
        )
    })
    .unwrap();
    assert_eq!(made, [text(&note["ownerHash"]), text(&note["noteId"])]);
}

/// The published record comes out of `records` and opens to the published note.
fn assert_short_note(v: &Value, records: u64, note: &Value) {
    let slot = note["slot"].as_u64().unwrap() as u32;
    let token = note["token"].as_u64().unwrap() as u32;
    let note_id = field_be(text(&note["noteId"]));
    let record = hex_field(note, "record");
    assert_eq!(
        seal(records, slot, text(&note["amount"]), token, &note_id).unwrap(),
        record
    );
    assert_note(v, note, &open(records, slot, &record, &note_id).unwrap());
    let other = open(records, (slot + 1) % 4, &record, &note_id).unwrap();
    assert!(other.is_empty());
    let tags =
        bytes_call(|out| unsafe { curvy_mlkem1024_short_records_tags(records, out) }).unwrap();
    assert_eq!(tags.len(), 32);
    assert_eq!(tags[8 * slot as usize..][..8], record[..8]);
    let secret =
        bytes_call(|out| unsafe { curvy_mlkem1024_short_records_note_secret(records, slot, out) })
            .unwrap();
    assert_eq!(hex(&secret), text(&note["noteSecret"]));
    assert_eq!(curvy_mlkem1024_short_records_free(records), OK);
    assert_eq!(curvy_mlkem1024_short_records_free(records), BAD_HANDLE);
}

#[test]
fn scans_match_the_committed_vectors_in_both_modes() {
    let v = delivery_vectors();
    let view_keys = v["viewKeys"].as_array().unwrap();
    let keys: Vec<u64> = view_keys
        .iter()
        .map(|key| view_key(&hex_field(key, "viewKeySeed")))
        .collect();
    for (key, expected) in keys.iter().zip(view_keys) {
        assert_eq!(
            hex(&view_public_key(*key)),
            text(&expected["viewPublicKey"])
        );
        let hash =
            bytes_call(|out| unsafe { curvy_mlkem1024_view_key_view_public_key_hash(*key, out) })
                .unwrap();
        assert_eq!(hex(&hash), text(&expected["viewPublicKeyHash"]));
    }
    for mode in [0, 1] {
        for key in &keys {
            assert_eq!(curvy_mlkem1024_view_key_set_scan_mode(*key, mode), OK);
            let mut found = 7;
            assert_eq!(
                unsafe { curvy_mlkem1024_view_key_scan_mode(*key, &mut found) },
                OK
            );
            assert_eq!(found, mode);
        }
        for payment in v["payments"].as_array().unwrap() {
            for (scanner, key) in keys.iter().enumerate() {
                let found = scan(*key, &hex_field(payment, "announcement"));
                if scanner as u64 == payment["recipient"].as_u64().unwrap() {
                    let output = &payment["output"];
                    let token_id = output["tokenId"].to_string();
                    assert_eq!(
                        found,
                        [
                            text(&payment["paymentSecret"]),
                            text(&output["amount"]),
                            &token_id,
                            text(&output["noteSecret"])
                        ]
                    );
                } else {
                    assert!(found.is_empty());
                }
            }
        }
        for record in v["portalRecords"].as_array().unwrap() {
            let expected = if record["recipient"] == 0 {
                text(&record["portalOwnerBlinding"])
            } else {
                ""
            };
            let blinding = scan_portal(keys[0], &hex_field(record, "portalRecord"));
            assert_eq!(hex(&blinding), expected);
        }
        for case in v["rejectedAnnouncements"].as_array().unwrap() {
            let scanner = keys[case["scanner"].as_u64().unwrap() as usize];
            assert!(scan(scanner, &hex_field(case, "announcement")).is_empty());
        }
    }
    for key in keys {
        assert_eq!(curvy_mlkem1024_view_key_free(key), OK);
        assert_eq!(curvy_mlkem1024_view_key_free(key), BAD_HANDLE);
    }
}

#[test]
fn every_published_record_matches() {
    let v = published();
    let pool = unhex(text(&v["pool"]).strip_prefix("0x").unwrap());
    let nullifier = field_be(text(&v["firstNullifier"]));
    let chain_id = v["chainId"].as_u64().unwrap();
    let mut opened = 0;
    for case in v["spends"].as_array().unwrap() {
        let notes = case["notes"].as_array().unwrap();
        let version = case["selfVersion"].as_u64().unwrap() as u32;
        for note in notes {
            let record = hex_field(note, "record");
            let word = string_call(|out| unsafe {
                curvy_bls12_381_delivery_word(record.as_ptr(), record.len(), out)
            })
            .unwrap();
            assert_eq!(word, text(&note["deliveryWord"]));
            match text(&note["form"]) {
                "padding" => continue,
                "announcement" => {
                    let reader = if note["owner"] == "payee" {
                        "payee"
                    } else {
                        "curvy"
                    };
                    let (key, _) = account(&v, reader, 0);
                    assert_note(&v, note, &scan(key, &record)[1..]);
                }
                "self" => {
                    let (key, _) = account(&v, "payer", version);
                    let records = self_records(key, chain_id, &pool, &nullifier).unwrap();
                    let many = [&nullifier[..], &[0; 32]].concat();
                    let tags = bytes_call(|out| unsafe {
                        curvy_mlkem1024_view_key_self_record_tags(
                            key,
                            chain_id,
                            pool.as_ptr(),
                            pool.len(),
                            many.as_ptr(),
                            many.len(),
                            out,
                        )
                    })
                    .unwrap();
                    assert_eq!(tags.len(), 64);
                    let slot = note["slot"].as_u64().unwrap() as usize;
                    assert_eq!(tags[8 * slot..][..8], record[..8]);
                    assert_short_note(&v, records, note);
                }
                "linked" => {
                    let (key, _) = account(&v, "curvy", 0);
                    let fee = scan(key, &hex_field(&notes[3], "record"));
                    assert_short_note(&v, linked(&unhex(&fee[0])).unwrap(), note);
                }
                other => panic!("unknown form {other}"),
            }
            opened += 1;
        }
    }
    assert_eq!(opened, 6);

    for case in ["portal", "exit"] {
        let (key, pk_hash) = account(&v, text(&v[case]["owner"]), 0);
        let blinding = scan_portal(key, &hex_field(&v[case], "record"));
        assert_eq!(hex(&blinding), text(&v[case]["blinding"]));
        let pk_hash = c(&pk_hash);
        let owner_hash = string_call(|out| unsafe {
            curvy_bls12_381_hash_ownership_owner_hash(
                pk_hash.as_ptr(),
                blinding.as_ptr(),
                blinding.len(),
                out,
            )
        });
        assert_eq!(owner_hash.unwrap(), text(&v[case]["ownerHash"]));
    }

    let (key, _) = account(&v, "payee", 1);
    let first = scan(key, &hex_field(&v["channel"], "firstRecord"));
    let payment_secret = unhex(&first[0]);
    let session_key = bytes_call(|out| unsafe {
        curvy_mlkem1024_session_key(payment_secret.as_ptr(), payment_secret.len(), out)
    })
    .unwrap();
    assert_eq!(hex(&session_key), text(&v["channel"]["channelKey"]));
    for note in v["channel"]["later"].as_array().unwrap() {
        let cycle = u32::try_from(note["cycle"].as_u64().unwrap()).unwrap();
        assert_short_note(&v, session(&session_key, cycle).unwrap(), note);
    }

    let refused = &v["refused"];
    let (key, _) = account(&v, "payee", 0);
    let changed = hex_field(refused, "announcement with one ciphertext bit changed");
    assert!(scan(key, &changed).is_empty());
    let bad_key = hex_field(refused, "encapsulation key with a coefficient of 4095");
    assert_eq!(send(&bad_key, "1", 1), Err(INVALID));
    let altered = scan(key, &hex_field(&v["altered"], "record"));
    assert_eq!(altered[1..3], ["1000000", "0"]);
}

fn encode(version: u32, pk_hash: &str, key: &[u8]) -> Result<Vec<u8>, Refusal> {
    let pk_hash = c(pk_hash);
    bytes_call(|out| unsafe {
        curvy_bls12_381_encode_address_record(
            version,
            pk_hash.as_ptr(),
            key.as_ptr(),
            key.len(),
            out,
        )
    })
}

fn decode(record: &[u8]) -> Result<Vec<String>, Refusal> {
    strings_call(|out| unsafe {
        curvy_bls12_381_decode_address_record(record.as_ptr(), record.len(), out)
    })
}

#[test]
fn address_records_match_and_malformed_ones_are_refused() {
    let v = published();
    for name in ["payer", "payee", "curvy", "relayer"] {
        let expected = &v["accounts"][name];
        let (key, pk_hash) = account(&v, name, 0);
        let public_key = view_public_key(key);
        let record = encode(0, &pk_hash, &public_key).unwrap();
        assert_eq!(hex(&record), text(&expected["addressRecord"]));
        assert_eq!(
            decode(&record).unwrap(),
            [
                "0",
                "0",
                text(&expected["pkHash"]),
                &hex(&public_key),
                text(&expected["addressCode"])
            ]
        );
    }
    let good = hex_field(&v["accounts"]["payee"], "addressRecord");
    let public_key = &good[38..];
    let mut feature = encode(u32::MAX, "7", public_key).unwrap();
    feature[1] = 9;
    assert_eq!(decode(&feature).unwrap()[..3], ["9", "4294967295", "7"]);
    let changed = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut record = good.clone();
        change(&mut record);
        decode(&record)
    };
    assert_refused(changed(&|r| r[0] = 2), INVALID);
    assert_refused(changed(&|r| r.truncate(1605)), INVALID);
    assert_refused(changed(&|r| r.push(0)), INVALID);
    assert_refused(changed(&|r| r[6..38].fill(0)), INVALID);
    assert_refused(
        changed(&|r| r[6..38].copy_from_slice(&modulus_be())),
        INVALID,
    );
    assert_refused(changed(&|r| r[38..40].fill(0xff)), INVALID);
    assert_refused(decode(&[]), INVALID);
    for pk_hash in ["0", R, "01", ""] {
        assert_refused(encode(0, pk_hash, public_key), INVALID);
    }
    assert_refused(encode(0, "1", &public_key[1..]), INVALID);
}

fn modulus_be() -> Vec<u8> {
    unhex("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001")
}

#[test]
fn payments_and_portal_records_round_trip() {
    let key = view_key(&[5; 64]);
    let public_key = view_public_key(key);
    let max = "79228162514264337593543950335";
    let [announcement, note_secret, payment_secret] = send(&public_key, max, u32::MAX).unwrap();
    assert_eq!(announcement.len(), 1592);
    let expected = [
        hex(&payment_secret),
        max.to_owned(),
        u32::MAX.to_string(),
        hex(&note_secret),
    ];
    assert_eq!(scan(key, &announcement), expected);

    let page = [announcement.clone(), vec![1, 2, 3], announcement];
    let data = page.concat();
    let scan_page = |lengths: &[usize]| {
        let rows = bytes_call(|out| unsafe {
            curvy_mlkem1024_view_key_scan_announcements(
                key,
                data.as_ptr(),
                data.len(),
                lengths.as_ptr(),
                lengths.len(),
                out,
            )
        })?;
        let (rows, []) = rows.as_chunks::<88>() else {
            panic!("an incomplete row");
        };
        Ok::<_, Refusal>(
            rows.iter()
                .flat_map(|row| {
                    let index = u32::from_be_bytes(row[..4].try_into().unwrap());
                    [vec![index.to_string()], payment(&row[4..])].concat()
                })
                .collect::<Vec<String>>(),
        )
    };
    let found = scan_page(&[1592, 3, 1592]).unwrap();
    assert_eq!((found[0].as_str(), found[5].as_str()), ("0", "2"));
    assert_eq!(found[1..5], expected);
    assert_eq!(found[6..], expected);
    assert_refused(scan_page(&[1591, 3, 1592]), INVALID);
    assert_refused(scan_page(&[1592, 3, 1593]), INVALID);

    let (mut record, mut blinding) = (empty(), empty());
    let status = unsafe {
        curvy_mlkem1024_send_portal_record(
            public_key.as_ptr(),
            public_key.len(),
            &mut record,
            &mut blinding,
        )
    };
    assert_eq!(status, OK);
    let (record, blinding) = (take(record), take(blinding));
    assert_eq!(scan_portal(key, &record), blinding);
    let scan_records = |data: &[u8], lengths: &[usize]| {
        let rows = bytes_call(|out| unsafe {
            curvy_mlkem1024_view_key_scan_portal_records(
                key,
                data.as_ptr(),
                data.len(),
                lengths.as_ptr(),
                lengths.len(),
                out,
            )
        })?;
        let (rows, []) = rows.as_chunks::<36>() else {
            panic!("an incomplete row");
        };
        Ok::<_, Refusal>(
            rows.iter()
                .flat_map(|row| {
                    let index = u32::from_be_bytes(row[..4].try_into().unwrap());
                    [index.to_string(), hex(&row[4..])]
                })
                .collect::<Vec<String>>(),
        )
    };
    // Records of another length are passed over, and the real one is found after them.
    let page = [&[7; 788][..], &[7; 788], &record].concat();
    assert_eq!(
        scan_records(&page, &[788, 788, 1576]).unwrap(),
        ["2".to_owned(), hex(&blinding)]
    );
    assert_refused(scan_records(&page, &[788, 788, 1575]), INVALID);
    assert_refused(scan_records(&page, &[788, 788, 1577]), INVALID);
}

#[test]
fn invalid_inputs_are_refused_and_other_lengths_passed_over() {
    let key = view_key(&[2; 64]);
    let public_key = view_public_key(key);
    for amount in [
        "0",
        "-1",
        "1.5",
        "",
        "0x10",
        "01",
        "79228162514264337593543950336",
    ] {
        assert_eq!(send(&public_key, amount, 1), Err(INVALID), "{amount}");
        let records = linked(&[1; 32]).unwrap();
        assert_refused(seal(records, 0, amount, 1, &[0; 32]), INVALID);
    }
    assert_eq!(send(&public_key[..1567], "1", 1), Err(INVALID));
    let hash = bytes_call(|out| unsafe {
        curvy_mlkem1024_view_public_key_hash(public_key.as_ptr(), public_key.len() - 1, out)
    });
    assert_refused(hash, INVALID);
    for len in [0, 23, 24, 1575, 1576, 1591, 1593] {
        assert!(scan(key, &vec![0; len]).is_empty(), "{len}");
    }
    for len in [0, 1575, 1577, 1592] {
        assert!(scan_portal(key, &vec![0; len]).is_empty(), "{len}");
    }
    assert_eq!(curvy_mlkem1024_view_key_set_scan_mode(key, 2), INVALID);
    assert_eq!(
        curvy_mlkem1024_view_key_set_scan_mode(key, u32::MAX),
        INVALID
    );

    assert_refused(self_records(key, 0, &[0; 20], &[0; 32]), INVALID);
    assert_refused(self_records(key, 1, &[0; 19], &[0; 32]), INVALID);
    assert_refused(self_records(key, 1, &[0; 20], &[0; 31]), INVALID);
    let tags = bytes_call(|out| unsafe {
        curvy_mlkem1024_view_key_self_record_tags(
            key,
            1,
            [0; 20].as_ptr(),
            20,
            [0; 33].as_ptr(),
            33,
            out,
        )
    });
    assert_refused(tags, INVALID);
    assert_refused(linked(&[0; 31]), INVALID);
    assert_refused(session(&[0; 32], 1), INVALID);
    assert_refused(session(&[0; 31], 2), INVALID);
    let session_key =
        bytes_call(|out| unsafe { curvy_mlkem1024_session_key([0; 31].as_ptr(), 31, out) });
    assert_refused(session_key, INVALID);

    let records = session(&[0; 32], 2).unwrap();
    assert_refused(seal(records, 4, "1", 1, &[0; 32]), INVALID);
    assert_refused(seal(records, 0, "1", 1, &[0; 31]), INVALID);
    assert_refused(open(records, 4, &[0; 24], &[0; 32]), INVALID);
    assert!(open(records, 0, &[0; 23], &[0; 32]).unwrap().is_empty());
    let secret =
        bytes_call(|out| unsafe { curvy_mlkem1024_short_records_note_secret(records, 4, out) });
    assert_refused(secret, INVALID);
    assert_eq!(curvy_mlkem1024_short_records_free(records), OK);
    assert_refused(open(records, 0, &[0; 24], &[0; 32]), BAD_HANDLE);
}

#[test]
fn account_challenges_are_answered_by_their_view_key_only() {
    let key = view_key(&[5; 64]);
    let other = view_key(&[6; 64]);
    let public_key = view_public_key(key);

    let (status, sent, expected) = challenge(&public_key, CONTEXT);
    assert_eq!(status, OK);
    assert_eq!((sent.len(), expected.len()), (1568, 32));
    assert_eq!(answer(key, &sent, CONTEXT).unwrap(), expected);
    assert_ne!(answer(other, &sent, CONTEXT).unwrap(), expected);
    for changed in [
        Context {
            service: "curvy.example.evil",
            ..CONTEXT
        },
        Context {
            action: "rename",
            ..CONTEXT
        },
        Context {
            id: "7c1e",
            ..CONTEXT
        },
        Context {
            expires_at: 1,
            ..CONTEXT
        },
        Context {
            parameters: &[b"recor", b"d"],
            ..CONTEXT
        },
    ] {
        assert_ne!(answer(key, &sent, changed).unwrap(), expected);
    }
    let none = Context {
        parameters: &[],
        ..CONTEXT
    };
    let (status, sent_none, expected_none) = challenge(&public_key, none);
    assert_eq!(status, OK);
    assert_eq!(answer(key, &sent_none, none).unwrap(), expected_none);

    let verify = |expected: &[u8], answer: &[u8]| {
        flag_call(|out| unsafe {
            curvy_mlkem1024_verify_account_answer(
                expected.as_ptr(),
                expected.len(),
                answer.as_ptr(),
                answer.len(),
                out,
            )
        })
    };
    assert!(verify(&expected, &expected).unwrap());
    assert!(!verify(&expected, &expected_none).unwrap());
    assert!(!verify(&expected, &expected[..31]).unwrap());
    assert_refused(verify(&expected[..31], &expected), INVALID);

    for bad in [&public_key[..1567], &[0xff; 1568][..]] {
        assert_eq!(challenge(bad, CONTEXT), (INVALID, vec![], vec![]));
    }
    for empty_name in [
        Context {
            service: "",
            ..CONTEXT
        },
        Context {
            action: "",
            ..CONTEXT
        },
        Context { id: "", ..CONTEXT },
    ] {
        assert_eq!(challenge(&public_key, empty_name).0, INVALID);
        assert_refused(answer(key, &sent, empty_name), INVALID);
    }
    for len in [0, 1567, 1569] {
        assert_refused(answer(key, &vec![0; len], CONTEXT), INVALID);
    }

    assert_eq!(curvy_mlkem1024_view_key_free(key), OK);
    assert_refused(answer(key, &sent, CONTEXT), BAD_HANDLE);
    assert_eq!(curvy_mlkem1024_view_key_free(other), OK);
}

#[test]
fn page_counts_and_pointers_that_no_buffer_has_are_refused() {
    let key = view_key(&[5; 64]);
    let data = [0_u8; 8];
    let length = 8_usize;
    for (lengths, count) in [
        (&length as *const usize, usize::MAX),
        (&length as *const usize, isize::MAX as usize / 8 + 1),
        ((usize::MAX - 7) as *const usize, 2),
        (ptr::null(), 1),
    ] {
        let found = bytes_call(|out| unsafe {
            curvy_mlkem1024_view_key_scan_portal_records(
                key,
                data.as_ptr(),
                data.len(),
                lengths,
                count,
                out,
            )
        });
        let message = assert_refused(found, INVALID);
        assert!(!message.contains("record lengths"), "{message}");
    }
    assert_eq!(curvy_mlkem1024_view_key_free(key), OK);
}
