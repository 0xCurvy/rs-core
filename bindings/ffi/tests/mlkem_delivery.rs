use curvy_ffi::*;
use serde_json::Value;
use std::{
    ffi::{CStr, CString, c_char},
    ptr,
};

const VECTORS: &str = include_str!("../../../crates/core/testdata/mlkem1024_delivery_vectors.json");
const CHANNEL_VECTORS: &str =
    include_str!("../../../crates/core/testdata/mlkem1024_channel_vectors.json");

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn take_strings(call: impl FnOnce(*mut *mut c_char) -> CurvyStatus) -> Vec<String> {
    let mut out: *mut c_char = ptr::null_mut();
    assert_eq!(call(&mut out), CurvyStatus::Ok);
    let json = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_owned();
    unsafe { curvy_string_free(out) };
    serde_json::from_str(&json).unwrap()
}

fn take_bytes(call: impl FnOnce(*mut CurvyBytes) -> CurvyStatus) -> Vec<u8> {
    let mut out = CurvyBytes {
        ptr: ptr::null_mut(),
        len: 0,
    };
    assert_eq!(call(&mut out), CurvyStatus::Ok);
    let value = if out.ptr.is_null() {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(out.ptr, out.len) }.to_vec()
    };
    unsafe { curvy_bytes_free(out) };
    value
}

fn view_key(seed: &[u8]) -> u64 {
    let mut handle = 0;
    assert_eq!(
        unsafe {
            curvy_mlkem1024_view_key_from_view_key_seed(seed.as_ptr(), seed.len(), &mut handle)
        },
        CurvyStatus::Ok
    );
    handle
}

fn scan(handle: u64, announcement: &[u8]) -> Vec<String> {
    take_strings(|out| unsafe {
        curvy_mlkem1024_view_key_scan_announcement(
            handle,
            announcement.as_ptr(),
            announcement.len(),
            out,
        )
    })
}

fn flat_outputs(outputs: &Value) -> Vec<String> {
    outputs
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|o| {
            [
                o["amount"].as_str().unwrap().to_owned(),
                o["tokenId"].as_u64().unwrap().to_string(),
                o["noteSecret"].as_str().unwrap().to_owned(),
            ]
        })
        .collect()
}

#[test]
fn handles_match_the_committed_vectors() {
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let keys: Vec<u64> = v["viewKeys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| view_key(&unhex(key["viewKeySeed"].as_str().unwrap())))
        .collect();
    for (handle, key) in keys.iter().zip(v["viewKeys"].as_array().unwrap()) {
        let public_key =
            take_bytes(|out| unsafe { curvy_mlkem1024_view_key_view_public_key(*handle, out) });
        assert_eq!(hex(&public_key), key["viewPublicKey"].as_str().unwrap());
        let hash = take_bytes(|out| unsafe {
            curvy_mlkem1024_view_key_view_public_key_hash(*handle, out)
        });
        assert_eq!(hex(&hash), key["viewPublicKeyHash"].as_str().unwrap());
    }
    let channels: Value = serde_json::from_str(CHANNEL_VECTORS).unwrap();
    for (index, payment) in v["payments"].as_array().unwrap().iter().enumerate() {
        let announcement = unhex(payment["announcement"].as_str().unwrap());
        for (scanner, handle) in keys.iter().enumerate() {
            let found = scan(*handle, &announcement);
            if scanner as u64 == payment["recipient"].as_u64().unwrap() {
                assert_eq!(
                    found[0],
                    channels["channels"][index]["channelKey"].as_str().unwrap()
                );
                assert_eq!(found[1..], flat_outputs(&payment["outputs"]));
            } else {
                assert!(found.is_empty());
            }
        }
    }
    for record in v["portalRecords"].as_array().unwrap() {
        let bytes = unhex(record["portalRecord"].as_str().unwrap());
        let blinding = take_bytes(|out| unsafe {
            curvy_mlkem1024_view_key_scan_portal_record(keys[0], bytes.as_ptr(), bytes.len(), out)
        });
        let expected = if record["recipient"] == 0 {
            record["portalOwnerBlinding"].as_str().unwrap()
        } else {
            ""
        };
        assert_eq!(hex(&blinding), expected);
    }
    for case in v["rejectedAnnouncements"].as_array().unwrap() {
        let scanner = keys[case["scanner"].as_u64().unwrap() as usize];
        assert!(scan(scanner, &unhex(case["announcement"].as_str().unwrap())).is_empty());
    }
    for handle in &keys {
        assert_eq!(
            curvy_mlkem1024_view_key_set_scan_mode(*handle, CurvyMlKem1024ScanMode::Fast),
            CurvyStatus::Ok
        );
        let mut mode = CurvyMlKem1024ScanMode::Conformant;
        assert_eq!(
            unsafe { curvy_mlkem1024_view_key_scan_mode(*handle, &mut mode) },
            CurvyStatus::Ok
        );
        assert_eq!(mode, CurvyMlKem1024ScanMode::Fast);
    }
    for payment in v["payments"].as_array().unwrap() {
        let announcement = unhex(payment["announcement"].as_str().unwrap());
        let recipient = payment["recipient"].as_u64().unwrap() as usize;
        assert_eq!(
            scan(keys[recipient], &announcement)[1..],
            flat_outputs(&payment["outputs"])
        );
    }
    for case in v["rejectedAnnouncements"].as_array().unwrap() {
        let scanner = keys[case["scanner"].as_u64().unwrap() as usize];
        assert!(scan(scanner, &unhex(case["announcement"].as_str().unwrap())).is_empty());
    }
    for handle in keys {
        assert_eq!(curvy_mlkem1024_view_key_free(handle), CurvyStatus::Ok);
        assert_eq!(
            curvy_mlkem1024_view_key_free(handle),
            CurvyStatus::InvalidHandle
        );
    }
}

#[test]
fn payments_and_portal_records_round_trip() {
    let prf = [5_u8; 32];
    let mut secret = 0;
    assert_eq!(
        unsafe { curvy_account_secret_from_passkey_prf(prf.as_ptr(), 32, &mut secret) },
        CurvyStatus::Ok
    );
    let mut recipient = 0;
    assert_eq!(
        unsafe { curvy_mlkem1024_view_key_from_account_secret(secret, 2, &mut recipient) },
        CurvyStatus::Ok
    );
    let public_key =
        take_bytes(|out| unsafe { curvy_mlkem1024_view_key_view_public_key(recipient, out) });

    let amounts = CString::new(r#"["79228162514264337593543950335","42"]"#).unwrap();
    let token_ids = [u32::MAX, 3];
    let mut announcement = CurvyBytes {
        ptr: ptr::null_mut(),
        len: 0,
    };
    let mut note_secrets = CurvyBytes {
        ptr: ptr::null_mut(),
        len: 0,
    };
    let mut channel_key = CurvyBytes {
        ptr: ptr::null_mut(),
        len: 0,
    };
    assert_eq!(
        unsafe {
            curvy_mlkem1024_send_payment(
                public_key.as_ptr(),
                public_key.len(),
                amounts.as_ptr(),
                token_ids.as_ptr(),
                token_ids.len(),
                &mut announcement,
                &mut note_secrets,
                &mut channel_key,
            )
        },
        CurvyStatus::Ok
    );
    let announcement_bytes =
        unsafe { std::slice::from_raw_parts(announcement.ptr, announcement.len) }.to_vec();
    let secrets =
        unsafe { std::slice::from_raw_parts(note_secrets.ptr, note_secrets.len) }.to_vec();
    let channel_key_bytes =
        unsafe { std::slice::from_raw_parts(channel_key.ptr, channel_key.len) }.to_vec();
    unsafe {
        curvy_bytes_free(announcement);
        curvy_bytes_free(note_secrets);
        curvy_bytes_free(channel_key);
    }
    assert_eq!(secrets.len(), 64);
    assert_eq!(channel_key_bytes.len(), 32);
    assert_eq!(
        scan(recipient, &announcement_bytes),
        vec![
            hex(&channel_key_bytes),
            "79228162514264337593543950335".to_owned(),
            u32::MAX.to_string(),
            hex(&secrets[..32]),
            "42".to_owned(),
            "3".to_owned(),
            hex(&secrets[32..]),
        ]
    );

    let page = [
        announcement_bytes.clone(),
        vec![1, 2, 3],
        announcement_bytes.clone(),
    ];
    let data = page.concat();
    let lengths: Vec<usize> = page.iter().map(Vec::len).collect();
    let found = take_strings(|out| unsafe {
        curvy_mlkem1024_view_key_scan_announcements(
            recipient,
            data.as_ptr(),
            data.len(),
            lengths.as_ptr(),
            lengths.len(),
            out,
        )
    });
    assert_eq!(found.len(), 2 * (3 + 6));
    assert_eq!((found[0].as_str(), found[2].as_str()), ("0", "2"));
    assert_eq!((found[9].as_str(), found[11].as_str()), ("2", "2"));
    assert_eq!(found[1], hex(&channel_key_bytes));
    assert_eq!(found[10], hex(&channel_key_bytes));
    let mut short = lengths.clone();
    short[0] -= 1;
    let mut out = ptr::null_mut();
    assert_eq!(
        unsafe {
            curvy_mlkem1024_view_key_scan_announcements(
                recipient,
                data.as_ptr(),
                data.len(),
                short.as_ptr(),
                short.len(),
                &mut out,
            )
        },
        CurvyStatus::InvalidArgument
    );

    let mut record = CurvyBytes {
        ptr: ptr::null_mut(),
        len: 0,
    };
    let mut blinding = CurvyBytes {
        ptr: ptr::null_mut(),
        len: 0,
    };
    assert_eq!(
        unsafe {
            curvy_mlkem1024_send_portal_record(
                public_key.as_ptr(),
                public_key.len(),
                &mut record,
                &mut blinding,
            )
        },
        CurvyStatus::Ok
    );
    let record_bytes = unsafe { std::slice::from_raw_parts(record.ptr, record.len) }.to_vec();
    let blinding_bytes = unsafe { std::slice::from_raw_parts(blinding.ptr, blinding.len) }.to_vec();
    unsafe {
        curvy_bytes_free(record);
        curvy_bytes_free(blinding);
    }
    let scanned = take_bytes(|out| unsafe {
        curvy_mlkem1024_view_key_scan_portal_record(
            recipient,
            record_bytes.as_ptr(),
            record_bytes.len(),
            out,
        )
    });
    assert_eq!(scanned, blinding_bytes);
    let pages = take_strings(|out| unsafe {
        curvy_mlkem1024_view_key_scan_portal_records(
            recipient,
            record_bytes.as_ptr(),
            record_bytes.len(),
            out,
        )
    });
    assert_eq!(pages, vec!["0".to_owned(), hex(&blinding_bytes)]);

    assert_eq!(curvy_mlkem1024_view_key_free(recipient), CurvyStatus::Ok);
    assert_eq!(curvy_account_secret_free(secret), CurvyStatus::Ok);
}

#[test]
fn invalid_inputs_are_rejected() {
    let handle = view_key(&[2; 64]);
    let public_key =
        take_bytes(|out| unsafe { curvy_mlkem1024_view_key_view_public_key(handle, out) });
    let send = |key: &[u8], amounts: &str, token_ids: &[u32]| {
        let amounts = CString::new(amounts).unwrap();
        let mut announcement = CurvyBytes {
            ptr: ptr::null_mut(),
            len: 0,
        };
        let mut note_secrets = CurvyBytes {
            ptr: ptr::null_mut(),
            len: 0,
        };
        let mut channel_key = CurvyBytes {
            ptr: ptr::null_mut(),
            len: 0,
        };
        let status = unsafe {
            curvy_mlkem1024_send_payment(
                key.as_ptr(),
                key.len(),
                amounts.as_ptr(),
                token_ids.as_ptr(),
                token_ids.len(),
                &mut announcement,
                &mut note_secrets,
                &mut channel_key,
            )
        };
        unsafe {
            curvy_bytes_free(announcement);
            curvy_bytes_free(note_secrets);
            curvy_bytes_free(channel_key);
        }
        status
    };
    assert_eq!(send(&public_key, r#"["1"]"#, &[1]), CurvyStatus::Ok);
    assert_eq!(send(&public_key, "[]", &[]), CurvyStatus::InvalidArgument);
    assert_eq!(
        send(&public_key, r#"["1"]"#, &[1, 2]),
        CurvyStatus::InvalidArgument
    );
    for amount in ["-1", "1.5", "", "0x10", "79228162514264337593543950336"] {
        assert_eq!(
            send(&public_key, &format!("[\"{amount}\"]"), &[1]),
            CurvyStatus::InvalidArgument,
            "{amount}"
        );
    }
    let mut bad_key = public_key.clone();
    bad_key[0] = 0xff;
    bad_key[1] |= 0x0f;
    assert_eq!(
        send(&bad_key, r#"["1"]"#, &[1]),
        CurvyStatus::InvalidArgument
    );
    assert_eq!(
        send(&public_key[..1567], r#"["1"]"#, &[1]),
        CurvyStatus::InvalidArgument
    );

    for len in [0, 1576, 1591, 1593] {
        let announcement = vec![0_u8; len];
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe {
                curvy_mlkem1024_view_key_scan_announcement(
                    handle,
                    announcement.as_ptr(),
                    len,
                    &mut out,
                )
            },
            CurvyStatus::InvalidArgument,
            "{len}"
        );
    }
    let short_record = [0_u8; 1575];
    let mut out = CurvyBytes {
        ptr: ptr::null_mut(),
        len: 0,
    };
    assert_eq!(
        unsafe {
            curvy_mlkem1024_view_key_scan_portal_record(
                handle,
                short_record.as_ptr(),
                short_record.len(),
                &mut out,
            )
        },
        CurvyStatus::InvalidArgument
    );
    let mut strings = ptr::null_mut();
    assert_eq!(
        unsafe {
            curvy_mlkem1024_view_key_scan_portal_records(
                handle,
                short_record.as_ptr(),
                short_record.len(),
                &mut strings,
            )
        },
        CurvyStatus::InvalidArgument
    );
    let seed = [0_u8; 63];
    let mut other = 0;
    assert_eq!(
        unsafe {
            curvy_mlkem1024_view_key_from_view_key_seed(seed.as_ptr(), seed.len(), &mut other)
        },
        CurvyStatus::InvalidArgument
    );
    assert_eq!(
        unsafe { curvy_mlkem1024_view_key_from_account_secret(u64::MAX, 0, &mut other) },
        CurvyStatus::InvalidHandle
    );
    assert_eq!(curvy_mlkem1024_view_key_free(handle), CurvyStatus::Ok);
    let mut bytes = CurvyBytes {
        ptr: ptr::null_mut(),
        len: 0,
    };
    assert_eq!(
        unsafe { curvy_mlkem1024_view_key_view_public_key(handle, &mut bytes) },
        CurvyStatus::InvalidHandle
    );
}
