use curvy_ffi::*;
use serde_json::Value;
use std::{
    ffi::{CStr, CString, c_char},
    ptr,
};

const DELIVERY: &str =
    include_str!("../../../crates/core/testdata/mlkem1024_delivery_vectors.json");
const VECTORS: &str = include_str!("../../../crates/core/testdata/mlkem1024_channel_vectors.json");

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap()
}

fn number(value: &Value, key: &str) -> u32 {
    value[key].as_u64().unwrap() as u32
}

fn take_strings(call: impl FnOnce(*mut *mut c_char) -> CurvyStatus) -> Vec<String> {
    let mut out: *mut c_char = ptr::null_mut();
    assert_eq!(call(&mut out), CurvyStatus::Ok);
    let json = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_owned();
    unsafe { curvy_string_free(out) };
    serde_json::from_str(&json).unwrap()
}

fn empty() -> CurvyBytes {
    CurvyBytes {
        ptr: ptr::null_mut(),
        len: 0,
    }
}

fn read(bytes: CurvyBytes) -> Vec<u8> {
    let value = if bytes.ptr.is_null() {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(bytes.ptr, bytes.len) }.to_vec()
    };
    unsafe { curvy_bytes_free(bytes) };
    value
}

fn take_bytes(call: impl FnOnce(*mut CurvyBytes) -> CurvyStatus) -> Vec<u8> {
    let mut out = empty();
    assert_eq!(call(&mut out), CurvyStatus::Ok);
    read(out)
}

fn take_handle(call: impl FnOnce(*mut u64) -> CurvyStatus) -> u64 {
    let mut handle = 0;
    assert_eq!(call(&mut handle), CurvyStatus::Ok);
    handle
}

fn channel_key(bytes: &[u8]) -> u64 {
    take_handle(|out| unsafe {
        curvy_mlkem1024_channel_key_from_bytes(bytes.as_ptr(), bytes.len(), out)
    })
}

fn view_key(seed: &[u8]) -> u64 {
    take_handle(|out| unsafe {
        curvy_mlkem1024_view_key_from_view_key_seed(seed.as_ptr(), seed.len(), out)
    })
}

fn output_strings(output: &Value) -> Vec<String> {
    vec![
        text(output, "amount").to_owned(),
        number(output, "tokenId").to_string(),
        text(output, "noteSecret").to_owned(),
    ]
}

fn send_tagged(key: u64, payment_index: u32, amount: &str, token_id: u32) -> (Vec<u8>, Vec<u8>) {
    let amount = CString::new(amount).unwrap();
    let (mut tagged, mut note_secret) = (empty(), empty());
    assert_eq!(
        unsafe {
            curvy_mlkem1024_channel_key_send_tagged_output(
                key,
                payment_index,
                amount.as_ptr(),
                token_id,
                &mut tagged,
                &mut note_secret,
            )
        },
        CurvyStatus::Ok
    );
    (read(tagged), read(note_secret))
}

fn open_tagged(key: u64, payment_index: u32, tagged: &[u8]) -> Vec<String> {
    take_strings(|out| unsafe {
        curvy_mlkem1024_channel_key_open_tagged_output(
            key,
            payment_index,
            tagged.as_ptr(),
            tagged.len(),
            out,
        )
    })
}

fn open_rekey(key: u64, view_key: u64, payment_index: u32, rekey: &[u8]) -> Vec<String> {
    take_strings(|out| unsafe {
        curvy_mlkem1024_channel_key_open_rekey(
            key,
            view_key,
            payment_index,
            rekey.as_ptr(),
            rekey.len(),
            out,
        )
    })
}

#[test]
fn handles_match_the_committed_vectors() {
    let delivery: Value = serde_json::from_str(DELIVERY).unwrap();
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let view_keys: Vec<u64> = delivery["viewKeys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| view_key(&unhex(text(key, "viewKeySeed"))))
        .collect();
    for channel in v["selfChannels"].as_array().unwrap() {
        let handle = view_keys[number(channel, "viewKey") as usize];
        assert_eq!(
            hex(&take_bytes(|out| unsafe {
                curvy_mlkem1024_view_key_self_channel_key(handle, out)
            })),
            text(channel, "selfChannelKey")
        );
    }
    let channels = v["channels"].as_array().unwrap();
    let key_of = |vector: &Value| {
        channel_key(&unhex(text(
            &channels[number(vector, "channel") as usize],
            "channelKey",
        )))
    };
    for vector in v["lookupTags"].as_array().unwrap() {
        let key = key_of(vector);
        assert_eq!(
            hex(&take_bytes(|out| unsafe {
                curvy_mlkem1024_channel_key_lookup_tag(key, number(vector, "paymentIndex"), out)
            })),
            text(vector, "lookupTag")
        );
        assert_eq!(curvy_mlkem1024_channel_key_free(key), CurvyStatus::Ok);
    }
    for vector in v["taggedOutputs"].as_array().unwrap() {
        let key = key_of(vector);
        let payment_index = number(vector, "paymentIndex");
        let (tagged, note_secret) = send_tagged(
            key,
            payment_index,
            text(vector, "amount"),
            number(vector, "tokenId"),
        );
        assert_eq!(hex(&tagged), text(vector, "taggedOutput"));
        assert_eq!(hex(&note_secret), text(vector, "noteSecret"));
        assert_eq!(
            open_tagged(key, payment_index, &tagged),
            output_strings(vector)
        );
        assert!(open_tagged(key, payment_index.wrapping_add(1), &tagged).is_empty());
        assert_eq!(curvy_mlkem1024_channel_key_free(key), CurvyStatus::Ok);
    }
    for vector in v["rekeys"].as_array().unwrap() {
        let key = key_of(vector);
        let opened = open_rekey(
            key,
            view_keys[number(vector, "recipient") as usize],
            number(vector, "paymentIndex"),
            &unhex(text(vector, "rekey")),
        );
        let mut expected = vec![text(vector, "newChannelKey").to_owned()];
        for output in vector["outputs"].as_array().unwrap() {
            expected.extend(output_strings(output));
        }
        assert_eq!(opened, expected);
        assert_eq!(curvy_mlkem1024_channel_key_free(key), CurvyStatus::Ok);
    }
    for case in v["rejectedRekeys"].as_array().unwrap() {
        let key = channel_key(&unhex(text(&channels[0], "channelKey")));
        assert!(
            open_rekey(
                key,
                view_keys[number(case, "viewKey") as usize],
                number(case, "paymentIndex"),
                &unhex(text(case, "rekey")),
            )
            .is_empty(),
            "{}",
            text(case, "case")
        );
        assert_eq!(curvy_mlkem1024_channel_key_free(key), CurvyStatus::Ok);
    }
    for handle in view_keys {
        assert_eq!(curvy_mlkem1024_view_key_free(handle), CurvyStatus::Ok);
    }
}

#[test]
fn channels_round_trip_through_a_rekey() {
    let recipient = view_key(&[4; 64]);
    let public_key =
        take_bytes(|out| unsafe { curvy_mlkem1024_view_key_view_public_key(recipient, out) });
    let amounts = CString::new(r#"["5"]"#).unwrap();
    let (mut announcement, mut note_secrets, mut first_key) = (empty(), empty(), empty());
    assert_eq!(
        unsafe {
            curvy_mlkem1024_send_payment(
                public_key.as_ptr(),
                public_key.len(),
                amounts.as_ptr(),
                [1_u32].as_ptr(),
                1,
                &mut announcement,
                &mut note_secrets,
                &mut first_key,
            )
        },
        CurvyStatus::Ok
    );
    let (announcement, first_key) = (read(announcement), read(first_key));
    drop(read(note_secrets));
    let payer = channel_key(&first_key);
    let payee = channel_key(&first_key);
    assert_eq!(
        take_bytes(|out| unsafe { curvy_mlkem1024_channel_key_to_bytes(payee, out) }),
        first_key
    );

    let window =
        take_bytes(|out| unsafe { curvy_mlkem1024_channel_key_lookup_tags(payee, 0, 4, out) });
    assert_eq!(window.len(), 32);
    assert_eq!(
        take_bytes(|out| unsafe {
            curvy_mlkem1024_channel_key_lookup_tags(payee, u32::MAX - 1, 5, out)
        })
        .len(),
        16
    );
    let (tagged, note_secret) = send_tagged(payer, 2, "79228162514264337593543950335", 7);
    assert_eq!(&window[16..24], &tagged[..8]);
    assert_eq!(
        open_tagged(payee, 2, &tagged),
        [
            "79228162514264337593543950335".to_owned(),
            "7".to_owned(),
            hex(&note_secret)
        ]
    );

    let amounts = CString::new(r#"["40","2"]"#).unwrap();
    let token_ids = [1_u32, 9];
    let (mut rekey, mut note_secrets, mut new_key) = (empty(), empty(), empty());
    assert_eq!(
        unsafe {
            curvy_mlkem1024_channel_key_send_rekey(
                payer,
                3,
                public_key.as_ptr(),
                public_key.len(),
                amounts.as_ptr(),
                token_ids.as_ptr(),
                token_ids.len(),
                &mut rekey,
                &mut note_secrets,
                &mut new_key,
            )
        },
        CurvyStatus::Ok
    );
    let (rekey, note_secrets, new_key) = (read(rekey), read(note_secrets), read(new_key));
    assert_eq!(rekey.len(), 1600 + 16);
    assert_eq!(
        open_rekey(payee, recipient, 3, &rekey),
        [
            hex(&new_key),
            "40".to_owned(),
            "1".to_owned(),
            hex(&note_secrets[..32]),
            "2".to_owned(),
            "9".to_owned(),
            hex(&note_secrets[32..]),
        ]
    );
    assert!(open_rekey(payee, recipient, 4, &rekey).is_empty());
    let scanned = take_strings(|out| unsafe {
        curvy_mlkem1024_view_key_scan_announcement(
            recipient,
            announcement.as_ptr(),
            announcement.len(),
            out,
        )
    });
    assert_eq!(scanned[0], hex(&first_key));

    for handle in [payer, payee] {
        assert_eq!(curvy_mlkem1024_channel_key_free(handle), CurvyStatus::Ok);
    }
    assert_eq!(curvy_mlkem1024_view_key_free(recipient), CurvyStatus::Ok);
}

#[test]
fn invalid_inputs_are_rejected() {
    let recipient = view_key(&[6; 64]);
    let key = channel_key(&[7; 32]);
    let mut handle = 0;
    assert_eq!(
        unsafe { curvy_mlkem1024_channel_key_from_bytes([0_u8; 31].as_ptr(), 31, &mut handle) },
        CurvyStatus::InvalidArgument
    );
    let (mut tagged, mut note_secret) = (empty(), empty());
    for amount in ["79228162514264337593543950336", "-1", ""] {
        let amount = CString::new(amount).unwrap();
        assert_eq!(
            unsafe {
                curvy_mlkem1024_channel_key_send_tagged_output(
                    key,
                    0,
                    amount.as_ptr(),
                    1,
                    &mut tagged,
                    &mut note_secret,
                )
            },
            CurvyStatus::InvalidArgument
        );
    }
    let mut tags = empty();
    assert_eq!(
        unsafe { curvy_mlkem1024_channel_key_lookup_tags(key, 0, 65_537, &mut tags) },
        CurvyStatus::InvalidArgument
    );
    let mut out: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            curvy_mlkem1024_channel_key_open_tagged_output(
                key,
                0,
                [0_u8; 23].as_ptr(),
                23,
                &mut out,
            )
        },
        CurvyStatus::InvalidArgument
    );
    for len in [0, 8, 1592, 1599, 1601] {
        let rekey = vec![0_u8; len];
        assert_eq!(
            unsafe {
                curvy_mlkem1024_channel_key_open_rekey(
                    key,
                    recipient,
                    0,
                    rekey.as_ptr(),
                    rekey.len(),
                    &mut out,
                )
            },
            CurvyStatus::InvalidArgument,
            "{len}"
        );
    }
    let rekey = vec![0_u8; 1600];
    assert_eq!(
        unsafe {
            curvy_mlkem1024_channel_key_open_rekey(
                key,
                u64::MAX,
                0,
                rekey.as_ptr(),
                rekey.len(),
                &mut out,
            )
        },
        CurvyStatus::InvalidHandle
    );
    assert_eq!(curvy_mlkem1024_channel_key_free(key), CurvyStatus::Ok);
    assert_eq!(
        curvy_mlkem1024_channel_key_free(key),
        CurvyStatus::InvalidHandle
    );
    let mut bytes = empty();
    assert_eq!(
        unsafe { curvy_mlkem1024_channel_key_lookup_tag(key, 0, &mut bytes) },
        CurvyStatus::InvalidHandle
    );
    assert_eq!(curvy_mlkem1024_view_key_free(recipient), CurvyStatus::Ok);
}
