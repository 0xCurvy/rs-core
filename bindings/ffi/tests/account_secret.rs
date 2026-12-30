use curvy_core::account_secret::AccountSecret;
use curvy_ffi::*;
use serde_json::Value;
use std::{
    ffi::{CStr, CString, c_char},
    ptr,
};

const VECTORS: &str = include_str!("../../../crates/core/testdata/account_secret_vectors.json");

fn unhex<const N: usize>(text: &str) -> [u8; N] {
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

unsafe fn take_string(output: *mut c_char) -> String {
    let value = unsafe { CStr::from_ptr(output) }
        .to_str()
        .unwrap()
        .to_owned();
    unsafe { curvy_string_free(output) };
    value
}

fn take_bytes(call: impl FnOnce(*mut CurvyBytes) -> CurvyStatus) -> Vec<u8> {
    let mut out = CurvyBytes {
        ptr: ptr::null_mut(),
        len: 0,
    };
    assert_eq!(call(&mut out), CurvyStatus::Ok);
    let value = unsafe { std::slice::from_raw_parts(out.ptr, out.len) }.to_vec();
    unsafe { curvy_bytes_free(out) };
    value
}

fn secret_bytes(handle: u64) -> String {
    hex(&take_bytes(|out| unsafe {
        curvy_account_secret_export_for_device_copy(handle, out)
    }))
}

/// The status, handle and error code and value of restoring `phrase`.
fn from_phrase(phrase: &str) -> (CurvyStatus, u64, (CurvyErrorCode, u64)) {
    let phrase = CString::new(phrase).unwrap();
    let mut handle = 0;
    let status = unsafe { curvy_account_secret_from_phrase(phrase.as_ptr(), &mut handle) };
    (status, handle, reason())
}

fn reason() -> (CurvyErrorCode, u64) {
    (curvy_last_error_code(), curvy_last_error_value())
}

unsafe fn from_prf(prf: *const u8, len: usize, out: *mut u64) -> CurvyStatus {
    unsafe { curvy_account_secret_from_passkey_prf(prf, len, ptr::null(), 0, out) }
}

#[test]
fn handles_match_the_committed_vectors() {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    for pair in vectors["bip39"].as_array().unwrap() {
        let (status, handle, error) = from_phrase(pair["mnemonic"].as_str().unwrap());
        if pair["entropy"]
            .as_str()
            .unwrap()
            .bytes()
            .all(|digit| digit == b'0')
        {
            assert_eq!(status, CurvyStatus::InvalidArgument);
            assert_eq!(error.0, CurvyErrorCode::ZeroSecret);
            continue;
        }
        assert_eq!(status, CurvyStatus::Ok);
        assert_eq!(error, (CurvyErrorCode::None, 0));
        assert_eq!(secret_bytes(handle), pair["entropy"].as_str().unwrap());
        let mut phrase = ptr::null_mut();
        assert_eq!(
            unsafe { curvy_account_secret_phrase(handle, &mut phrase) },
            CurvyStatus::Ok
        );
        assert_eq!(
            unsafe { take_string(phrase) },
            pair["mnemonic"].as_str().unwrap()
        );
        assert_eq!(curvy_account_secret_free(handle), CurvyStatus::Ok);
    }
    for vector in vectors["passkey"].as_array().unwrap() {
        let prf: [u8; 32] = unhex(vector["prfOutput"].as_str().unwrap());
        let mut handle = 0;
        assert_eq!(
            unsafe { from_prf(prf.as_ptr(), 32, &mut handle) },
            CurvyStatus::Ok
        );
        assert_eq!(secret_bytes(handle), vector["secret"].as_str().unwrap());
        assert_eq!(curvy_account_secret_free(handle), CurvyStatus::Ok);

        let blob: [u8; 73] = unhex(vector["blob"].as_str().unwrap());
        assert_eq!(
            unsafe {
                curvy_account_secret_unwrap_with_passkey(
                    prf.as_ptr(),
                    32,
                    blob.as_ptr(),
                    73,
                    &mut handle,
                )
            },
            CurvyStatus::Ok
        );
        assert_eq!(
            secret_bytes(handle),
            vector["wrappedSecret"].as_str().unwrap()
        );
        let rewrapped = take_bytes(|out| unsafe {
            curvy_account_secret_wrap_for_passkey(handle, prf.as_ptr(), 32, out)
        });
        assert_eq!(hex(&rewrapped), vector["blob"].as_str().unwrap());
        assert_eq!(curvy_account_secret_free(handle), CurvyStatus::Ok);
    }
    for vector in vectors["accountCheck"].as_array().unwrap() {
        let secret: [u8; 32] = unhex(vector["secret"].as_str().unwrap());
        let mut handle = 0;
        assert_eq!(
            unsafe { curvy_account_secret_from_device_copy(secret.as_ptr(), 32, &mut handle) },
            CurvyStatus::Ok
        );
        let id = take_bytes(|out| unsafe { curvy_account_secret_account_check_id(handle, out) });
        assert_eq!(hex(&id), vector["accountCheckId"].as_str().unwrap());
        assert_eq!(curvy_account_secret_free(handle), CurvyStatus::Ok);
    }
}

#[test]
fn phrase_errors_report_code_and_value() {
    let words = [vec!["abandon"; 23], vec!["art"]].concat();
    let refused = |phrase: &str, code, value| {
        let (status, handle, error) = from_phrase(phrase);
        assert_eq!((status, handle), (CurvyStatus::InvalidArgument, 0));
        assert_eq!(error, (code, value));
        assert!(!curvy_last_error().is_null());
    };
    refused(&words[..23].join(" "), CurvyErrorCode::WordCount, 23);
    let mut unknown = words.clone();
    unknown[17] = "bitcoin";
    refused(&unknown.join(" "), CurvyErrorCode::UnknownWord, 18);
    let mut checksum = words.clone();
    checksum[23] = "abandon";
    refused(&checksum.join(" "), CurvyErrorCode::Checksum, 0);
    refused(&words.join(" "), CurvyErrorCode::ZeroSecret, 0);

    let mut handle = 7;
    let status = unsafe { curvy_account_secret_from_phrase(c"\xff".as_ptr(), &mut handle) };
    assert_eq!(status, CurvyStatus::InvalidArgument);
    assert_eq!(handle, 0);
    assert_eq!(reason(), (CurvyErrorCode::InvalidArgument, 0));
}

#[test]
fn a_passkey_of_another_account_is_refused() {
    let prf = [0x42_u8; 32];
    let mut own = 0;
    assert_eq!(
        unsafe { from_prf(prf.as_ptr(), 32, &mut own) },
        CurvyStatus::Ok
    );
    let id = take_bytes(|out| unsafe { curvy_account_secret_account_check_id(own, out) });
    let open = |prf: &[u8; 32], id: &[u8], out: &mut u64| unsafe {
        curvy_account_secret_from_passkey_prf(prf.as_ptr(), 32, id.as_ptr(), id.len(), out)
    };
    let mut again = 0;
    assert_eq!(open(&prf, &id, &mut again), CurvyStatus::Ok);
    assert_eq!(secret_bytes(again), secret_bytes(own));
    let mut other = 9;
    assert_eq!(open(&[0x43; 32], &id, &mut other), CurvyStatus::Error);
    assert_eq!(other, 0);
    assert_eq!(reason(), (CurvyErrorCode::OtherAccount, 0));
    assert_eq!(
        open(&prf, &id[..31], &mut other),
        CurvyStatus::InvalidArgument
    );
    assert_eq!(
        open(&[0; 32], &id, &mut other),
        CurvyStatus::InvalidArgument
    );
    assert_eq!(reason(), (CurvyErrorCode::ZeroSecret, 0));
    for handle in [own, again] {
        assert_eq!(curvy_account_secret_free(handle), CurvyStatus::Ok);
    }
}

#[test]
fn generate_host_random_and_device_copy() {
    let mut first = 0;
    let mut second = 0;
    let mut source = ptr::null_mut();
    assert_eq!(
        unsafe { curvy_account_secret_generate(&mut first, &mut source) },
        CurvyStatus::Ok
    );
    assert_eq!(
        unsafe { take_string(source) },
        format!("getrandom/{}", std::env::consts::OS)
    );
    assert_eq!(
        unsafe { curvy_account_secret_generate(&mut second, &mut source) },
        CurvyStatus::Ok
    );
    unsafe { curvy_string_free(source) };
    assert_ne!(secret_bytes(first), secret_bytes(second));

    let mut copy =
        take_bytes(|out| unsafe { curvy_account_secret_export_for_device_copy(first, out) });
    let mut restored = 0;
    assert_eq!(
        unsafe { curvy_account_secret_from_device_copy(copy.as_ptr(), copy.len(), &mut restored) },
        CurvyStatus::Ok
    );
    copy.fill(0);
    assert_eq!(secret_bytes(restored), secret_bytes(first));

    let mut host = [0_u8; 32];
    host.iter_mut()
        .enumerate()
        .for_each(|(i, b)| *b = i as u8 * 3);
    let label = CString::new("SecRandomCopyBytes").unwrap();
    let mut from_host = 0;
    assert_eq!(
        unsafe {
            curvy_account_secret_from_host_random(host.as_ptr(), 32, label.as_ptr(), &mut from_host)
        },
        CurvyStatus::Ok
    );
    assert_eq!(secret_bytes(from_host), hex(&host));

    for handle in [first, second, restored, from_host] {
        assert_eq!(curvy_account_secret_free(handle), CurvyStatus::Ok);
        assert_eq!(
            curvy_account_secret_free(handle),
            CurvyStatus::InvalidHandle
        );
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe { curvy_account_secret_phrase(handle, &mut out) },
            CurvyStatus::InvalidHandle
        );
    }
}

#[test]
fn passkey_unwrap_rejects_other_passkeys_and_bad_lengths() {
    let secret = AccountSecret::from_device_copy(&[9; 32]).unwrap();
    let prf = [0x42_u8; 32];
    let blob = secret.wrap_for_passkey(&prf).unwrap();
    let mut handle = 0;
    let unwrap = |prf: &[u8; 32], blob: &[u8], out: &mut u64| {
        let status = unsafe {
            curvy_account_secret_unwrap_with_passkey(
                prf.as_ptr(),
                32,
                blob.as_ptr(),
                blob.len(),
                out,
            )
        };
        (status, reason())
    };
    let refused = |status, code, value| (status, (code, value));
    assert_eq!(
        unwrap(&[0x43; 32], &blob, &mut handle),
        refused(CurvyStatus::Error, CurvyErrorCode::UnwrapFailed, 0)
    );
    // A newer version is reported whatever its length.
    for len in [1, 73, 120] {
        let mut newer = vec![0_u8; len];
        newer[0] = 2;
        assert_eq!(
            unwrap(&prf, &newer, &mut handle),
            refused(CurvyStatus::Error, CurvyErrorCode::UnknownVersion, 2)
        );
    }
    for short in [&blob[..72], &blob[..0]] {
        assert_eq!(
            unwrap(&prf, short, &mut handle),
            refused(
                CurvyStatus::InvalidArgument,
                CurvyErrorCode::InvalidArgument,
                0
            )
        );
    }
    assert_eq!(
        unwrap(&[0; 32], &blob, &mut handle),
        refused(CurvyStatus::InvalidArgument, CurvyErrorCode::ZeroSecret, 0)
    );
    assert_eq!(handle, 0);
    for len in [0, 31, 33] {
        assert_eq!(
            unsafe { from_prf(prf.as_ptr(), len, &mut handle) },
            CurvyStatus::InvalidArgument
        );
        assert_eq!(
            unsafe { curvy_account_secret_from_device_copy(prf.as_ptr(), len, &mut handle) },
            CurvyStatus::InvalidArgument
        );
    }
    assert_eq!(
        unsafe { from_prf(ptr::null(), 32, &mut handle) },
        CurvyStatus::InvalidArgument
    );
    assert_eq!(
        unsafe { from_prf(prf.as_ptr(), 32, ptr::null_mut()) },
        CurvyStatus::InvalidArgument
    );
}

#[test]
fn constants_and_word_list() {
    let secret_input = take_bytes(|out| unsafe { curvy_account_secret_prf_input_derive(out) });
    assert_eq!(secret_input, b"curvy/account/v1/prf/derive");
    let wrap_input = take_bytes(|out| unsafe { curvy_account_secret_prf_input_wrap(out) });
    assert_eq!(wrap_input, b"curvy/account/v1/prf/wrap");

    let mut out = ptr::null_mut();
    assert_eq!(
        unsafe { curvy_account_secret_english_wordlist(&mut out) },
        CurvyStatus::Ok
    );
    let list: Vec<String> = serde_json::from_str(&unsafe { take_string(out) }).unwrap();
    assert_eq!(list.len(), 2048);
    let prefix = CString::new("zo").unwrap();
    assert_eq!(
        unsafe { curvy_account_secret_english_words_by_prefix(prefix.as_ptr(), &mut out) },
        CurvyStatus::Ok
    );
    assert_eq!(unsafe { take_string(out) }, r#"["zone","zoo"]"#);
}

#[test]
fn mlkem1024_view_key_seeds_match_the_committed_vectors() {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    for vector in vectors["mlkem1024ViewKey"].as_array().unwrap() {
        let secret: [u8; 32] = unhex(vector["secret"].as_str().unwrap());
        let mut handle = 0;
        assert_eq!(
            unsafe { curvy_account_secret_from_device_copy(secret.as_ptr(), 32, &mut handle) },
            CurvyStatus::Ok
        );
        let version = u32::try_from(vector["keyVersion"].as_u64().unwrap()).unwrap();
        let seed = take_bytes(|out| unsafe {
            curvy_account_secret_mlkem1024_view_key_seed(handle, version, out)
        });
        assert_eq!(hex(&seed), vector["seed"].as_str().unwrap());
        assert_eq!(curvy_account_secret_free(handle), CurvyStatus::Ok);
        let mut out = CurvyBytes {
            ptr: ptr::null_mut(),
            len: 0,
        };
        assert_eq!(
            unsafe { curvy_account_secret_mlkem1024_view_key_seed(handle, version, &mut out) },
            CurvyStatus::InvalidHandle
        );
    }
}

#[test]
fn published_accounts_match() {
    let v: Value = serde_json::from_str(include_str!(
        "../../../crates/core/testdata/v4_account.json"
    ))
    .unwrap();
    let text = |value: &Value, key: &str| value[key].as_str().unwrap().to_owned();
    let derive: [u8; 32] = unhex(&text(&v, "derivePrfOutput"));
    let wrap: [u8; 32] = unhex(&text(&v, "wrapPrfOutput"));
    let mut handle = 0;
    assert_eq!(
        unsafe { from_prf(derive.as_ptr(), 32, &mut handle) },
        CurvyStatus::Ok
    );
    assert_eq!(
        secret_bytes(handle),
        text(&v["accounts"][0], "accountSecret")
    );
    assert_eq!(curvy_account_secret_free(handle), CurvyStatus::Ok);

    let accounts = v["accounts"].as_array().unwrap();
    assert_eq!(accounts.len(), 3);
    for account in accounts {
        let (status, handle, _) = from_phrase(&text(account, "phrase"));
        assert_eq!(status, CurvyStatus::Ok);
        assert_eq!(secret_bytes(handle), text(account, "accountSecret"));
        let mut phrase = ptr::null_mut();
        assert_eq!(
            unsafe { curvy_account_secret_phrase(handle, &mut phrase) },
            CurvyStatus::Ok
        );
        assert_eq!(unsafe { take_string(phrase) }, text(account, "phrase"));
        let id = take_bytes(|out| unsafe { curvy_account_secret_account_check_id(handle, out) });
        assert_eq!(hex(&id), text(account, "checkId"));
        let blob = take_bytes(|out| unsafe {
            curvy_account_secret_wrap_for_passkey(handle, wrap.as_ptr(), 32, out)
        });
        assert_eq!(hex(&blob), text(account, "passkeyBlob"));
        for view_key in account["viewKeys"].as_array().unwrap() {
            let version = u32::try_from(view_key["version"].as_u64().unwrap()).unwrap();
            let seed = take_bytes(|out| unsafe {
                curvy_account_secret_mlkem1024_view_key_seed(handle, version, out)
            });
            assert_eq!(hex(&seed), text(view_key, "seed"));
        }
        assert_eq!(curvy_account_secret_free(handle), CurvyStatus::Ok);
    }

    for (case, code) in v["refusedPhrases"].as_array().unwrap().iter().zip([
        CurvyErrorCode::WordCount,
        CurvyErrorCode::UnknownWord,
        CurvyErrorCode::Checksum,
        CurvyErrorCode::ZeroSecret,
    ]) {
        let (status, _, error) = from_phrase(&text(case, "phrase"));
        assert_eq!((status, error.0), (CurvyStatus::InvalidArgument, code));
    }
    for case in v["refusedBlobs"].as_array().unwrap() {
        let blob = text(case, "blob");
        let blob: Vec<u8> = (0..blob.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&blob[at..at + 2], 16).unwrap())
            .collect();
        let status = unsafe {
            curvy_account_secret_unwrap_with_passkey(
                wrap.as_ptr(),
                32,
                blob.as_ptr(),
                blob.len(),
                &mut handle,
            )
        };
        // Another version is `Error` at any length; another length of version 1 is
        // a malformed argument.
        let expected = if blob.len() == 73 || blob.first().is_some_and(|version| *version != 1) {
            CurvyStatus::Error
        } else {
            CurvyStatus::InvalidArgument
        };
        assert_eq!(status, expected, "{}", case["case"]);
    }
}

#[test]
fn all_zero_bytes_are_refused() {
    let zero = [0_u8; 32];
    let label = CString::new("host").unwrap();
    let mut handle = 0;
    assert_eq!(
        unsafe { curvy_account_secret_from_device_copy(zero.as_ptr(), 32, &mut handle) },
        CurvyStatus::InvalidArgument
    );
    assert_eq!(
        unsafe { from_prf(zero.as_ptr(), 32, &mut handle) },
        CurvyStatus::InvalidArgument
    );
    assert_eq!(
        unsafe {
            curvy_account_secret_from_host_random(zero.as_ptr(), 32, label.as_ptr(), &mut handle)
        },
        CurvyStatus::InvalidArgument
    );
    let secret = [9_u8; 32];
    assert_eq!(
        unsafe { curvy_account_secret_from_device_copy(secret.as_ptr(), 32, &mut handle) },
        CurvyStatus::Ok
    );
    let mut out = CurvyBytes {
        ptr: ptr::null_mut(),
        len: 0,
    };
    assert_eq!(
        unsafe { curvy_account_secret_wrap_for_passkey(handle, zero.as_ptr(), 32, &mut out) },
        CurvyStatus::InvalidArgument
    );
    assert_eq!(curvy_account_secret_free(handle), CurvyStatus::Ok);
}
