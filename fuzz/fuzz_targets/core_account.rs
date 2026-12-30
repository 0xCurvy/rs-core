#![no_main]
//! What restores an account: the first byte picks a passkey blob or a recovery
//! phrase.
use curvy_core::account_secret::{AccountSecret, PASSKEY_BLOB_LEN, PRF_OUTPUT_LEN};
use libfuzzer_sys::fuzz_target;

/// The PRF output the seed blob is wrapped under.
const PRF_OUTPUT: [u8; PRF_OUTPUT_LEN] = [0xa5; PRF_OUTPUT_LEN];

fuzz_target!(|data: &[u8]| {
    let Some((&selector, data)) = data.split_first() else { return };
    match selector % 2 {
        0 => {
            let Ok(blob) = <&[u8; PASSKEY_BLOB_LEN]>::try_from(data) else { return };
            if let Ok(secret) = AccountSecret::unwrap_with_passkey(&PRF_OUTPUT, blob) {
                assert_eq!(&secret.wrap_for_passkey(&PRF_OUTPUT).unwrap(), blob);
            }
        }
        _ => {
            let Ok(phrase) = std::str::from_utf8(data) else { return };
            if let Ok(secret) = AccountSecret::from_phrase(phrase) {
                let again = AccountSecret::from_phrase(&secret.phrase()).unwrap();
                assert_eq!(*again.export_for_device_copy(), *secret.export_for_device_copy());
            }
        }
    }
});
