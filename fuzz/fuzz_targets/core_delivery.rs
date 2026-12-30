#![no_main]
//! What a chain event or a service can post to a recipient: the first byte picks
//! announcements, portal records or an account challenge.
use std::sync::LazyLock;

use curvy_core::account_secret::AccountSecret;
use curvy_core::mlkem_delivery::{
    ACCOUNT_CHALLENGE_LEN, ANNOUNCEMENT_LEN, ChallengeContext, MlKem1024ViewKey, PORTAL_RECORD_LEN,
    ScanMode,
};
use libfuzzer_sys::fuzz_target;

/// The view key the seeds are addressed to, in both scan modes.
static KEYS: LazyLock<[MlKem1024ViewKey; 2]> = LazyLock::new(|| {
    let secret = AccountSecret::from_device_copy(&[2; 32]).unwrap();
    let mut fast = MlKem1024ViewKey::from_account_secret(&secret, 0);
    fast.set_scan_mode(ScanMode::Fast);
    [MlKem1024ViewKey::from_account_secret(&secret, 0), fast]
});

/// The input as a page of records: every `len` bytes, the last one shorter.
fn page(data: &[u8], len: usize) -> Vec<&[u8]> {
    data.chunks(len).collect()
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, data)) = data.split_first() else { return };
    let [conformant, fast] = &*KEYS;
    match selector % 3 {
        0 => {
            let records = page(data, ANNOUNCEMENT_LEN);
            let found = conformant.scan_announcements(&records);
            let other = fast.scan_announcements(&records);
            assert_eq!(found.len(), other.len(), "the scan modes disagree");
            for ((index, payment), (other_index, other_payment)) in found.iter().zip(&other) {
                assert_eq!(index, other_index);
                assert_eq!(payment.output.amount, other_payment.output.amount);
                assert_eq!(payment.output.token_id, other_payment.output.token_id);
                assert_ne!(payment.output.amount, 0);
                assert!(conformant.scan_announcement(records[*index]).is_some());
            }
        }
        1 => {
            let records = page(data, PORTAL_RECORD_LEN);
            let found = conformant.scan_portal_records(&records);
            let other = fast.scan_portal_records(&records);
            assert_eq!(found.len(), other.len(), "the scan modes disagree");
            for ((index, blinding), (other_index, other_blinding)) in found.iter().zip(&other) {
                assert_eq!((index, &***blinding), (other_index, &***other_blinding));
                assert_eq!(records[*index].len(), PORTAL_RECORD_LEN);
            }
        }
        _ => {
            let Some((challenge, parameter)) = data.split_first_chunk::<ACCOUNT_CHALLENGE_LEN>()
            else {
                return;
            };
            let context = ChallengeContext {
                service: "service",
                action: "action",
                id: "id",
                expires_at: 0,
                parameters: &[parameter],
            };
            assert_eq!(
                *conformant.answer_account_challenge(challenge, &context).unwrap(),
                *fast.answer_account_challenge(challenge, &context).unwrap(),
            );
        }
    }
});
