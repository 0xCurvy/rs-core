//! ML-KEM-1024 delivery against `testdata/mlkem1024_delivery_vectors.json`
//! (WebCrypto and node:crypto values) and the ML-KEM-1024 encapsulation key
//! hashes in `testdata/account_secret_vectors.json`, plus round trips and
//! input errors.

use curvy_core::account_secret::AccountSecret;
use curvy_core::mlkem_delivery::{
    InvalidAnnouncementLength, InvalidViewPublicKey, KEM_CIPHERTEXT_LEN, MAX_AMOUNT,
    MIN_ANNOUNCEMENT_LEN, MlKem1024ViewKey, MlKem1024ViewPublicKey, OUTPUT_LEN, PORTAL_RECORD_LEN,
    PaymentOutput, ReceivedPayment, SendError, VIEW_PUBLIC_KEY_LEN, send_payment,
    send_portal_record,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn vectors() -> Value {
    serde_json::from_str(include_str!("../testdata/mlkem1024_delivery_vectors.json")).unwrap()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn array<const N: usize>(text: &str) -> [u8; N] {
    unhex(text).try_into().unwrap()
}

fn view_keys(v: &Value) -> Vec<MlKem1024ViewKey> {
    v["viewKeys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| {
            MlKem1024ViewKey::from_view_key_seed(&array(key["viewKeySeed"].as_str().unwrap()))
        })
        .collect()
}

fn index(value: &Value) -> usize {
    value.as_u64().unwrap() as usize
}

fn expected_outputs(outputs: &Value) -> Vec<(u128, u32, Option<String>)> {
    outputs
        .as_array()
        .unwrap()
        .iter()
        .map(|o| {
            (
                o["amount"].as_str().unwrap().parse().unwrap(),
                o["tokenId"].as_u64().unwrap() as u32,
                o["noteSecret"].as_str().map(str::to_owned),
            )
        })
        .collect()
}

fn assert_opened(payment: &ReceivedPayment, expected: &[(u128, u32, Option<String>)]) {
    assert_eq!(payment.outputs.len(), expected.len());
    for (output, (amount, token_id, note_secret)) in payment.outputs.iter().zip(expected) {
        assert_eq!(output.amount, *amount);
        assert_eq!(output.token_id, *token_id);
        assert_eq!(output.note_secret[..2], [0, 0]);
        if let Some(note_secret) = note_secret {
            assert_eq!(hex(&output.note_secret[..]), *note_secret);
        }
    }
}

#[test]
fn view_keys_match_the_vectors() {
    let v = vectors();
    for (key, vector) in view_keys(&v).iter().zip(v["viewKeys"].as_array().unwrap()) {
        let public_key = key.view_public_key();
        assert_eq!(
            hex(public_key.as_bytes()),
            vector["viewPublicKey"].as_str().unwrap()
        );
        assert_eq!(
            hex(&public_key.hash()),
            vector["viewPublicKeyHash"].as_str().unwrap()
        );
        let imported =
            MlKem1024ViewPublicKey::from_bytes(&array(vector["viewPublicKey"].as_str().unwrap()))
                .unwrap();
        assert_eq!(&imported, public_key);
        assert_eq!(imported.to_bytes(), *public_key.as_bytes());
    }
}

#[test]
fn view_keys_from_the_account_secret_match_webcrypto_key_generation() {
    let v: Value =
        serde_json::from_str(include_str!("../testdata/account_secret_vectors.json")).unwrap();
    for vector in v["mlkem1024ViewKey"].as_array().unwrap() {
        let secret =
            AccountSecret::from_device_copy(&array(vector["secret"].as_str().unwrap())).unwrap();
        let version = vector["keyVersion"].as_u64().unwrap() as u32;
        let key = MlKem1024ViewKey::from_account_secret(&secret, version);
        assert_eq!(
            hex(&Sha256::digest(key.view_public_key().as_bytes())),
            vector["encapsulationKeySha256"].as_str().unwrap()
        );
        let from_seed =
            MlKem1024ViewKey::from_view_key_seed(&array(vector["seed"].as_str().unwrap()));
        assert_eq!(from_seed.view_public_key(), key.view_public_key());
    }
}

#[test]
fn payments_open_for_their_recipient_only() {
    let v = vectors();
    let keys = view_keys(&v);
    for payment in v["payments"].as_array().unwrap() {
        let recipient = index(&payment["recipient"]);
        let announcement = unhex(payment["announcement"].as_str().unwrap());
        for (scanner, key) in keys.iter().enumerate() {
            let scanned = key.scan_announcement(&announcement).unwrap();
            if scanner == recipient {
                assert_opened(
                    &scanned.expect("addressed to this key"),
                    &expected_outputs(&payment["outputs"]),
                );
            } else {
                assert!(
                    scanned.is_none(),
                    "scanner {scanner}, recipient {recipient}"
                );
            }
        }
    }
}

#[test]
fn portal_records_open_for_their_recipient_only() {
    let v = vectors();
    let keys = view_keys(&v);
    for record in v["portalRecords"].as_array().unwrap() {
        let recipient = index(&record["recipient"]);
        let portal_record: [u8; PORTAL_RECORD_LEN] =
            array(record["portalRecord"].as_str().unwrap());
        for (scanner, key) in keys.iter().enumerate() {
            let blinding = key.scan_portal_record(&portal_record);
            if scanner == recipient {
                assert_eq!(
                    hex(&blinding.expect("addressed to this key")[..]),
                    record["portalOwnerBlinding"].as_str().unwrap()
                );
            } else {
                assert!(blinding.is_none());
            }
        }
    }
}

#[test]
fn rejected_vectors_scan_to_nothing() {
    let v = vectors();
    let keys = view_keys(&v);
    for case in v["rejectedAnnouncements"].as_array().unwrap() {
        let announcement = unhex(case["announcement"].as_str().unwrap());
        assert_eq!(
            keys[index(&case["scanner"])].scan_announcement(&announcement),
            Ok(None),
            "{}",
            case["case"]
        );
    }
    for case in v["rejectedPortalRecords"].as_array().unwrap() {
        let record: [u8; PORTAL_RECORD_LEN] = array(case["portalRecord"].as_str().unwrap());
        assert!(
            keys[index(&case["scanner"])]
                .scan_portal_record(&record)
                .is_none(),
            "{}",
            case["case"]
        );
    }
}

#[test]
fn an_altered_output_opens_to_a_different_amount() {
    let v = vectors();
    let keys = view_keys(&v);
    for case in v["alteredOutputs"].as_array().unwrap() {
        let announcement = unhex(case["announcement"].as_str().unwrap());
        let scanned = keys[index(&case["scanner"])]
            .scan_announcement(&announcement)
            .unwrap()
            .expect("the scan tag still matches");
        assert_opened(&scanned, &expected_outputs(&case["outputs"]));
    }
}

#[test]
fn a_page_scan_returns_matches_in_input_order() {
    let v = vectors();
    let keys = view_keys(&v);
    let payments = v["payments"].as_array().unwrap();
    let mut page: Vec<Vec<u8>> = payments
        .iter()
        .map(|p| unhex(p["announcement"].as_str().unwrap()))
        .collect();
    page.insert(2, vec![0_u8; MIN_ANNOUNCEMENT_LEN + 1]);
    page.push(Vec::new());
    let refs: Vec<&[u8]> = page.iter().map(Vec::as_slice).collect();

    let found = keys[0].scan_announcements(&refs);
    let expected: Vec<usize> = payments
        .iter()
        .enumerate()
        .filter(|(_, p)| index(&p["recipient"]) == 0)
        .map(|(i, _)| if i >= 2 { i + 1 } else { i })
        .collect();
    assert_eq!(found.iter().map(|(i, _)| *i).collect::<Vec<_>>(), expected);
    for (i, payment) in &found {
        let original = if *i > 2 { i - 1 } else { *i };
        assert_opened(payment, &expected_outputs(&payments[original]["outputs"]));
    }

    let records: Vec<[u8; PORTAL_RECORD_LEN]> = v["portalRecords"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| array(r["portalRecord"].as_str().unwrap()))
        .collect();
    let record_refs: Vec<&[u8; PORTAL_RECORD_LEN]> = records.iter().collect();
    let found = keys[1].scan_portal_records(&record_refs);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, 2);
}

#[test]
fn sent_payments_and_portal_records_round_trip() {
    let recipient = MlKem1024ViewKey::from_account_secret(
        &AccountSecret::from_device_copy(&[7; 32]).unwrap(),
        3,
    );
    let other = MlKem1024ViewKey::from_account_secret(
        &AccountSecret::from_device_copy(&[7; 32]).unwrap(),
        4,
    );
    for count in 1..=5_u32 {
        let outputs: Vec<PaymentOutput> = (0..count)
            .map(|i| PaymentOutput {
                amount: MAX_AMOUNT - u128::from(i),
                token_id: u32::MAX - i,
            })
            .collect();
        let sent = send_payment(recipient.view_public_key(), &outputs).unwrap();
        assert_eq!(
            sent.announcement.len(),
            KEM_CIPHERTEXT_LEN + 8 + OUTPUT_LEN * count as usize
        );
        let received = recipient
            .scan_announcement(&sent.announcement)
            .unwrap()
            .expect("addressed to the recipient");
        assert_eq!(received.outputs.len(), outputs.len());
        for ((output, sent_output), note_secret) in received
            .outputs
            .iter()
            .zip(&outputs)
            .zip(&sent.note_secrets)
        {
            assert_eq!(
                (output.amount, output.token_id),
                (sent_output.amount, sent_output.token_id)
            );
            assert_eq!(output.note_secret, *note_secret);
        }
        assert_eq!(other.scan_announcement(&sent.announcement), Ok(None));
    }

    let sent = send_portal_record(recipient.view_public_key()).unwrap();
    assert_eq!(
        recipient.scan_portal_record(&sent.portal_record),
        Some(sent.portal_owner_blinding)
    );
    assert!(other.scan_portal_record(&sent.portal_record).is_none());
}

#[test]
fn input_errors() {
    let key = MlKem1024ViewKey::from_view_key_seed(&[1; 64]);
    let recipient = key.view_public_key();
    assert_eq!(
        send_payment(recipient, &[]).unwrap_err(),
        SendError::NoOutputs
    );
    let too_large = [
        PaymentOutput {
            amount: 1,
            token_id: 0,
        },
        PaymentOutput {
            amount: MAX_AMOUNT + 1,
            token_id: 0,
        },
    ];
    assert_eq!(
        send_payment(recipient, &too_large).unwrap_err(),
        SendError::AmountTooLarge { output_index: 1 }
    );

    for len in [
        0,
        KEM_CIPHERTEXT_LEN,
        PORTAL_RECORD_LEN,
        MIN_ANNOUNCEMENT_LEN - 1,
        MIN_ANNOUNCEMENT_LEN + 1,
        MIN_ANNOUNCEMENT_LEN + OUTPUT_LEN - 1,
    ] {
        assert_eq!(
            key.scan_announcement(&vec![0; len]),
            Err(InvalidAnnouncementLength(len)),
            "{len}"
        );
    }
    assert_eq!(
        key.scan_announcement(&vec![0; MIN_ANNOUNCEMENT_LEN + OUTPUT_LEN]),
        Ok(None)
    );

    // The first coefficient of `t` set to 4095, above q = 3329.
    let mut bytes = *recipient.as_bytes();
    bytes[0] = 0xff;
    bytes[1] |= 0x0f;
    assert_eq!(
        MlKem1024ViewPublicKey::from_bytes(&bytes),
        Err(InvalidViewPublicKey)
    );
    assert_eq!(bytes.len(), VIEW_PUBLIC_KEY_LEN);
}

#[test]
fn debug_prints_no_key_material() {
    let key = MlKem1024ViewKey::from_view_key_seed(&[9; 64]);
    let hash: String = key
        .view_public_key()
        .hash()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        format!("{key:?}"),
        format!("MlKem1024ViewKey(MlKem1024ViewPublicKey(hash={hash}))")
    );
    let sent = send_payment(
        key.view_public_key(),
        &[PaymentOutput {
            amount: 5,
            token_id: 1,
        }],
    )
    .unwrap();
    let received = key.scan_announcement(&sent.announcement).unwrap().unwrap();
    let printed = format!("{received:?}");
    assert!(!printed.contains("note_secret"), "{printed}");
    assert!(!format!("{sent:?}").contains(&hex(&sent.note_secrets[0][..])));
}
