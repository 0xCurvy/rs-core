//! ML-KEM-1024 delivery against `testdata/mlkem1024_delivery_vectors.json`
//! (WebCrypto and node:crypto values) and the ML-KEM-1024 encapsulation key
//! hashes in `testdata/account_secret_vectors.json`, plus round trips and
//! input errors.

use std::num::NonZeroU64;

use curvy_core::account_secret::AccountSecret;
use curvy_core::mlkem_delivery::{
    ANNOUNCEMENT_LEN, FIRST_SHORT_CYCLE, InvalidAmount, InvalidViewPublicKey, KEM_CIPHERTEXT_LEN,
    MAX_AMOUNT, MlKem1024ViewKey, MlKem1024ViewPublicKey, NoteSlot, PORTAL_RECORD_LEN,
    PaymentOutput, PaymentSecret, ReceivedOutput, SHORT_RECORD_LEN, SendError, SessionKey,
    ShortRecords, SpendContext, VIEW_PUBLIC_KEY_LEN, amount_from_dec, send_payment,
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

fn assert_opened(output: &ReceivedOutput, expected: &Value) {
    assert_eq!(
        output.amount.to_string(),
        expected["amount"].as_str().unwrap()
    );
    assert_eq!(
        u64::from(output.token_id),
        expected["tokenId"].as_u64().unwrap()
    );
    if let Some(note_secret) = expected["noteSecret"].as_str() {
        assert_eq!(hex(&output.note_secret[..]), note_secret);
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
            let scanned = key.scan_announcement(&announcement);
            if scanner == recipient {
                let scanned = scanned.expect("addressed to this key");
                assert_opened(&scanned.output, &payment["output"]);
                assert_eq!(
                    hex(&scanned.payment_secret.to_bytes()[..]),
                    payment["paymentSecret"].as_str().unwrap()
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
            None,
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
            .expect("the scan tag still matches");
        assert_opened(&scanned.output, &case["output"]);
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
    page.insert(2, vec![0_u8; ANNOUNCEMENT_LEN + 1]);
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
        assert_opened(&payment.output, &payments[original]["output"]);
    }

    let mut records: Vec<Vec<u8>> = v["portalRecords"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| unhex(r["portalRecord"].as_str().unwrap()))
        .collect();
    records.insert(0, vec![0; PORTAL_RECORD_LEN - 1]);
    let refs: Vec<&[u8]> = records.iter().map(Vec::as_slice).collect();
    let found = keys[1].scan_portal_records(&refs);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, 3);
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
    for (amount, token_id) in [(1, 0), (MAX_AMOUNT, u32::MAX), (42, 7)] {
        let output = PaymentOutput { amount, token_id };
        let sent = send_payment(recipient.view_public_key(), &output).unwrap();
        let received = recipient
            .scan_announcement(&sent.announcement)
            .expect("addressed to the recipient");
        assert_eq!(
            (received.output.amount, received.output.token_id),
            (amount, token_id)
        );
        assert_eq!(received.output.note_secret, sent.note_secret);
        assert_eq!(received.output.note_secret[0] & 0xc0, 0);
        assert_eq!(received.payment_secret, sent.payment_secret);
        assert_eq!(other.scan_announcement(&sent.announcement), None);
        let again = send_payment(recipient.view_public_key(), &output).unwrap();
        assert_ne!(
            again.announcement[..KEM_CIPHERTEXT_LEN],
            sent.announcement[..KEM_CIPHERTEXT_LEN]
        );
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
    for amount in [0, MAX_AMOUNT + 1, u128::MAX] {
        let output = PaymentOutput {
            amount,
            token_id: 0,
        };
        assert_eq!(
            send_payment(recipient, &output).unwrap_err(),
            SendError::Amount(InvalidAmount)
        );
        for records in [
            key.self_records(&spend(1)),
            PaymentSecret::from_bytes(&[1; 32]).linked_records(),
        ] {
            assert_eq!(
                records.seal(NoteSlot::ALL[0], &output, &[0; 32]),
                Err(InvalidAmount)
            );
        }
    }
    for text in [
        "",
        "0",
        "01",
        "+1",
        "-1",
        " 1",
        "1.5",
        "79228162514264337593543950336",
    ] {
        assert_eq!(amount_from_dec(text), None, "{text}");
    }
    assert_eq!(
        amount_from_dec("79228162514264337593543950335"),
        Some(MAX_AMOUNT)
    );

    for len in [0, 23, 24, 1575, 1576, 1591, 1593, 1608] {
        assert_eq!(key.scan_announcement(&vec![0; len]), None, "{len}");
    }
    for len in [0, 1575, 1577, 1592] {
        assert_eq!(key.scan_portal_record(&vec![0; len]), None, "{len}");
    }
    assert_eq!(NoteSlot::new(3), Some(NoteSlot::ALL[3]));
    assert_eq!(NoteSlot::new(4), None);
    let session = SessionKey::from_bytes(&[4; 32]);
    assert!(session.records(FIRST_SHORT_CYCLE - 1).is_none());
    assert!(session.records(FIRST_SHORT_CYCLE).is_some());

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
    let output = PaymentOutput {
        amount: 5,
        token_id: 1,
    };
    let sent = send_payment(key.view_public_key(), &output).unwrap();
    let received = key.scan_announcement(&sent.announcement).unwrap();
    let printed = format!("{received:?}");
    assert!(!printed.contains("note_secret"), "{printed}");
    assert!(printed.contains("PaymentSecret(..)"), "{printed}");
    assert_eq!(
        format!("{:?}", received.payment_secret.session_key()),
        "SessionKey(..)"
    );
    assert_eq!(
        format!("{:?}", key.self_records(&spend(1))),
        "ShortRecords(..)"
    );
    assert!(!format!("{sent:?}").contains(&hex(&sent.note_secret[..])));
}

fn spend(byte: u8) -> SpendContext {
    SpendContext {
        chain_id: NonZeroU64::new(100).unwrap(),
        pool: [0x11; 20],
        first_nullifier: [byte; 32],
    }
}

#[test]
fn a_short_record_is_matched_on_its_whole_tag() {
    let records = PaymentSecret::from_bytes(&[3; 32]).linked_records();
    let slot = NoteSlot::ALL[1];
    let output = PaymentOutput {
        amount: 7,
        token_id: 1,
    };
    let note_id = [4; 32];
    let record = records.seal(slot, &output, &note_id).unwrap();
    assert!(records.open(slot, &record, &note_id).is_some());
    for index in 0..curvy_core::mlkem_delivery::SHORT_RECORD_TAG_LEN {
        let mut altered = record;
        altered[index] ^= 1;
        assert_eq!(records.open(slot, &altered, &note_id), None, "byte {index}");
    }
}

#[test]
fn short_records_open_in_their_own_spend_and_slot_only() {
    let output = PaymentOutput {
        amount: MAX_AMOUNT,
        token_id: 9,
    };
    let note_id = [0x5a; 32];
    let account = AccountSecret::from_device_copy(&[7; 32]).unwrap();
    let key = MlKem1024ViewKey::from_account_secret(&account, 1);
    let old_key = MlKem1024ViewKey::from_account_secret(&account, 0);
    let secret = PaymentSecret::from_bytes(&[3; 32]);
    let session = secret.session_key();
    let mut spends = [spend(1); 4];
    spends[1].first_nullifier[31] ^= 1;
    spends[2].pool[0] ^= 1;
    spends[3].chain_id = NonZeroU64::new(101).unwrap();
    let mut kinds: Vec<ShortRecords> = spends.iter().map(|spend| key.self_records(spend)).collect();
    kinds.push(old_key.self_records(&spends[0]));
    kinds.push(secret.linked_records());
    kinds.push(PaymentSecret::from_bytes(&[4; 32]).linked_records());
    kinds.push(session.records(2).unwrap());
    kinds.push(session.records(3).unwrap());

    for (made_by, records) in kinds.iter().enumerate() {
        for slot in NoteSlot::ALL {
            let record = records.seal(slot, &output, &note_id).unwrap();
            assert_eq!(record.len(), SHORT_RECORD_LEN);
            for (reader, other) in kinds.iter().enumerate() {
                for other_slot in NoteSlot::ALL {
                    let opened = other.open(other_slot, &record, &note_id);
                    assert_eq!(
                        opened.is_some(),
                        reader == made_by && other_slot == slot,
                        "{made_by} {slot:?} read by {reader} {other_slot:?}"
                    );
                }
            }
            let opened = records.open(slot, &record, &note_id).unwrap();
            assert_eq!(
                (opened.amount, opened.token_id),
                (output.amount, output.token_id)
            );
            assert_eq!(opened.note_secret, records.note_secret(slot));
            assert_eq!(opened.note_secret[0] & 0xc0, 0);
            // Beside another note the tag still matches and the output does not.
            let beside_another = records.open(slot, &record, &[0x5b; 32]).unwrap();
            assert_ne!(beside_another.amount, output.amount);
        }
    }

    let tags = key.self_record_tags(&spends);
    for (records, tags) in kinds.iter().zip(&tags) {
        assert_eq!(records.tags(), *tags);
    }
    assert_eq!(tags.len(), spends.len());
}

/// Whoever knows a view public key can alter a record they made so that it opens to
/// amount 0. No note has that amount, so a scan passes over it.
#[test]
fn a_record_altered_to_amount_0_is_passed_over() {
    let key = MlKem1024ViewKey::from_view_key_seed(&[3; 64]);
    let output = PaymentOutput {
        amount: 1,
        token_id: 7,
    };
    let sent = send_payment(key.view_public_key(), &output).unwrap();
    let mut altered = sent.announcement;
    // The amount is the 12 bytes before the 4-byte token id.
    altered[ANNOUNCEMENT_LEN - 5] ^= 1;
    assert_eq!(key.scan_announcement(&altered), None);
    let found = key.scan_announcements(&[&altered, &sent.announcement]);
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].0, found[0].1.output.amount), (1, 1));

    let records = sent.payment_secret.linked_records();
    let (slot, note_id) = (NoteSlot::ALL[1], [5; 32]);
    let mut record = records.seal(slot, &output, &note_id).unwrap();
    assert!(records.open(slot, &record, &note_id).is_some());
    record[SHORT_RECORD_LEN - 5] ^= 1;
    assert_eq!(records.open(slot, &record, &note_id), None);
}
