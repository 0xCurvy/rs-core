//! Every value of `testdata/v4_delivery.json`: accounts, address records, the
//! records of two spends slot by slot, a deposit, an exit and a session.
#![cfg(feature = "bls12-381")]

use std::num::NonZeroU64;

use ark_ff::Zero;
use curvy_core::account_secret::AccountSecret;
use curvy_core::bls12_381::delivery::{
    ADDRESS_RECORD_LEN, AddressRecord, InvalidAddressRecord, delivery_word,
};
use curvy_core::bls12_381::field::{Fr, fr_from_be_32_checked, fr_to_be_32, fr_to_dec};
use curvy_core::bls12_381::hash_ownership::{SpendKey, delivered_note, owner_hash};
use curvy_core::mlkem_delivery::{
    MlKem1024ViewKey, MlKem1024ViewPublicKey, NoteSlot, PaymentOutput, ReceivedOutput,
    ShortRecords, SpendContext, amount_from_dec,
};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../testdata/v4_delivery.json")).unwrap()
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn array<const N: usize>(text: &str) -> [u8; N] {
    unhex(text).try_into().unwrap()
}

fn be_32(decimal: &str) -> [u8; 32] {
    fr_to_be_32(&field(decimal))
}

fn field(decimal: &str) -> Fr {
    decimal.parse().unwrap()
}

struct Account {
    spend_key: SpendKey,
    secret: AccountSecret,
}

impl Account {
    fn read(v: &Value, name: &str) -> Self {
        let secret =
            AccountSecret::from_device_copy(&array(text(&v["accounts"][name], "accountSecret")))
                .unwrap();
        Self {
            spend_key: SpendKey::from_account_secret(&secret),
            secret,
        }
    }

    fn view_key(&self, version: u32) -> MlKem1024ViewKey {
        MlKem1024ViewKey::from_account_secret(&self.secret, version)
    }
}

fn output(note: &Value) -> PaymentOutput {
    PaymentOutput {
        amount: amount_from_dec(text(note, "amount")).unwrap(),
        token_id: note["token"].as_u64().unwrap() as u32,
    }
}

/// The opened output is the note's, and gives the note id on chain.
fn assert_note(v: &Value, note: &Value, opened: &ReceivedOutput) {
    let expected = output(note);
    assert_eq!(
        (opened.amount, opened.token_id),
        (expected.amount, expected.token_id)
    );
    assert_eq!(*opened.note_secret, array::<32>(text(note, "noteSecret")));
    let pk_hash = Account::read(v, text(note, "owner")).spend_key.pk_hash();
    let made =
        delivered_note(pk_hash, &opened.note_secret, opened.amount, opened.token_id).unwrap();
    assert_eq!(fr_to_dec(&made.owner_hash), text(note, "ownerHash"));
    assert_eq!(fr_to_dec(&made.note_id), text(note, "noteId"));
}

fn assert_short_note(v: &Value, records: &ShortRecords, slot: NoteSlot, note: &Value) {
    let note_id = be_32(text(note, "noteId"));
    let record: [u8; 24] = array(text(note, "record"));
    assert_eq!(records.seal(slot, &output(note), &note_id), Ok(record));
    assert_note(v, note, &records.open(slot, &record, &note_id).unwrap());
}

#[test]
fn address_records_and_codes_match() {
    let v = vectors();
    for name in ["payer", "payee", "curvy", "relayer"] {
        let account = Account::read(&v, name);
        let expected = &v["accounts"][name];
        assert_eq!(
            fr_to_dec(&account.spend_key.pk_hash()),
            text(expected, "pkHash")
        );
        let view_key = account.view_key(0);
        let record = AddressRecord::new(
            0,
            account.spend_key.pk_hash(),
            view_key.view_public_key().clone(),
        )
        .unwrap();
        let bytes = unhex(text(expected, "addressRecord"));
        assert_eq!(record.to_bytes()[..], bytes[..]);
        assert_eq!(record.code(), text(expected, "addressCode"));
        assert_eq!(AddressRecord::from_bytes(&bytes), Ok(record));
    }
}

#[test]
fn malformed_address_records_are_refused() {
    let v = vectors();
    let good = unhex(text(&v["accounts"]["payee"], "addressRecord"));
    let changed = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut bytes = good.clone();
        change(&mut bytes);
        AddressRecord::from_bytes(&bytes)
    };
    assert_eq!(
        changed(&|b| b[0] = 2),
        Err(InvalidAddressRecord::Version(2))
    );
    for len in [0, 1, ADDRESS_RECORD_LEN - 1, ADDRESS_RECORD_LEN + 1] {
        assert_eq!(
            changed(&|b| b.resize(len, 0)),
            Err(InvalidAddressRecord::Length(len))
        );
    }
    let modulus = array::<32>("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001");
    assert_eq!(fr_from_be_32_checked(&modulus), None);
    for pk_hash in [[0; 32], modulus, [0xff; 32]] {
        assert_eq!(
            changed(&|b| b[6..38].copy_from_slice(&pk_hash)),
            Err(InvalidAddressRecord::PkHash)
        );
    }
    // 4095, and q = 3329 itself, as the first coefficient.
    for (low, high) in [(0xff, 0x0f), (0x01, 0x0d)] {
        assert_eq!(
            changed(&|b| {
                b[38] = low;
                b[39] = (b[39] & 0xf0) | high;
            }),
            Err(InvalidAddressRecord::ViewPublicKey)
        );
    }
    let with_feature = changed(&|b| b[1] = 1).unwrap();
    assert_eq!(with_feature.features(), 1);
    assert_eq!(with_feature.to_bytes()[1], 1);
    let view_public_key = with_feature.view_public_key().clone();
    assert_eq!(
        AddressRecord::new(0, Fr::zero(), view_public_key),
        Err(InvalidAddressRecord::PkHash)
    );
    let bad_key = text(
        &v["refused"],
        "encapsulation key with a coefficient of 4095",
    );
    assert!(MlKem1024ViewPublicKey::from_bytes(&array(bad_key)).is_err());
}

#[test]
fn every_note_slot_of_the_published_spends_opens() {
    let v = vectors();
    let spend = SpendContext {
        chain_id: NonZeroU64::new(v["chainId"].as_u64().unwrap()).unwrap(),
        pool: array(text(&v, "pool").strip_prefix("0x").unwrap()),
        first_nullifier: be_32(text(&v, "firstNullifier")),
    };
    let mut forms = Vec::new();
    for case in v["spends"].as_array().unwrap() {
        let notes = case["notes"].as_array().unwrap();
        let version = case["selfVersion"].as_u64().unwrap() as u32;
        let fee_key = Account::read(&v, "curvy").view_key(0);
        for (slot, note) in NoteSlot::ALL.into_iter().zip(notes) {
            let record = unhex(text(note, "record"));
            assert_eq!(
                fr_to_dec(&delivery_word(&record)),
                text(note, "deliveryWord")
            );
            let form = text(note, "form");
            forms.push(form.to_owned());
            match form {
                "padding" => assert!(record.is_empty()),
                "announcement" => {
                    // The relayer's note is made for the fee view key.
                    let reader = note["reader"].as_str().unwrap_or(text(note, "owner"));
                    let reader = Account::read(&v, reader).view_key(0);
                    let received = reader.scan_announcement(&record).unwrap();
                    assert_note(&v, note, &received.output);
                }
                "self" => {
                    let view_key = Account::read(&v, "payer").view_key(version);
                    let records = view_key.self_records(&spend);
                    assert_short_note(&v, &records, slot, note);
                    let tags = view_key.self_record_tags(&[spend])[0];
                    assert_eq!(tags[slot.index()], record[..8]);
                }
                "linked" => {
                    let fee_note = unhex(text(&notes[3], "record"));
                    let fee = fee_key.scan_announcement(&fee_note).unwrap();
                    assert_short_note(&v, &fee.payment_secret.linked_records(), slot, note);
                }
                other => panic!("unknown form {other}"),
            }
        }
    }
    assert_eq!(
        forms,
        [
            "announcement",
            "self",
            "linked",
            "announcement",
            "self",
            "padding",
            "announcement",
            "padding"
        ]
    );
}

#[test]
fn an_account_s_own_record_is_the_published_one() {
    let v = vectors();
    let accounts = v["accounts"].as_object().unwrap();
    assert!(accounts.len() >= 3);
    for (name, account) in accounts {
        let secret = array::<32>(text(account, "accountSecret"));
        let secret = AccountSecret::from_device_copy(&secret).unwrap();
        let published = AddressRecord::from_bytes(&unhex(text(account, "addressRecord"))).unwrap();
        let own = AddressRecord::of_account(&secret, published.key_version());
        assert_eq!(own, published, "{name}");
        let next = AddressRecord::of_account(&secret, published.key_version() + 1);
        assert_ne!(next.view_public_key(), published.view_public_key());
        assert_eq!(next.pk_hash(), published.pk_hash());
    }
}

#[test]
fn deposits_exits_and_sessions_open() {
    let v = vectors();
    for case in ["portal", "exit"] {
        let portal = &v[case];
        let owner = Account::read(&v, text(portal, "owner"));
        let record = unhex(text(portal, "record"));
        let blinding = owner.view_key(0).scan_portal_record(&record).unwrap();
        assert_eq!(*blinding, array::<32>(text(portal, "blinding")));
        let pk_hash = owner.spend_key.pk_hash();
        assert_eq!(
            fr_to_dec(&owner_hash(pk_hash, &blinding).unwrap()),
            text(portal, "ownerHash")
        );
        if case == "portal" {
            let amount = amount_from_dec(text(portal, "netAmount")).unwrap();
            let note = delivered_note(pk_hash, &blinding, amount, 1).unwrap();
            assert_eq!(fr_to_dec(&note.note_id), text(portal, "noteId"));
            let hash = array(text(portal, "recordHash"));
            assert_eq!(
                delivery_word(&record),
                ark_ff::PrimeField::from_be_bytes_mod_order(&hash as &[u8; 32])
            );
        }
    }

    let channel = &v["channel"];
    let view_key = Account::read(&v, "payee").view_key(1);
    let first = view_key
        .scan_announcement(&unhex(text(channel, "firstRecord")))
        .unwrap();
    let session = first.payment_secret.session_key();
    assert_eq!(
        *session.to_bytes(),
        array::<32>(text(channel, "channelKey"))
    );
    let later = channel["later"].as_array().unwrap();
    for note in later {
        let cycle = u32::try_from(note["cycle"].as_u64().unwrap()).unwrap();
        let slot = NoteSlot::new(note["slot"].as_u64().unwrap() as u32).unwrap();
        assert_short_note(&v, &session.records(cycle).unwrap(), slot, note);
        assert_eq!(
            fr_to_dec(&delivery_word(&unhex(text(note, "record")))),
            text(note, "deliveryWord")
        );
    }
    assert_eq!(later.len(), 3);
}

#[test]
fn refused_and_altered_records_give_no_note() {
    let v = vectors();
    let payee = Account::read(&v, "payee");
    let view_key = payee.view_key(0);
    let refused = unhex(text(
        &v["refused"],
        "announcement with one ciphertext bit changed",
    ));
    assert_eq!(view_key.scan_announcement(&refused), None);

    let altered = &v["altered"];
    let opened = view_key
        .scan_announcement(&unhex(text(altered, "record")))
        .unwrap()
        .output;
    assert_eq!(
        opened.amount.to_string(),
        text(&altered["opensTo"], "amount")
    );
    assert_eq!(
        u64::from(opened.token_id),
        altered["opensTo"]["token"].as_u64().unwrap()
    );
    let note = delivered_note(
        payee.spend_key.pk_hash(),
        &opened.note_secret,
        opened.amount,
        opened.token_id,
    )
    .unwrap();
    assert_ne!(
        fr_to_dec(&note.note_id),
        text(&v["spends"][0]["notes"][0], "noteId")
    );
}
