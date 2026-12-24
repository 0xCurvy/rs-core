//! Hash note ownership against `testdata/v4_ownership.json`, the published test
//! values of five accounts and five notes. The secret values of the accounts are
//! checked in the module's own tests, since no public call returns them.
#![cfg(feature = "poseidon-bls12-381")]

use curvy_core::account_secret::AccountSecret;
use curvy_core::bls12_381::field::{
    Fr, fr_from_be_32_checked, fr_from_dec, fr_to_be_32, fr_to_dec,
};
use curvy_core::bls12_381::hash_ownership::{
    InvalidNote, NOTE_ID_DOMAIN_LABEL, NULLIFIER_DOMAIN_LABEL, NULLIFIER_KEY_DOMAIN_LABEL,
    OWNER_DOMAIN_LABEL, OWNER_KEY_DOMAIN_LABEL, PADDING_DOMAIN_LABEL, SPEND_DOMAIN_LABEL, SpendKey,
    delivered_note, domain_tag, domain_tags, note_id, owner_hash,
};
use curvy_core::mlkem_delivery::MAX_AMOUNT;

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("../testdata/v4_ownership.json")).unwrap()
}

fn text<'a>(value: &'a serde_json::Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing {key}"))
}

fn account_secret(hex: &str) -> AccountSecret {
    let bytes = core::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap());
    AccountSecret::from_device_copy(&bytes).unwrap()
}

#[test]
fn domain_tags_match() {
    let v = vectors();
    let tags = domain_tags();
    for (name, label, value) in [
        ("SPEND", SPEND_DOMAIN_LABEL, tags.spend),
        ("OWNER_KEY", OWNER_KEY_DOMAIN_LABEL, tags.owner_key),
        ("NK", NULLIFIER_KEY_DOMAIN_LABEL, tags.nullifier_key),
        ("OWNER", OWNER_DOMAIN_LABEL, tags.owner),
        ("NOTE_ID", NOTE_ID_DOMAIN_LABEL, tags.note_id),
        ("NULLIFIER", NULLIFIER_DOMAIN_LABEL, tags.nullifier),
    ] {
        assert_eq!(label, text(&v["tags"][name], "label"));
        assert_eq!(fr_to_dec(&value), text(&v["tags"][name], "value"));
        assert_eq!(domain_tag(label), value);
    }
    let spends: serde_json::Value =
        serde_json::from_str(include_str!("../testdata/v4_spend_encoding.json")).unwrap();
    let padding = &spends["tags"]["PADDING"];
    assert_eq!(PADDING_DOMAIN_LABEL, text(padding, "label"));
    assert_eq!(fr_to_dec(&tags.padding), text(padding, "value"));
}

#[test]
fn notes_and_nullifiers_match() {
    let v = vectors();
    let notes = v["notes"].as_array().unwrap();
    let accounts = v["accounts"].as_array().unwrap();
    assert_eq!((notes.len(), accounts.len()), (5, 5));
    let mut checked = 0;
    for vector in notes {
        let pk_hash = fr_from_dec(text(vector, "pkHash"));
        let shared_secret = fr_to_be_32(&fr_from_dec(text(vector, "sharedSecret")));
        let amount: u128 = text(vector, "amount").parse().unwrap();
        let token: u32 = text(vector, "token").parse().unwrap();

        let owner = owner_hash(pk_hash, &shared_secret).unwrap();
        assert_eq!(fr_to_dec(&owner), text(vector, "ownerHash"));
        let id = note_id(owner, amount, token).unwrap();
        assert_eq!(fr_to_dec(&id), text(vector, "noteId"));

        let note = delivered_note(pk_hash, &shared_secret, amount, token).unwrap();
        assert_eq!((note.owner_hash, note.note_id), (owner, id));
        assert_eq!(fr_to_dec(&note.shared_secret), text(vector, "sharedSecret"));

        let account = accounts
            .iter()
            .find(|account| text(account, "pkHash") == text(vector, "pkHash"))
            .expect("every note belongs to a listed account");
        // Two accounts are listed by their spend secret alone.
        let Some(secret) = account["accountSecret"].as_str() else {
            continue;
        };
        checked += 1;
        let key = SpendKey::from_account_secret(&account_secret(secret));
        assert_eq!(key.pk_hash(), pk_hash);
        assert_eq!(
            fr_to_dec(&key.nullifier_key().nullifier(id)),
            text(vector, "nullifier")
        );
    }
    assert_eq!(checked, 3);
}

#[test]
fn inputs_out_of_range_are_refused() {
    let pk_hash = Fr::from(3_u8);
    let secret = [0x3f; 32];
    assert!(delivered_note(pk_hash, &secret, 1, u32::MAX).is_ok());
    assert!(delivered_note(pk_hash, &secret, MAX_AMOUNT, 0).is_ok());
    for amount in [0, MAX_AMOUNT + 1, u128::MAX] {
        assert_eq!(note_id(pk_hash, amount, 1), Err(InvalidNote::Amount));
        assert_eq!(
            delivered_note(pk_hash, &secret, amount, 1),
            Err(InvalidNote::Amount)
        );
    }
    for first in [0x40, 0x80, 0xff] {
        let mut secret = [0; 32];
        secret[0] = first;
        assert_eq!(owner_hash(pk_hash, &secret), Err(InvalidNote::SharedSecret));
        assert_eq!(
            delivered_note(pk_hash, &secret, 1, 1),
            Err(InvalidNote::SharedSecret)
        );
    }
    // A shared secret of 0 is a field element like any other.
    assert!(owner_hash(pk_hash, &[0; 32]).is_ok());
    // A field element at or above r has no byte or decimal form.
    let modulus = text(&vectors(), "modulus").to_owned();
    assert!(curvy_core::bls12_381::Bls12381Fr::try_from_dec(&modulus).is_err());
    assert_eq!(fr_from_be_32_checked(&[0xff; 32]), None);
}
