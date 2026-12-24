//! Hash note ownership over the BLS12-381 scalar field against
//! `testdata/hash_ownership_bls12_381_vectors.json`, plus the difference from the
//! BN254 values.
#![cfg(feature = "poseidon-bls12-381")]

use curvy_core::account_secret::AccountSecret;
use curvy_core::bls12_381::field::{Fr, fr_from_dec, fr_to_dec};
use curvy_core::bls12_381::hash_ownership::{
    InvalidFieldElement, InvalidNoteSecret, NOTE_ID_DOMAIN_LABEL, NULLIFIER_DOMAIN_LABEL,
    NULLIFIER_KEY_DOMAIN_LABEL, NullifierKey, OWNER_DOMAIN_LABEL, SPEND_SECRET_DOMAIN_LABEL,
    SpendSecret, delivered_note, domain_tag, domain_tags, note_id, owner_hash,
    shared_secret_from_note_secret,
};

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../testdata/hash_ownership_bls12_381_vectors.json"
    ))
    .unwrap()
}

fn unhex<const N: usize>(text: &str) -> [u8; N] {
    let bytes: Vec<u8> = (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn text<'a>(value: &'a serde_json::Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing {key}"))
}

fn field(value: &serde_json::Value, key: &str) -> Fr {
    fr_from_dec(text(value, key))
}

#[test]
fn domain_tags_match_the_vectors() {
    let v = vectors();
    let labels = &v["labels"];
    assert_eq!(SPEND_SECRET_DOMAIN_LABEL, text(labels, "spendSecretDomain"));
    assert_eq!(
        NULLIFIER_KEY_DOMAIN_LABEL,
        text(labels, "nullifierKeyDomain")
    );
    assert_eq!(OWNER_DOMAIN_LABEL, text(labels, "ownerDomain"));
    assert_eq!(NOTE_ID_DOMAIN_LABEL, text(labels, "noteIdDomain"));
    assert_eq!(NULLIFIER_DOMAIN_LABEL, text(labels, "nullifierDomain"));
    let tags = &v["domainTags"];
    let ours = domain_tags();
    assert_eq!(ours.spend_secret, field(tags, "spendSecret"));
    assert_eq!(ours.nullifier_key, field(tags, "nullifierKey"));
    assert_eq!(ours.owner, field(tags, "owner"));
    assert_eq!(ours.note_id, field(tags, "noteId"));
    assert_eq!(ours.nullifier, field(tags, "nullifier"));
    assert_eq!(domain_tag::<Fr>(OWNER_DOMAIN_LABEL), ours.owner);
}

#[test]
fn spend_secrets_match_the_vectors() {
    let v = vectors();
    for vector in v["spendSecrets"].as_array().unwrap() {
        let account_secret =
            AccountSecret::from_device_copy(&unhex(text(vector, "accountSecret"))).unwrap();
        assert_eq!(
            hex(&account_secret.spend_secret()[..]),
            text(vector, "spendSecret")
        );
        let spend_secret = SpendSecret::from_account_secret(&account_secret);
        assert_eq!(fr_to_dec(&spend_secret.pk_hash()), text(vector, "pkHash"));
        assert_eq!(
            hex(&spend_secret.nullifier_key().to_bytes()[..]),
            text(vector, "nullifierKey")
        );
    }
    for vector in v["importedSpendSecrets"].as_array().unwrap() {
        let spend_secret = SpendSecret::from_bytes(&unhex(text(vector, "spendSecret"))).unwrap();
        assert_eq!(
            hex(&spend_secret.to_bytes()[..]),
            text(vector, "spendSecret")
        );
        assert_eq!(fr_to_dec(&spend_secret.pk_hash()), text(vector, "pkHash"));
        assert_eq!(
            hex(&spend_secret.nullifier_key().to_bytes()[..]),
            text(vector, "nullifierKey")
        );
    }
    for rejected in v["rejectedFieldElements"].as_array().unwrap() {
        let bytes = unhex(rejected.as_str().unwrap());
        assert_eq!(
            SpendSecret::from_bytes(&bytes).unwrap_err(),
            InvalidFieldElement
        );
        assert_eq!(
            NullifierKey::from_bytes(&bytes).unwrap_err(),
            InvalidFieldElement
        );
    }
}

#[test]
fn owner_hashes_note_ids_and_nullifiers_match_the_vectors() {
    let v = vectors();
    for vector in v["notes"].as_array().unwrap() {
        let owner = owner_hash(field(vector, "pkHash"), field(vector, "sharedSecret"));
        assert_eq!(fr_to_dec(&owner), text(vector, "ownerHash"));
        let id = note_id(owner, field(vector, "amount"), field(vector, "token"));
        assert_eq!(fr_to_dec(&id), text(vector, "noteId"));
    }
    for vector in v["nullifiers"].as_array().unwrap() {
        let nullifier_key = NullifierKey::from_bytes(&unhex(text(vector, "nullifierKey"))).unwrap();
        assert_eq!(
            fr_to_dec(&nullifier_key.nullifier(field(vector, "noteId"))),
            text(vector, "nullifier")
        );
    }
}

#[test]
fn delivered_notes_match_the_vectors() {
    let v = vectors();
    let notes = v["deliveredNotes"].as_array().unwrap();
    assert_eq!(notes.len(), 13);
    for vector in notes {
        let note = delivered_note(
            field(vector, "pkHash"),
            &unhex(text(vector, "noteSecret")),
            text(vector, "amount").parse().unwrap(),
            field(vector, "token"),
        )
        .unwrap();
        assert_eq!(fr_to_dec(&note.shared_secret), text(vector, "sharedSecret"));
        assert_eq!(fr_to_dec(&note.owner_hash), text(vector, "ownerHash"));
        assert_eq!(fr_to_dec(&note.note_id), text(vector, "noteId"));
    }
}

#[test]
fn a_note_secret_with_a_nonzero_high_byte_is_refused() {
    let mut secret = [0_u8; 32];
    secret[31] = 1;
    assert!(shared_secret_from_note_secret(&secret).is_ok());
    for position in [0, 1] {
        let mut bad = secret;
        bad[position] = 1;
        assert_eq!(
            shared_secret_from_note_secret(&bad).unwrap_err(),
            InvalidNoteSecret
        );
    }
}

#[test]
fn the_two_fields_give_different_values_for_the_same_inputs() {
    let v = vectors();
    let bn254: serde_json::Value =
        serde_json::from_str(include_str!("../testdata/hash_ownership_vectors.json")).unwrap();
    for (bls, bn) in v["spendSecrets"]
        .as_array()
        .unwrap()
        .iter()
        .zip(bn254["spendSecrets"].as_array().unwrap())
    {
        assert_eq!(text(bls, "spendSecret"), text(bn, "spendSecret"));
        assert_ne!(text(bls, "pkHash"), text(bn, "pkHash"));
        assert_ne!(text(bls, "nullifierKey"), text(bn, "nullifierKey"));
    }
}
