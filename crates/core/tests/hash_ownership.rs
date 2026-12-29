//! Hash note ownership against `testdata/hash_ownership_vectors.json`
//! (WebCrypto and circomlibjs values), plus round trips, input checks and the
//! payer and recipient agreeing on delivered note ids.
#![allow(deprecated)]

use curvy_core::account_secret::AccountSecret;
use curvy_core::field::{FIELD_MODULUS_DEC, Fr, fr_from_dec, fr_to_be_32, fr_to_dec};
use curvy_core::hash_ownership::{
    InvalidFieldElement, InvalidNoteSecret, NOTE_ID_DOMAIN_LABEL, NULLIFIER_DOMAIN_LABEL,
    NULLIFIER_KEY_DOMAIN_LABEL, NullifierKey, OWNER_DOMAIN_LABEL, SPEND_SECRET_DOMAIN_LABEL,
    SpendSecret, delivered_note, domain_tag, domain_tags, note_id, owner_hash,
    shared_secret_from_note_secret,
};
use curvy_core::mlkem_delivery::{MlKem1024ViewKey, PaymentOutput, send_payment};
use curvy_core::poseidon::poseidon;

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("../testdata/hash_ownership_vectors.json")).unwrap()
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
    // About a quarter of all 254-bit values are not below BN254's r: one vector is such a value.
    let vectors = v["spendSecrets"].as_array().unwrap();
    assert!(vectors.iter().any(|v| v["sk"] != v["spendSecret"]));
    for vector in v["spendSecrets"].as_array().unwrap() {
        let account_secret =
            AccountSecret::from_device_copy(&unhex(text(vector, "accountSecret"))).unwrap();
        assert_eq!(
            hex(&account_secret.spend_secret()[..]),
            text(vector, "spendSecret")
        );
        let spend_secret = SpendSecret::from_account_secret(&account_secret);
        assert_eq!(hex(&spend_secret.to_bytes()[..]), text(vector, "sk"));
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
    let owner = &v["spendSecrets"][0];
    let account_secret =
        AccountSecret::from_device_copy(&unhex(text(owner, "accountSecret"))).unwrap();
    let nullifier_key = SpendSecret::from_account_secret(&account_secret).nullifier_key();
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
        assert_eq!(
            fr_to_dec(&nullifier_key.nullifier(note.note_id)),
            text(vector, "nullifier")
        );
    }
}

fn modulus_bytes() -> [u8; 32] {
    let modulus = num_bigint::BigUint::parse_bytes(FIELD_MODULUS_DEC.as_bytes(), 10).unwrap();
    let bytes = modulus.to_bytes_be();
    let mut out = [0_u8; 32];
    out[32 - bytes.len()..].copy_from_slice(&bytes);
    out
}

#[test]
fn spend_secret_from_the_account_secret_hashes_with_the_domain_tags() {
    let (account_secret, _) = AccountSecret::generate().unwrap();
    let spend_secret = SpendSecret::from_account_secret(&account_secret);
    let sk = curvy_core::field::fr_from_be_32_checked(&spend_secret.to_bytes()[..]).unwrap();
    let tags = domain_tags();
    assert_eq!(spend_secret.pk_hash(), poseidon(&[tags.spend_secret, sk]));
    let nullifier_key = spend_secret.nullifier_key();
    let nk = poseidon(&[tags.nullifier_key, sk]);
    assert_eq!(*nullifier_key.to_bytes(), fr_to_be_32(&nk));
    let id = Fr::from(12345_u64);
    assert_eq!(
        nullifier_key.nullifier(id),
        poseidon(&[tags.nullifier, nk, id])
    );
    assert_ne!(spend_secret.pk_hash(), nk);

    let restored = AccountSecret::from_phrase(&account_secret.phrase()).unwrap();
    assert_eq!(
        SpendSecret::from_account_secret(&restored).pk_hash(),
        spend_secret.pk_hash()
    );
}

#[test]
fn keys_import_canonical_field_elements_only() {
    let modulus = modulus_bytes();
    assert_eq!(
        SpendSecret::from_bytes(&modulus).unwrap_err(),
        InvalidFieldElement
    );
    assert_eq!(
        NullifierKey::from_bytes(&[0xff; 32]).unwrap_err(),
        InvalidFieldElement
    );
    let mut below = modulus;
    below[31] -= 1;
    let spend_secret = SpendSecret::from_bytes(&below).unwrap();
    assert_eq!(*spend_secret.to_bytes(), below);
    let nullifier_key = NullifierKey::from_bytes(&below).unwrap();
    assert_eq!(*nullifier_key.to_bytes(), below);
    let exported = spend_secret.nullifier_key().to_bytes();
    let imported = NullifierKey::from_bytes(&exported).unwrap();
    assert_eq!(
        imported.nullifier(Fr::from(7_u64)),
        spend_secret.nullifier_key().nullifier(Fr::from(7_u64))
    );
}

#[test]
fn debug_prints_no_key_material() {
    let spend_secret = SpendSecret::from_bytes(&[0; 32]).unwrap();
    assert_eq!(format!("{spend_secret:?}"), "SpendSecret(..)");
    assert_eq!(
        format!("{:?}", spend_secret.nullifier_key()),
        "NullifierKey(..)"
    );
}

#[test]
fn note_secrets_must_be_240_bits() {
    let mut note_secret = [0x11_u8; 32];
    assert_eq!(
        shared_secret_from_note_secret(&note_secret).unwrap_err(),
        InvalidNoteSecret
    );
    note_secret[0] = 0;
    assert!(shared_secret_from_note_secret(&note_secret).is_err());
    note_secret[1] = 0;
    let shared_secret = shared_secret_from_note_secret(&note_secret).unwrap();
    assert_eq!(fr_to_be_32(&shared_secret), note_secret);
    assert_eq!(
        delivered_note(Fr::from(1_u64), &[0xff; 32], 1, Fr::from(1_u64)).unwrap_err(),
        InvalidNoteSecret
    );
}

#[test]
fn payer_and_recipient_agree_on_delivered_note_ids() {
    let (recipient_secret, _) = AccountSecret::generate().unwrap();
    let view_key = MlKem1024ViewKey::from_account_secret(&recipient_secret, 0);
    let spend_secret = SpendSecret::from_account_secret(&recipient_secret);
    let pk_hash = spend_secret.pk_hash();
    let token = Fr::from(3_u64);

    let outputs = [
        PaymentOutput {
            amount: 1_000_000,
            token_id: 3,
        },
        PaymentOutput {
            amount: (1 << 96) - 1,
            token_id: 3,
        },
    ];
    let sent = send_payment(view_key.view_public_key(), &outputs).unwrap();
    let payer_notes: Vec<_> = sent
        .note_secrets
        .iter()
        .zip(&outputs)
        .map(|(note_secret, output)| {
            delivered_note(pk_hash, note_secret, output.amount, token).unwrap()
        })
        .collect();

    let received = view_key
        .scan_announcement(&sent.announcement)
        .unwrap()
        .unwrap();
    let nullifier_key = spend_secret.nullifier_key();
    for (output, payer_note) in received.outputs.iter().zip(&payer_notes) {
        let note = delivered_note(pk_hash, &output.note_secret, output.amount, token).unwrap();
        assert_eq!(note, *payer_note);
        assert_eq!(note.owner_hash, owner_hash(pk_hash, note.shared_secret));
        assert_eq!(
            note.note_id,
            note_id(note.owner_hash, Fr::from(output.amount), token)
        );
    }
    assert_ne!(payer_notes[0].note_id, payer_notes[1].note_id);
    assert_ne!(
        nullifier_key.nullifier(payer_notes[0].note_id),
        nullifier_key.nullifier(payer_notes[1].note_id)
    );
    assert_ne!(payer_notes[0].owner_hash, payer_notes[1].owner_hash);

    // Another owner, amount or token gives another note id.
    let note_secret = &sent.note_secrets[0];
    let other_owner = SpendSecret::from_bytes(&[0; 32]).unwrap().pk_hash();
    for (owner, amount, token) in [
        (other_owner, 1_000_000, token),
        (pk_hash, 1_000_001, token),
        (pk_hash, 1_000_000, fr_from_dec("4")),
    ] {
        assert_ne!(
            delivered_note(owner, note_secret, amount, token)
                .unwrap()
                .note_id,
            payer_notes[0].note_id
        );
    }
}
