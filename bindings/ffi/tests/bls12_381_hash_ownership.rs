//! The hash note ownership functions and their spend key and nullifier key
//! handles against the published test values, and their strict boundary.

mod common;

use common::*;
use curvy_ffi::*;
use serde_json::Value;

const OK: CurvyStatus = CurvyStatus::Ok;
const INVALID: CurvyStatus = CurvyStatus::InvalidArgument;
const BAD_HANDLE: CurvyStatus = CurvyStatus::InvalidHandle;

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../crates/core/testdata/v4_ownership.json"
    ))
    .unwrap()
}

fn field<'a>(value: &'a Value, key: &str) -> &'a str {
    text(&value[key])
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn spend_key(account_secret: &str) -> u64 {
    let bytes = unhex(account_secret);
    let account = handle_call(|out| unsafe {
        curvy_account_secret_from_device_copy(bytes.as_ptr(), bytes.len(), out)
    })
    .unwrap();
    let key =
        handle_call(|out| unsafe { curvy_bls12_381_spend_key_from_account_secret(account, out) })
            .unwrap();
    assert_eq!(curvy_account_secret_free(account), OK);
    key
}

fn owner_hash(pk_hash: &str, shared_secret: &[u8]) -> Result<String, Refusal> {
    let pk_hash = c(pk_hash);
    string_call(|out| unsafe {
        curvy_bls12_381_hash_ownership_owner_hash(
            pk_hash.as_ptr(),
            shared_secret.as_ptr(),
            shared_secret.len(),
            out,
        )
    })
}

fn note_id(owner_hash: &str, amount: &str, token_id: u32) -> Result<String, Refusal> {
    let (owner_hash, amount) = (c(owner_hash), c(amount));
    string_call(|out| unsafe {
        curvy_bls12_381_hash_ownership_note_id(owner_hash.as_ptr(), amount.as_ptr(), token_id, out)
    })
}

fn delivered_note(
    pk_hash: &str,
    note_secret: &[u8],
    amount: &str,
    token_id: u32,
) -> Result<Vec<String>, Refusal> {
    let (pk_hash, amount) = (c(pk_hash), c(amount));
    strings_call(|out| unsafe {
        curvy_bls12_381_hash_ownership_delivered_note(
            pk_hash.as_ptr(),
            note_secret.as_ptr(),
            note_secret.len(),
            amount.as_ptr(),
            token_id,
            out,
        )
    })
}

fn nullifier(key: u64, note_id: &str) -> Result<String, Refusal> {
    let note_id = c(note_id);
    string_call(|out| unsafe {
        curvy_bls12_381_nullifier_key_nullifier(key, note_id.as_ptr(), out)
    })
}

#[test]
fn domain_tags_match() {
    let v = vectors();
    let tags =
        strings_call(|out| unsafe { curvy_bls12_381_hash_ownership_domain_tags(out) }).unwrap();
    let names = ["SPEND", "OWNER_KEY", "NK", "OWNER", "NOTE_ID", "NULLIFIER"];
    let mut expected = names.map(|name| field(&v["tags"][name], "value")).to_vec();
    let spends = json(include_str!(
        "../../../crates/core/testdata/v4_spend_encoding.json"
    ));
    expected.push(field(&spends["tags"]["PADDING"], "value"));
    assert_eq!(tags, expected);
}

#[test]
fn accounts_notes_and_nullifiers_match() {
    let v = vectors();
    let mut nullifiers = 0;
    for note in v["notes"].as_array().unwrap() {
        let pk_hash = field(note, "pkHash");
        let secret = field_be(field(note, "sharedSecret"));
        let amount = field(note, "amount");
        let token: u32 = field(note, "token").parse().unwrap();
        let owner = owner_hash(pk_hash, &secret).unwrap();
        assert_eq!(owner, field(note, "ownerHash"));
        assert_eq!(
            note_id(&owner, amount, token).unwrap(),
            field(note, "noteId")
        );
        assert_eq!(
            delivered_note(pk_hash, &secret, amount, token).unwrap(),
            ["sharedSecret", "ownerHash", "noteId"].map(|key| field(note, key))
        );

        let accounts = v["accounts"].as_array().unwrap();
        let account = accounts
            .iter()
            .find(|account| field(account, "pkHash") == pk_hash)
            .unwrap();
        // Two accounts are listed by their spend secret alone.
        let Some(secret) = account["accountSecret"].as_str() else {
            continue;
        };
        let key = spend_key(secret);
        assert_eq!(
            string_call(|out| unsafe { curvy_bls12_381_spend_key_pk_hash(key, out) }).unwrap(),
            pk_hash
        );
        let nullifier_key =
            handle_call(|out| unsafe { curvy_bls12_381_spend_key_nullifier_key(key, out) })
                .unwrap();
        assert_eq!(
            nullifier(nullifier_key, field(note, "noteId")).unwrap(),
            field(note, "nullifier")
        );
        assert_eq!(curvy_bls12_381_nullifier_key_free(nullifier_key), OK);
        assert_eq!(curvy_bls12_381_spend_key_free(key), OK);
        nullifiers += 1;
    }
    assert_eq!(nullifiers, 3);
}

#[test]
fn inputs_out_of_range_are_refused() {
    let modulus = field(&vectors(), "modulus").to_owned();
    let secret = [0x3f_u8; 32];
    for bad in [modulus.as_str(), "01", "+1", "-1", "", " 1"] {
        assert_refused(owner_hash(bad, &secret), INVALID);
        assert_refused(note_id(bad, "1", 1), INVALID);
        assert_refused(delivered_note(bad, &secret, "1", 1), INVALID);
    }
    for amount in [
        "0",
        "01",
        "+1",
        "-1",
        "",
        "1.5",
        "79228162514264337593543950336",
    ] {
        assert_refused(note_id("1", amount, 1), INVALID);
        assert_refused(delivered_note("1", &secret, amount, 1), INVALID);
    }
    assert!(note_id("0", "79228162514264337593543950335", u32::MAX).is_ok());
    let mut large = secret;
    large[0] = 0x40;
    assert_refused(owner_hash("1", &large), INVALID);
    assert_refused(delivered_note("1", &large, "1", 1), INVALID);
    assert_refused(owner_hash("1", &secret[..31]), INVALID);
}

#[test]
fn freed_handles_are_unknown() {
    let key = spend_key(&"07".repeat(32));
    let nullifier_key =
        handle_call(|out| unsafe { curvy_bls12_381_spend_key_nullifier_key(key, out) }).unwrap();
    let modulus = field(&vectors(), "modulus").to_owned();
    assert_refused(nullifier(nullifier_key, &modulus), INVALID);
    assert_eq!(curvy_bls12_381_spend_key_free(key), OK);
    assert_eq!(curvy_bls12_381_spend_key_free(key), BAD_HANDLE);
    assert_refused(
        string_call(|out| unsafe { curvy_bls12_381_spend_key_pk_hash(key, out) }),
        BAD_HANDLE,
    );
    // A nullifier key outlives the spend key it came from.
    assert!(nullifier(nullifier_key, "42").is_ok());
    assert_eq!(curvy_bls12_381_nullifier_key_free(nullifier_key), OK);
    assert_refused(nullifier(nullifier_key, "42"), BAD_HANDLE);
}
