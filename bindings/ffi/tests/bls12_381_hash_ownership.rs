//! The BLS12-381 hash note ownership functions and their spend secret and
//! nullifier key handles against the committed vectors, and their strict
//! boundary.

mod common;

use common::*;
use curvy_ffi::*;
use serde_json::Value;

const OK: CurvyStatus = CurvyStatus::Ok;
const INVALID: CurvyStatus = CurvyStatus::InvalidArgument;
const BAD_HANDLE: CurvyStatus = CurvyStatus::InvalidHandle;

const VECTORS: &str =
    include_str!("../../../crates/core/testdata/hash_ownership_bls12_381_vectors.json");

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn field<'a>(value: &'a Value, key: &str) -> &'a str {
    text(&value[key])
}

fn account_secret(bytes: &[u8]) -> u64 {
    handle_call(|out| unsafe {
        curvy_account_secret_from_device_copy(bytes.as_ptr(), bytes.len(), out)
    })
    .unwrap()
}

fn spend_secret_from_account_secret(account_secret: u64) -> Result<u64, Refusal> {
    handle_call(|out| unsafe {
        curvy_bls12_381_spend_secret_from_account_secret(account_secret, out)
    })
}

fn spend_secret_from_bytes(bytes: &[u8]) -> Result<u64, Refusal> {
    handle_call(|out| unsafe {
        curvy_bls12_381_spend_secret_from_bytes(bytes.as_ptr(), bytes.len(), out)
    })
}

fn spend_secret_to_bytes(spend_secret: u64) -> Result<Vec<u8>, Refusal> {
    bytes_call(|out| unsafe { curvy_bls12_381_spend_secret_to_bytes(spend_secret, out) })
}

fn pk_hash(spend_secret: u64) -> Result<String, Refusal> {
    string_call(|out| unsafe { curvy_bls12_381_spend_secret_pk_hash(spend_secret, out) })
}

fn nullifier_key(spend_secret: u64) -> Result<u64, Refusal> {
    handle_call(|out| unsafe { curvy_bls12_381_spend_secret_nullifier_key(spend_secret, out) })
}

fn nullifier_key_from_bytes(bytes: &[u8]) -> Result<u64, Refusal> {
    handle_call(|out| unsafe {
        curvy_bls12_381_nullifier_key_from_bytes(bytes.as_ptr(), bytes.len(), out)
    })
}

fn nullifier_key_to_bytes(key: u64) -> Result<Vec<u8>, Refusal> {
    bytes_call(|out| unsafe { curvy_bls12_381_nullifier_key_to_bytes(key, out) })
}

fn nullifier(key: u64, note_id: &str) -> Result<String, Refusal> {
    let note_id = c(note_id);
    string_call(|out| unsafe {
        curvy_bls12_381_nullifier_key_nullifier(key, note_id.as_ptr(), out)
    })
}

fn owner_hash(pk_hash: &str, shared_secret: &str) -> Result<String, Refusal> {
    let (pk_hash, shared_secret) = (c(pk_hash), c(shared_secret));
    string_call(|out| unsafe {
        curvy_bls12_381_hash_ownership_owner_hash(pk_hash.as_ptr(), shared_secret.as_ptr(), out)
    })
}

fn note_id(owner_hash: &str, amount: &str, token: &str) -> Result<String, Refusal> {
    let (owner_hash, amount, token) = (c(owner_hash), c(amount), c(token));
    string_call(|out| unsafe {
        curvy_bls12_381_hash_ownership_note_id(
            owner_hash.as_ptr(),
            amount.as_ptr(),
            token.as_ptr(),
            out,
        )
    })
}

fn delivered_note(
    pk_hash: &str,
    note_secret: &[u8],
    amount: &str,
    token: &str,
) -> Result<Vec<String>, Refusal> {
    let (pk_hash, amount, token) = (c(pk_hash), c(amount), c(token));
    strings_call(|out| unsafe {
        curvy_bls12_381_hash_ownership_delivered_note(
            pk_hash.as_ptr(),
            note_secret.as_ptr(),
            note_secret.len(),
            amount.as_ptr(),
            token.as_ptr(),
            out,
        )
    })
}

#[test]
fn domain_tags_match_the_committed_vectors() {
    let v = json(VECTORS);
    let tags = &v["domainTags"];
    assert_eq!(
        strings_call(|out| unsafe { curvy_bls12_381_hash_ownership_domain_tags(out) }).unwrap(),
        [
            "spendSecret",
            "nullifierKey",
            "owner",
            "noteId",
            "nullifier"
        ]
        .map(|name| field(tags, name).to_owned())
    );
}

#[test]
fn account_spend_secrets_match_the_committed_vectors() {
    let v = json(VECTORS);
    for vector in v["spendSecrets"].as_array().unwrap() {
        let account = account_secret(&unhex(field(vector, "accountSecret")));
        // The account's spend secret bytes are the same for both curves.
        assert_eq!(
            hex(
                &bytes_call(|out| unsafe { curvy_account_secret_spend_secret(account, out) })
                    .unwrap()
            ),
            field(vector, "spendSecret")
        );
        let spend_secret = spend_secret_from_account_secret(account).unwrap();
        assert_eq!(
            hex(&spend_secret_to_bytes(spend_secret).unwrap()),
            field(vector, "spendSecret")
        );
        assert_eq!(pk_hash(spend_secret).unwrap(), field(vector, "pkHash"));
        let key = nullifier_key(spend_secret).unwrap();
        assert_eq!(
            hex(&nullifier_key_to_bytes(key).unwrap()),
            field(vector, "nullifierKey")
        );
        assert_eq!(curvy_bls12_381_nullifier_key_free(key), OK);
        assert_eq!(curvy_bls12_381_spend_secret_free(spend_secret), OK);
        assert_eq!(curvy_bls12_381_spend_secret_free(spend_secret), BAD_HANDLE);
        assert_eq!(curvy_bls12_381_nullifier_key_free(key), BAD_HANDLE);
        assert_refused(pk_hash(spend_secret), BAD_HANDLE);
        assert_refused(nullifier_key_to_bytes(key), BAD_HANDLE);
        assert_eq!(curvy_account_secret_free(account), OK);
        assert_refused(spend_secret_from_account_secret(account), BAD_HANDLE);
    }
}

#[test]
fn imported_keys_match_the_committed_vectors() {
    let v = json(VECTORS);
    for vector in v["importedSpendSecrets"].as_array().unwrap() {
        let bytes = unhex(field(vector, "spendSecret"));
        let spend_secret = spend_secret_from_bytes(&bytes).unwrap();
        assert_eq!(spend_secret_to_bytes(spend_secret).unwrap(), bytes);
        assert_eq!(pk_hash(spend_secret).unwrap(), field(vector, "pkHash"));
        let key = nullifier_key(spend_secret).unwrap();
        let key_bytes = nullifier_key_to_bytes(key).unwrap();
        assert_eq!(hex(&key_bytes), field(vector, "nullifierKey"));
        let imported_key = nullifier_key_from_bytes(&key_bytes).unwrap();
        assert_eq!(nullifier_key_to_bytes(imported_key).unwrap(), key_bytes);
        assert_eq!(
            nullifier(imported_key, "42").unwrap(),
            nullifier(key, "42").unwrap()
        );
        for handle in [imported_key, key] {
            assert_eq!(curvy_bls12_381_nullifier_key_free(handle), OK);
        }
        assert_eq!(curvy_bls12_381_spend_secret_free(spend_secret), OK);
    }
    for rejected in v["rejectedFieldElements"].as_array().unwrap() {
        let bytes = unhex(text(rejected));
        let message = assert_refused(spend_secret_from_bytes(&bytes), INVALID);
        assert!(!message.contains(text(rejected)), "{message}");
        assert_refused(nullifier_key_from_bytes(&bytes), INVALID);
    }
}

#[test]
fn note_hashes_match_the_committed_vectors() {
    let v = json(VECTORS);
    for note in v["notes"].as_array().unwrap() {
        let owner = owner_hash(field(note, "pkHash"), field(note, "sharedSecret")).unwrap();
        assert_eq!(owner, field(note, "ownerHash"));
        assert_eq!(
            note_id(&owner, field(note, "amount"), field(note, "token")).unwrap(),
            field(note, "noteId")
        );
    }
    for vector in v["nullifiers"].as_array().unwrap() {
        let key = nullifier_key_from_bytes(&unhex(field(vector, "nullifierKey"))).unwrap();
        assert_eq!(
            nullifier(key, field(vector, "noteId")).unwrap(),
            field(vector, "nullifier")
        );
        assert_eq!(curvy_bls12_381_nullifier_key_free(key), OK);
    }
    for note in v["deliveredNotes"].as_array().unwrap() {
        assert_eq!(
            delivered_note(
                field(note, "pkHash"),
                &unhex(field(note, "noteSecret")),
                field(note, "amount"),
                field(note, "token"),
            )
            .unwrap(),
            ["sharedSecret", "ownerHash", "noteId"].map(|key| field(note, key).to_owned())
        );
    }
}

/// Every field input is a canonical decimal below the BLS12-381 scalar modulus:
/// the BN254 modulus is one, the BLS12-381 modulus, a leading zero, a sign and
/// an empty string are not, and nothing is reduced.
#[test]
fn field_inputs_are_canonical_below_the_bls12_381_modulus() {
    owner_hash(BN254_R, "1").unwrap();
    let message = assert_refused(owner_hash(R, "1"), INVALID);
    assert_eq!(message, "pkHash is not a canonical BLS12-381 field element");
    for bad in ["01", "-1", "", "+1", " 1", R] {
        assert_refused(owner_hash("1", bad), INVALID);
        assert_refused(note_id(bad, "1", "1"), INVALID);
        assert_refused(note_id("1", bad, "1"), INVALID);
        assert_refused(note_id("1", "1", bad), INVALID);
        assert_refused(delivered_note(bad, &[0; 32], "1", "1"), INVALID);
        assert_refused(delivered_note("1", &[0; 32], "1", bad), INVALID);
    }
    let spend_secret = spend_secret_from_bytes(&field_be("7")).unwrap();
    let key = nullifier_key(spend_secret).unwrap();
    nullifier(key, BN254_R).unwrap();
    let message = assert_refused(nullifier(key, R), INVALID);
    assert_eq!(message, "noteId is not a canonical BLS12-381 field element");
    assert_eq!(curvy_bls12_381_nullifier_key_free(key), OK);
    assert_eq!(curvy_bls12_381_spend_secret_free(spend_secret), OK);
}

#[test]
fn byte_and_amount_inputs_are_checked() {
    for len in [0, 31, 33] {
        let bytes = vec![0_u8; len];
        assert_refused(spend_secret_from_bytes(&bytes), INVALID);
        assert_refused(nullifier_key_from_bytes(&bytes), INVALID);
        assert_refused(delivered_note("1", &bytes, "1", "1"), INVALID);
    }
    // A note secret is 240 bits: its first two bytes are zero.
    assert_refused(delivered_note("1", &[1; 32], "1", "1"), INVALID);
    for amount in [
        "",
        "-1",
        "1.5",
        "0x1",
        "340282366920938463463374607431768211456",
    ] {
        assert_refused(delivered_note("1", &[0; 32], amount, "1"), INVALID);
    }
    delivered_note(
        "1",
        &[0; 32],
        "340282366920938463463374607431768211455",
        "1",
    )
    .unwrap();
}

#[test]
fn null_pointers_and_unknown_handles_are_refused() {
    let one = c("1");
    let bytes = field_be("7");
    let mut handle = 0_u64;
    let mut out: *mut std::ffi::c_char = std::ptr::null_mut();
    assert_eq!(
        unsafe {
            curvy_bls12_381_spend_secret_from_bytes(bytes.as_ptr(), 32, std::ptr::null_mut())
        },
        INVALID
    );
    assert_eq!(last_error(), "null output pointer");
    assert_eq!(
        unsafe {
            curvy_bls12_381_hash_ownership_owner_hash(std::ptr::null(), one.as_ptr(), &mut out)
        },
        INVALID
    );
    assert_eq!(last_error(), "null string argument");
    assert!(out.is_null());
    assert_eq!(
        unsafe { curvy_bls12_381_spend_secret_from_account_secret(u64::MAX, &mut handle) },
        BAD_HANDLE
    );
    assert_eq!(handle, 0);
    assert_refused(pk_hash(u64::MAX), BAD_HANDLE);
    assert_refused(nullifier_key(u64::MAX), BAD_HANDLE);
    assert_refused(spend_secret_to_bytes(u64::MAX), BAD_HANDLE);
    assert_refused(nullifier(u64::MAX, "1"), BAD_HANDLE);
    assert_eq!(curvy_bls12_381_spend_secret_free(u64::MAX), BAD_HANDLE);
    assert_eq!(curvy_bls12_381_nullifier_key_free(u64::MAX), BAD_HANDLE);
}
