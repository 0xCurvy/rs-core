//! Account secret against `testdata/account_secret_vectors.json`: the official
//! BIP-39 256-bit English pairs, RFC 3394 AES-256-KW, and HKDF / AES-KW /
//! ML-KEM-1024 values computed with WebCrypto. And against
//! `testdata/v4_account.json`, the published test values of three accounts and
//! the blobs and phrases to refuse.

use aes_kw::{KeyInit, KwAes256};
use curvy_core::account_secret::{
    AccountSecret, HKDF_SALT, PRF_INPUT_DERIVE, PRF_INPUT_WRAP, PasskeyError, PhraseError,
    SecretOrigin, UnwrapError, ZeroBytesError, english_wordlist, english_words_by_prefix,
};
use serde_json::Value;

const VECTORS: &str = include_str!("../testdata/account_secret_vectors.json");

fn vectors() -> Value {
    serde_json::from_str(VECTORS).expect("account secret vectors parse")
}

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length: {text}");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn arr<const N: usize>(text: &str) -> [u8; N] {
    unhex(text).try_into().expect("fixture length")
}

fn str_field<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing {key}"))
}

fn secret_hex(secret: &AccountSecret) -> String {
    hex(&secret.export_for_device_copy()[..])
}

const ZERO_PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
    abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
    abandon abandon abandon abandon art";
/// The phrase of 32 bytes of 0x7f.
const PHRASE: &str = "legal winner thank year wave sausage worth useful legal winner thank year \
    wave sausage worth useful legal winner thank year wave sausage worth title";

#[test]
fn labels_match_the_fixture() {
    let v = vectors();
    assert_eq!(HKDF_SALT, str_field(&v["labels"], "hkdfSalt").as_bytes());
    assert_eq!(
        PRF_INPUT_DERIVE,
        str_field(&v["labels"], "prfInputDerive").as_bytes()
    );
    assert_eq!(
        PRF_INPUT_WRAP,
        str_field(&v["labels"], "prfInputWrap").as_bytes()
    );
}

#[test]
fn bip39_vectors_decode_and_encode() {
    let v = vectors();
    let pairs = v["bip39"].as_array().unwrap();
    assert_eq!(pairs.len(), 8);
    for pair in pairs {
        let entropy = str_field(pair, "entropy");
        let mnemonic = str_field(pair, "mnemonic");
        if unhex(entropy).iter().all(|byte| *byte == 0) {
            assert_eq!(
                AccountSecret::from_phrase(mnemonic).unwrap_err(),
                PhraseError::ZeroSecret
            );
            continue;
        }
        let secret = AccountSecret::from_phrase(mnemonic).expect("official vector decodes");
        assert_eq!(secret_hex(&secret), entropy);
        let encoded = AccountSecret::from_device_copy(&arr(entropy))
            .unwrap()
            .phrase();
        assert_eq!(encoded.as_str(), mnemonic);
    }
}

#[test]
fn all_zero_bytes_are_refused_by_every_constructor() {
    let zero = [0_u8; 32];
    assert_eq!(
        AccountSecret::from_device_copy(&zero).unwrap_err(),
        ZeroBytesError
    );
    assert_eq!(
        AccountSecret::from_host_random(&zero, "host").unwrap_err(),
        ZeroBytesError
    );
    assert_eq!(
        AccountSecret::from_passkey_prf(&zero, None).unwrap_err(),
        PasskeyError::ZeroPrfOutput
    );
    assert_eq!(
        AccountSecret::from_phrase(ZERO_PHRASE).unwrap_err(),
        PhraseError::ZeroSecret
    );
    let (secret, _) = AccountSecret::generate().unwrap();
    assert_eq!(secret.wrap_for_passkey(&zero).unwrap_err(), ZeroBytesError);
    let blob = secret.wrap_for_passkey(&[1; 32]).unwrap();
    assert_eq!(
        AccountSecret::unwrap_with_passkey(&zero, &blob).unwrap_err(),
        UnwrapError::ZeroPrfOutput
    );
    let mut one_bit = zero;
    one_bit[31] = 1;
    assert!(AccountSecret::from_device_copy(&one_bit).is_ok());
    assert!(AccountSecret::from_passkey_prf(&one_bit, None).is_ok());
}

#[test]
fn phrase_round_trips_for_random_secrets() {
    for _ in 0..64 {
        let (secret, _) = AccountSecret::generate().unwrap();
        let phrase = secret.phrase();
        assert_eq!(phrase.split(' ').count(), 24);
        let restored = AccountSecret::from_phrase(&phrase).unwrap();
        assert_eq!(secret_hex(&restored), secret_hex(&secret));
    }
}

#[test]
fn phrase_input_is_normalized() {
    let expected = secret_hex(&AccountSecret::from_phrase(PHRASE).unwrap());
    let words: Vec<&str> = PHRASE.split_whitespace().collect();
    let variants = [
        PHRASE.to_uppercase(),
        words.join("\t"),
        words.join("  "),
        format!("  {}  ", words.join(" ")),
        format!("\n{}\r\n", words.join(" \t\n ")),
        words.join("\u{a0}"),
        words.join("\u{3000}"),
        words
            .iter()
            .enumerate()
            .map(|(i, w)| {
                if i % 2 == 0 {
                    w.to_uppercase()
                } else {
                    w.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join(" "),
    ];
    for variant in variants {
        let secret =
            AccountSecret::from_phrase(&variant).unwrap_or_else(|e| panic!("{variant:?}: {e}"));
        assert_eq!(secret_hex(&secret), expected, "{variant:?}");
    }
}

#[test]
fn wrong_word_counts_are_reported() {
    let words: Vec<&str> = ZERO_PHRASE.split_whitespace().collect();
    for count in [0, 1, 12, 23, 25] {
        let phrase = words
            .iter()
            .cycle()
            .take(count)
            .copied()
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(
            AccountSecret::from_phrase(&phrase).unwrap_err(),
            PhraseError::WordCount(count),
            "{count} words"
        );
    }
}

#[test]
fn unknown_words_report_their_position() {
    let words: Vec<&str> = ZERO_PHRASE.split_whitespace().collect();
    for (position, replacement) in [(1, "abandonn"), (7, "bitcoin"), (24, "zzz"), (12, "ab-c")] {
        let mut changed = words.clone();
        changed[position - 1] = replacement;
        assert_eq!(
            AccountSecret::from_phrase(&changed.join(" ")).unwrap_err(),
            PhraseError::UnknownWord { position },
            "{replacement} at {position}"
        );
    }
    // Non-ASCII words are unknown, including look-alikes of list words.
    for (position, replacement) in [(3, "abandön"), (24, "аrt")] {
        let mut changed = words.clone();
        changed[position - 1] = replacement;
        assert_eq!(
            AccountSecret::from_phrase(&changed.join(" ")).unwrap_err(),
            PhraseError::UnknownWord { position },
            "{replacement} at {position}"
        );
    }
    // The first unknown word is reported.
    let mut changed = words.clone();
    changed[4] = "nope";
    changed[9] = "never";
    assert_eq!(
        AccountSecret::from_phrase(&changed.join(" ")).unwrap_err(),
        PhraseError::UnknownWord { position: 5 }
    );
}

#[test]
fn a_swapped_list_word_fails_the_checksum() {
    let words: Vec<&str> = ZERO_PHRASE.split_whitespace().collect();
    // "abandon" x24 encodes 32 zero bytes with checksum bits 0, not 0x66.
    let mut changed = words.clone();
    changed[23] = "abandon";
    assert_eq!(
        AccountSecret::from_phrase(&changed.join(" ")).unwrap_err(),
        PhraseError::Checksum
    );
    // A middle word replaced by another list word.
    let mut changed = words.clone();
    changed[10] = "zoo";
    assert_eq!(
        AccountSecret::from_phrase(&changed.join(" ")).unwrap_err(),
        PhraseError::Checksum
    );
}

#[test]
fn wordlist_and_prefix_lookup() {
    let list = english_wordlist();
    assert_eq!(list.len(), 2048);
    assert_eq!(list[0], "abandon");
    assert_eq!(list[2047], "zoo");
    assert_eq!(english_words_by_prefix("aban"), ["abandon"]);
    assert_eq!(english_words_by_prefix("zo"), ["zone", "zoo"]);
    assert!(english_words_by_prefix("qz").is_empty());
    assert_eq!(english_words_by_prefix("").len(), 2048);
}

#[test]
fn rfc3394_256_bit_kek_wraps_256_bit_key_data() {
    let v = vectors();
    let vector = &v["rfc3394"];
    let kek = unhex(str_field(vector, "kek"));
    let key_data = unhex(str_field(vector, "keyData"));
    let kw = KwAes256::new_from_slice(&kek).unwrap();
    let mut wrapped = [0_u8; 40];
    kw.wrap_key(&key_data, &mut wrapped).unwrap();
    assert_eq!(hex(&wrapped), str_field(vector, "ciphertext"));
    let mut unwrapped = [0_u8; 32];
    kw.unwrap_key(&wrapped, &mut unwrapped).unwrap();
    assert_eq!(unwrapped.as_slice(), key_data.as_slice());
}

#[test]
fn passkey_vectors() {
    let v = vectors();
    for vector in v["passkey"].as_array().unwrap() {
        let prf: [u8; 32] = arr(str_field(vector, "prfOutput"));
        let secret = AccountSecret::from_passkey_prf(&prf, None).unwrap();
        assert_eq!(secret_hex(&secret), str_field(vector, "secret"));

        // The fixture's wrap key reproduces its blob under plain AES-256-KW ...
        let wrapped = arr(str_field(vector, "wrappedSecret"));
        let wrapped = AccountSecret::from_device_copy(&wrapped).unwrap();
        let kw = KwAes256::new_from_slice(&unhex(str_field(vector, "wrapKey"))).unwrap();
        let mut content = wrapped.account_check_id().to_vec();
        content.extend(unhex(str_field(vector, "wrappedSecret")));
        let mut blob = [1_u8; 73];
        kw.wrap_key(&content, &mut blob[1..]).unwrap();
        assert_eq!(hex(&blob), str_field(vector, "blob"));

        // ... and the account secret API derives the same wrap key from the PRF output.
        assert_eq!(wrapped.wrap_for_passkey(&prf).unwrap(), blob);
        let opened = AccountSecret::unwrap_with_passkey(&prf, &blob).unwrap();
        assert_eq!(secret_hex(&opened), str_field(vector, "wrappedSecret"));
    }
}

#[test]
fn passkey_wrap_round_trips_and_rejects_other_passkeys_and_altered_blobs() {
    let (secret, _) = AccountSecret::generate().unwrap();
    let prf = [0x42_u8; 32];
    let blob = secret.wrap_for_passkey(&prf).unwrap();
    let opened = AccountSecret::unwrap_with_passkey(&prf, &blob).unwrap();
    assert_eq!(secret_hex(&opened), secret_hex(&secret));

    let mut other = prf;
    other[31] ^= 1;
    assert_eq!(
        AccountSecret::unwrap_with_passkey(&other, &blob).unwrap_err(),
        UnwrapError::Rejected
    );

    for bit in 0..blob.len() * 8 {
        let mut altered = blob;
        altered[bit / 8] ^= 1 << (bit % 8);
        let expected = match altered[0] {
            1 => UnwrapError::Rejected,
            version => UnwrapError::UnknownVersion(version),
        };
        assert_eq!(
            AccountSecret::unwrap_with_passkey(&prf, &altered).unwrap_err(),
            expected,
            "bit {bit}"
        );
    }
}

#[test]
fn a_different_passkey_derives_a_different_secret() {
    let a = AccountSecret::from_passkey_prf(&[1; 32], None).unwrap();
    let b = AccountSecret::from_passkey_prf(&[2; 32], None).unwrap();
    assert_ne!(secret_hex(&a), secret_hex(&b));
    assert_ne!(a.account_check_id(), b.account_check_id());
    let expected = a.account_check_id();
    let again = AccountSecret::from_passkey_prf(&[1; 32], Some(&expected)).unwrap();
    assert_eq!(secret_hex(&again), secret_hex(&a));
    assert_eq!(
        AccountSecret::from_passkey_prf(&[2; 32], Some(&expected)).unwrap_err(),
        PasskeyError::OtherAccount
    );
}

/// The version is read first, so an old app can name a newer blob of any length.
#[test]
fn a_blob_s_version_is_checked_before_its_length() {
    let blob = AccountSecret::from_device_copy(&[3; 32])
        .unwrap()
        .wrap_for_passkey(&[1; 32])
        .unwrap();
    let refusal = |blob: &[u8]| AccountSecret::unwrap_with_passkey(&[1; 32], blob).unwrap_err();
    for length in [0, 1, 72, 74, 81] {
        let mut bytes = blob.to_vec();
        bytes.resize(length, 0);
        assert_eq!(refusal(&bytes), UnwrapError::Length(length));
        if let Some(version) = bytes.first_mut() {
            *version = 2;
            assert_eq!(refusal(&bytes), UnwrapError::UnknownVersion(2));
        }
    }
}

#[test]
fn account_check_vectors() {
    let v = vectors();
    let vectors = v["accountCheck"].as_array().unwrap();
    assert!(vectors.len() >= 10);
    for vector in vectors {
        let secret = AccountSecret::from_device_copy(&arr(str_field(vector, "secret"))).unwrap();
        assert_eq!(
            hex(&secret.account_check_id()),
            str_field(vector, "accountCheckId")
        );
    }
}

#[test]
fn generated_secrets_differ_and_name_their_generator() {
    let (a, origin_a) = AccountSecret::generate().unwrap();
    let (b, origin_b) = AccountSecret::generate().unwrap();
    assert_ne!(secret_hex(&a), secret_hex(&b));
    let expected = SecretOrigin::Generated {
        source: if cfg!(all(target_arch = "wasm32", target_os = "unknown")) {
            "webcrypto.getRandomValues"
        } else {
            Box::leak(format!("getrandom/{}", std::env::consts::OS).into_boxed_str())
        },
    };
    assert_eq!(origin_a, expected);
    assert_eq!(origin_b, expected);
}

#[test]
fn host_random_keeps_bytes_and_label() {
    let bytes: [u8; 32] = core::array::from_fn(|i| i as u8 * 7);
    let (secret, origin) = AccountSecret::from_host_random(&bytes, "SecRandomCopyBytes").unwrap();
    assert_eq!(secret_hex(&secret), hex(&bytes));
    assert_eq!(
        origin,
        SecretOrigin::HostSupplied {
            source: "SecRandomCopyBytes".into()
        }
    );
}

#[test]
fn device_copy_round_trips() {
    let (secret, _) = AccountSecret::generate().unwrap();
    let copy = secret.export_for_device_copy();
    let restored = AccountSecret::from_device_copy(&copy).unwrap();
    assert_eq!(secret.account_check_id(), restored.account_check_id());
    assert_eq!(secret_hex(&restored), hex(&copy[..]));
}

#[test]
fn mlkem1024_view_key_seed_vectors() {
    let v = vectors();
    let vectors = v["mlkem1024ViewKey"].as_array().unwrap();
    assert_eq!(vectors.len(), 9);
    for vector in vectors {
        let secret = AccountSecret::from_device_copy(&arr(str_field(vector, "secret"))).unwrap();
        let version = u32::try_from(vector["keyVersion"].as_u64().unwrap()).unwrap();
        assert_eq!(
            hex(&secret.mlkem1024_view_key_seed(version)[..]),
            str_field(vector, "seed"),
            "version {version}"
        );
    }
}

#[test]
fn mlkem1024_view_key_seeds_differ_by_version_and_secret_and_survive_the_phrase() {
    let (secret, _) = AccountSecret::generate().unwrap();
    let seeds: Vec<[u8; 64]> = [0, 1, 2, u32::MAX]
        .into_iter()
        .map(|version| *secret.mlkem1024_view_key_seed(version))
        .collect();
    for (i, a) in seeds.iter().enumerate() {
        for b in &seeds[i + 1..] {
            assert_ne!(a, b);
        }
    }
    let restored = AccountSecret::from_phrase(&secret.phrase()).unwrap();
    assert_eq!(
        *restored.mlkem1024_view_key_seed(7),
        *secret.mlkem1024_view_key_seed(7)
    );
    let (other, _) = AccountSecret::generate().unwrap();
    assert_ne!(*other.mlkem1024_view_key_seed(0), seeds[0]);
}

#[test]
fn published_accounts_match() {
    let v: Value = serde_json::from_str(include_str!("../testdata/v4_account.json")).unwrap();
    let wrap_prf: [u8; 32] = arr(str_field(&v, "wrapPrfOutput"));
    let derived =
        AccountSecret::from_passkey_prf(&arr(str_field(&v, "derivePrfOutput")), None).unwrap();
    let accounts = v["accounts"].as_array().unwrap();
    assert_eq!(accounts.len(), 3);
    assert_eq!(
        secret_hex(&derived),
        str_field(&accounts[0], "accountSecret")
    );
    for account in accounts {
        let expected = str_field(account, "accountSecret");
        let secret = AccountSecret::from_device_copy(&arr(expected)).unwrap();
        assert_eq!(
            hex(&secret.account_check_id()),
            str_field(account, "checkId")
        );
        assert_eq!(secret.phrase().as_str(), str_field(account, "phrase"));
        let restored = AccountSecret::from_phrase(str_field(account, "phrase")).unwrap();
        assert_eq!(secret_hex(&restored), expected);
        let blob = secret.wrap_for_passkey(&wrap_prf).unwrap();
        assert_eq!(hex(&blob), str_field(account, "passkeyBlob"));
        let opened = AccountSecret::unwrap_with_passkey(&wrap_prf, &blob).unwrap();
        assert_eq!(secret_hex(&opened), expected);
        let view_keys = account["viewKeys"].as_array().unwrap();
        assert_eq!(view_keys.len(), 3);
        for view_key in view_keys {
            let version = u32::try_from(view_key["version"].as_u64().unwrap()).unwrap();
            assert_eq!(
                hex(&secret.mlkem1024_view_key_seed(version)[..]),
                str_field(view_key, "seed")
            );
        }
    }
}

#[test]
fn published_blobs_and_phrases_are_refused() {
    let v: Value = serde_json::from_str(include_str!("../testdata/v4_account.json")).unwrap();
    let wrap_prf: [u8; 32] = arr(str_field(&v, "wrapPrfOutput"));
    let blobs = v["refusedBlobs"].as_array().unwrap();
    let errors = [
        Some(UnwrapError::UnknownVersion(2)),
        Some(UnwrapError::Rejected),
        Some(UnwrapError::Rejected),
        Some(UnwrapError::Length(81)),
        Some(UnwrapError::Rejected),
    ];
    assert_eq!(blobs.len(), errors.len());
    for (blob, expected) in blobs.iter().zip(errors) {
        let bytes = unhex(str_field(blob, "blob"));
        assert_eq!(
            AccountSecret::unwrap_with_passkey(&wrap_prf, &bytes).err(),
            expected,
            "{}",
            blob["case"]
        );
    }

    let phrases = v["refusedPhrases"].as_array().unwrap();
    let errors = [
        PhraseError::WordCount(23),
        PhraseError::UnknownWord { position: 7 },
        PhraseError::Checksum,
        PhraseError::ZeroSecret,
    ];
    assert_eq!(phrases.len(), errors.len());
    for (phrase, expected) in phrases.iter().zip(errors) {
        assert_eq!(
            AccountSecret::from_phrase(str_field(phrase, "phrase")).unwrap_err(),
            expected,
            "{}",
            phrase["case"]
        );
    }
}

#[test]
fn the_first_unknown_word_is_named_whether_ascii_or_not() {
    let words: Vec<&str> = PHRASE.split_whitespace().collect();
    for (first, second) in [("curvy", "\u{e9}cole"), ("\u{e9}cole", "curvy")] {
        let mut attempt = words.clone();
        (attempt[2], attempt[8]) = (first, second);
        assert_eq!(
            AccountSecret::from_phrase(&attempt.join(" ")).unwrap_err(),
            PhraseError::UnknownWord { position: 3 }
        );
    }
}

/// All 32 bytes come from the generator: over 64 secrets each bit takes both values,
/// except with a chance below 2^-54.
#[test]
fn every_bit_of_a_generated_secret_varies() {
    let secrets: Vec<_> = (0..64)
        .map(|_| {
            AccountSecret::generate()
                .unwrap()
                .0
                .export_for_device_copy()
        })
        .collect();
    let (mut ones, mut zeros) = ([0_u8; 32], [0_u8; 32]);
    for secret in &secrets {
        for (position, byte) in secret.iter().enumerate() {
            ones[position] |= byte;
            zeros[position] |= !byte;
        }
    }
    assert_eq!((ones, zeros), ([0xff; 32], [0xff; 32]));
}
