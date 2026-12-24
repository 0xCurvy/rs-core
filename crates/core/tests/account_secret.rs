//! Account secret against `testdata/account_secret_vectors.json`: the official
//! BIP-39 256-bit English pairs, RFC 3394 AES-256-KW, and HKDF / AES-KW /
//! ML-KEM-1024 values computed with WebCrypto.

use aes_kw::{KeyInit, KwAes256};
use curvy_core::account_secret::{
    AccountSecret, HKDF_SALT, PRF_INPUT_DERIVE, PRF_INPUT_WRAP, PhraseError, SecretOrigin,
    UnwrapError, english_wordlist, english_words_by_prefix,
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
        let secret = AccountSecret::from_phrase(mnemonic).expect("official vector decodes");
        assert_eq!(secret_hex(&secret), entropy);
        let encoded = AccountSecret::from_device_copy(&arr(entropy)).phrase();
        assert_eq!(encoded.as_str(), mnemonic);
    }
}

#[test]
fn zero_secret_is_abandon_times_23_then_art() {
    let secret = AccountSecret::from_device_copy(&[0; 32]);
    assert_eq!(
        secret.phrase().as_str(),
        ZERO_PHRASE.split_whitespace().collect::<Vec<_>>().join(" ")
    );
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
    let expected = secret_hex(&AccountSecret::from_phrase(ZERO_PHRASE).unwrap());
    let words: Vec<&str> = ZERO_PHRASE.split_whitespace().collect();
    let variants = [
        ZERO_PHRASE.to_uppercase(),
        words.join("\t"),
        words.join("  "),
        format!("  {}  ", words.join(" ")),
        format!("\n{}\r\n", words.join(" \t\n ")),
        words.join("\u{a0}"),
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
        let secret = AccountSecret::from_passkey_prf(&prf);
        assert_eq!(secret_hex(&secret), str_field(vector, "secret"));

        // The fixture's wrap key reproduces its blob under plain AES-256-KW ...
        let kw = KwAes256::new_from_slice(&unhex(str_field(vector, "wrapKey"))).unwrap();
        let mut blob = [0_u8; 40];
        kw.wrap_key(&unhex(str_field(vector, "wrappedSecret")), &mut blob)
            .unwrap();
        assert_eq!(hex(&blob), str_field(vector, "blob"));

        // ... and the account secret API derives the same wrap key from the PRF output.
        let wrapped: [u8; 32] = arr(str_field(vector, "wrappedSecret"));
        let wrapped = AccountSecret::from_device_copy(&wrapped);
        assert_eq!(
            hex(&wrapped.wrap_for_passkey(&prf)),
            str_field(vector, "blob")
        );
        let blob: [u8; 40] = arr(str_field(vector, "blob"));
        let opened = AccountSecret::unwrap_with_passkey(&prf, &blob).unwrap();
        assert_eq!(secret_hex(&opened), str_field(vector, "wrappedSecret"));
    }
}

#[test]
fn passkey_wrap_round_trips_and_rejects_other_passkeys_and_altered_blobs() {
    let (secret, _) = AccountSecret::generate().unwrap();
    let prf = [0x42_u8; 32];
    let blob = secret.wrap_for_passkey(&prf);
    let opened = AccountSecret::unwrap_with_passkey(&prf, &blob).unwrap();
    assert_eq!(secret_hex(&opened), secret_hex(&secret));

    let mut other = prf;
    other[31] ^= 1;
    assert_eq!(
        AccountSecret::unwrap_with_passkey(&other, &blob).unwrap_err(),
        UnwrapError
    );

    for bit in 0..blob.len() * 8 {
        let mut altered = blob;
        altered[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(
            AccountSecret::unwrap_with_passkey(&prf, &altered).unwrap_err(),
            UnwrapError,
            "bit {bit}"
        );
    }
}

#[test]
fn a_different_passkey_derives_a_different_secret() {
    let a = AccountSecret::from_passkey_prf(&[1; 32]);
    let b = AccountSecret::from_passkey_prf(&[2; 32]);
    assert_ne!(secret_hex(&a), secret_hex(&b));
    assert_ne!(a.account_check_id(), b.account_check_id());
}

#[test]
fn account_check_vectors() {
    let v = vectors();
    let vectors = v["accountCheck"].as_array().unwrap();
    assert!(vectors.len() >= 10);
    for vector in vectors {
        let secret = AccountSecret::from_device_copy(&arr(str_field(vector, "secret")));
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
    let (secret, origin) = AccountSecret::from_host_random(&bytes, "SecRandomCopyBytes");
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
    let restored = AccountSecret::from_device_copy(&copy);
    assert_eq!(secret.account_check_id(), restored.account_check_id());
    assert_eq!(secret_hex(&restored), hex(&copy[..]));
}

#[test]
fn mlkem1024_view_key_seed_vectors() {
    let v = vectors();
    let vectors = v["mlkem1024ViewKey"].as_array().unwrap();
    assert_eq!(vectors.len(), 9);
    for vector in vectors {
        let secret = AccountSecret::from_device_copy(&arr(str_field(vector, "secret")));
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
fn spend_secret_is_254_bits_differs_per_secret_and_survives_the_phrase() {
    let (secret, _) = AccountSecret::generate().unwrap();
    let spend_secret = secret.spend_secret();
    assert_ne!(spend_secret[..2], [0, 0]);
    let restored = AccountSecret::from_phrase(&secret.phrase()).unwrap();
    assert_eq!(*restored.spend_secret(), *spend_secret);
    let (other, _) = AccountSecret::generate().unwrap();
    assert_ne!(*other.spend_secret(), *spend_secret);
    assert_ne!(spend_secret[1..], secret.mlkem1024_view_key_seed(0)[1..32]);
    assert_ne!(spend_secret[1..], secret.account_check_id()[1..]);
    // Over 64 accounts bit 253 is used and the two above it never are.
    let first_bytes = (0..64_u8).fold(0, |seen, seed| {
        seen | AccountSecret::from_device_copy(&[seed; 32]).spend_secret()[0]
    });
    assert_eq!(first_bytes, 0x3f);
}
