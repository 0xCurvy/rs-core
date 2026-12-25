//! `secret` commands: the account secret, its recovery phrase, passkey wrap and
//! the keys derived from it. The session holds at most one secret.

use curvy_core::account_secret::{
    self, AccountSecret, HKDF_SALT, PRF_INPUT_DERIVE, PRF_INPUT_WRAP, PhraseError, SecretOrigin,
};
use curvy_core::encoding::from_hex_exact;

/// The session's account secret and how it got there.
pub struct SessionSecret {
    secret: AccountSecret,
    origin: String,
}

pub const HELP: &str = "\
account secret (hex inputs are unprefixed; the session holds one secret)
  secret generate                           fresh secret from the system generator -> session
  secret from-phrase <24 words>             restore from the recovery phrase -> session
  secret from-passkey <prf-hex>             derive from a 32-byte passkey PRF output -> session
  secret from-host <hex> <label>            32 host random bytes and the generator's label -> session
  secret from-device-copy <hex>             restore from exported secret bytes -> session
  secret unwrap <prf-hex> <blob-hex>        open a 73-byte passkey blob -> session
  secret show                               origin, account check id and phrase of the session secret
  secret wrap <prf-hex>                     passkey blob for the session secret
  secret view-key [version]                 ML-KEM-1024 view key seed d || z (default version 0)
  secret export                             the secret bytes (device copy)
  secret words <prefix>                     English recovery words starting with <prefix>
  secret constants                          HKDF salt and WebAuthn PRF inputs
  secret demo                               generate, phrase, passkey wrap and view keys end to end";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn bytes32(label: &str, value: &str) -> Result<[u8; 32], String> {
    from_hex_exact::<32>(value)
        .map_err(|error| format!("{label}: {error} (expected 64 hex characters)"))
}

fn phrase_error(error: PhraseError) -> String {
    let code = match error {
        PhraseError::WordCount(_) => "word-count",
        PhraseError::UnknownWord { .. } => "unknown-word",
        PhraseError::Checksum => "checksum",
        PhraseError::ZeroSecret => "zero-secret",
    };
    format!("{error} [{code}]")
}

fn origin_text(origin: &SecretOrigin) -> String {
    match origin {
        SecretOrigin::PasskeyPrf => "passkey-prf".to_owned(),
        SecretOrigin::Generated { source } => format!("generated ({source})"),
        SecretOrigin::HostSupplied { source } => format!("host-supplied ({source})"),
    }
}

fn print_phrase(phrase: &str) {
    for (row, words) in phrase.split(' ').collect::<Vec<_>>().chunks(6).enumerate() {
        let numbered: Vec<String> = words
            .iter()
            .enumerate()
            .map(|(i, word)| format!("{:>2}. {word:<8}", row * 6 + i + 1))
            .collect();
        println!("  {}", numbered.join("  "));
    }
}

fn store(session: &mut Option<SessionSecret>, secret: AccountSecret, origin: String) {
    println!("origin:           {origin}");
    println!("account check id: {}", hex(&secret.account_check_id()));
    *session = Some(SessionSecret { secret, origin });
    println!("(stored as the session secret)");
}

fn session_secret(session: &Option<SessionSecret>) -> Result<&SessionSecret, String> {
    session.as_ref().ok_or_else(|| {
        "no session secret - `secret generate`, `secret from-phrase ..` or `secret demo`".to_owned()
    })
}

fn print_view_key(secret: &AccountSecret, version: u32, indent: &str) {
    let seed = secret.mlkem1024_view_key_seed(version);
    println!("{indent}ML-KEM-1024 view key seed, version {version}:");
    println!("{indent}  d = {}", hex(&seed[..32]));
    println!("{indent}  z = {}", hex(&seed[32..]));
}

/// One line for `session`.
pub fn describe(session: &Option<SessionSecret>) -> String {
    match session {
        Some(secret) => format!(
            "account secret: {} check id={}",
            secret.origin,
            hex(&secret.secret.account_check_id())
        ),
        None => "account secret: (none - `secret generate`)".to_owned(),
    }
}

pub fn cmd_secret(session: &mut Option<SessionSecret>, rest: &[&str]) -> Result<(), String> {
    match rest {
        ["generate"] => {
            let (secret, origin) = AccountSecret::generate().map_err(|e| e.to_string())?;
            store(session, secret, origin_text(&origin));
            println!("phrase:");
            print_phrase(&session_secret(session)?.secret.phrase());
            Ok(())
        }
        ["from-phrase", words @ ..] => {
            let secret = AccountSecret::from_phrase(&words.join(" ")).map_err(phrase_error)?;
            store(session, secret, "recovery phrase".to_owned());
            Ok(())
        }
        ["from-passkey", prf] => {
            let prf = bytes32("prf", prf)?;
            store(
                session,
                AccountSecret::from_passkey_prf(&prf).map_err(|e| e.to_string())?,
                origin_text(&SecretOrigin::PasskeyPrf),
            );
            Ok(())
        }
        ["from-host", bytes, label @ ..] if !label.is_empty() => {
            let bytes = bytes32("host bytes", bytes)?;
            let (secret, origin) = AccountSecret::from_host_random(&bytes, &label.join(" "))
                .map_err(|e| e.to_string())?;
            store(session, secret, origin_text(&origin));
            Ok(())
        }
        ["from-device-copy", bytes] => {
            let bytes = bytes32("device copy", bytes)?;
            store(
                session,
                AccountSecret::from_device_copy(&bytes).map_err(|e| e.to_string())?,
                "device copy".to_owned(),
            );
            Ok(())
        }
        ["unwrap", prf, blob] => {
            let prf = bytes32("prf", prf)?;
            let blob = from_hex_exact::<73>(blob)
                .map_err(|error| format!("blob: {error} (expected 146 hex characters)"))?;
            let secret =
                AccountSecret::unwrap_with_passkey(&prf, &blob).map_err(|e| e.to_string())?;
            store(session, secret, "passkey blob".to_owned());
            Ok(())
        }
        ["show"] => {
            let current = session_secret(session)?;
            println!("origin:           {}", current.origin);
            println!(
                "account check id: {}",
                hex(&current.secret.account_check_id())
            );
            println!("phrase:");
            print_phrase(&current.secret.phrase());
            Ok(())
        }
        ["wrap", prf] => {
            let prf = bytes32("prf", prf)?;
            let blob = session_secret(session)?
                .secret
                .wrap_for_passkey(&prf)
                .map_err(|e| e.to_string())?;
            println!("blob={}", hex(&blob));
            Ok(())
        }
        ["view-key", version @ ..] => {
            let version = match version {
                [] => 0,
                [value] => value.parse::<u32>().map_err(|_| {
                    format!("version {value:?}: expected an integer 0..=4294967295")
                })?,
                _ => return Err("usage: secret view-key [version]".to_owned()),
            };
            print_view_key(&session_secret(session)?.secret, version, "");
            Ok(())
        }
        ["export"] => {
            let bytes = session_secret(session)?.secret.export_for_device_copy();
            println!("secret={} (secret)", hex(&bytes[..]));
            Ok(())
        }
        ["words", prefix] => {
            let words = account_secret::english_words_by_prefix(&prefix.to_ascii_lowercase());
            if words.is_empty() {
                println!("(no recovery word starts with {prefix:?})");
            } else {
                println!("{} word(s): {}", words.len(), words.join(" "));
            }
            Ok(())
        }
        ["constants"] => {
            for (name, value) in [
                ("HKDF salt", HKDF_SALT),
                ("PRF input, secret", PRF_INPUT_DERIVE),
                ("PRF input, wrap", PRF_INPUT_WRAP),
            ] {
                println!(
                    "{name:<16} {:<28} hex {}",
                    String::from_utf8_lossy(value),
                    hex(value)
                );
            }
            Ok(())
        }
        ["demo"] => demo(session),
        _ => Err(format!("unknown secret command - usage:\n{HELP}")),
    }
}

fn demo(session: &mut Option<SessionSecret>) -> Result<(), String> {
    println!("1. generate a secret");
    let (secret, origin) = AccountSecret::generate().map_err(|e| e.to_string())?;
    let check_id = secret.account_check_id();
    println!(
        "   origin={}  check id={}",
        origin_text(&origin),
        hex(&check_id)
    );

    println!("2. recovery phrase");
    let phrase = secret.phrase();
    print_phrase(&phrase);

    println!("3. restore from the phrase (upper case, extra spaces)");
    let messy = format!("  {}  ", phrase.to_uppercase().replace(' ', "   "));
    let restored = AccountSecret::from_phrase(&messy).map_err(phrase_error)?;
    println!(
        "   same check id: {}",
        restored.account_check_id() == check_id
    );

    println!("4. phrase errors");
    let words: Vec<&str> = phrase.split(' ').collect();
    let mut unknown = words.clone();
    unknown[6] = "bitcoin";
    let mut swapped = words.clone();
    swapped.swap(0, 1);
    for (what, attempt) in [
        ("23 words", words[..23].join(" ")),
        ("word 7 = bitcoin", unknown.join(" ")),
        ("words 1 and 2 swapped", swapped.join(" ")),
    ] {
        match AccountSecret::from_phrase(&attempt) {
            Ok(_) => println!("   {what}: accepted (swapped words can keep the checksum valid)"),
            Err(error) => println!("   {what}: {}", phrase_error(error)),
        }
    }

    println!("5. passkey wrap with a demo PRF output (0x42 x 32)");
    let prf = [0x42_u8; 32];
    let blob = secret.wrap_for_passkey(&prf).map_err(|e| e.to_string())?;
    println!("   blob={}", hex(&blob));
    let opened = AccountSecret::unwrap_with_passkey(&prf, &blob).map_err(|e| e.to_string())?;
    println!(
        "   opens with that passkey, same check id: {}",
        opened.account_check_id() == check_id
    );
    let wrong = AccountSecret::unwrap_with_passkey(&[0x43; 32], &blob);
    println!(
        "   another passkey: {}",
        wrong
            .map(|_| "opened (unexpected)".to_owned())
            .unwrap_or_else(|e| e.to_string())
    );

    println!("6. ML-KEM-1024 view key seeds (restored secret gives the same)");
    for version in [0, 1] {
        print_view_key(&secret, version, "   ");
        println!(
            "   from the phrase: {}",
            if *restored.mlkem1024_view_key_seed(version)
                == *secret.mlkem1024_view_key_seed(version)
            {
                "same"
            } else {
                "DIFFERENT"
            }
        );
    }

    store(session, secret, origin_text(&origin));
    Ok(())
}
