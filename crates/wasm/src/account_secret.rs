use curvy_core::account_secret::{
    self, AccountSecret, PASSKEY_BLOB_LEN, PRF_OUTPUT_LEN, PhraseError, SECRET_LEN, SecretOrigin,
    UnwrapError,
};

/// A key version is a JavaScript number and only an integer from 0 to
/// `2 ** 32 - 1`. A `u32` parameter would wrap `2 ** 32` to 0 and truncate
/// `1.5` to 1.
pub(crate) fn key_version_from_js(value: &JsValue) -> Result<u32, JsError> {
    match value.as_f64() {
        Some(value) if value.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(&value) => {
            Ok(value as u32)
        }
        _ => Err(JsError::new(
            "keyVersion must be an integer between 0 and 4294967295",
        )),
    }
}
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &'static str = r#"
/** Where an account secret came from. Not secret. */
export type SecretOrigin =
  | { kind: "passkey-prf" }
  | { kind: "generated"; source: string }
  | { kind: "host-supplied"; source: string };

/** A new account secret and where its bytes came from. */
export interface CreatedAccountSecret {
  secret: AccountSecret;
  origin: SecretOrigin;
}

/**
 * Error thrown by `AccountSecret.fromPhrase` and `AccountSecret.unwrapWithPasskey`.
 * `code` is `"word-count"` (with `wordCount`), `"unknown-word"` (with the
 * 1-based `position`), `"checksum"`, `"zero-secret"`, `"unknown-version"` or
 * `"unwrap-failed"`.
 */
export interface AccountSecretError extends Error {
  code:
    | "word-count"
    | "unknown-word"
    | "checksum"
    | "zero-secret"
    | "unknown-version"
    | "unwrap-failed";
  position?: number;
  wordCount?: number;
}
"#;

pub(crate) fn fixed_bytes<const N: usize>(
    input: &js_sys::Uint8Array,
    what: &str,
) -> Result<Zeroizing<[u8; N]>, JsError> {
    if !input.is_instance_of::<js_sys::Uint8Array>() || input.length() as usize != N {
        return Err(JsError::new(&format!(
            "{what} must be a Uint8Array containing exactly {N} bytes"
        )));
    }
    let mut bytes = Zeroizing::new([0_u8; N]);
    input.copy_to(&mut bytes[..]);
    Ok(bytes)
}

pub(crate) fn coded_error(message: &str, code: &str, fields: &[(&str, usize)]) -> JsValue {
    let error = js_sys::Error::new(message);
    let set = |key: &str, value: JsValue| {
        js_sys::Reflect::set(&error, &JsValue::from_str(key), &value)
            .expect("setting a property on a fresh Error");
    };
    set("code", JsValue::from_str(code));
    for (key, value) in fields {
        set(key, JsValue::from_f64(*value as f64));
    }
    error.into()
}

fn origin_value(origin: &SecretOrigin) -> JsValue {
    let object = js_sys::Object::new();
    let set = |key: &str, value: &str| {
        js_sys::Reflect::set(&object, &JsValue::from_str(key), &JsValue::from_str(value))
            .expect("setting a property on a fresh object");
    };
    match origin {
        SecretOrigin::PasskeyPrf => set("kind", "passkey-prf"),
        SecretOrigin::Generated { source } => {
            set("kind", "generated");
            set("source", source);
        }
        SecretOrigin::HostSupplied { source } => {
            set("kind", "host-supplied");
            set("source", source);
        }
    }
    object.into()
}

fn created(secret: AccountSecret, origin: &SecretOrigin) -> JsValue {
    let object = js_sys::Object::new();
    js_sys::Reflect::set(
        &object,
        &JsValue::from_str("secret"),
        &WasmAccountSecret { secret }.into(),
    )
    .expect("setting a property on a fresh object");
    js_sys::Reflect::set(&object, &JsValue::from_str("origin"), &origin_value(origin))
        .expect("setting a property on a fresh object");
    object.into()
}

/// The 32-byte account secret. Call `free()` to erase it.
///
/// Every constructor refuses a secret or a `prf` output of all zeros.
///
/// Byte outputs are fresh `Uint8Array`s and `phrase()` returns a JS string;
/// the Rust copies are erased, the JS copies belong to the caller.
#[wasm_bindgen(js_name = AccountSecret)]
pub struct WasmAccountSecret {
    pub(crate) secret: AccountSecret,
}

#[wasm_bindgen(js_class = AccountSecret)]
impl WasmAccountSecret {
    /// Derives the secret from a 32-byte WebAuthn `prf` output for `prfInputDerive()`.
    #[wasm_bindgen(js_name = fromPasskeyPrf)]
    pub fn from_passkey_prf(prf: js_sys::Uint8Array) -> Result<WasmAccountSecret, JsError> {
        let prf = fixed_bytes::<PRF_OUTPUT_LEN>(&prf, "prf output")?;
        Ok(Self {
            secret: AccountSecret::from_passkey_prf(&prf)?,
        })
    }

    /// Generates a secret with `crypto.getRandomValues`.
    #[wasm_bindgen(unchecked_return_type = "CreatedAccountSecret")]
    pub fn generate() -> Result<JsValue, JsError> {
        let (secret, origin) =
            AccountSecret::generate().map_err(|error| JsError::new(&error.to_string()))?;
        Ok(created(secret, &origin))
    }

    /// Builds a secret from 32 random bytes the host generated and records
    /// `source` as their generator. The caller owns `bytes`.
    #[wasm_bindgen(js_name = fromHostRandom, unchecked_return_type = "CreatedAccountSecret")]
    pub fn from_host_random(bytes: js_sys::Uint8Array, source: String) -> Result<JsValue, JsError> {
        let bytes = fixed_bytes::<SECRET_LEN>(&bytes, "host random bytes")?;
        let (secret, origin) = AccountSecret::from_host_random(&bytes, &source)?;
        Ok(created(secret, &origin))
    }

    /// Restores a secret from its 24-word recovery phrase. Throws an
    /// `AccountSecretError` with `code` `"word-count"`, `"unknown-word"`,
    /// `"checksum"` or `"zero-secret"`.
    #[wasm_bindgen(js_name = fromPhrase)]
    pub fn from_phrase(phrase: String) -> Result<WasmAccountSecret, JsValue> {
        let phrase = Zeroizing::new(phrase);
        AccountSecret::from_phrase(&phrase)
            .map(|secret| Self { secret })
            .map_err(|error| {
                let message = error.to_string();
                match error {
                    PhraseError::WordCount(count) => {
                        coded_error(&message, "word-count", &[("wordCount", count)])
                    }
                    PhraseError::UnknownWord { position } => {
                        coded_error(&message, "unknown-word", &[("position", position)])
                    }
                    PhraseError::Checksum => coded_error(&message, "checksum", &[]),
                    PhraseError::ZeroSecret => coded_error(&message, "zero-secret", &[]),
                }
            })
    }

    /// Restores a secret from the 32 bytes `exportForDeviceCopy()` returned.
    /// The caller owns `bytes`.
    #[wasm_bindgen(js_name = fromDeviceCopy)]
    pub fn from_device_copy(bytes: js_sys::Uint8Array) -> Result<WasmAccountSecret, JsError> {
        let bytes = fixed_bytes::<SECRET_LEN>(&bytes, "device copy")?;
        Ok(Self {
            secret: AccountSecret::from_device_copy(&bytes)?,
        })
    }

    /// Opens a 73-byte passkey blob with the passkey's `prf` output for
    /// `prfInputWrap()`. Throws an `AccountSecretError` with `code`
    /// `"unknown-version"` when a newer format made the blob, or
    /// `"unwrap-failed"` when it belongs to another passkey or was altered.
    #[wasm_bindgen(js_name = unwrapWithPasskey)]
    pub fn unwrap_with_passkey(
        prf: js_sys::Uint8Array,
        blob: js_sys::Uint8Array,
    ) -> Result<WasmAccountSecret, JsValue> {
        let prf = fixed_bytes::<PRF_OUTPUT_LEN>(&prf, "prf output")?;
        let blob = fixed_bytes::<PASSKEY_BLOB_LEN>(&blob, "passkey blob")?;
        AccountSecret::unwrap_with_passkey(&prf, &blob)
            .map(|secret| Self { secret })
            .map_err(|error| {
                let code = match error {
                    UnwrapError::UnknownVersion(_) => "unknown-version",
                    UnwrapError::ZeroPrfOutput | UnwrapError::Rejected => "unwrap-failed",
                };
                coded_error(&error.to_string(), code, &[])
            })
    }

    /// The 24-word recovery phrase, words separated by single spaces.
    pub fn phrase(&self) -> js_sys::JsString {
        js_sys::JsString::from(self.secret.phrase().as_str())
    }

    /// Wraps the secret for a passkey, given its 32-byte `prf` output for
    /// `prfInputWrap()`. Returns the 73-byte blob.
    #[wasm_bindgen(js_name = wrapForPasskey)]
    pub fn wrap_for_passkey(&self, prf: js_sys::Uint8Array) -> Result<Vec<u8>, JsError> {
        let prf = fixed_bytes::<PRF_OUTPUT_LEN>(&prf, "prf output")?;
        Ok(self.secret.wrap_for_passkey(&prf)?.to_vec())
    }

    /// The public 32-byte account check id.
    #[wasm_bindgen(js_name = accountCheckId)]
    pub fn account_check_id(&self) -> Vec<u8> {
        self.secret.account_check_id().to_vec()
    }

    /// The 64-byte ML-KEM-1024 view key seed `d ‖ z` (FIPS 203) for
    /// `keyVersion`, an integer from 0 to `2 ** 32 - 1`. The seed is secret:
    /// erase the returned array (`fill(0)`) once the key is generated.
    #[wasm_bindgen(js_name = mlkem1024ViewKeySeed)]
    pub fn mlkem1024_view_key_seed(
        &self,
        #[wasm_bindgen(js_name = keyVersion, unchecked_param_type = "number")] key_version: JsValue,
    ) -> Result<js_sys::Uint8Array, JsError> {
        let key_version = key_version_from_js(&key_version)?;
        Ok(js_sys::Uint8Array::from(
            &self.secret.mlkem1024_view_key_seed(key_version)[..],
        ))
    }

    /// The account's 32-byte spend secret, a big-endian 254-bit value. It
    /// spends every note the account owns: erase the returned array
    /// (`fill(0)`) after use. `SpendSecret.fromAccountSecret` keeps it in
    /// WebAssembly memory instead.
    #[wasm_bindgen(js_name = spendSecret)]
    pub fn spend_secret(&self) -> js_sys::Uint8Array {
        js_sys::Uint8Array::from(&self.secret.spend_secret()[..])
    }

    /// Returns the secret bytes for a device copy. Erase the returned
    /// array (`fill(0)`) once it is stored.
    #[wasm_bindgen(js_name = exportForDeviceCopy)]
    pub fn export_for_device_copy(&self) -> js_sys::Uint8Array {
        js_sys::Uint8Array::from(&self.secret.export_for_device_copy()[..])
    }
}

/// The WebAuthn `prf` evaluation input for the passkey that derives the secret.
#[wasm_bindgen(js_name = prfInputDerive)]
pub fn prf_input_derive() -> Vec<u8> {
    account_secret::PRF_INPUT_DERIVE.to_vec()
}

/// The WebAuthn `prf` evaluation input for a passkey that wraps the secret.
#[wasm_bindgen(js_name = prfInputWrap)]
pub fn prf_input_wrap() -> Vec<u8> {
    account_secret::PRF_INPUT_WRAP.to_vec()
}

/// The 2048-word English BIP-39 list, in list order.
#[wasm_bindgen(js_name = englishWordlist)]
pub fn english_wordlist() -> Vec<String> {
    account_secret::english_wordlist()
        .iter()
        .map(|word| (*word).to_owned())
        .collect()
}

/// The English words that start with `prefix` (lowercase ASCII), in list order.
#[wasm_bindgen(js_name = englishWordsByPrefix)]
pub fn english_words_by_prefix(prefix: String) -> Vec<String> {
    account_secret::english_words_by_prefix(&prefix)
        .iter()
        .map(|word| (*word).to_owned())
        .collect()
}
