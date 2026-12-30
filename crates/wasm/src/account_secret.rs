//! Account secrets: `AccountSecret`, the PRF inputs and the recovery word list.

use curvy_core::account_secret::{
    self, AccountSecret, CHECK_ID_LEN, PRF_OUTPUT_LEN, PhraseError, RandomnessError, SECRET_LEN,
    SecretOrigin, UnwrapError, ZeroBytesError,
};
use wasm_bindgen::prelude::*;

use crate::common::{
    InputError, StringParam, buffer_or_view, coded_error, erasing_stack, fixed_bytes, input_bytes,
    integer_in_range, set,
};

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
 * Error thrown by every call for an argument of the wrong type, length or range.
 * `argument` is the parameter's name. No message holds the value.
 */
export interface InvalidArgumentError extends Error {
  code: "invalid-argument";
  argument: string;
}

/**
 * Error thrown by `AccountSecret`.
 *
 * | `code` | Meaning |
 * |---|---|
 * | `"word-count"` | not 24 words; `wordCount` is the count found |
 * | `"unknown-word"` | the word at the 1-based `position` is not in the list |
 * | `"checksum"` | every word is known, and the phrase as a whole is wrong |
 * | `"zero-secret"` | the secret or the `prf` output is all zeros |
 * | `"other-account"` | the passkey opens another account than the expected one |
 * | `"unknown-version"` | a newer format made the passkey blob: ask for an update |
 * | `"unwrap-failed"` | the blob is of another passkey, or was altered |
 * | `"randomness"` | the system generator failed |
 */
export interface AccountSecretError extends Error {
  code:
    | "word-count"
    | "unknown-word"
    | "checksum"
    | "zero-secret"
    | "other-account"
    | "unknown-version"
    | "unwrap-failed"
    | "randomness";
  position?: number;
  wordCount?: number;
}
"#;

/// A key version: an integer from 0 to `2 ** 32 - 1`.
pub(crate) fn key_version_from_js(value: &JsValue) -> Result<u32, InputError> {
    integer_in_range(value, 0, u32::MAX)
        .ok_or_else(|| InputError::new("keyVersion", "must be an integer between 0 and 4294967295"))
}

fn zero_secret(error: ZeroBytesError) -> JsValue {
    coded_error(&error.to_string(), "zero-secret", &[])
}

fn no_randomness(error: RandomnessError) -> JsValue {
    coded_error(&error.to_string(), "randomness", &[])
}

fn phrase_error(error: PhraseError) -> JsValue {
    let fields = match error {
        PhraseError::WordCount(count) => vec![("wordCount", count.into())],
        PhraseError::UnknownWord { position } => vec![("position", position.into())],
        _ => vec![],
    };
    coded_error(&error.to_string(), error.code(), &fields)
}

fn origin_value(origin: &SecretOrigin) -> JsValue {
    let object = js_sys::Object::new();
    let (kind, source) = match origin {
        SecretOrigin::PasskeyPrf => ("passkey-prf", None),
        SecretOrigin::Generated { source } => ("generated", Some(*source)),
        SecretOrigin::HostSupplied { source } => ("host-supplied", Some(source.as_str())),
    };
    set(&object, "kind", &kind.into());
    if let Some(source) = source {
        set(&object, "source", &source.into());
    }
    object.into()
}

fn created(secret: AccountSecret, origin: &SecretOrigin) -> JsValue {
    let object = js_sys::Object::new();
    set(&object, "secret", &WasmAccountSecret { secret }.into());
    set(&object, "origin", &origin_value(origin));
    object.into()
}

/// The 32-byte account secret. Call `free()` to erase it.
///
/// Every constructor refuses a secret or a `prf` output of all zeros. A refused argument
/// throws an `InvalidArgumentError`, every other refusal an `AccountSecretError`.
///
/// Byte outputs are fresh `Uint8Array`s and `phrase()` returns a JS string;
/// the Rust copies are erased, the JS copies belong to the caller.
#[wasm_bindgen(js_name = AccountSecret)]
pub struct WasmAccountSecret {
    pub(crate) secret: AccountSecret,
}

#[wasm_bindgen(js_class = AccountSecret)]
impl WasmAccountSecret {
    /// Derives the secret from the 32-byte WebAuthn `prf` output for `prfInputDerive()`.
    ///
    /// Every passkey gives a valid secret, so the wrong one opens another, empty account.
    /// Store `accountCheckId()` when the account is made and pass it as `expectedCheckId`
    /// at every later sign-in. The passkey is the account: without a recovery phrase or a
    /// wrapped copy, losing it loses the account. Throws an `AccountSecretError` with
    /// `code` `"other-account"` or `"zero-secret"`.
    #[wasm_bindgen(js_name = fromPasskeyPrf)]
    pub fn from_passkey_prf(
        #[wasm_bindgen(unchecked_param_type = "ArrayBuffer | Uint8Array")] prf: JsValue,
        #[wasm_bindgen(js_name = expectedCheckId)] expected_check_id: Option<js_sys::Uint8Array>,
    ) -> Result<WasmAccountSecret, JsValue> {
        erasing_stack(|| {
            let prf = fixed_bytes::<PRF_OUTPUT_LEN>(&buffer_or_view(&prf), "prf")?;
            let expected = expected_check_id
                .map(|id| fixed_bytes::<CHECK_ID_LEN>(&id, "expectedCheckId"))
                .transpose()?;
            AccountSecret::from_passkey_prf(&prf, expected.as_deref())
                .map(|secret| Self { secret })
                .map_err(|error| coded_error(&error.to_string(), error.code(), &[]))
        })
    }

    /// Generates a secret with `crypto.getRandomValues`.
    #[wasm_bindgen(unchecked_return_type = "CreatedAccountSecret")]
    pub fn generate() -> Result<JsValue, JsValue> {
        erasing_stack(|| {
            let (secret, origin) = AccountSecret::generate().map_err(no_randomness)?;
            Ok(created(secret, &origin))
        })
    }

    /// Builds a secret from 32 random bytes the host generated and records
    /// `source` as their generator. The caller owns `bytes`.
    #[wasm_bindgen(js_name = fromHostRandom, unchecked_return_type = "CreatedAccountSecret")]
    pub fn from_host_random(
        bytes: js_sys::Uint8Array,
        source: &StringParam,
    ) -> Result<JsValue, JsValue> {
        erasing_stack(|| {
            let source = source.text("source")?;
            let bytes = fixed_bytes::<SECRET_LEN>(&bytes, "bytes")?;
            let (secret, origin) =
                AccountSecret::from_host_random(&bytes, &source).map_err(zero_secret)?;
            Ok(created(secret, &origin))
        })
    }

    /// Restores a secret from its 24-word recovery phrase. Throws an
    /// `AccountSecretError` with `code` `"word-count"`, `"unknown-word"`,
    /// `"checksum"` or `"zero-secret"`.
    #[wasm_bindgen(js_name = fromPhrase)]
    pub fn from_phrase(phrase: &StringParam) -> Result<WasmAccountSecret, JsValue> {
        erasing_stack(|| {
            let phrase = phrase.text("phrase")?;
            AccountSecret::from_phrase(&phrase)
                .map(|secret| Self { secret })
                .map_err(phrase_error)
        })
    }

    /// Restores a secret from the 32 bytes `exportForDeviceCopy()` returned.
    /// The caller owns `bytes`.
    #[wasm_bindgen(js_name = fromDeviceCopy)]
    pub fn from_device_copy(bytes: js_sys::Uint8Array) -> Result<WasmAccountSecret, JsValue> {
        erasing_stack(|| {
            let bytes = fixed_bytes::<SECRET_LEN>(&bytes, "bytes")?;
            AccountSecret::from_device_copy(&bytes)
                .map(|secret| Self { secret })
                .map_err(zero_secret)
        })
    }

    /// Opens a passkey blob with the passkey's `prf` output for `prfInputWrap()`.
    /// Throws an `AccountSecretError` with `code` `"unknown-version"` when a newer format
    /// made the blob, `"unwrap-failed"` when it belongs to another passkey or was altered,
    /// or `"zero-secret"` for an all-zero `prf`. A blob of this version that is not 73
    /// bytes is an `InvalidArgumentError`.
    #[wasm_bindgen(js_name = unwrapWithPasskey)]
    pub fn unwrap_with_passkey(
        #[wasm_bindgen(unchecked_param_type = "ArrayBuffer | Uint8Array")] prf: JsValue,
        blob: js_sys::Uint8Array,
    ) -> Result<WasmAccountSecret, JsValue> {
        erasing_stack(|| {
            let prf = fixed_bytes::<PRF_OUTPUT_LEN>(&buffer_or_view(&prf), "prf")?;
            let blob = input_bytes(&blob, "blob")?;
            AccountSecret::unwrap_with_passkey(&prf, &blob)
                .map(|secret| Self { secret })
                .map_err(|error| match error {
                    UnwrapError::Length(_) => InputError::new("blob", "must be 73 bytes").into(),
                    error => coded_error(&error.to_string(), error.code(), &[]),
                })
        })
    }

    /// The 24-word recovery phrase, words separated by single spaces. A JavaScript string
    /// cannot be erased.
    pub fn phrase(&self) -> js_sys::JsString {
        erasing_stack(|| js_sys::JsString::from(self.secret.phrase().as_str()))
    }

    /// Wraps the secret for a passkey, given its 32-byte `prf` output for
    /// `prfInputWrap()`. Returns the 73-byte blob.
    #[wasm_bindgen(js_name = wrapForPasskey, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
    pub fn wrap_for_passkey(
        &self,
        #[wasm_bindgen(unchecked_param_type = "ArrayBuffer | Uint8Array")] prf: JsValue,
    ) -> Result<Vec<u8>, JsValue> {
        erasing_stack(|| {
            let prf = fixed_bytes::<PRF_OUTPUT_LEN>(&buffer_or_view(&prf), "prf")?;
            let blob = self.secret.wrap_for_passkey(&prf).map_err(zero_secret)?;
            Ok(blob.to_vec())
        })
    }

    /// The public 32-byte account check id. Equal accounts have equal ids.
    #[wasm_bindgen(js_name = accountCheckId, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
    pub fn account_check_id(&self) -> Vec<u8> {
        erasing_stack(|| self.secret.account_check_id().to_vec())
    }

    /// The 64-byte ML-KEM-1024 view key seed `d ‖ z` (FIPS 203) for
    /// `keyVersion`, an integer from 0 to `2 ** 32 - 1`. The seed is secret:
    /// erase the returned array (`fill(0)`) once the key is generated.
    #[wasm_bindgen(
        js_name = mlkem1024ViewKeySeed,
        unchecked_return_type = "Uint8Array<ArrayBuffer>"
    )]
    pub fn mlkem1024_view_key_seed(
        &self,
        #[wasm_bindgen(js_name = keyVersion, unchecked_param_type = "number")] key_version: JsValue,
    ) -> Result<js_sys::Uint8Array, JsValue> {
        erasing_stack(|| {
            let key_version = key_version_from_js(&key_version)?;
            Ok(js_sys::Uint8Array::from(
                &self.secret.mlkem1024_view_key_seed(key_version)[..],
            ))
        })
    }

    /// Returns the secret bytes for a device copy. Erase the returned
    /// array (`fill(0)`) once it is stored.
    #[wasm_bindgen(js_name = exportForDeviceCopy, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
    pub fn export_for_device_copy(&self) -> js_sys::Uint8Array {
        erasing_stack(|| js_sys::Uint8Array::from(&self.secret.export_for_device_copy()[..]))
    }
}

/// The WebAuthn `prf` evaluation input for the passkey that derives the secret.
#[wasm_bindgen(js_name = prfInputDerive, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
pub fn prf_input_derive() -> Vec<u8> {
    account_secret::PRF_INPUT_DERIVE.to_vec()
}

/// The WebAuthn `prf` evaluation input for a passkey that wraps the secret.
#[wasm_bindgen(js_name = prfInputWrap, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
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
pub fn english_words_by_prefix(prefix: &StringParam) -> Result<Vec<String>, JsValue> {
    let prefix = prefix.text("prefix")?;
    let words = account_secret::english_words_by_prefix(&prefix);
    Ok(words.iter().map(|word| (*word).to_owned()).collect())
}
