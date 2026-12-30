//! ML-KEM-1024 delivery: `MlKem1024ViewKey`, `MlKem1024ShortRecords` and the
//! `mlkem1024*` functions.

use std::num::NonZeroU64;

use curvy_core::account_secret::MLKEM_SEED_LEN;
use curvy_core::mlkem_delivery::{
    self, ACCOUNT_CHALLENGE_ANSWER_LEN, ACCOUNT_CHALLENGE_LEN, ChallengeContext, ChallengeError,
    InvalidAmount, InvalidChallengeContext, MlKem1024ViewKey, MlKem1024ViewPublicKey, NoteSlot,
    PaymentOutput, PaymentSecret, ReceivedOutput, ReceivedPayment, SHORT_RECORD_LEN, ScanMode,
    SendError, SessionKey, ShortRecords, SpendContext, VIEW_PUBLIC_KEY_LEN, amount_from_dec,
};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::account_secret::{WasmAccountSecret, key_version_from_js};
use crate::common::{
    InputError, StringParam, byte_arrays, coded_error, erasing_pool_stacks, erasing_stack,
    fixed_bytes, input_bytes, integer_in_range, set, set_bytes,
};

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &'static str = r#"
/** What a note holds. `amount` is a decimal string from 1 to `2 ** 96 - 1`. */
export interface MlKem1024PaymentOutput {
  amount: string;
  tokenId: number;
}

/**
 * An opened output. Unverified until its note id, recomputed from `noteSecret`,
 * `amount` and `tokenId`, matches the note id posted in the record's own slot, and to be
 * counted once for each note id: `Bls12381ReceivedNotes` makes both checks. `noteSecret`
 * is 32 big-endian bytes, a 254-bit value; erase it (`fill(0)`) after use.
 */
export interface MlKem1024ReceivedOutput {
  amount: string;
  tokenId: number;
  noteSecret: Uint8Array<ArrayBuffer>;
}

/**
 * The output of an announcement addressed to the recipient, and the 32-byte
 * payment secret it shares with the payer. Erase `paymentSecret` (`fill(0)`)
 * after use.
 */
export interface MlKem1024ReceivedPayment {
  output: MlKem1024ReceivedOutput;
  paymentSecret: Uint8Array<ArrayBuffer>;
}

/** A match in a page scan: the index in the page and the received payment. */
export interface MlKem1024ScannedPayment extends MlKem1024ReceivedPayment {
  index: number;
}

/** A match in a portal record page scan. */
export interface MlKem1024ScannedPortalRecord {
  index: number;
  portalOwnerBlinding: Uint8Array<ArrayBuffer>;
}

/**
 * What `mlkem1024SendPayment` built, with the 32-byte payment secret the
 * recipient will share. Erase `noteSecret` and `paymentSecret` after use.
 */
export interface MlKem1024SentPayment {
  announcement: Uint8Array<ArrayBuffer>;
  noteSecret: Uint8Array<ArrayBuffer>;
  paymentSecret: Uint8Array<ArrayBuffer>;
}

/** What `mlkem1024SendPortalRecord` built. Erase `portalOwnerBlinding` after use. */
export interface MlKem1024SentPortalRecord {
  portalRecord: Uint8Array<ArrayBuffer>;
  portalOwnerBlinding: Uint8Array<ArrayBuffer>;
}

/**
 * What the answer to an account challenge approves. Verifier and account each build it
 * from what they mean to approve; the answers agree only when every field is the same.
 */
export interface MlKem1024ChallengeContext {
  /**
   * The verifier, by a name its users know, such as its domain. The account names the
   * service it means to talk to, never one that the challenge brought along.
   */
  service: string;
  /** What is approved, such as `"login"`. */
  action: string;
  /** The challenge's id, which the verifier uses once. */
  id: string;
  /** When the verifier stops accepting the answer, in Unix seconds. */
  expiresAt: number;
  /** The action's parameters, in the order that the action fixes. */
  parameters: Uint8Array[];
}

/**
 * What `mlkem1024AccountChallenge` built: the 1568-byte challenge to send and the
 * 32-byte answer to expect. Keep `answer` secret until the challenge is used up.
 */
export interface MlKem1024AccountChallenge {
  challenge: Uint8Array<ArrayBuffer>;
  answer: Uint8Array<ArrayBuffer>;
}

/**
 * Error thrown by the ML-KEM-1024 delivery functions. `code` is
 * `"invalid-view-public-key"`, `"invalid-amount"`, `"invalid-token-id"`,
 * `"invalid-slot"`, `"invalid-cycle"`, `"invalid-chain-id"`, `"invalid-context"` or
 * `"randomness"`. Any other refused argument throws an `InvalidArgumentError`.
 */
export interface MlKem1024DeliveryError extends Error {
  code:
    | "invalid-view-public-key"
    | "invalid-amount"
    | "invalid-token-id"
    | "invalid-slot"
    | "invalid-cycle"
    | "invalid-chain-id"
    | "invalid-context"
    | "randomness";
}
"#;

fn view_public_key_from_js(bytes: &js_sys::Uint8Array) -> Result<MlKem1024ViewPublicKey, JsValue> {
    let bytes = fixed_bytes::<VIEW_PUBLIC_KEY_LEN>(bytes, "viewPublicKey")?;
    MlKem1024ViewPublicKey::from_bytes(&bytes)
        .map_err(|error| coded_error(&error.to_string(), "invalid-view-public-key", &[]))
}

fn received_output(output: &ReceivedOutput) -> JsValue {
    let object = js_sys::Object::new();
    let amount = Zeroizing::new(output.amount.to_string());
    set(&object, "amount", &JsValue::from_str(&amount));
    let token_id = f64::from(output.token_id);
    set(&object, "tokenId", &JsValue::from_f64(token_id));
    set_bytes(&object, "noteSecret", &output.note_secret[..]);
    object.into()
}

fn received_payment(payment: &ReceivedPayment) -> js_sys::Object {
    let object = js_sys::Object::new();
    set(&object, "output", &received_output(&payment.output));
    let payment_secret = payment.payment_secret.to_bytes();
    set_bytes(&object, "paymentSecret", &payment_secret[..]);
    object
}

fn set_index(object: &js_sys::Object, index: usize) {
    set(object, "index", &JsValue::from_f64(index as f64));
}

fn invalid_amount(error: InvalidAmount) -> JsValue {
    coded_error(&error.to_string(), "invalid-amount", &[])
}

fn randomness_error(message: &str) -> JsValue {
    coded_error(message, "randomness", &[])
}

fn integer_from_js(
    value: &JsValue,
    name: &str,
    code: &str,
    min: u32,
    max: u32,
) -> Result<u32, JsValue> {
    integer_in_range(value, min, max).ok_or_else(|| {
        let message = format!("{name} must be an integer between {min} and {max}");
        coded_error(&message, code, &[])
    })
}

fn slot_from_js(value: &JsValue) -> Result<NoteSlot, JsValue> {
    let slot = integer_from_js(value, "slot", "invalid-slot", 0, 3)?;
    Ok(NoteSlot::new(slot).expect("a slot from 0 to 3"))
}

/// An output object: a decimal amount from 1 to `2 ** 96 - 1` and an integer
/// token id from 0 to `2 ** 32 - 1`.
fn payment_output(output: &JsValue) -> Result<PaymentOutput, JsValue> {
    let field = |key: &str| {
        js_sys::Reflect::get(output, &JsValue::from_str(key)).unwrap_or(JsValue::UNDEFINED)
    };
    let amount = field("amount").as_string().map(Zeroizing::new);
    let amount = amount.and_then(|amount| amount_from_dec(&amount));
    let token_id = field("tokenId");
    Ok(PaymentOutput {
        amount: amount.ok_or_else(|| invalid_amount(InvalidAmount))?,
        token_id: integer_from_js(&token_id, "tokenId", "invalid-token-id", 0, u32::MAX)?,
    })
}

/// The largest integer that a JavaScript number holds exactly, `2 ** 53 - 1`.
const MAX_SAFE_INTEGER: f64 = js_sys::Number::MAX_SAFE_INTEGER;

/// A chain id: an integer from 1 to `2 ** 53 - 1`.
pub(crate) fn chain_id_from_js(value: &JsValue) -> Option<NonZeroU64> {
    let id = value
        .as_f64()
        .filter(|id| id.fract() == 0.0 && (1.0..=MAX_SAFE_INTEGER).contains(id))?;
    NonZeroU64::new(id as u64)
}

fn invalid_context(error: InvalidChallengeContext) -> JsValue {
    coded_error(&error.to_string(), "invalid-context", &[])
}

/// Runs `body` with the context of a `MlKem1024ChallengeContext` object.
fn with_context<T>(
    context: &JsValue,
    body: impl FnOnce(&ChallengeContext<'_>) -> Result<T, JsValue>,
) -> Result<T, JsValue> {
    let field = |key: &str| {
        js_sys::Reflect::get(context, &JsValue::from_str(key)).unwrap_or(JsValue::UNDEFINED)
    };
    let text = |key: &str| {
        let text = field(key).as_string();
        text.ok_or_else(|| InputError::new(&format!("context.{key}"), "must be a string"))
    };
    let (service, action, id) = (text("service")?, text("action")?, text("id")?);
    let expires_at = field("expiresAt")
        .as_f64()
        .filter(|at| at.fract() == 0.0 && (0.0..=MAX_SAFE_INTEGER).contains(at))
        .ok_or_else(|| {
            let problem = "must be an integer between 0 and 2 ** 53 - 1";
            InputError::new("context.expiresAt", problem)
        })?;
    let parameters = byte_arrays(&field("parameters"), "context.parameters")?;
    let parameters: Vec<&[u8]> = parameters.iter().map(Vec::as_slice).collect();
    body(&ChallengeContext {
        service: &service,
        action: &action,
        id: &id,
        expires_at: expires_at as u64,
        parameters: &parameters,
    })
}

/// The chain id, pool address and first nullifier of a self record.
fn spend_context(
    chain_id: &JsValue,
    pool: &js_sys::Uint8Array,
    first_nullifier: [u8; 32],
) -> Result<SpendContext, JsValue> {
    let chain_id = chain_id_from_js(chain_id).ok_or_else(|| {
        let message = "chainId must be an integer between 1 and 2 ** 53 - 1";
        coded_error(message, "invalid-chain-id", &[])
    })?;
    Ok(SpendContext {
        chain_id,
        pool: *fixed_bytes::<20>(pool, "pool")?,
        first_nullifier,
    })
}

/// An ML-KEM-1024 private view key for one key version. It reads every
/// announcement and portal record sent to its view public key. Call `free()`
/// to erase it.
///
/// An account's first view key has version 0, and each new one the next number. Scan with
/// every version from 0 to the one in the account's address record, after a restore too.
///
/// Scan results are candidates: check each output with `Bls12381ReceivedNotes` before
/// treating it as a note, and let nothing observable outside the device depend
/// on an unconfirmed result.
#[wasm_bindgen(js_name = MlKem1024ViewKey)]
pub struct WasmMlKem1024ViewKey {
    key: MlKem1024ViewKey,
}

#[wasm_bindgen(js_class = MlKem1024ViewKey)]
impl WasmMlKem1024ViewKey {
    /// Builds the view key from a 64-byte ML-KEM seed `d ‖ z`. The caller owns
    /// `seed` and should erase it.
    #[wasm_bindgen(js_name = fromViewKeySeed)]
    pub fn from_view_key_seed(seed: js_sys::Uint8Array) -> Result<WasmMlKem1024ViewKey, JsValue> {
        erasing_stack(|| {
            let seed = fixed_bytes::<MLKEM_SEED_LEN>(&seed, "seed")?;
            Ok(Self {
                key: MlKem1024ViewKey::from_view_key_seed(&seed),
            })
        })
    }

    /// Builds the view key of `keyVersion`, an integer from 0 to
    /// `2 ** 32 - 1`, from an account secret.
    #[wasm_bindgen(js_name = fromAccountSecret)]
    pub fn from_account_secret(
        secret: &WasmAccountSecret,
        #[wasm_bindgen(js_name = keyVersion, unchecked_param_type = "number")] key_version: JsValue,
    ) -> Result<WasmMlKem1024ViewKey, JsValue> {
        erasing_stack(|| {
            let key_version = key_version_from_js(&key_version)?;
            Ok(Self {
                key: MlKem1024ViewKey::from_account_secret(&secret.secret, key_version),
            })
        })
    }

    /// Sets how this view key scans: `"conformant"` (FIPS 203 ML-KEM.Decaps on
    /// every announcement, the starting mode) or `"fast"` (K-PKE.Decrypt and
    /// `G` on every announcement, full decapsulation only when the scan tag
    /// matches; not a FIPS 203 algorithm). Both modes give the same result for every
    /// announcement that encapsulates correctly.
    #[wasm_bindgen(js_name = setScanMode)]
    pub fn set_scan_mode(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "\"conformant\" | \"fast\"")] mode: &StringParam,
    ) -> Result<(), JsValue> {
        let mode = mode.text("mode")?;
        let mode = match mode.as_str() {
            "conformant" => ScanMode::Conformant,
            "fast" => ScanMode::Fast,
            _ => {
                let problem = "must be \"conformant\" or \"fast\"";
                return Err(InputError::new("mode", problem).into());
            }
        };
        erasing_stack(|| self.key.set_scan_mode(mode));
        Ok(())
    }

    /// How this view key scans: `"conformant"` or `"fast"`.
    #[wasm_bindgen(js_name = scanMode, unchecked_return_type = "\"conformant\" | \"fast\"")]
    pub fn scan_mode(&self) -> String {
        match self.key.scan_mode() {
            ScanMode::Conformant => "conformant".to_owned(),
            ScanMode::Fast => "fast".to_owned(),
        }
    }

    /// The 1568-byte view public key payers send to.
    #[wasm_bindgen(js_name = viewPublicKey, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
    pub fn view_public_key(&self) -> Vec<u8> {
        self.key.view_public_key().to_bytes().to_vec()
    }

    /// SHA3-256 of the view public key (FIPS 203 `H(ek)`).
    #[wasm_bindgen(js_name = viewPublicKeyHash, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
    pub fn view_public_key_hash(&self) -> Vec<u8> {
        self.key.view_public_key().hash().to_vec()
    }

    /// The records of the notes the account makes for itself in the spend of
    /// `firstNullifier` (32 big-endian bytes) in the pool at the 20-byte address
    /// `pool` on chain `chainId`, from 1 to `2 ** 53 - 1`. Throws an
    /// `MlKem1024DeliveryError`.
    #[wasm_bindgen(js_name = selfRecords)]
    pub fn self_records(
        &self,
        #[wasm_bindgen(js_name = chainId, unchecked_param_type = "number")] chain_id: JsValue,
        pool: js_sys::Uint8Array,
        #[wasm_bindgen(js_name = firstNullifier)] first_nullifier: js_sys::Uint8Array,
    ) -> Result<WasmMlKem1024ShortRecords, JsValue> {
        erasing_stack(|| {
            let first_nullifier = fixed_bytes::<32>(&first_nullifier, "firstNullifier")?;
            let spend = spend_context(&chain_id, &pool, *first_nullifier)?;
            Ok(WasmMlKem1024ShortRecords {
                records: self.key.self_records(&spend),
            })
        })
    }

    /// The self record tags of many spends of one pool, for a scan.
    /// `firstNullifiers` holds 32 big-endian bytes for each spend; the result
    /// holds, for each spend in the same order, the 8-byte tags of its four note
    /// slots. A spend whose slot holds a 24-byte record that starts with that
    /// slot's tag is a candidate: open the record with `selfRecords`, and count it as
    /// this account's only when its note id is the one on chain. `chainId` is from 1 to
    /// `2 ** 53 - 1`. Throws an `MlKem1024DeliveryError`.
    #[wasm_bindgen(js_name = selfRecordTags, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
    pub fn self_record_tags(
        &self,
        #[wasm_bindgen(js_name = chainId, unchecked_param_type = "number")] chain_id: JsValue,
        pool: js_sys::Uint8Array,
        #[wasm_bindgen(js_name = firstNullifiers)] first_nullifiers: js_sys::Uint8Array,
    ) -> Result<Vec<u8>, JsValue> {
        erasing_pool_stacks(|| {
            let spend = spend_context(&chain_id, &pool, [0; 32])?;
            let first_nullifiers = input_bytes(&first_nullifiers, "firstNullifiers")?;
            let (first_nullifiers, []) = first_nullifiers.as_chunks::<32>() else {
                let problem = "must hold 32 bytes for each spend";
                return Err(InputError::new("firstNullifiers", problem).into());
            };
            let spends: Vec<SpendContext> = first_nullifiers
                .iter()
                .map(|&first_nullifier| SpendContext {
                    first_nullifier,
                    ..spend
                })
                .collect();
            let tags = self.key.self_record_tags(&spends);
            Ok(tags.as_flattened().as_flattened().to_vec())
        })
    }

    /// Scans one announcement. Returns `undefined` when it is not addressed to
    /// this view key or is not 1592 bytes.
    #[wasm_bindgen(
        js_name = scanAnnouncement,
        unchecked_return_type = "MlKem1024ReceivedPayment | undefined"
    )]
    pub fn scan_announcement(&self, announcement: js_sys::Uint8Array) -> Result<JsValue, JsValue> {
        erasing_stack(|| {
            let announcement = input_bytes(&announcement, "announcement")?;
            let payment = self.key.scan_announcement(&announcement);
            Ok(payment.map_or(JsValue::UNDEFINED, |payment| {
                received_payment(&payment).into()
            }))
        })
    }

    /// Scans a page of announcements and returns the matches in page order.
    /// Records of another length are skipped.
    #[wasm_bindgen(
        js_name = scanAnnouncements,
        unchecked_return_type = "MlKem1024ScannedPayment[]"
    )]
    pub fn scan_announcements(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Uint8Array[]")] announcements: js_sys::Array,
    ) -> Result<js_sys::Array, JsValue> {
        erasing_pool_stacks(|| {
            let page = byte_arrays(&announcements, "announcements")?;
            let refs: Vec<&[u8]> = page.iter().map(Vec::as_slice).collect();
            Ok(self
                .key
                .scan_announcements(&refs)
                .iter()
                .map(|(index, payment)| {
                    let object = received_payment(payment);
                    set_index(&object, *index);
                    JsValue::from(object)
                })
                .collect())
        })
    }

    /// Scans one portal record. Returns the 32-byte portal owner blinding when
    /// the record is addressed to this view key, and `undefined` when it is not
    /// or is not 1576 bytes. Erase the blinding (`fill(0)`) after use.
    #[wasm_bindgen(js_name = scanPortalRecord, unchecked_return_type = "Uint8Array | undefined")]
    pub fn scan_portal_record(
        &self,
        #[wasm_bindgen(js_name = portalRecord)] portal_record: js_sys::Uint8Array,
    ) -> Result<JsValue, JsValue> {
        erasing_stack(|| {
            let portal_record = input_bytes(&portal_record, "portalRecord")?;
            let blinding = self.key.scan_portal_record(&portal_record);
            Ok(blinding.map_or(JsValue::UNDEFINED, |blinding| {
                js_sys::Uint8Array::from(&blinding[..]).into()
            }))
        })
    }

    /// Scans a page of portal records and returns the matches in page order.
    /// Records of another length are skipped.
    #[wasm_bindgen(
        js_name = scanPortalRecords,
        unchecked_return_type = "MlKem1024ScannedPortalRecord[]"
    )]
    pub fn scan_portal_records(
        &self,
        #[wasm_bindgen(js_name = portalRecords, unchecked_param_type = "Uint8Array[]")]
        portal_records: js_sys::Array,
    ) -> Result<js_sys::Array, JsValue> {
        erasing_pool_stacks(|| {
            let page = byte_arrays(&portal_records, "portalRecords")?;
            let refs: Vec<&[u8]> = page.iter().map(Vec::as_slice).collect();
            Ok(self
                .key
                .scan_portal_records(&refs)
                .iter()
                .map(|(index, blinding)| {
                    let object = js_sys::Object::new();
                    set_index(&object, *index);
                    set_bytes(&object, "portalOwnerBlinding", &blinding[..]);
                    JsValue::from(object)
                })
                .collect())
        })
    }

    /// The 32-byte answer to a 1568-byte account challenge for `context`: proof
    /// that the caller holds this view key. Build `context` from what the user
    /// approves, and take only its `id` and `expiresAt` from the verifier: an account
    /// that answers for a service named by the sender can be made to log someone else in
    /// elsewhere. A challenge made for another key gets a wrong answer, not an error.
    /// Throws an `MlKem1024DeliveryError`.
    #[wasm_bindgen(js_name = answerAccountChallenge, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
    pub fn answer_account_challenge(
        &self,
        challenge: js_sys::Uint8Array,
        #[wasm_bindgen(unchecked_param_type = "MlKem1024ChallengeContext")] context: JsValue,
    ) -> Result<js_sys::Uint8Array, JsValue> {
        erasing_stack(|| {
            let challenge = fixed_bytes::<ACCOUNT_CHALLENGE_LEN>(&challenge, "challenge")?;
            with_context(&context, |context| {
                let answer = self.key.answer_account_challenge(&challenge, context);
                let answer = answer.map_err(invalid_context)?;
                Ok(js_sys::Uint8Array::from(&answer[..]))
            })
        })
    }
}

/// Builds an account challenge for the holder of a 1568-byte view public key and
/// the answer it gives for `context`. Accept each challenge once and before it expires,
/// and compare answers with `mlkem1024VerifyAccountAnswer`. An answer proves possession of
/// the view key only, not of the spend key. Throws an `MlKem1024DeliveryError`.
#[wasm_bindgen(
    js_name = mlkem1024AccountChallenge,
    unchecked_return_type = "MlKem1024AccountChallenge"
)]
pub fn mlkem1024_account_challenge(
    #[wasm_bindgen(js_name = viewPublicKey)] view_public_key: js_sys::Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "MlKem1024ChallengeContext")] context: JsValue,
) -> Result<JsValue, JsValue> {
    erasing_stack(|| {
        let holder = view_public_key_from_js(&view_public_key)?;
        with_context(&context, |context| {
            let sent =
                mlkem_delivery::account_challenge(&holder, context).map_err(
                    |error| match error {
                        ChallengeError::Context(error) => invalid_context(error),
                        error => randomness_error(&error.to_string()),
                    },
                )?;
            let object = js_sys::Object::new();
            set_bytes(&object, "challenge", &sent.challenge);
            set_bytes(&object, "answer", &sent.answer[..]);
            Ok(object.into())
        })
    })
}

/// Whether `answer` is the `expected` 32-byte answer of `mlkem1024AccountChallenge`,
/// compared in constant time. An answer of another length is wrong.
#[wasm_bindgen(js_name = mlkem1024VerifyAccountAnswer)]
pub fn mlkem1024_verify_account_answer(
    expected: js_sys::Uint8Array,
    answer: js_sys::Uint8Array,
) -> Result<bool, JsValue> {
    erasing_stack(|| {
        let expected = fixed_bytes::<ACCOUNT_CHALLENGE_ANSWER_LEN>(&expected, "expected")?;
        let answer = Zeroizing::new(input_bytes(&answer, "answer")?);
        Ok(mlkem_delivery::verify_account_answer(&expected, &answer))
    })
}

/// Encapsulates to a recipient's 1568-byte view public key and builds a
/// 1592-byte announcement carrying `output`. Throws an `MlKem1024DeliveryError`.
#[wasm_bindgen(js_name = mlkem1024SendPayment, unchecked_return_type = "MlKem1024SentPayment")]
pub fn mlkem1024_send_payment(
    #[wasm_bindgen(js_name = recipientViewPublicKey)] recipient_view_public_key: js_sys::Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "MlKem1024PaymentOutput")] output: JsValue,
) -> Result<JsValue, JsValue> {
    erasing_stack(|| {
        let recipient = view_public_key_from_js(&recipient_view_public_key)?;
        let output = payment_output(&output)?;
        let sent =
            mlkem_delivery::send_payment(&recipient, &output).map_err(|error| match error {
                SendError::Amount(error) => invalid_amount(error),
                error => randomness_error(&error.to_string()),
            })?;
        let object = js_sys::Object::new();
        set_bytes(&object, "announcement", &sent.announcement);
        set_bytes(&object, "noteSecret", &sent.note_secret[..]);
        let payment_secret = sent.payment_secret.to_bytes();
        set_bytes(&object, "paymentSecret", &payment_secret[..]);
        Ok(object.into())
    })
}

/// Encapsulates to a recipient's 1568-byte view public key and builds a
/// 1576-byte portal record. Throws an `MlKem1024DeliveryError`.
#[wasm_bindgen(
    js_name = mlkem1024SendPortalRecord,
    unchecked_return_type = "MlKem1024SentPortalRecord"
)]
pub fn mlkem1024_send_portal_record(
    #[wasm_bindgen(js_name = recipientViewPublicKey)] recipient_view_public_key: js_sys::Uint8Array,
) -> Result<JsValue, JsValue> {
    erasing_stack(|| {
        let recipient = view_public_key_from_js(&recipient_view_public_key)?;
        let sent = mlkem_delivery::send_portal_record(&recipient)
            .map_err(|error| randomness_error(&error.to_string()))?;
        let object = js_sys::Object::new();
        set_bytes(&object, "portalRecord", &sent.portal_record);
        set_bytes(
            &object,
            "portalOwnerBlinding",
            &sent.portal_owner_blinding[..],
        );
        Ok(object.into())
    })
}

/// The 32-byte key of the session whose first announcement has `paymentSecret`.
/// Erase the returned array (`fill(0)`) once stored.
#[wasm_bindgen(js_name = mlkem1024SessionKey, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
pub fn mlkem1024_session_key(
    #[wasm_bindgen(js_name = paymentSecret)] payment_secret: js_sys::Uint8Array,
) -> Result<js_sys::Uint8Array, JsValue> {
    erasing_stack(|| {
        let payment_secret = fixed_bytes::<32>(&payment_secret, "paymentSecret")?;
        let key = PaymentSecret::from_bytes(&payment_secret).session_key();
        Ok(js_sys::Uint8Array::from(&key.to_bytes()[..]))
    })
}

/// SHA3-256 of a 1568-byte view public key (FIPS 203 `H(ek)`), after the
/// FIPS 203 encapsulation key check. Throws an `MlKem1024DeliveryError` with
/// `code` `"invalid-view-public-key"`.
#[wasm_bindgen(js_name = mlkem1024ViewPublicKeyHash, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
pub fn mlkem1024_view_public_key_hash(
    #[wasm_bindgen(js_name = viewPublicKey)] view_public_key: js_sys::Uint8Array,
) -> Result<Vec<u8>, JsValue> {
    Ok(view_public_key_from_js(&view_public_key)?.hash().to_vec())
}

/// The 24-byte records of one spend for a recipient that already shares a key
/// with the payer: the spender itself (`MlKem1024ViewKey.selfRecords`), whoever
/// opens the announcement in slot 3 (`linked`), or a session (`session`). Call
/// `free()` to erase the key.
///
/// To make a record: take `noteSecret(slot)`, compute the note id, then
/// `seal(slot, output, noteId)`. Opened outputs are candidates: check each with
/// `Bls12381ReceivedNotes` before treating it as a note.
#[wasm_bindgen(js_name = MlKem1024ShortRecords)]
pub struct WasmMlKem1024ShortRecords {
    pub(crate) records: ShortRecords,
}

#[wasm_bindgen(js_class = MlKem1024ShortRecords)]
impl WasmMlKem1024ShortRecords {
    /// The records of the notes beside the announcement in slot 3 that has
    /// `paymentSecret`, in the same spend.
    pub fn linked(
        #[wasm_bindgen(js_name = paymentSecret)] payment_secret: js_sys::Uint8Array,
    ) -> Result<WasmMlKem1024ShortRecords, JsValue> {
        erasing_stack(|| {
            let payment_secret = fixed_bytes::<32>(&payment_secret, "paymentSecret")?;
            Ok(Self {
                records: PaymentSecret::from_bytes(&payment_secret).linked_records(),
            })
        })
    }

    /// The records of `cycle`, an integer from 2 to `2 ** 32 - 1`, of the
    /// session with the 32-byte `sessionKey`. A payer uses each cycle once.
    /// Throws an `MlKem1024DeliveryError`.
    pub fn session(
        #[wasm_bindgen(js_name = sessionKey)] session_key: js_sys::Uint8Array,
        #[wasm_bindgen(unchecked_param_type = "number")] cycle: JsValue,
    ) -> Result<WasmMlKem1024ShortRecords, JsValue> {
        erasing_stack(|| {
            let session_key = fixed_bytes::<32>(&session_key, "sessionKey")?;
            let first = mlkem_delivery::FIRST_SHORT_CYCLE;
            let cycle = integer_from_js(&cycle, "cycle", "invalid-cycle", first, u32::MAX)?;
            let records = SessionKey::from_bytes(&session_key).records(cycle);
            Ok(Self {
                records: records.expect("a cycle from the first short one"),
            })
        })
    }

    /// The 8-byte tags of the four note slots, concatenated.
    #[wasm_bindgen(unchecked_return_type = "Uint8Array<ArrayBuffer>")]
    pub fn tags(&self) -> Vec<u8> {
        erasing_stack(|| self.records.tags().as_flattened().to_vec())
    }

    /// The 32-byte note secret of the note in `slot`, 0 to 3. Erase the returned
    /// array (`fill(0)`) after use.
    #[wasm_bindgen(js_name = noteSecret, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
    pub fn note_secret(
        &self,
        #[wasm_bindgen(unchecked_param_type = "number")] slot: JsValue,
    ) -> Result<js_sys::Uint8Array, JsValue> {
        erasing_stack(|| {
            let secret = self.records.note_secret(slot_from_js(&slot)?);
            Ok(js_sys::Uint8Array::from(&secret[..]))
        })
    }

    /// The 24-byte record of the note in `slot`. `noteId` is the id, as 32
    /// big-endian bytes, of the note that `noteSecret(slot)` and `output` make.
    /// Throws an `MlKem1024DeliveryError`.
    #[wasm_bindgen(unchecked_return_type = "Uint8Array<ArrayBuffer>")]
    pub fn seal(
        &self,
        #[wasm_bindgen(unchecked_param_type = "number")] slot: JsValue,
        #[wasm_bindgen(unchecked_param_type = "MlKem1024PaymentOutput")] output: JsValue,
        #[wasm_bindgen(js_name = noteId)] note_id: js_sys::Uint8Array,
    ) -> Result<Vec<u8>, JsValue> {
        erasing_stack(|| {
            let slot = slot_from_js(&slot)?;
            let output = payment_output(&output)?;
            let note_id = fixed_bytes::<32>(&note_id, "noteId")?;
            let record = self.records.seal(slot, &output, &note_id);
            Ok(record.map_err(invalid_amount)?.to_vec())
        })
    }

    /// Opens the record in `slot` posted beside the note `noteId` (32 big-endian
    /// bytes). Returns `undefined` when its tag is not that slot's tag or it is
    /// not 24 bytes.
    #[wasm_bindgen(unchecked_return_type = "MlKem1024ReceivedOutput | undefined")]
    pub fn open(
        &self,
        #[wasm_bindgen(unchecked_param_type = "number")] slot: JsValue,
        record: js_sys::Uint8Array,
        #[wasm_bindgen(js_name = noteId)] note_id: js_sys::Uint8Array,
    ) -> Result<JsValue, JsValue> {
        erasing_stack(|| {
            let slot = slot_from_js(&slot)?;
            let record = input_bytes(&record, "record")?;
            let note_id = fixed_bytes::<32>(&note_id, "noteId")?;
            let Ok(record) = <&[u8; SHORT_RECORD_LEN]>::try_from(record.as_slice()) else {
                return Ok(JsValue::UNDEFINED);
            };
            let output = self.records.open(slot, record, &note_id);
            Ok(output.map_or(JsValue::UNDEFINED, |output| received_output(&output)))
        })
    }
}
