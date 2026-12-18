use curvy_core::account_secret::MLKEM_SEED_LEN;
use curvy_core::mlkem_delivery::{
    self, CHANNEL_KEY_LEN, ChannelKey, MAX_AMOUNT, MlKem1024ViewKey, MlKem1024ViewPublicKey,
    PORTAL_RECORD_LEN, PaymentOutput, ReceivedOutput, ReceivedPayment, ScanMode, SendError,
    TAGGED_OUTPUT_LEN, VIEW_PUBLIC_KEY_LEN,
};
use wasm_bindgen::prelude::*;

use crate::account_secret::{WasmAccountSecret, coded_error, fixed_bytes, key_version_from_js};

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &'static str = r#"
/** One output of a payment. `amount` is a decimal string below `2 ** 96`. */
export interface MlKem1024PaymentOutput {
  amount: string;
  tokenId: number;
}

/**
 * An output a scan opened. Unverified until its note id, recomputed from
 * `noteSecret`, `amount` and `tokenId`, matches the note id on chain.
 * `noteSecret` is 32 bytes, the first two zero; erase it (`fill(0)`) after use.
 */
export interface MlKem1024ReceivedOutput {
  amount: string;
  tokenId: number;
  noteSecret: Uint8Array;
}

/**
 * The outputs of an announcement or re-key addressed to the recipient, and the
 * 32-byte key of the channel it opens. Erase `channelKey` (`fill(0)`) once
 * stored.
 */
export interface MlKem1024ReceivedPayment {
  outputs: MlKem1024ReceivedOutput[];
  channelKey: Uint8Array;
}

/**
 * A match in a page scan: the index in the page, the opened outputs and the
 * channel key.
 */
export interface MlKem1024ScannedPayment {
  index: number;
  outputs: MlKem1024ReceivedOutput[];
  channelKey: Uint8Array;
}

/** A match in a portal record page scan. */
export interface MlKem1024ScannedPortalRecord {
  index: number;
  portalOwnerBlinding: Uint8Array;
}

/**
 * What `mlkem1024SendPayment` built, with the 32-byte key of the channel it
 * opens. Erase `noteSecrets` and `channelKey` after use.
 */
export interface MlKem1024SentPayment {
  announcement: Uint8Array;
  noteSecrets: Uint8Array[];
  channelKey: Uint8Array;
}

/** What `MlKem1024ChannelKey.sendTaggedOutput` built. Erase `noteSecret` after use. */
export interface MlKem1024SentTaggedOutput {
  taggedOutput: Uint8Array;
  noteSecret: Uint8Array;
}

/**
 * What `MlKem1024ChannelKey.sendRekey` built, with the 32-byte channel key
 * that replaces the old one. Erase `noteSecrets` and `channelKey` after use.
 */
export interface MlKem1024SentRekey {
  rekey: Uint8Array;
  noteSecrets: Uint8Array[];
  channelKey: Uint8Array;
}

/** What `mlkem1024SendPortalRecord` built. Erase `portalOwnerBlinding` after use. */
export interface MlKem1024SentPortalRecord {
  portalRecord: Uint8Array;
  portalOwnerBlinding: Uint8Array;
}

/**
 * Error thrown by the ML-KEM-1024 delivery functions. `code` is
 * `"invalid-view-public-key"`, `"announcement-length"` (with `length`),
 * `"rekey-length"` (with `length`), `"no-outputs"`, `"amount-too-large"` (with
 * `outputIndex`), `"invalid-amount"` (with `outputIndex`), `"invalid-token-id"`
 * (with `outputIndex`), `"invalid-payment-index"`, `"invalid-count"` or
 * `"randomness"`.
 */
export interface MlKem1024DeliveryError extends Error {
  code:
    | "invalid-view-public-key"
    | "announcement-length"
    | "rekey-length"
    | "no-outputs"
    | "amount-too-large"
    | "invalid-amount"
    | "invalid-token-id"
    | "invalid-payment-index"
    | "invalid-count"
    | "randomness";
  length?: number;
  outputIndex?: number;
}
"#;

fn set(object: &js_sys::Object, key: &str, value: &JsValue) {
    js_sys::Reflect::set(object, &JsValue::from_str(key), value)
        .expect("setting a property on a fresh object");
}

fn view_public_key_from_js(bytes: &js_sys::Uint8Array) -> Result<MlKem1024ViewPublicKey, JsValue> {
    let bytes = fixed_bytes::<VIEW_PUBLIC_KEY_LEN>(bytes, "view public key")?;
    MlKem1024ViewPublicKey::from_bytes(&bytes)
        .map_err(|error| coded_error(&error.to_string(), "invalid-view-public-key", &[]))
}

fn received_output(output: &ReceivedOutput) -> JsValue {
    let object = js_sys::Object::new();
    set(
        &object,
        "amount",
        &JsValue::from_str(&output.amount.to_string()),
    );
    set(
        &object,
        "tokenId",
        &JsValue::from_f64(f64::from(output.token_id)),
    );
    set(
        &object,
        "noteSecret",
        &js_sys::Uint8Array::from(&output.note_secret[..]).into(),
    );
    object.into()
}

fn received_outputs(payment: &ReceivedPayment) -> js_sys::Array {
    payment.outputs.iter().map(received_output).collect()
}

fn channel_key_bytes(key: &ChannelKey) -> JsValue {
    js_sys::Uint8Array::from(&key.to_bytes()[..]).into()
}

fn received_payment(payment: &ReceivedPayment) -> JsValue {
    let object = js_sys::Object::new();
    set(&object, "outputs", &received_outputs(payment).into());
    set(
        &object,
        "channelKey",
        &channel_key_bytes(&payment.channel_key),
    );
    object.into()
}

fn note_secrets(secrets: &[zeroize::Zeroizing<[u8; 32]>]) -> js_sys::Array {
    secrets
        .iter()
        .map(|secret| JsValue::from(js_sys::Uint8Array::from(&secret[..])))
        .collect()
}

fn send_error(error: SendError) -> JsValue {
    let message = error.to_string();
    match error {
        SendError::NoOutputs => coded_error(&message, "no-outputs", &[]),
        SendError::AmountTooLarge { output_index } => coded_error(
            &message,
            "amount-too-large",
            &[("outputIndex", output_index)],
        ),
        SendError::Randomness(_) => coded_error(&message, "randomness", &[]),
    }
}

/// A payment index or count is a JavaScript number and only an integer from
/// 0 to `2 ** 32 - 1`.
fn u32_from_js(value: &JsValue, name: &str, code: &str) -> Result<u32, JsValue> {
    match value.as_f64() {
        Some(value) if value.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(&value) => {
            Ok(value as u32)
        }
        _ => Err(coded_error(
            &format!("{name} must be an integer between 0 and 4294967295"),
            code,
            &[],
        )),
    }
}

/// The most lookup tags one `lookupTags` call returns.
const MAX_LOOKUP_TAGS: u32 = 1 << 16;

fn payment_index_from_js(value: &JsValue) -> Result<u32, JsValue> {
    u32_from_js(value, "paymentIndex", "invalid-payment-index")
}

fn byte_pages(pages: &js_sys::Array, what: &str) -> Result<Vec<Vec<u8>>, JsError> {
    pages
        .iter()
        .map(|item| {
            item.dyn_into::<js_sys::Uint8Array>()
                .map(|bytes| bytes.to_vec())
                .map_err(|_| JsError::new(&format!("{what} must be an array of Uint8Array")))
        })
        .collect()
}

/// Parses a decimal amount: ASCII digits only, at most `2 ** 96 - 1`.
fn amount_from_js(value: &JsValue, output_index: usize) -> Result<u128, JsValue> {
    let invalid = || {
        coded_error(
            &format!("output {output_index} amount must be a decimal string"),
            "invalid-amount",
            &[("outputIndex", output_index)],
        )
    };
    let text = value.as_string().ok_or_else(invalid)?;
    if text.is_empty() || text.len() > 30 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    let amount: u128 = text.parse().map_err(|_| invalid())?;
    if amount > MAX_AMOUNT {
        return Err(coded_error(
            &format!("output {output_index} has an amount above 2^96 - 1"),
            "amount-too-large",
            &[("outputIndex", output_index)],
        ));
    }
    Ok(amount)
}

fn token_id_from_js(value: &JsValue, output_index: usize) -> Result<u32, JsValue> {
    match value.as_f64() {
        Some(id) if id.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(&id) => Ok(id as u32),
        _ => Err(coded_error(
            &format!("output {output_index} tokenId must be an integer between 0 and 4294967295"),
            "invalid-token-id",
            &[("outputIndex", output_index)],
        )),
    }
}

fn payment_outputs(outputs: &js_sys::Array) -> Result<Vec<PaymentOutput>, JsValue> {
    outputs
        .iter()
        .enumerate()
        .map(|(output_index, output)| {
            let field = |key: &str| {
                js_sys::Reflect::get(&output, &JsValue::from_str(key)).unwrap_or(JsValue::UNDEFINED)
            };
            Ok(PaymentOutput {
                amount: amount_from_js(&field("amount"), output_index)?,
                token_id: token_id_from_js(&field("tokenId"), output_index)?,
            })
        })
        .collect()
}

/// An ML-KEM-1024 private view key for one key version. It reads every
/// announcement and portal record sent to its view public key. Call `free()`
/// to erase it.
///
/// Scan results are candidates: check each output's note id on chain before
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
    pub fn from_view_key_seed(seed: js_sys::Uint8Array) -> Result<WasmMlKem1024ViewKey, JsError> {
        let seed = fixed_bytes::<MLKEM_SEED_LEN>(&seed, "view key seed")?;
        Ok(Self {
            key: MlKem1024ViewKey::from_view_key_seed(&seed),
        })
    }

    /// Builds the view key of `keyVersion`, an integer from 0 to
    /// `2 ** 32 - 1`, from an account secret.
    #[wasm_bindgen(js_name = fromAccountSecret)]
    pub fn from_account_secret(
        secret: &WasmAccountSecret,
        #[wasm_bindgen(js_name = keyVersion, unchecked_param_type = "number")] key_version: JsValue,
    ) -> Result<WasmMlKem1024ViewKey, JsError> {
        let key_version = key_version_from_js(&key_version)?;
        Ok(Self {
            key: MlKem1024ViewKey::from_account_secret(&secret.secret, key_version),
        })
    }

    /// Sets how this view key scans: `"conformant"` (FIPS 203 ML-KEM.Decaps on
    /// every announcement, the starting mode) or `"fast"` (K-PKE.Decrypt and
    /// `G` on every announcement, full decapsulation only when the scan tag
    /// matches; not a FIPS 203 algorithm). Both modes accept the same
    /// announcements.
    #[wasm_bindgen(js_name = setScanMode)]
    pub fn set_scan_mode(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "\"conformant\" | \"fast\"")] mode: String,
    ) -> Result<(), JsError> {
        let mode = match mode.as_str() {
            "conformant" => ScanMode::Conformant,
            "fast" => ScanMode::Fast,
            _ => return Err(JsError::new("scan mode must be \"conformant\" or \"fast\"")),
        };
        self.key.set_scan_mode(mode);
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
    #[wasm_bindgen(js_name = viewPublicKey)]
    pub fn view_public_key(&self) -> Vec<u8> {
        self.key.view_public_key().to_bytes().to_vec()
    }

    /// SHA3-256 of the view public key (FIPS 203 `H(ek)`).
    #[wasm_bindgen(js_name = viewPublicKeyHash)]
    pub fn view_public_key_hash(&self) -> Vec<u8> {
        self.key.view_public_key().hash().to_vec()
    }

    /// The 32-byte key of this view key's self channel, for the account's own
    /// outputs. Erase the returned array (`fill(0)`) once stored.
    #[wasm_bindgen(js_name = selfChannelKey)]
    pub fn self_channel_key(&self) -> js_sys::Uint8Array {
        js_sys::Uint8Array::from(&self.key.self_channel_key().to_bytes()[..])
    }

    /// Scans one announcement. Returns `undefined` when it is not addressed to
    /// this view key. Throws an `MlKem1024DeliveryError` with `code`
    /// `"announcement-length"` when its length is not `1576 + 16·n`, n ≥ 1.
    #[wasm_bindgen(
        js_name = scanAnnouncement,
        unchecked_return_type = "MlKem1024ReceivedPayment | undefined"
    )]
    pub fn scan_announcement(&self, announcement: js_sys::Uint8Array) -> Result<JsValue, JsValue> {
        let announcement = announcement.to_vec();
        match self.key.scan_announcement(&announcement) {
            Ok(Some(payment)) => Ok(received_payment(&payment)),
            Ok(None) => Ok(JsValue::UNDEFINED),
            Err(error) => Err(coded_error(
                &error.to_string(),
                "announcement-length",
                &[("length", error.0)],
            )),
        }
    }

    /// Scans a page of announcements and returns the matches in page order.
    /// Announcements with an invalid length are skipped.
    #[wasm_bindgen(
        js_name = scanAnnouncements,
        unchecked_return_type = "MlKem1024ScannedPayment[]"
    )]
    pub fn scan_announcements(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Uint8Array[]")] announcements: js_sys::Array,
    ) -> Result<js_sys::Array, JsError> {
        let pages = byte_pages(&announcements, "announcements")?;
        let refs: Vec<&[u8]> = pages.iter().map(Vec::as_slice).collect();
        Ok(self
            .key
            .scan_announcements(&refs)
            .iter()
            .map(|(index, payment)| {
                let object = js_sys::Object::new();
                set(&object, "index", &JsValue::from_f64(*index as f64));
                set(&object, "outputs", &received_outputs(payment).into());
                set(
                    &object,
                    "channelKey",
                    &channel_key_bytes(&payment.channel_key),
                );
                JsValue::from(object)
            })
            .collect())
    }

    /// Scans one 1576-byte portal record. Returns the 32-byte portal owner
    /// blinding when the record is addressed to this view key, else
    /// `undefined`. Erase the blinding (`fill(0)`) after use.
    #[wasm_bindgen(js_name = scanPortalRecord, unchecked_return_type = "Uint8Array | undefined")]
    pub fn scan_portal_record(
        &self,
        portal_record: js_sys::Uint8Array,
    ) -> Result<JsValue, JsError> {
        let portal_record = fixed_bytes::<PORTAL_RECORD_LEN>(&portal_record, "portal record")?;
        Ok(self
            .key
            .scan_portal_record(&portal_record)
            .map_or(JsValue::UNDEFINED, |blinding| {
                js_sys::Uint8Array::from(&blinding[..]).into()
            }))
    }

    /// Scans a page of 1576-byte portal records and returns the matches in
    /// page order.
    #[wasm_bindgen(
        js_name = scanPortalRecords,
        unchecked_return_type = "MlKem1024ScannedPortalRecord[]"
    )]
    pub fn scan_portal_records(
        &self,
        #[wasm_bindgen(js_name = portalRecords, unchecked_param_type = "Uint8Array[]")]
        portal_records: js_sys::Array,
    ) -> Result<js_sys::Array, JsError> {
        let records = portal_records
            .iter()
            .map(|item| {
                item.dyn_into::<js_sys::Uint8Array>()
                    .map_err(|_| JsError::new("portalRecords must be an array of Uint8Array"))
                    .and_then(|bytes| fixed_bytes::<PORTAL_RECORD_LEN>(&bytes, "portal record"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let refs: Vec<&[u8; PORTAL_RECORD_LEN]> = records.iter().map(|r| &**r).collect();
        Ok(self
            .key
            .scan_portal_records(&refs)
            .iter()
            .map(|(index, blinding)| {
                let object = js_sys::Object::new();
                set(&object, "index", &JsValue::from_f64(*index as f64));
                set(
                    &object,
                    "portalOwnerBlinding",
                    &js_sys::Uint8Array::from(&blinding[..]).into(),
                );
                JsValue::from(object)
            })
            .collect())
    }
}

/// Encapsulates to a recipient's 1568-byte view public key and builds an
/// announcement carrying `outputs`. Throws an `MlKem1024DeliveryError`.
#[wasm_bindgen(js_name = mlkem1024SendPayment, unchecked_return_type = "MlKem1024SentPayment")]
pub fn mlkem1024_send_payment(
    #[wasm_bindgen(js_name = recipientViewPublicKey)] recipient_view_public_key: js_sys::Uint8Array,
    #[wasm_bindgen(unchecked_param_type = "MlKem1024PaymentOutput[]")] outputs: js_sys::Array,
) -> Result<JsValue, JsValue> {
    let recipient = view_public_key_from_js(&recipient_view_public_key)?;
    let outputs = payment_outputs(&outputs)?;
    let sent = mlkem_delivery::send_payment(&recipient, &outputs).map_err(send_error)?;
    let object = js_sys::Object::new();
    set(
        &object,
        "announcement",
        &js_sys::Uint8Array::from(&sent.announcement[..]).into(),
    );
    set(
        &object,
        "noteSecrets",
        &note_secrets(&sent.note_secrets).into(),
    );
    set(&object, "channelKey", &channel_key_bytes(&sent.channel_key));
    Ok(object.into())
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
    let recipient = view_public_key_from_js(&recipient_view_public_key)?;
    let sent = mlkem_delivery::send_portal_record(&recipient)
        .map_err(|error| coded_error(&error.to_string(), "randomness", &[]))?;
    let object = js_sys::Object::new();
    set(
        &object,
        "portalRecord",
        &js_sys::Uint8Array::from(&sent.portal_record[..]).into(),
    );
    set(
        &object,
        "portalOwnerBlinding",
        &js_sys::Uint8Array::from(&sent.portal_owner_blinding[..]).into(),
    );
    Ok(object.into())
}

/// SHA3-256 of a 1568-byte view public key (FIPS 203 `H(ek)`), after the
/// FIPS 203 encapsulation key check. Throws an `MlKem1024DeliveryError` with
/// `code` `"invalid-view-public-key"`.
#[wasm_bindgen(js_name = mlkem1024ViewPublicKeyHash)]
pub fn mlkem1024_view_public_key_hash(
    #[wasm_bindgen(js_name = viewPublicKey)] view_public_key: js_sys::Uint8Array,
) -> Result<Vec<u8>, JsValue> {
    Ok(view_public_key_from_js(&view_public_key)?.hash().to_vec())
}

/// The key of a channel between a payer and a recipient, or of a view key's
/// self channel. Call `free()` to erase it.
///
/// Each payment on the channel is one tagged output at a payment index,
/// counted from 0; the payer uses each index once. Opened outputs are
/// candidates: check each note id on chain before treating it as a note.
#[wasm_bindgen(js_name = MlKem1024ChannelKey)]
pub struct WasmMlKem1024ChannelKey {
    key: ChannelKey,
}

#[wasm_bindgen(js_class = MlKem1024ChannelKey)]
impl WasmMlKem1024ChannelKey {
    /// Imports a 32-byte channel key. The caller owns `bytes`.
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(bytes: js_sys::Uint8Array) -> Result<WasmMlKem1024ChannelKey, JsError> {
        let bytes = fixed_bytes::<CHANNEL_KEY_LEN>(&bytes, "channel key")?;
        Ok(Self {
            key: ChannelKey::from_bytes(&bytes),
        })
    }

    /// The 32 key bytes, for storage. Erase the returned array (`fill(0)`)
    /// once stored.
    #[wasm_bindgen(js_name = toBytes)]
    pub fn to_bytes(&self) -> js_sys::Uint8Array {
        js_sys::Uint8Array::from(&self.key.to_bytes()[..])
    }

    /// The 8-byte lookup tag of `paymentIndex`, an integer from 0 to
    /// `2 ** 32 - 1`.
    #[wasm_bindgen(js_name = lookupTag)]
    pub fn lookup_tag(
        &self,
        #[wasm_bindgen(js_name = paymentIndex, unchecked_param_type = "number")]
        payment_index: JsValue,
    ) -> Result<Vec<u8>, JsValue> {
        let payment_index = payment_index_from_js(&payment_index)?;
        Ok(self.key.lookup_tag(payment_index).to_vec())
    }

    /// The lookup tags of up to `count` payment indexes from `firstIndex`, in
    /// index order; the window stops at index `2 ** 32 - 1`. `count` is at
    /// most 65536.
    #[wasm_bindgen(js_name = lookupTags, unchecked_return_type = "Uint8Array[]")]
    pub fn lookup_tags(
        &self,
        #[wasm_bindgen(js_name = firstIndex, unchecked_param_type = "number")] first_index: JsValue,
        #[wasm_bindgen(unchecked_param_type = "number")] count: JsValue,
    ) -> Result<js_sys::Array, JsValue> {
        let first_index = payment_index_from_js(&first_index)?;
        let count = u32_from_js(&count, "count", "invalid-count")?;
        if count > MAX_LOOKUP_TAGS {
            return Err(coded_error(
                "count must be at most 65536",
                "invalid-count",
                &[],
            ));
        }
        Ok(self
            .key
            .lookup_tags(first_index, count)
            .iter()
            .map(|tag| JsValue::from(js_sys::Uint8Array::from(&tag[..])))
            .collect())
    }

    /// Builds the 24-byte tagged output at `paymentIndex`. Throws an
    /// `MlKem1024DeliveryError`.
    #[wasm_bindgen(
        js_name = sendTaggedOutput,
        unchecked_return_type = "MlKem1024SentTaggedOutput"
    )]
    pub fn send_tagged_output(
        &self,
        #[wasm_bindgen(js_name = paymentIndex, unchecked_param_type = "number")]
        payment_index: JsValue,
        #[wasm_bindgen(unchecked_param_type = "MlKem1024PaymentOutput")] output: JsValue,
    ) -> Result<JsValue, JsValue> {
        let payment_index = payment_index_from_js(&payment_index)?;
        let outputs = payment_outputs(&js_sys::Array::of1(&output))?;
        let sent = self
            .key
            .send_tagged_output(payment_index, &outputs[0])
            .map_err(send_error)?;
        let object = js_sys::Object::new();
        set(
            &object,
            "taggedOutput",
            &js_sys::Uint8Array::from(&sent.tagged_output[..]).into(),
        );
        set(
            &object,
            "noteSecret",
            &js_sys::Uint8Array::from(&sent.note_secret[..]).into(),
        );
        Ok(object.into())
    }

    /// Opens a 24-byte tagged output as the one at `paymentIndex`. Returns
    /// `undefined` when its lookup tag is not that index's tag.
    #[wasm_bindgen(
        js_name = openTaggedOutput,
        unchecked_return_type = "MlKem1024ReceivedOutput | undefined"
    )]
    pub fn open_tagged_output(
        &self,
        #[wasm_bindgen(js_name = paymentIndex, unchecked_param_type = "number")]
        payment_index: JsValue,
        #[wasm_bindgen(js_name = taggedOutput)] tagged_output: js_sys::Uint8Array,
    ) -> Result<JsValue, JsValue> {
        let payment_index = payment_index_from_js(&payment_index)?;
        let tagged_output = fixed_bytes::<TAGGED_OUTPUT_LEN>(&tagged_output, "tagged output")?;
        Ok(self
            .key
            .open_tagged_output(payment_index, &tagged_output)
            .map_or(JsValue::UNDEFINED, |output| received_output(&output)))
    }

    /// Builds a re-key at `paymentIndex`: that index's lookup tag, then an
    /// announcement to the recipient's 1568-byte view public key carrying
    /// `outputs`. The returned `channelKey` replaces this key; the next tagged
    /// output uses its index 0. Throws an `MlKem1024DeliveryError`.
    #[wasm_bindgen(js_name = sendRekey, unchecked_return_type = "MlKem1024SentRekey")]
    pub fn send_rekey(
        &self,
        #[wasm_bindgen(js_name = paymentIndex, unchecked_param_type = "number")]
        payment_index: JsValue,
        #[wasm_bindgen(js_name = recipientViewPublicKey)]
        recipient_view_public_key: js_sys::Uint8Array,
        #[wasm_bindgen(unchecked_param_type = "MlKem1024PaymentOutput[]")] outputs: js_sys::Array,
    ) -> Result<JsValue, JsValue> {
        let payment_index = payment_index_from_js(&payment_index)?;
        let recipient = view_public_key_from_js(&recipient_view_public_key)?;
        let outputs = payment_outputs(&outputs)?;
        let sent = self
            .key
            .send_rekey(payment_index, &recipient, &outputs)
            .map_err(send_error)?;
        let object = js_sys::Object::new();
        set(
            &object,
            "rekey",
            &js_sys::Uint8Array::from(&sent.rekey[..]).into(),
        );
        set(
            &object,
            "noteSecrets",
            &note_secrets(&sent.note_secrets).into(),
        );
        set(&object, "channelKey", &channel_key_bytes(&sent.channel_key));
        Ok(object.into())
    }

    /// Opens a re-key as the one at `paymentIndex` with the recipient's view
    /// key. Returns `undefined` when its lookup tag is not that index's tag or
    /// it is not addressed to `viewKey`; the returned `channelKey` replaces
    /// this key. Throws an `MlKem1024DeliveryError` with `code`
    /// `"rekey-length"` when its length is not `1584 + 16·n`, n ≥ 1.
    #[wasm_bindgen(
        js_name = openRekey,
        unchecked_return_type = "MlKem1024ReceivedPayment | undefined"
    )]
    pub fn open_rekey(
        &self,
        #[wasm_bindgen(js_name = viewKey)] view_key: &WasmMlKem1024ViewKey,
        #[wasm_bindgen(js_name = paymentIndex, unchecked_param_type = "number")]
        payment_index: JsValue,
        rekey: js_sys::Uint8Array,
    ) -> Result<JsValue, JsValue> {
        let payment_index = payment_index_from_js(&payment_index)?;
        let rekey = rekey.to_vec();
        match self.key.open_rekey(&view_key.key, payment_index, &rekey) {
            Ok(Some(payment)) => Ok(received_payment(&payment)),
            Ok(None) => Ok(JsValue::UNDEFINED),
            Err(error) => Err(coded_error(
                &error.to_string(),
                "rekey-length",
                &[("length", error.0)],
            )),
        }
    }
}
