//! `Bls12381ReceivedNotes`: which opened outputs are new notes of the account.

use curvy_core::bls12_381::received::ReceivedNotes;
use curvy_core::mlkem_delivery::ReceivedOutput;
use wasm_bindgen::prelude::*;

use super::hash_ownership::{amount_input, field_input, note_value};
use super::params::{NumberParam, StringParam};
use crate::common::{InputError, coded_error, erasing_stack, fixed_bytes, input_bytes, key_bytes};

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &'static str = r#"
/**
 * Error thrown by `Bls12381ReceivedNotes.receive`: `"not-posted"` when the output does not
 * make the posted note id, `"repeated-note"` when a note with that id was counted before.
 */
export interface ReceivedNoteError extends Error {
  code: "not-posted" | "repeated-note";
}
"#;

/// The note ids that an account has counted.
///
/// A payer can post one note id twice, in one spend's records or in two spends. Both
/// copies open and both match the chain, and only one of them can be spent. Credit a
/// payment only when `receive` accepts it.
///
/// Store `noteIds()` with the account's state and pass them to the constructor: a set
/// that starts empty accepts an old note again.
#[wasm_bindgen]
pub struct Bls12381ReceivedNotes {
    notes: ReceivedNotes,
}

#[wasm_bindgen]
impl Bls12381ReceivedNotes {
    /// The set of the account with the decimal `pkHash`, which has counted `noteIds`, 32
    /// big-endian bytes each.
    #[wasm_bindgen(constructor)]
    pub fn new(
        #[wasm_bindgen(js_name = pkHash)] pk_hash: &StringParam,
        #[wasm_bindgen(js_name = noteIds)] note_ids: Option<js_sys::Uint8Array>,
    ) -> Result<Bls12381ReceivedNotes, JsValue> {
        let pk_hash = field_input(pk_hash, "pkHash")?;
        let note_ids = note_ids
            .map(|note_ids| input_bytes(&note_ids, "noteIds"))
            .transpose()?
            .unwrap_or_default();
        let (note_ids, []) = note_ids.as_chunks::<32>() else {
            return Err(InputError::new("noteIds", "must hold 32 bytes for each note").into());
        };
        Ok(Self {
            notes: ReceivedNotes::restore(pk_hash, note_ids.iter().copied()),
        })
    }

    /// Counts an opened output as a note of the account and returns its owner hash and
    /// note id. `postedNoteId` is the 32-byte note id that the pool appended for the
    /// output's own slot of the same spend, or for the same portal deposit; for a deposit
    /// `noteSecret` is the portal owner blinding. Throws a `ReceivedNoteError` or a
    /// `HashOwnershipError`, and changes nothing then.
    #[wasm_bindgen(unchecked_return_type = "HashOwnershipDeliveredNote")]
    pub fn receive(
        &mut self,
        #[wasm_bindgen(js_name = noteSecret)] note_secret: js_sys::Uint8Array,
        amount: &StringParam,
        #[wasm_bindgen(js_name = tokenId)] token_id: &NumberParam,
        #[wasm_bindgen(js_name = postedNoteId)] posted_note_id: js_sys::Uint8Array,
    ) -> Result<JsValue, JsValue> {
        erasing_stack(|| {
            let output = ReceivedOutput {
                note_secret: key_bytes(&note_secret, "noteSecret")?,
                amount: amount_input(amount)?,
                token_id: token_id.u32("tokenId")?,
            };
            let posted_note_id = fixed_bytes::<32>(&posted_note_id, "postedNoteId")?;
            let note = self.notes.receive(&output, &posted_note_id);
            note.map(|note| note_value(&note))
                .map_err(|error| coded_error(&error.to_string(), error.code(), &[]))
        })
    }

    /// Forgets a counted note by its 32-byte id, and returns whether it was counted. For a
    /// note whose block a reorganisation removed.
    pub fn forget(
        &mut self,
        #[wasm_bindgen(js_name = noteId)] note_id: js_sys::Uint8Array,
    ) -> Result<bool, JsValue> {
        Ok(self.notes.forget(&*fixed_bytes::<32>(&note_id, "noteId")?))
    }

    /// The counted note ids, 32 bytes each, for storage and the constructor.
    #[wasm_bindgen(js_name = noteIds, unchecked_return_type = "Uint8Array<ArrayBuffer>")]
    pub fn note_ids(&self) -> Vec<u8> {
        self.notes.note_ids().flatten().copied().collect()
    }
}
