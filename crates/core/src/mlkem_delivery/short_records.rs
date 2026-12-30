//! Short records: the 24-byte records of notes whose recipient already shares a
//! key with the payer.

use core::fmt;
use core::num::NonZeroU64;

use crypto_bigint::ctutils::CtEq;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::{
    InvalidAmount, LABEL_SESSION_KEY, OUTPUT_LEN, PaymentOutput, ReceivedOutput, encode_output,
    expand, hkdf, open_output,
};
use crate::account_secret::clear_to_254_bits;

/// Length of a short record in bytes.
pub const SHORT_RECORD_LEN: usize = SHORT_RECORD_TAG_LEN + OUTPUT_LEN;
/// Length of the tag a short record starts with.
pub const SHORT_RECORD_TAG_LEN: usize = 8;
/// The number of note slots of a spend.
pub const NOTE_SLOTS: usize = 4;
/// The first cycle of a session that uses short records.
pub const FIRST_SHORT_CYCLE: u32 = 2;

/// The tags of the four note slots of one spend, in slot order.
pub type SlotTags = [[u8; SHORT_RECORD_TAG_LEN]; NOTE_SLOTS];

/// A note slot of a spend, 0 to 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoteSlot(u8);

impl NoteSlot {
    /// Every slot, in order.
    pub const ALL: [Self; NOTE_SLOTS] = [Self(0), Self(1), Self(2), Self(3)];

    /// The slot `index`, or `None` above 3.
    pub fn new(index: u32) -> Option<Self> {
        Self::ALL.get(usize::try_from(index).ok()?).copied()
    }

    /// The slot number.
    pub fn index(self) -> usize {
        usize::from(self.0)
    }

    fn be32(self) -> [u8; 4] {
        u32::from(self.0).to_be_bytes()
    }
}

/// The spend a self record belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpendContext {
    /// The id of the pool's chain. The WASM calls take ids up to `2^53 - 1`.
    pub chain_id: NonZeroU64,
    /// The pool's address.
    pub pool: [u8; 20],
    /// The spend's first nullifier, 32 big-endian bytes.
    pub first_nullifier: [u8; 32],
}

const CONTEXT_LEN: usize = 32 + 20 + 32;

impl SpendContext {
    /// `chain id (32) ‖ pool address (20) ‖ first nullifier (32)`.
    fn encode(&self) -> [u8; CONTEXT_LEN] {
        let mut out = [0_u8; CONTEXT_LEN];
        out[24..32].copy_from_slice(&self.chain_id.get().to_be_bytes());
        out[32..52].copy_from_slice(&self.pool);
        out[52..].copy_from_slice(&self.first_nullifier);
        out
    }
}

/// The labels of one kind of short record.
#[derive(Clone, Copy)]
struct Labels {
    tags: &'static [u8],
    secret: &'static [u8],
    stream: &'static [u8],
}

const SELF: Labels = Labels {
    tags: b"self-tags",
    secret: b"self-secret",
    stream: b"self-stream",
};
const LINKED: Labels = Labels {
    tags: b"linked-tags",
    secret: b"linked-secret",
    stream: b"linked-stream",
};
const SESSION: Labels = Labels {
    tags: b"pix-tags",
    secret: b"pix-secret",
    stream: b"pix-stream",
};

fn tags(key: &Hkdf<Sha256>, labels: Labels, context: &[u8]) -> SlotTags {
    let mut okm = [0_u8; SHORT_RECORD_TAG_LEN * NOTE_SLOTS];
    expand(key, &[labels.tags, &[0], context], &mut okm);
    let (tags, _) = okm.as_chunks::<SHORT_RECORD_TAG_LEN>();
    tags.try_into().expect("four tags")
}

/// The short records of one spend under one key: the tag, note secret and
/// output encryption of each note slot.
///
/// The key is erased on drop, and `Debug` prints no key material.
pub struct ShortRecords {
    /// Boxed, so that moving the records leaves no copy of the key.
    key: Box<Hkdf<Sha256>>,
    labels: Labels,
    context: Vec<u8>,
}

impl ShortRecords {
    /// The tag of each note slot.
    pub fn tags(&self) -> SlotTags {
        tags(&self.key, self.labels, &self.context)
    }

    /// The note secret of the note in `slot`: 32 big-endian bytes, a 254-bit
    /// value. The note's id follows from it, and [`ShortRecords::seal`] needs
    /// that id.
    pub fn note_secret(&self, slot: NoteSlot) -> Zeroizing<[u8; 32]> {
        let mut secret = Zeroizing::new([0_u8; 32]);
        expand(
            &self.key,
            &[self.labels.secret, &[0], &self.context, &slot.be32()],
            &mut secret[..],
        );
        clear_to_254_bits(&mut secret);
        secret
    }

    fn keystream(&self, slot: NoteSlot, note_id: &[u8; 32]) -> Zeroizing<[u8; OUTPUT_LEN]> {
        let mut keystream = Zeroizing::new([0_u8; OUTPUT_LEN]);
        expand(
            &self.key,
            &[
                self.labels.stream,
                &[0],
                &self.context,
                &slot.be32(),
                note_id,
            ],
            &mut keystream[..],
        );
        keystream
    }

    /// Builds the record of the note in `slot`: its tag, then the encrypted
    /// output. `note_id` is the id, as 32 big-endian bytes, of the note that
    /// [`ShortRecords::note_secret`] and `output` make.
    pub fn seal(
        &self,
        slot: NoteSlot,
        output: &PaymentOutput,
        note_id: &[u8; 32],
    ) -> Result<[u8; SHORT_RECORD_LEN], InvalidAmount> {
        let sealed = encode_output(output, &self.keystream(slot, note_id))?;
        let mut record = [0_u8; SHORT_RECORD_LEN];
        record[..SHORT_RECORD_TAG_LEN].copy_from_slice(&self.tags()[slot.index()]);
        record[SHORT_RECORD_TAG_LEN..].copy_from_slice(&sealed);
        Ok(record)
    }

    /// Opens the record in `slot` posted beside the note `note_id`. Returns
    /// `None` when its tag is not that slot's tag, compared in constant time.
    /// The result is a candidate; see the module contracts.
    pub fn open(
        &self,
        slot: NoteSlot,
        record: &[u8; SHORT_RECORD_LEN],
        note_id: &[u8; 32],
    ) -> Option<ReceivedOutput> {
        let (tag, sealed) = record.split_at(SHORT_RECORD_TAG_LEN);
        let tag: &[u8; SHORT_RECORD_TAG_LEN] = tag.try_into().expect("split at 8");
        let matches = bool::from(self.tags()[slot.index()].ct_eq(tag));
        #[cfg(feature = "leakage")]
        let matches = crate::leakage::public_flag(matches);
        if !matches {
            return None;
        }
        open_output(
            sealed.try_into().expect("16 bytes remain"),
            &self.keystream(slot, note_id),
            self.note_secret(slot),
        )
    }
}

impl fmt::Debug for ShortRecords {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ShortRecords(..)")
    }
}

/// The key of a view key's self records: HKDF extracted from its seed. Erased
/// on drop.
pub(super) struct SelfRecordKey(Box<Hkdf<Sha256>>);

impl SelfRecordKey {
    pub(super) fn new(view_key_seed: &[u8]) -> Self {
        Self(Box::new(hkdf(view_key_seed)))
    }

    pub(super) fn records(&self, spend: &SpendContext) -> ShortRecords {
        ShortRecords {
            key: self.0.clone(),
            labels: SELF,
            context: spend.encode().to_vec(),
        }
    }

    pub(super) fn tags(&self, spend: &SpendContext) -> SlotTags {
        tags(&self.0, SELF, &spend.encode())
    }
}

/// The payment secret of an announcement, which its payer and its recipient
/// both hold. It keys the linked records of the same spend and a session's key.
///
/// It opens the announcement's output, so it is as secret as the note secret.
/// It is erased on drop, compared in constant time, and `Debug` prints no key
/// material.
#[derive(Clone)]
pub struct PaymentSecret(pub(super) Zeroizing<[u8; 32]>);

impl PaymentSecret {
    /// Imports a payment secret. The caller owns `bytes` and should erase them
    /// after this call.
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(Zeroizing::new(*bytes))
    }

    /// The secret's bytes. The caller must erase every copy after use.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        self.0.clone()
    }

    /// The linked records of the spend whose announcement in slot 3 has this
    /// payment secret.
    pub fn linked_records(&self) -> ShortRecords {
        ShortRecords {
            key: Box::new(hkdf(&self.0[..])),
            labels: LINKED,
            context: Vec::new(),
        }
    }

    /// The key of the session whose first announcement has this payment secret:
    /// `HKDF(payment_secret, "channel-key")`.
    pub fn session_key(&self) -> SessionKey {
        let mut key = Zeroizing::new([0_u8; 32]);
        expand(&hkdf(&self.0[..]), &[LABEL_SESSION_KEY], &mut key[..]);
        SessionKey(key)
    }
}

impl PartialEq for PaymentSecret {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&*other.0))
    }
}

impl Eq for PaymentSecret {}

impl fmt::Debug for PaymentSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PaymentSecret(..)")
    }
}

/// The key of a session's records from cycle [`FIRST_SHORT_CYCLE`] on. Payer and
/// recipient hold the same key.
///
/// It is erased on drop, compared in constant time, and `Debug` prints no key
/// material.
#[derive(Clone)]
pub struct SessionKey(Zeroizing<[u8; 32]>);

impl SessionKey {
    /// Imports a session key the caller stored. The caller owns `bytes` and
    /// should erase them after this call.
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(Zeroizing::new(*bytes))
    }

    /// The key bytes, for storage. The caller must erase every copy after use.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        self.0.clone()
    }

    /// The records of `cycle`, or `None` below [`FIRST_SHORT_CYCLE`]. A payer
    /// uses each cycle once.
    pub fn records(&self, cycle: u32) -> Option<ShortRecords> {
        (cycle >= FIRST_SHORT_CYCLE).then(|| ShortRecords {
            key: Box::new(hkdf(&self.0[..])),
            labels: SESSION,
            context: cycle.to_be_bytes().to_vec(),
        })
    }
}

impl PartialEq for SessionKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&*other.0))
    }
}

impl Eq for SessionKey {}

impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionKey(..)")
    }
}
