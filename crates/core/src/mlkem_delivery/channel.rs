//! Channel keys: lookup tags, tagged outputs and re-keys.

use core::fmt;

use crypto_bigint::ctutils::CtEq;
use zeroize::Zeroizing;

use super::{
    AnnouncementParts, CHANNEL_KEY_LEN, LABEL_CHANNEL_KEY, LABEL_CHANNEL_LOOKUP_TAG,
    LABEL_CHANNEL_REKEY, LABEL_SELF_CHANNEL_KEY, LOOKUP_TAG_LEN, MAX_AMOUNT, MIN_REKEY_LEN,
    MlKem1024ViewKey, MlKem1024ViewPublicKey, OUTPUT_LEN, OutputKeys, PORTAL_RECORD_LEN,
    PaymentOutput, ReceivedOutput, ReceivedPayment, SendError, TAGGED_OUTPUT_LEN,
    append_announcement, hkdf_into, open_outputs,
};
use crate::account_secret::MLKEM_SEED_LEN;

/// The key of a channel between a payer and a recipient, or of a view key's
/// self channel. Payer and recipient hold the same key.
///
/// It derives the lookup tag and output keys of every payment index. The key
/// is erased on drop, compared in constant time, and `Debug` prints no key
/// material.
#[derive(Clone)]
pub struct ChannelKey(Zeroizing<[u8; CHANNEL_KEY_LEN]>);

impl ChannelKey {
    /// Imports a channel key the caller stored. The caller owns `bytes` and
    /// should erase them after this call.
    pub fn from_bytes(bytes: &[u8; CHANNEL_KEY_LEN]) -> Self {
        Self(Zeroizing::new(*bytes))
    }

    /// The key bytes, for storage. The caller must erase every copy after use.
    pub fn to_bytes(&self) -> Zeroizing<[u8; CHANNEL_KEY_LEN]> {
        self.0.clone()
    }

    /// `HKDF(payment_secret, "channel-key")`: the channel an announcement opens.
    pub(super) fn from_payment_secret(payment_secret: &[u8; 32]) -> Self {
        Self::derive(payment_secret, &[LABEL_CHANNEL_KEY])
    }

    /// `HKDF(view_key_seed, "self-channel-key")`.
    pub(super) fn self_channel(view_key_seed: &[u8; MLKEM_SEED_LEN]) -> Self {
        Self::derive(view_key_seed, &[LABEL_SELF_CHANNEL_KEY])
    }

    /// `HKDF(payment_secret ‖ channel_key, "channel-rekey")`: the key that
    /// replaces this one after a re-key with `payment_secret`.
    fn rekeyed(&self, payment_secret: &[u8; 32]) -> Self {
        let mut input = Zeroizing::new([0_u8; 32 + CHANNEL_KEY_LEN]);
        input[..32].copy_from_slice(payment_secret);
        input[32..].copy_from_slice(&self.0[..]);
        Self::derive(&input[..], &[LABEL_CHANNEL_REKEY])
    }

    fn derive(ikm: &[u8], info_parts: &[&[u8]]) -> Self {
        let mut key = Zeroizing::new([0_u8; CHANNEL_KEY_LEN]);
        hkdf_into(ikm, info_parts, &mut key[..]);
        Self(key)
    }

    /// The lookup tag of `payment_index`:
    /// `HKDF(channel_key, "channel-lookup-tag" ‖ 0x00 ‖ be32(payment_index))`.
    pub fn lookup_tag(&self, payment_index: u32) -> [u8; LOOKUP_TAG_LEN] {
        let mut tag = [0_u8; LOOKUP_TAG_LEN];
        hkdf_into(
            &self.0[..],
            &[LABEL_CHANNEL_LOOKUP_TAG, &[0], &payment_index.to_be_bytes()],
            &mut tag,
        );
        tag
    }

    /// The lookup tags of up to `count` payment indexes from `first_index`, in
    /// index order: entry `i` is the tag of `first_index + i`. The window stops
    /// at index `u32::MAX`.
    pub fn lookup_tags(&self, first_index: u32, count: u32) -> Vec<[u8; LOOKUP_TAG_LEN]> {
        (first_index..=u32::MAX)
            .take(count as usize)
            .map(|payment_index| self.lookup_tag(payment_index))
            .collect()
    }

    /// Whether `posted` is the lookup tag of `payment_index`, compared in
    /// constant time.
    fn tag_matches(&self, payment_index: u32, posted: &[u8; LOOKUP_TAG_LEN]) -> bool {
        let matches = bool::from(self.lookup_tag(payment_index).ct_eq(posted));
        #[cfg(feature = "leakage")]
        let matches = crate::leakage::public_flag(matches);
        matches
    }

    /// Builds the tagged output at `payment_index`: its lookup tag, then the
    /// output encrypted under that index's output keys. Fails with
    /// [`SendError::AmountTooLarge`] when the amount is above [`MAX_AMOUNT`].
    /// The caller uses each payment index once.
    pub fn send_tagged_output(
        &self,
        payment_index: u32,
        output: &PaymentOutput,
    ) -> Result<SentTaggedOutput, SendError> {
        if output.amount > MAX_AMOUNT {
            return Err(SendError::AmountTooLarge { output_index: 0 });
        }
        let keys = OutputKeys::derive_tagged(&self.0, payment_index);
        let mut tagged_output = [0_u8; TAGGED_OUTPUT_LEN];
        tagged_output[..LOOKUP_TAG_LEN].copy_from_slice(&self.lookup_tag(payment_index));
        tagged_output[LOOKUP_TAG_LEN..].copy_from_slice(&keys.seal(output));
        Ok(SentTaggedOutput {
            tagged_output,
            note_secret: keys.note_secret,
        })
    }

    /// Opens a tagged output as the one at `payment_index`. Returns `None` when
    /// its lookup tag is not that index's tag. The result is a candidate; see
    /// the module contracts.
    pub fn open_tagged_output(
        &self,
        payment_index: u32,
        tagged_output: &[u8; TAGGED_OUTPUT_LEN],
    ) -> Option<ReceivedOutput> {
        let (tag, sealed) = tagged_output.split_at(LOOKUP_TAG_LEN);
        if !self.tag_matches(payment_index, tag.try_into().expect("split at 8")) {
            return None;
        }
        let sealed: &[u8; OUTPUT_LEN] = sealed.try_into().expect("16 bytes remain");
        Some(OutputKeys::derive_tagged(&self.0, payment_index).open(sealed))
    }

    /// Builds a re-key at `payment_index`: that index's lookup tag, then an
    /// announcement to `recipient` carrying `outputs`. Returns it with the note
    /// secrets and the re-keyed channel key, which replaces this key from the
    /// next payment on. Fails as [`super::send_payment`] does.
    pub fn send_rekey(
        &self,
        payment_index: u32,
        recipient: &MlKem1024ViewPublicKey,
        outputs: &[PaymentOutput],
    ) -> Result<SentRekey, SendError> {
        let mut rekey =
            Vec::with_capacity(LOOKUP_TAG_LEN + PORTAL_RECORD_LEN + OUTPUT_LEN * outputs.len());
        rekey.extend_from_slice(&self.lookup_tag(payment_index));
        let (note_secrets, payment_secret) = append_announcement(&mut rekey, recipient, outputs)?;
        Ok(SentRekey {
            rekey,
            note_secrets,
            channel_key: self.rekeyed(&payment_secret),
        })
    }

    /// Opens a re-key as the one at `payment_index` with the recipient's view
    /// key. Returns `Ok(None)` when its lookup tag is not that index's tag or
    /// its announcement is not addressed to `view_key`, and otherwise the
    /// opened outputs with the re-keyed channel key, which replaces this key.
    /// Fails when the length is not `1584 + 16·n` bytes with n ≥ 1.
    pub fn open_rekey(
        &self,
        view_key: &MlKem1024ViewKey,
        payment_index: u32,
        rekey: &[u8],
    ) -> Result<Option<ReceivedPayment>, InvalidRekeyLength> {
        let invalid = || InvalidRekeyLength(rekey.len());
        let (tag, announcement) = rekey.split_at_checked(LOOKUP_TAG_LEN).ok_or_else(invalid)?;
        let parts = AnnouncementParts::parse(announcement).map_err(|_| invalid())?;
        if !self.tag_matches(payment_index, tag.try_into().expect("split at 8")) {
            return Ok(None);
        }
        let Some(payment_secret) =
            view_key.match_payment_secret(parts.kem_ciphertext, parts.scan_tag)
        else {
            return Ok(None);
        };
        Ok(Some(ReceivedPayment {
            outputs: open_outputs(&payment_secret, parts.outputs),
            channel_key: self.rekeyed(&payment_secret),
        }))
    }
}

impl PartialEq for ChannelKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&*other.0))
    }
}

impl Eq for ChannelKey {}

impl fmt::Debug for ChannelKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChannelKey(..)")
    }
}

/// What [`ChannelKey::send_tagged_output`] built: the tagged output to post
/// and its note secret.
pub struct SentTaggedOutput {
    /// `lookup_tag ‖ output`.
    pub tagged_output: [u8; TAGGED_OUTPUT_LEN],
    /// The note secret: 32 big-endian bytes, the first two zero.
    pub note_secret: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for SentTaggedOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SentTaggedOutput").finish_non_exhaustive()
    }
}

/// What [`ChannelKey::send_rekey`] built: the re-key to post, the note secret
/// of each output, in output order, and the channel key that replaces the old
/// one.
pub struct SentRekey {
    /// `lookup_tag ‖ kem_ciphertext ‖ scan_tag ‖ output_0 ‖ …`.
    pub rekey: Vec<u8>,
    /// The note secret of each output: 32 big-endian bytes, the first two zero.
    pub note_secrets: Vec<Zeroizing<[u8; 32]>>,
    /// The channel key from the next payment on.
    pub channel_key: ChannelKey,
}

impl fmt::Debug for SentRekey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SentRekey")
            .field("rekey_len", &self.rekey.len())
            .finish_non_exhaustive()
    }
}

/// A re-key whose length is not `1584 + 16·n` bytes with n ≥ 1; holds the
/// length found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidRekeyLength(pub usize);

impl fmt::Display for InvalidRekeyLength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "re-key is {} bytes; expected {MIN_REKEY_LEN} + {OUTPUT_LEN}·(n - 1) bytes with at least one output",
            self.0
        )
    }
}

impl std::error::Error for InvalidRekeyLength {}
