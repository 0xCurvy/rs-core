//! ML-KEM-1024 note delivery: view keys, announcements, portal records and
//! channels.
//!
//! A recipient's view key is an ML-KEM-1024 key pair built from the 64-byte
//! seed `d ‖ z` that [`AccountSecret::mlkem1024_view_key_seed`] derives. A
//! payer encapsulates to the recipient's [`MlKem1024ViewPublicKey`] with
//! [`send_payment`] or [`send_portal_record`]; the recipient finds its
//! announcements and portal records with [`MlKem1024ViewKey`]. An announcement
//! opens a channel between payer and recipient ([`ChannelKey`]): later payments
//! on it are tagged outputs the recipient finds by lookup tag.
//!
//! ## Wire formats
//!
//! | Item | Layout | Size |
//! |---|---|---|
//! | announcement | `kem_ciphertext ‖ scan_tag ‖ output_0 ‖ … ‖ output_{n-1}`, n ≥ 1 | 1576 + 16·n B |
//! | portal record | `kem_ciphertext ‖ scan_tag` | 1576 B |
//! | output | `(amount ‖ token_id) XOR output_keystream`: amount 12 B big-endian (below 2^96), token id 4 B big-endian | 16 B |
//! | tagged output | `lookup_tag ‖ output` | 24 B |
//! | re-key | `lookup_tag ‖ kem_ciphertext ‖ scan_tag ‖ output_0 ‖ … ‖ output_{n-1}`, n ≥ 1 | 1584 + 16·n B |
//!
//! ## Constructions
//!
//! `H` is SHA3-256. Every HKDF is HKDF-SHA-256 with salt [`DELIVERY_SALT`];
//! its `info` is an ASCII label, followed by `0x00` and the parameters when the
//! derivation has any.
//!
//! | Value | Construction | Size |
//! |---|---|---|
//! | view public key hash | `H(view_public_key)` (FIPS 203 `H(ek)`) | 32 B |
//! | payment secret | `H(be32(1) ‖ shared_secret ‖ PAYMENT_SECRET_LABEL ‖ view_public_key_hash ‖ H(kem_ciphertext))`, the SP 800-56C one-step KDF | 32 B |
//! | scan tag | `HKDF(shared_secret, "scan-tag" ‖ 0x00 ‖ view_public_key_hash)` | 8 B |
//! | output keys | `HKDF(payment_secret, "output-keys" ‖ 0x00 ‖ be32(output_index))`: output payload key, then note secret | 32 + 30 B |
//! | output keystream | `HKDF(output_payload_key, "output-keystream")` | 16 B |
//! | portal owner blinding | `HKDF(payment_secret, "portal-owner-blinding")`, the top two bits cleared | 32 B (254 bits) |
//! | channel key | `HKDF(payment_secret, "channel-key")` | 32 B |
//! | re-keyed channel key | `HKDF(payment_secret ‖ channel_key, "channel-rekey")`: the re-key's payment secret, then the key it replaces | 32 B |
//! | self channel key | `HKDF(view_key_seed, "self-channel-key")` | 32 B |
//! | lookup tag | `HKDF(channel_key, "channel-lookup-tag" ‖ 0x00 ‖ be32(payment_index))` | 8 B |
//! | channel output keys | `HKDF(channel_key, "channel-output-keys" ‖ 0x00 ‖ be32(payment_index))`: output payload key, then note secret | 32 + 30 B |
//!
//! Note secrets are returned as 32 big-endian bytes whose first two bytes are zero
//! (240-bit values), below the BN254 and BLS12-381 scalar field moduli. Portal
//! owner blindings are 32 big-endian bytes, 254-bit values: below the BLS12-381
//! modulus, but not always below BN254's.
//!
//! The salt and the labels are part of every delivery made with them. They
//! never change; a different scheme uses a new salt.
//!
//! ## Channels
//!
//! - An announcement opens a channel: the payer gets its key in
//!   [`SentPayment::channel_key`], the recipient in
//!   [`ReceivedPayment::channel_key`].
//! - Each later payment on the channel is one tagged output at a payment index
//!   `n`, counted from 0. The payer uses each index once; the recipient keeps
//!   the lookup tags of the next indexes ([`ChannelKey::lookup_tags`]) and opens
//!   a tagged output whose tag it finds with [`ChannelKey::open_tagged_output`].
//! - A re-key at index `n` carries that index's lookup tag in front of an
//!   announcement to the recipient's view public key. It opens with one
//!   decapsulation ([`ChannelKey::open_rekey`]) and replaces the channel key
//!   with the re-keyed key; the next tagged output uses index 0 of the new key.
//!   The caller decides when to re-key.
//! - Each view key has a self channel ([`MlKem1024ViewKey::self_channel_key`])
//!   for the account's own outputs, such as change: a channel key derived from
//!   the view key seed of that key version, used like any other channel key.
//!
//! ## Contracts
//!
//! - A scan result is a candidate, and so is an opened tagged output or
//!   re-key. Outputs carry no authentication tag: the caller recomputes each
//!   note id from (note secret, amount, token id) and compares it with the note
//!   id on chain before treating the output as a note. An altered output byte
//!   opens to a different amount.
//! - Scanning runs on the user's own device. Nothing observable outside the
//!   device (a network request, notification, log line or UI change) depends
//!   on a single announcement before its note id is confirmed on chain, and the
//!   next network request after a scan is scheduled by the clock, not by when
//!   the scan finished.
//! - Scan tags and lookup tags are compared in constant time. Decapsulation is
//!   `libcrux-ml-kem`'s, with the expanded matrix kept in the view key.
//!
//! ## Scan modes
//!
//! With the `mlkem-fast-scan` feature, `MlKem1024ViewKey::set_scan_mode`
//! selects how a view key scans. Both modes accept exactly the same
//! announcements and portal records.
//!
//! | Mode | Per announcement | When the scan tag matches |
//! |---|---|---|
//! | `ScanMode::Conformant` (default) | ML-KEM.Decaps (FIPS 203), scan tag | payment secret |
//! | `ScanMode::Fast` | K-PKE.Decrypt (FIPS 203 Algorithm 15) and `G`, scan tag | ML-KEM.Decaps, scan tag again, payment secret |
//!
//! The fast filter runs in constant time in the key and the announcement; its
//! one data-dependent branch is whether the scan tag matched. The scanning
//! contract above keeps that branch's timing on the device. Fast mode is not a
//! FIPS 203 algorithm.

use core::fmt;

use crypto_bigint::ctutils::CtEq;
use hkdf::Hkdf;
use libcrux_ml_kem::mlkem1024::{self, MlKem1024Ciphertext, MlKem1024PublicKey};
#[cfg(feature = "parallel")]
use rayon::prelude::*;
use sha2::Sha256;
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

use crate::account_secret::{
    self, AccountSecret, MLKEM_SEED_LEN, RandomnessError, clear_to_254_bits,
};

mod channel;
#[cfg(feature = "mlkem-fast-scan")]
mod fast_scan;

pub use channel::{ChannelKey, InvalidRekeyLength, SentRekey, SentTaggedOutput};

/// Length of a view public key (an ML-KEM-1024 encapsulation key) in bytes.
pub const VIEW_PUBLIC_KEY_LEN: usize = 1568;
/// Length of an ML-KEM-1024 ciphertext in bytes.
pub const KEM_CIPHERTEXT_LEN: usize = 1568;
/// Length of a scan tag in bytes.
pub const SCAN_TAG_LEN: usize = 8;
/// Length of one encrypted output in bytes.
pub const OUTPUT_LEN: usize = 16;
/// Length of a portal record in bytes.
pub const PORTAL_RECORD_LEN: usize = KEM_CIPHERTEXT_LEN + SCAN_TAG_LEN;
/// Length of an announcement with one output; each further output adds
/// [`OUTPUT_LEN`] bytes.
pub const MIN_ANNOUNCEMENT_LEN: usize = PORTAL_RECORD_LEN + OUTPUT_LEN;
/// The largest amount an output carries: `2^96 - 1`.
pub const MAX_AMOUNT: u128 = (1 << 96) - 1;
/// Length of a channel key in bytes.
pub const CHANNEL_KEY_LEN: usize = 32;
/// Length of a lookup tag in bytes.
pub const LOOKUP_TAG_LEN: usize = 8;
/// Length of a tagged output in bytes.
pub const TAGGED_OUTPUT_LEN: usize = LOOKUP_TAG_LEN + OUTPUT_LEN;
/// Length of a re-key with one output; each further output adds
/// [`OUTPUT_LEN`] bytes.
pub const MIN_REKEY_LEN: usize = LOOKUP_TAG_LEN + MIN_ANNOUNCEMENT_LEN;

/// The HKDF salt of every delivery derivation.
pub const DELIVERY_SALT: &[u8] = b"curvy/mlkem1024/delivery/v1";
/// The label in the payment secret's SP 800-56C fixed info.
pub const PAYMENT_SECRET_LABEL: &[u8] = b"curvy/mlkem1024/delivery/v1/payment-secret";

const LABEL_SCAN_TAG: &[u8] = b"scan-tag";
const LABEL_OUTPUT_KEYS: &[u8] = b"output-keys";
const LABEL_OUTPUT_KEYSTREAM: &[u8] = b"output-keystream";
const LABEL_PORTAL_OWNER_BLINDING: &[u8] = b"portal-owner-blinding";
const LABEL_CHANNEL_KEY: &[u8] = b"channel-key";
const LABEL_CHANNEL_REKEY: &[u8] = b"channel-rekey";
const LABEL_SELF_CHANNEL_KEY: &[u8] = b"self-channel-key";
const LABEL_CHANNEL_LOOKUP_TAG: &[u8] = b"channel-lookup-tag";
const LABEL_CHANNEL_OUTPUT_KEYS: &[u8] = b"channel-output-keys";

/// Parses the amount of a note: ASCII digits without a leading zero, from 1 to
/// [`MAX_AMOUNT`]. Anything else gives `None`.
pub fn amount_from_dec(text: &str) -> Option<u128> {
    let digits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    if !digits || text.starts_with('0') {
        return None;
    }
    text.parse().ok().filter(|amount| *amount <= MAX_AMOUNT)
}

const AMOUNT_LEN: usize = 12;
const NOTE_SECRET_LEN: usize = 30;

/// A view public key that fails the FIPS 203 encapsulation key check: a
/// coefficient of `t` is not below q.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidViewPublicKey;

impl fmt::Display for InvalidViewPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("view public key fails the ML-KEM-1024 encapsulation key check")
    }
}

impl std::error::Error for InvalidViewPublicKey {}

/// An announcement whose length is not `1576 + 16·n` bytes with n ≥ 1; holds
/// the length found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidAnnouncementLength(pub usize);

impl fmt::Display for InvalidAnnouncementLength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "announcement is {} bytes; expected {PORTAL_RECORD_LEN} + {OUTPUT_LEN}·n bytes with at least one output",
            self.0
        )
    }
}

impl std::error::Error for InvalidAnnouncementLength {}

/// Why [`send_payment`] built no announcement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SendError {
    /// The payment has no outputs.
    NoOutputs,
    /// The output at this index has an amount above [`MAX_AMOUNT`].
    AmountTooLarge {
        /// 0-based index of the first output over the limit.
        output_index: usize,
    },
    /// The system generator could not produce the encapsulation randomness.
    Randomness(RandomnessError),
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoOutputs => f.write_str("a payment needs at least one output"),
            Self::AmountTooLarge { output_index } => {
                write!(f, "output {output_index} has an amount above 2^96 - 1")
            }
            Self::Randomness(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for SendError {}

impl From<RandomnessError> for SendError {
    fn from(error: RandomnessError) -> Self {
        Self::Randomness(error)
    }
}

/// A recipient's view public key: the ML-KEM-1024 encapsulation key (FIPS 203
/// `ek`) that payers send to. Built only from bytes that pass the FIPS 203
/// encapsulation key check.
#[derive(Clone)]
pub struct MlKem1024ViewPublicKey {
    key: MlKem1024PublicKey,
    hash: [u8; 32],
}

impl MlKem1024ViewPublicKey {
    /// Imports a view public key, running the FIPS 203 encapsulation key check.
    pub fn from_bytes(bytes: &[u8; VIEW_PUBLIC_KEY_LEN]) -> Result<Self, InvalidViewPublicKey> {
        let key = MlKem1024PublicKey::from(bytes);
        if !mlkem1024::validate_public_key(&key) {
            return Err(InvalidViewPublicKey);
        }
        Ok(Self::from_checked(key))
    }

    fn from_checked(key: MlKem1024PublicKey) -> Self {
        let hash = sha3_256(&[key.as_slice()]);
        Self { key, hash }
    }

    /// The 1568 key bytes.
    pub fn as_bytes(&self) -> &[u8; VIEW_PUBLIC_KEY_LEN] {
        self.key.as_slice()
    }

    /// The 1568 key bytes, copied.
    pub fn to_bytes(&self) -> [u8; VIEW_PUBLIC_KEY_LEN] {
        *self.key.as_slice()
    }

    /// SHA3-256 of the key bytes (FIPS 203 `H(ek)`).
    pub fn hash(&self) -> [u8; 32] {
        self.hash
    }
}

impl PartialEq for MlKem1024ViewPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.key.as_slice() == other.key.as_slice()
    }
}

impl Eq for MlKem1024ViewPublicKey {}

impl fmt::Debug for MlKem1024ViewPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlKem1024ViewPublicKey(hash=")?;
        for byte in &self.hash {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

/// The ML-KEM-1024 decapsulation key with its expanded matrix, for the kernel
/// this CPU runs: NEON on aarch64, AVX2 on x86_64 CPUs that have it, portable
/// code elsewhere. libcrux erases the private key when it is dropped.
enum DecapsulationKey {
    #[cfg(not(target_arch = "aarch64"))]
    Portable(mlkem1024::portable::unpacked::MlKem1024KeyPairUnpacked),
    #[cfg(target_arch = "aarch64")]
    Neon(mlkem1024::neon::unpacked::MlKem1024KeyPairUnpacked),
    #[cfg(target_arch = "x86_64")]
    Avx2(mlkem1024::avx2::unpacked::MlKem1024KeyPairUnpacked),
}

impl DecapsulationKey {
    fn generate(seed: &[u8; MLKEM_SEED_LEN]) -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            Self::Neon(mlkem1024::neon::unpacked::generate_key_pair(*seed))
        }
        #[cfg(target_arch = "x86_64")]
        {
            if std::is_x86_feature_detected!("avx2") {
                return Self::Avx2(mlkem1024::avx2::unpacked::generate_key_pair(*seed));
            }
            Self::Portable(mlkem1024::portable::unpacked::generate_key_pair(*seed))
        }
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        {
            Self::Portable(mlkem1024::portable::unpacked::generate_key_pair(*seed))
        }
    }

    fn public_key(&self) -> MlKem1024PublicKey {
        match self {
            #[cfg(not(target_arch = "aarch64"))]
            Self::Portable(key) => {
                mlkem1024::portable::unpacked::key_pair_serialized_public_key(key)
            }
            #[cfg(target_arch = "aarch64")]
            Self::Neon(key) => mlkem1024::neon::unpacked::key_pair_serialized_public_key(key),
            #[cfg(target_arch = "x86_64")]
            Self::Avx2(key) => mlkem1024::avx2::unpacked::key_pair_serialized_public_key(key),
        }
    }

    /// The K-PKE decryption key `ByteEncode_12(ŝ)`: the first 1536 bytes of
    /// the FIPS 203 decapsulation key. libcrux erases its serialized key on drop.
    #[cfg(feature = "mlkem-fast-scan")]
    fn decryption_key(&self) -> Zeroizing<[u8; fast_scan::DECRYPTION_KEY_LEN]> {
        let private_key = match self {
            #[cfg(not(target_arch = "aarch64"))]
            Self::Portable(key) => {
                mlkem1024::portable::unpacked::key_pair_serialized_private_key(key)
            }
            #[cfg(target_arch = "aarch64")]
            Self::Neon(key) => mlkem1024::neon::unpacked::key_pair_serialized_private_key(key),
            #[cfg(target_arch = "x86_64")]
            Self::Avx2(key) => mlkem1024::avx2::unpacked::key_pair_serialized_private_key(key),
        };
        let mut decryption_key = Zeroizing::new([0_u8; fast_scan::DECRYPTION_KEY_LEN]);
        decryption_key.copy_from_slice(&private_key.as_slice()[..fast_scan::DECRYPTION_KEY_LEN]);
        decryption_key
    }

    fn decapsulate(&self, kem_ciphertext: &[u8; KEM_CIPHERTEXT_LEN]) -> Zeroizing<[u8; 32]> {
        let ciphertext = MlKem1024Ciphertext::from(kem_ciphertext);
        Zeroizing::new(match self {
            #[cfg(not(target_arch = "aarch64"))]
            Self::Portable(key) => mlkem1024::portable::unpacked::decapsulate(key, &ciphertext),
            #[cfg(target_arch = "aarch64")]
            Self::Neon(key) => mlkem1024::neon::unpacked::decapsulate(key, &ciphertext),
            #[cfg(target_arch = "x86_64")]
            Self::Avx2(key) => mlkem1024::avx2::unpacked::decapsulate(key, &ciphertext),
        })
    }
}

/// A recipient's private view key for one key version: the ML-KEM-1024
/// decapsulation key with its expanded matrix.
///
/// It reads every announcement and portal record sent to its
/// [`MlKem1024ViewPublicKey`]; it cannot spend. The key is erased on drop, the
/// type is not `Clone`, and `Debug` prints only the public key hash.
pub struct MlKem1024ViewKey {
    decapsulation_key: Box<DecapsulationKey>,
    view_public_key: MlKem1024ViewPublicKey,
    self_channel_key: ChannelKey,
    #[cfg(feature = "mlkem-fast-scan")]
    fast_scan: Option<fast_scan::FastScanKey>,
}

/// How a view key scans. Both modes accept exactly the same announcements and
/// portal records.
#[cfg(feature = "mlkem-fast-scan")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ScanMode {
    /// ML-KEM.Decaps (FIPS 203) on every announcement, then the scan tag.
    #[default]
    Conformant,
    /// K-PKE.Decrypt and `G` on every announcement, then the scan tag; full
    /// ML-KEM.Decaps only when that tag matches. Constant-time except for that
    /// one branch, whose timing the module contracts keep on the device. Not a
    /// FIPS 203 algorithm.
    Fast,
}

impl MlKem1024ViewKey {
    /// Builds the view key from a 64-byte ML-KEM seed `d ‖ z` (FIPS 203
    /// ML-KEM.KeyGen_internal).
    pub fn from_view_key_seed(view_key_seed: &[u8; MLKEM_SEED_LEN]) -> Self {
        let decapsulation_key = Box::new(DecapsulationKey::generate(view_key_seed));
        let view_public_key = MlKem1024ViewPublicKey::from_checked(decapsulation_key.public_key());
        Self {
            decapsulation_key,
            view_public_key,
            self_channel_key: ChannelKey::self_channel(view_key_seed),
            #[cfg(feature = "mlkem-fast-scan")]
            fast_scan: None,
        }
    }

    /// Sets how this view key scans. A new view key starts in
    /// [`ScanMode::Conformant`].
    #[cfg(feature = "mlkem-fast-scan")]
    pub fn set_scan_mode(&mut self, mode: ScanMode) {
        self.fast_scan = match mode {
            ScanMode::Conformant => None,
            ScanMode::Fast => self.fast_scan.take().or_else(|| {
                Some(fast_scan::FastScanKey::new(
                    &self.decapsulation_key.decryption_key(),
                    self.view_public_key.hash(),
                ))
            }),
        };
    }

    /// How this view key scans.
    #[cfg(feature = "mlkem-fast-scan")]
    pub fn scan_mode(&self) -> ScanMode {
        if self.fast_scan.is_some() {
            ScanMode::Fast
        } else {
            ScanMode::Conformant
        }
    }

    /// Builds the view key of `key_version` from an account secret
    /// ([`AccountSecret::mlkem1024_view_key_seed`]).
    pub fn from_account_secret(account_secret: &AccountSecret, key_version: u32) -> Self {
        Self::from_view_key_seed(&account_secret.mlkem1024_view_key_seed(key_version))
    }

    /// The view public key payers send to.
    pub fn view_public_key(&self) -> &MlKem1024ViewPublicKey {
        &self.view_public_key
    }

    /// The key of this view key's self channel, for the account's own
    /// outputs: `HKDF(view_key_seed, "self-channel-key")`. Every holder of the
    /// view key derives it.
    pub fn self_channel_key(&self) -> &ChannelKey {
        &self.self_channel_key
    }

    /// Scans one announcement. Returns `Ok(None)` when it is not addressed to
    /// this view key, and the opened outputs when it is; see the module
    /// contracts for checking them.
    pub fn scan_announcement(
        &self,
        announcement: &[u8],
    ) -> Result<Option<ReceivedPayment>, InvalidAnnouncementLength> {
        let parts = AnnouncementParts::parse(announcement)?;
        Ok(self.scan_parts(&parts))
    }

    /// Scans a page of announcements and returns the index and outputs of each
    /// one addressed to this view key, in input order. Announcements with an
    /// invalid length are skipped. With the `parallel` feature the page is
    /// scanned on rayon's pool.
    pub fn scan_announcements(&self, announcements: &[&[u8]]) -> Vec<(usize, ReceivedPayment)> {
        let scan_one = |(index, announcement): (usize, &&[u8])| {
            let parts = AnnouncementParts::parse(announcement).ok()?;
            self.scan_parts(&parts).map(|payment| (index, payment))
        };
        #[cfg(feature = "parallel")]
        {
            announcements
                .par_iter()
                .enumerate()
                .filter_map(scan_one)
                .collect()
        }
        #[cfg(not(feature = "parallel"))]
        {
            announcements
                .iter()
                .enumerate()
                .filter_map(scan_one)
                .collect()
        }
    }

    /// Scans one portal record. Returns the portal owner blinding when the
    /// record is addressed to this view key.
    pub fn scan_portal_record(
        &self,
        portal_record: &[u8; PORTAL_RECORD_LEN],
    ) -> Option<Zeroizing<[u8; 32]>> {
        let (kem_ciphertext, scan_tag) = split_portal_record(portal_record);
        let payment_secret = self.match_payment_secret(kem_ciphertext, scan_tag)?;
        Some(portal_owner_blinding(&payment_secret))
    }

    /// Scans a page of portal records and returns the index and portal owner
    /// blinding of each one addressed to this view key, in input order. With
    /// the `parallel` feature the page is scanned on rayon's pool.
    pub fn scan_portal_records(
        &self,
        portal_records: &[&[u8; PORTAL_RECORD_LEN]],
    ) -> Vec<(usize, Zeroizing<[u8; 32]>)> {
        let scan_one = |(index, record): (usize, &&[u8; PORTAL_RECORD_LEN])| {
            self.scan_portal_record(record)
                .map(|blinding| (index, blinding))
        };
        #[cfg(feature = "parallel")]
        {
            portal_records
                .par_iter()
                .enumerate()
                .filter_map(scan_one)
                .collect()
        }
        #[cfg(not(feature = "parallel"))]
        {
            portal_records
                .iter()
                .enumerate()
                .filter_map(scan_one)
                .collect()
        }
    }

    fn scan_parts(&self, parts: &AnnouncementParts<'_>) -> Option<ReceivedPayment> {
        let payment_secret = self.match_payment_secret(parts.kem_ciphertext, parts.scan_tag)?;
        Some(ReceivedPayment {
            outputs: open_outputs(&payment_secret, parts.outputs),
            channel_key: ChannelKey::from_payment_secret(&payment_secret),
        })
    }

    /// Decapsulates, compares the scan tag in constant time, and returns the
    /// payment secret on a match.
    fn match_payment_secret(
        &self,
        kem_ciphertext: &[u8; KEM_CIPHERTEXT_LEN],
        posted_scan_tag: &[u8; SCAN_TAG_LEN],
    ) -> Option<Zeroizing<[u8; 32]>> {
        let view_public_key_hash = self.view_public_key.hash();
        #[cfg(feature = "mlkem-fast-scan")]
        if let Some(fast_scan) = &self.fast_scan
            && !fast_filter_passes(
                fast_scan,
                &view_public_key_hash,
                kem_ciphertext,
                posted_scan_tag,
            )
        {
            return None;
        }
        let shared_secret = self.decapsulation_key.decapsulate(kem_ciphertext);
        let expected = scan_tag(&shared_secret, &view_public_key_hash);
        if !bool::from(expected.ct_eq(posted_scan_tag)) {
            return None;
        }
        Some(payment_secret(
            &shared_secret,
            &view_public_key_hash,
            kem_ciphertext,
        ))
    }
}

/// The fast scan filter: the scan tag of `G(K-PKE.Decrypt(c) ‖ H(ek))`,
/// compared in constant time with the posted tag.
#[cfg(feature = "mlkem-fast-scan")]
fn fast_filter_passes(
    fast_scan: &fast_scan::FastScanKey,
    view_public_key_hash: &[u8; 32],
    kem_ciphertext: &[u8; KEM_CIPHERTEXT_LEN],
    posted_scan_tag: &[u8; SCAN_TAG_LEN],
) -> bool {
    let candidate = fast_scan.candidate_shared_secret(kem_ciphertext);
    bool::from(scan_tag(&candidate, view_public_key_hash).ct_eq(posted_scan_tag))
}

/// Runs the fast scan filter with a K-PKE decryption key, view public key
/// hash, KEM ciphertext and posted scan tag all expanded from `seed` by
/// HKDF-SHA-256, so that every input of the filter is secret to the timing and
/// taint harness. Returns the filter result, declassified. Development-only.
#[cfg(feature = "leakage")]
pub(crate) fn leakage_fast_filter_from_seed(seed: &[u8; 32]) -> bool {
    let expand = |label: &[u8], out: &mut [u8]| {
        Hkdf::<Sha256>::new(None, seed)
            .expand(label, out)
            .expect("below the HKDF output limit");
    };
    let mut decryption_key = Zeroizing::new([0_u8; fast_scan::DECRYPTION_KEY_LEN]);
    let mut view_public_key_hash = [0_u8; 32];
    let mut kem_ciphertext = [0_u8; KEM_CIPHERTEXT_LEN];
    let mut posted_scan_tag = [0_u8; SCAN_TAG_LEN];
    expand(b"decryption-key", &mut decryption_key[..]);
    expand(b"view-public-key-hash", &mut view_public_key_hash);
    expand(b"kem-ciphertext", &mut kem_ciphertext);
    expand(b"scan-tag", &mut posted_scan_tag);
    let fast_scan = fast_scan::FastScanKey::new(&decryption_key, view_public_key_hash);
    crate::leakage::public_flag(fast_filter_passes(
        &fast_scan,
        &view_public_key_hash,
        &kem_ciphertext,
        &posted_scan_tag,
    ))
}

/// Runs only the fast scan filter of a view key in [`ScanMode::Fast`] on a
/// portal record. Development-only, for the timing harness.
#[cfg(feature = "leakage")]
pub(crate) fn leakage_fast_filter(
    key: &MlKem1024ViewKey,
    portal_record: &[u8; PORTAL_RECORD_LEN],
) -> bool {
    let (kem_ciphertext, scan_tag) = split_portal_record(portal_record);
    let fast_scan = key.fast_scan.as_ref().expect("fast mode");
    fast_filter_passes(
        fast_scan,
        &key.view_public_key.hash(),
        kem_ciphertext,
        scan_tag,
    )
}

impl fmt::Debug for MlKem1024ViewKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlKem1024ViewKey(")?;
        fmt::Debug::fmt(&self.view_public_key, f)?;
        f.write_str(")")
    }
}

/// One output of a payment: an amount below 2^96 and a 4-byte token id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaymentOutput {
    /// The amount, at most [`MAX_AMOUNT`].
    pub amount: u128,
    /// The token id.
    pub token_id: u32,
}

/// An output a scan opened: its amount, token id and note secret. Unverified
/// until the caller has matched its note id on chain.
#[derive(Clone, PartialEq, Eq)]
pub struct ReceivedOutput {
    /// The opened amount.
    pub amount: u128,
    /// The opened token id.
    pub token_id: u32,
    /// The note secret: 32 big-endian bytes, the first two zero.
    pub note_secret: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for ReceivedOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceivedOutput")
            .field("amount", &self.amount)
            .field("token_id", &self.token_id)
            .finish_non_exhaustive()
    }
}

/// The outputs of an announcement or re-key addressed to the recipient, in
/// output order, and the key of the channel it opens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceivedPayment {
    /// The opened outputs.
    pub outputs: Vec<ReceivedOutput>,
    /// The key of the payer's later tagged outputs and re-keys.
    pub channel_key: ChannelKey,
}

/// What [`send_payment`] built: the announcement to post, the note secret of
/// each output, in output order, and the key of the channel it opens.
pub struct SentPayment {
    /// `kem_ciphertext ‖ scan_tag ‖ output_0 ‖ …`.
    pub announcement: Vec<u8>,
    /// The note secret of each output: 32 big-endian bytes, the first two zero.
    pub note_secrets: Vec<Zeroizing<[u8; 32]>>,
    /// The key of later tagged outputs and re-keys to this recipient.
    pub channel_key: ChannelKey,
}

impl fmt::Debug for SentPayment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SentPayment")
            .field("announcement_len", &self.announcement.len())
            .finish_non_exhaustive()
    }
}

/// What [`send_portal_record`] built: the portal record to post and the portal
/// owner blinding.
pub struct SentPortalRecord {
    /// `kem_ciphertext ‖ scan_tag`.
    pub portal_record: [u8; PORTAL_RECORD_LEN],
    /// The portal owner blinding: 32 big-endian bytes, a 254-bit value.
    pub portal_owner_blinding: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for SentPortalRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SentPortalRecord").finish_non_exhaustive()
    }
}

/// Encapsulates to `recipient` and builds an announcement carrying `outputs`.
/// The encapsulation randomness comes from the system generator that
/// [`AccountSecret::generate`] uses.
pub fn send_payment(
    recipient: &MlKem1024ViewPublicKey,
    outputs: &[PaymentOutput],
) -> Result<SentPayment, SendError> {
    let mut announcement = Vec::with_capacity(PORTAL_RECORD_LEN + OUTPUT_LEN * outputs.len());
    let (note_secrets, payment_secret) =
        append_announcement(&mut announcement, recipient, outputs)?;
    Ok(SentPayment {
        announcement,
        note_secrets,
        channel_key: ChannelKey::from_payment_secret(&payment_secret),
    })
}

/// Checks that a payment has outputs and that every amount is at most
/// [`MAX_AMOUNT`].
fn check_outputs(outputs: &[PaymentOutput]) -> Result<(), SendError> {
    if outputs.is_empty() {
        return Err(SendError::NoOutputs);
    }
    if let Some(output_index) = outputs.iter().position(|o| o.amount > MAX_AMOUNT) {
        return Err(SendError::AmountTooLarge { output_index });
    }
    Ok(())
}

/// The note secrets of a payment's outputs, in output order.
type NoteSecrets = Vec<Zeroizing<[u8; 32]>>;

/// Encapsulates to `recipient` and appends `kem_ciphertext ‖ scan_tag ‖
/// output_0 ‖ …` to `record`. Returns the note secrets and the payment secret.
fn append_announcement(
    record: &mut Vec<u8>,
    recipient: &MlKem1024ViewPublicKey,
    outputs: &[PaymentOutput],
) -> Result<(NoteSecrets, Zeroizing<[u8; 32]>), SendError> {
    check_outputs(outputs)?;
    let (kem_ciphertext, shared_secret) = encapsulate(recipient)?;
    let view_public_key_hash = recipient.hash();
    let payment_secret = payment_secret(&shared_secret, &view_public_key_hash, &kem_ciphertext);

    record.extend_from_slice(&kem_ciphertext);
    record.extend_from_slice(&scan_tag(&shared_secret, &view_public_key_hash));
    let mut note_secrets = Vec::with_capacity(outputs.len());
    for (output_index, output) in outputs.iter().enumerate() {
        let keys = OutputKeys::derive(&payment_secret, output_index);
        record.extend_from_slice(&keys.seal(output));
        note_secrets.push(keys.note_secret);
    }
    Ok((note_secrets, payment_secret))
}

/// Encapsulates to `recipient` and builds a portal record. Returns the record
/// and the portal owner blinding it delivers.
pub fn send_portal_record(
    recipient: &MlKem1024ViewPublicKey,
) -> Result<SentPortalRecord, RandomnessError> {
    let (kem_ciphertext, shared_secret) = encapsulate(recipient)?;
    let view_public_key_hash = recipient.hash();
    let payment_secret = payment_secret(&shared_secret, &view_public_key_hash, &kem_ciphertext);
    let mut portal_record = [0_u8; PORTAL_RECORD_LEN];
    portal_record[..KEM_CIPHERTEXT_LEN].copy_from_slice(&kem_ciphertext);
    portal_record[KEM_CIPHERTEXT_LEN..]
        .copy_from_slice(&scan_tag(&shared_secret, &view_public_key_hash));
    Ok(SentPortalRecord {
        portal_record,
        portal_owner_blinding: portal_owner_blinding(&payment_secret),
    })
}

/// ML-KEM.Encaps: 32 bytes from the system generator, then
/// ML-KEM.Encaps_internal.
fn encapsulate(
    recipient: &MlKem1024ViewPublicKey,
) -> Result<([u8; KEM_CIPHERTEXT_LEN], Zeroizing<[u8; 32]>), RandomnessError> {
    let mut randomness = Zeroizing::new([0_u8; 32]);
    account_secret::fill_random(&mut randomness[..])?;
    let (ciphertext, shared_secret) = mlkem1024::encapsulate(&recipient.key, *randomness);
    Ok((*ciphertext.as_slice(), Zeroizing::new(shared_secret)))
}

/// The three parts of an announcement.
struct AnnouncementParts<'a> {
    kem_ciphertext: &'a [u8; KEM_CIPHERTEXT_LEN],
    scan_tag: &'a [u8; SCAN_TAG_LEN],
    outputs: &'a [[u8; OUTPUT_LEN]],
}

impl<'a> AnnouncementParts<'a> {
    fn parse(announcement: &'a [u8]) -> Result<Self, InvalidAnnouncementLength> {
        let len = announcement.len();
        if len < MIN_ANNOUNCEMENT_LEN || !(len - PORTAL_RECORD_LEN).is_multiple_of(OUTPUT_LEN) {
            return Err(InvalidAnnouncementLength(len));
        }
        let (kem_ciphertext, rest) = announcement.split_at(KEM_CIPHERTEXT_LEN);
        let (scan_tag, outputs) = rest.split_at(SCAN_TAG_LEN);
        let (outputs, remainder) = outputs.as_chunks::<OUTPUT_LEN>();
        debug_assert!(remainder.is_empty());
        Ok(Self {
            kem_ciphertext: kem_ciphertext.try_into().expect("split at 1568"),
            scan_tag: scan_tag.try_into().expect("split at 8"),
            outputs,
        })
    }
}

fn split_portal_record(
    portal_record: &[u8; PORTAL_RECORD_LEN],
) -> (&[u8; KEM_CIPHERTEXT_LEN], &[u8; SCAN_TAG_LEN]) {
    let (kem_ciphertext, scan_tag) = portal_record.split_at(KEM_CIPHERTEXT_LEN);
    (
        kem_ciphertext.try_into().expect("split at 1568"),
        scan_tag.try_into().expect("8 bytes remain"),
    )
}

/// The payment secret: the SP 800-56C one-step KDF with SHA3-256, counter 1,
/// `Z = shared_secret` and `FixedInfo = PAYMENT_SECRET_LABEL ‖
/// view_public_key_hash ‖ H(kem_ciphertext)`.
fn payment_secret(
    shared_secret: &[u8; 32],
    view_public_key_hash: &[u8; 32],
    kem_ciphertext: &[u8; KEM_CIPHERTEXT_LEN],
) -> Zeroizing<[u8; 32]> {
    let kem_ciphertext_hash = sha3_256(&[kem_ciphertext]);
    Zeroizing::new(sha3_256(&[
        &1_u32.to_be_bytes(),
        shared_secret,
        PAYMENT_SECRET_LABEL,
        view_public_key_hash,
        &kem_ciphertext_hash,
    ]))
}

fn scan_tag(shared_secret: &[u8; 32], view_public_key_hash: &[u8; 32]) -> [u8; SCAN_TAG_LEN] {
    let mut tag = [0_u8; SCAN_TAG_LEN];
    hkdf_into(
        shared_secret,
        &[LABEL_SCAN_TAG, &[0], view_public_key_hash],
        &mut tag,
    );
    tag
}

fn portal_owner_blinding(payment_secret: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut blinding = Zeroizing::new([0_u8; 32]);
    hkdf_into(
        payment_secret,
        &[LABEL_PORTAL_OWNER_BLINDING],
        &mut blinding[..],
    );
    clear_to_254_bits(&mut blinding);
    blinding
}

/// The keys of one output: its payload key and its note secret.
struct OutputKeys {
    output_payload_key: Zeroizing<[u8; 32]>,
    note_secret: Zeroizing<[u8; 32]>,
}

impl OutputKeys {
    /// The keys of output `output_index` of an announcement.
    fn derive(payment_secret: &[u8; 32], output_index: usize) -> Self {
        let index = u32::try_from(output_index).expect("output index fits in 32 bits");
        Self::expand(
            payment_secret,
            &[LABEL_OUTPUT_KEYS, &[0], &index.to_be_bytes()],
        )
    }

    /// The keys of the tagged output at `payment_index` of a channel.
    fn derive_tagged(channel_key: &[u8; CHANNEL_KEY_LEN], payment_index: u32) -> Self {
        Self::expand(
            channel_key,
            &[
                LABEL_CHANNEL_OUTPUT_KEYS,
                &[0],
                &payment_index.to_be_bytes(),
            ],
        )
    }

    /// `HKDF(ikm, info)`: 32 bytes of output payload key, then 30 bytes of
    /// note secret.
    fn expand(ikm: &[u8], info_parts: &[&[u8]]) -> Self {
        let mut okm = Zeroizing::new([0_u8; 32 + NOTE_SECRET_LEN]);
        hkdf_into(ikm, info_parts, &mut okm[..]);
        let mut output_payload_key = Zeroizing::new([0_u8; 32]);
        output_payload_key.copy_from_slice(&okm[..32]);
        let mut note_secret = Zeroizing::new([0_u8; 32]);
        note_secret[32 - NOTE_SECRET_LEN..].copy_from_slice(&okm[32..]);
        Self {
            output_payload_key,
            note_secret,
        }
    }

    fn keystream(&self) -> Zeroizing<[u8; OUTPUT_LEN]> {
        let mut keystream = Zeroizing::new([0_u8; OUTPUT_LEN]);
        hkdf_into(
            &self.output_payload_key[..],
            &[LABEL_OUTPUT_KEYSTREAM],
            &mut keystream[..],
        );
        keystream
    }

    fn seal(&self, output: &PaymentOutput) -> [u8; OUTPUT_LEN] {
        let mut sealed = [0_u8; OUTPUT_LEN];
        sealed[..AMOUNT_LEN].copy_from_slice(&output.amount.to_be_bytes()[16 - AMOUNT_LEN..]);
        sealed[AMOUNT_LEN..].copy_from_slice(&output.token_id.to_be_bytes());
        for (byte, key) in sealed.iter_mut().zip(self.keystream().iter()) {
            *byte ^= key;
        }
        sealed
    }

    fn open(self, sealed: &[u8; OUTPUT_LEN]) -> ReceivedOutput {
        let mut plain = Zeroizing::new(*sealed);
        for (byte, key) in plain.iter_mut().zip(self.keystream().iter()) {
            *byte ^= key;
        }
        let mut amount = [0_u8; 16];
        amount[16 - AMOUNT_LEN..].copy_from_slice(&plain[..AMOUNT_LEN]);
        let token_id = u32::from_be_bytes(plain[AMOUNT_LEN..].try_into().expect("4 bytes"));
        ReceivedOutput {
            amount: u128::from_be_bytes(amount),
            token_id,
            note_secret: self.note_secret,
        }
    }
}

/// Opens the outputs of an announcement under its payment secret.
fn open_outputs(payment_secret: &[u8; 32], outputs: &[[u8; OUTPUT_LEN]]) -> Vec<ReceivedOutput> {
    outputs
        .iter()
        .enumerate()
        .map(|(output_index, sealed)| OutputKeys::derive(payment_secret, output_index).open(sealed))
        .collect()
}

fn sha3_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// HKDF-SHA-256 with [`DELIVERY_SALT`]; `info` is the concatenation of
/// `info_parts`.
fn hkdf_into(ikm: &[u8], info_parts: &[&[u8]], okm: &mut [u8]) {
    Hkdf::<Sha256>::new(Some(DELIVERY_SALT), ikm)
        .expand_multi_info(info_parts, okm)
        .expect("HKDF-SHA-256 output length is valid");
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_kem::{Decapsulate, DecapsulationKey, KeyExport, MlKem1024, Seed};

    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../testdata/mlkem1024_delivery_vectors.json")).unwrap()
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn array<const N: usize>(text: &str) -> [u8; N] {
        unhex(text).try_into().unwrap()
    }

    #[test]
    fn construction_steps_match_the_vectors() {
        let v = vectors();
        let keys = v["viewKeys"].as_array().unwrap();
        for payment in v["payments"].as_array().unwrap() {
            let key = &keys[payment["recipient"].as_u64().unwrap() as usize];
            let view_public_key_hash: [u8; 32] = array(key["viewPublicKeyHash"].as_str().unwrap());
            let shared_secret: [u8; 32] = array(payment["sharedSecret"].as_str().unwrap());
            let kem_ciphertext: [u8; KEM_CIPHERTEXT_LEN] =
                array(payment["kemCiphertext"].as_str().unwrap());
            let secret = payment_secret(&shared_secret, &view_public_key_hash, &kem_ciphertext);
            assert_eq!(
                *secret,
                array::<32>(payment["paymentSecret"].as_str().unwrap())
            );
            assert_eq!(
                scan_tag(&shared_secret, &view_public_key_hash),
                array::<SCAN_TAG_LEN>(payment["scanTag"].as_str().unwrap())
            );
            for (output_index, output) in payment["outputs"].as_array().unwrap().iter().enumerate()
            {
                let keys = OutputKeys::derive(&secret, output_index);
                assert_eq!(
                    *keys.output_payload_key,
                    array::<32>(output["outputPayloadKey"].as_str().unwrap())
                );
                assert_eq!(
                    *keys.note_secret,
                    array::<32>(output["noteSecret"].as_str().unwrap())
                );
                assert_eq!(
                    *keys.keystream(),
                    array::<OUTPUT_LEN>(output["keystream"].as_str().unwrap())
                );
                let sealed = keys.seal(&PaymentOutput {
                    amount: output["amount"].as_str().unwrap().parse().unwrap(),
                    token_id: output["tokenId"].as_u64().unwrap() as u32,
                });
                assert_eq!(
                    sealed,
                    array::<OUTPUT_LEN>(output["compactOutput"].as_str().unwrap())
                );
            }
        }
        for record in v["portalRecords"].as_array().unwrap() {
            let secret: [u8; 32] = array(record["paymentSecret"].as_str().unwrap());
            assert_eq!(
                *portal_owner_blinding(&secret),
                array::<32>(record["portalOwnerBlinding"].as_str().unwrap())
            );
        }
    }

    // RustCrypto `ml-kem` derives the same key pair from the seed and
    // decapsulates honest and altered ciphertexts to the same shared secret,
    // including implicit rejection.
    #[test]
    fn decapsulation_matches_a_second_implementation() {
        let v = vectors();
        for (index, key) in v["viewKeys"].as_array().unwrap().iter().enumerate() {
            let seed: [u8; MLKEM_SEED_LEN] = array(key["viewKeySeed"].as_str().unwrap());
            let view_key = MlKem1024ViewKey::from_view_key_seed(&seed);
            let other = DecapsulationKey::<MlKem1024>::from_seed(Seed::from(seed));
            assert_eq!(
                view_key.view_public_key().as_bytes()[..],
                other.encapsulation_key().to_bytes()[..]
            );
            for payment in v["payments"].as_array().unwrap() {
                let mut kem_ciphertext: [u8; KEM_CIPHERTEXT_LEN] =
                    array(payment["kemCiphertext"].as_str().unwrap());
                for flip in [None, Some(0), Some(777), Some(KEM_CIPHERTEXT_LEN - 1)] {
                    if let Some(at) = flip {
                        kem_ciphertext[at] ^= 0x04;
                    }
                    let ours = view_key.decapsulation_key.decapsulate(&kem_ciphertext);
                    let theirs = other.decapsulate_slice(&kem_ciphertext).unwrap();
                    assert_eq!(ours[..], theirs[..], "key {index}");
                }
            }
        }
    }
}

#[cfg(all(test, feature = "mlkem-fast-scan"))]
mod fast_scan_tests {
    use super::*;

    fn view_key(byte: u8) -> MlKem1024ViewKey {
        MlKem1024ViewKey::from_view_key_seed(&[byte; MLKEM_SEED_LEN])
    }

    fn fast(key: &MlKem1024ViewKey) -> &fast_scan::FastScanKey {
        key.fast_scan.as_ref().expect("fast mode")
    }

    fn kem_ciphertext(announcement: &[u8]) -> &[u8; KEM_CIPHERTEXT_LEN] {
        announcement[..KEM_CIPHERTEXT_LEN].try_into().unwrap()
    }

    /// The tag the fast filter computes for `announcement`.
    fn candidate_tag(key: &MlKem1024ViewKey, announcement: &[u8]) -> [u8; SCAN_TAG_LEN] {
        let candidate = fast(key).candidate_shared_secret(kem_ciphertext(announcement));
        scan_tag(&candidate, &key.view_public_key().hash())
    }

    fn posted_tag(announcement: &[u8]) -> [u8; SCAN_TAG_LEN] {
        announcement[KEM_CIPHERTEXT_LEN..PORTAL_RECORD_LEN]
            .try_into()
            .unwrap()
    }

    fn outputs(count: u32) -> Vec<PaymentOutput> {
        (0..count)
            .map(|i| PaymentOutput {
                amount: 1_000_000 + u128::from(i),
                token_id: i,
            })
            .collect()
    }

    #[test]
    fn candidate_secret_equals_decapsulation_for_honest_ciphertexts() {
        for byte in [1_u8, 2, 3] {
            let mut key = view_key(byte);
            key.set_scan_mode(ScanMode::Fast);
            for _ in 0..40 {
                let sent = send_portal_record(key.view_public_key()).unwrap();
                let ciphertext = kem_ciphertext(&sent.portal_record);
                assert_eq!(
                    *fast(&key).candidate_shared_secret(ciphertext),
                    *key.decapsulation_key.decapsulate(ciphertext)
                );
            }
        }
    }

    // Six kinds of announcement: addressed to the key with 1 to 4 outputs,
    // addressed to another key, addressed to the key with a ciphertext bit
    // flipped, random bytes, another key's ciphertext carrying the tag the fast
    // filter computes for it, and the key's own ciphertext perturbed so that it
    // still decrypts to the same message but fails re-encryption. Both modes
    // return the same result for every one.
    #[test]
    fn fast_mode_accepts_exactly_what_conformant_mode_accepts() {
        let mut conformant = view_key(7);
        let mut fast_key = view_key(7);
        fast_key.set_scan_mode(ScanMode::Fast);
        assert_eq!(conformant.scan_mode(), ScanMode::Conformant);
        assert_eq!(fast_key.scan_mode(), ScanMode::Fast);
        let other = view_key(8);
        let mut random = [0_u8; MIN_ANNOUNCEMENT_LEN];
        let (mut found, mut filter_passed_then_rejected) = (0, 0);

        for case in 0..600_u32 {
            let mut announcement = match case % 6 {
                0 => {
                    send_payment(conformant.view_public_key(), &outputs(1 + case % 4))
                        .unwrap()
                        .announcement
                }
                1 => {
                    send_payment(other.view_public_key(), &outputs(1))
                        .unwrap()
                        .announcement
                }
                2 => {
                    let mut a = send_payment(conformant.view_public_key(), &outputs(1))
                        .unwrap()
                        .announcement;
                    a[(case as usize * 131) % KEM_CIPHERTEXT_LEN] ^= 1 << (case % 8);
                    a
                }
                3 => {
                    account_secret::fill_random(&mut random).unwrap();
                    random.to_vec()
                }
                4 => {
                    let mut a = send_payment(other.view_public_key(), &outputs(1))
                        .unwrap()
                        .announcement;
                    let tag = candidate_tag(&fast_key, &a);
                    a[KEM_CIPHERTEXT_LEN..PORTAL_RECORD_LEN].copy_from_slice(&tag);
                    a
                }
                _ => {
                    let mut a = send_payment(conformant.view_public_key(), &outputs(1))
                        .unwrap()
                        .announcement;
                    // The lowest bit of a `u` coefficient: decryption still
                    // gives the same message, re-encryption no longer matches.
                    a[(case as usize * 44) % (4 * 352)] ^= 1;
                    a
                }
            };
            if case % 6 == 3 && case % 12 == 3 {
                announcement.truncate(MIN_ANNOUNCEMENT_LEN);
            }

            let expected = conformant.scan_announcement(&announcement).unwrap();
            assert_eq!(
                fast_key.scan_announcement(&announcement).unwrap(),
                expected,
                "case {case}"
            );
            assert_eq!(expected.is_some(), case % 6 == 0, "case {case}");
            if expected.is_some() {
                found += 1;
            }
            if expected.is_none()
                && candidate_tag(&fast_key, &announcement) == posted_tag(&announcement)
            {
                filter_passed_then_rejected += 1;
            }
        }
        assert_eq!(found, 100);
        // Every crafted-tag case and almost every perturbed ciphertext pass the
        // filter and are then rejected by full decapsulation.
        assert!(
            filter_passed_then_rejected >= 190,
            "{filter_passed_then_rejected}"
        );

        conformant.set_scan_mode(ScanMode::Fast);
        conformant.set_scan_mode(ScanMode::Conformant);
        assert_eq!(conformant.scan_mode(), ScanMode::Conformant);
    }

    #[test]
    fn fast_mode_scans_portal_records_like_conformant_mode() {
        let conformant = view_key(9);
        let mut fast_key = view_key(9);
        fast_key.set_scan_mode(ScanMode::Fast);
        let other = view_key(10);
        for case in 0..60 {
            let recipient = if case % 2 == 0 { &conformant } else { &other };
            let mut record = send_portal_record(recipient.view_public_key())
                .unwrap()
                .portal_record;
            if case % 3 == 0 {
                record[case * 17] ^= 1;
            }
            assert_eq!(
                fast_key.scan_portal_record(&record),
                conformant.scan_portal_record(&record),
                "case {case}"
            );
        }
    }
}
