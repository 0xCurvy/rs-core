//! ML-KEM-1024 note delivery: view keys, announcements, portal records and
//! short records. [`account_challenge`] checks that a party holds a view key.
//!
//! A recipient's view key is an ML-KEM-1024 key pair built from the 64-byte
//! seed `d ‖ z` that [`AccountSecret::mlkem1024_view_key_seed`] derives. A
//! payer encapsulates to the recipient's [`MlKem1024ViewPublicKey`] with
//! [`send_payment`] or [`send_portal_record`]; the recipient finds its
//! announcements and portal records with [`MlKem1024ViewKey`]. A note whose
//! recipient already shares a key with the payer gets a [`ShortRecords`] record.
//!
//! ## Wire formats
//!
//! | Item | Layout | Size |
//! |---|---|---|
//! | announcement | `kem_ciphertext ‖ scan_tag ‖ output` | 1592 B |
//! | portal record | `kem_ciphertext ‖ scan_tag` | 1576 B |
//! | short record | `tag ‖ output` | 24 B |
//! | output | `(amount ‖ token_id) XOR keystream`: amount 12 B big-endian (1 to 2^96 - 1), token id 4 B big-endian | 16 B |
//!
//! ## Constructions
//!
//! `H` is SHA3-256. Every HKDF of a delivery is HKDF-SHA-256 with salt
//! [`DELIVERY_SALT`]; its `info` is an ASCII label, followed by `0x00` and the parameters when the
//! derivation has any. `low254` clears the top two bits of 32 bytes.
//!
//! | Value | Construction | Size |
//! |---|---|---|
//! | view public key hash | `H(view_public_key)` (FIPS 203 `H(ek)`) | 32 B |
//! | payment secret | `H(be32(1) ‖ shared_secret ‖ PAYMENT_SECRET_LABEL ‖ view_public_key_hash ‖ H(kem_ciphertext))`, the SP 800-56C one-step KDF | 32 B |
//! | scan tag | `HKDF(shared_secret, "scan-tag" ‖ 0x00 ‖ view_public_key_hash)` | 8 B |
//! | output keys | `HKDF(payment_secret, "output-keys" ‖ 0x00 ‖ be32(0))`: output payload key, then the note secret before `low254` | 32 + 32 B |
//! | announcement keystream | `HKDF(output_payload_key, "output-keystream")` | 16 B |
//! | portal owner blinding | `low254(HKDF(payment_secret, "portal-owner-blinding"))` | 32 B |
//! | short record tags | `HKDF(key, name-"tags" ‖ 0x00 ‖ context)`: 8 bytes for each slot | 32 B |
//! | short record note secret | `low254(HKDF(key, name-"secret" ‖ 0x00 ‖ context ‖ be32(slot)))` | 32 B |
//! | short record keystream | `HKDF(key, name-"stream" ‖ 0x00 ‖ context ‖ be32(slot) ‖ note_id)` | 16 B |
//! | session key | `HKDF(payment_secret, "channel-key")` | 32 B |
//!
//! Note secrets and portal owner blindings are 32 big-endian bytes, 254-bit
//! values: below the BLS12-381 scalar modulus, but not always below BN254's.
//!
//! The salt and the labels are part of every delivery made with them. They
//! never change; a different scheme uses a new salt.
//!
//! ## Short records
//!
//! | Kind | Name | Key | Context |
//! |---|---|---|---|
//! | self: the spender's own note | `self-` | the 64-byte view key seed of the key version in use | chain id (32) ‖ pool address (20) ‖ the spend's first nullifier (32) |
//! | linked: a second note for whoever opens the announcement in slot 3 | `linked-` | that announcement's payment secret | empty |
//! | session: a later payment of a session | `pix-` | the session key | be32(cycle), from 2 |
//!
//! [`MlKem1024ViewKey::self_records`], [`PaymentSecret::linked_records`] and
//! [`SessionKey::records`] build them. A note's record depends on its note id,
//! and its note id on its note secret: take [`ShortRecords::note_secret`],
//! compute the note id, then [`ShortRecords::seal`]. Two spends never share a
//! first nullifier, so no self record key is used twice.
//!
//! ## Key versions
//!
//! The first view key of an account has version 0, and each new one the next number;
//! none is skipped. An account's address record names the version payers send to. Notes
//! sent to older versions stay readable only with those versions, so an account scans
//! with every version from 0 to the one in its address record, after a restore too.
//!
//! ## Contracts
//!
//! - A scan result is a candidate, and so is an opened short record. Outputs
//!   carry no authentication tag: the caller recomputes each note id from (note
//!   secret, amount, token id) and compares it with the note id posted in the record's
//!   own slot before treating the output as a note. An altered output byte opens to a
//!   different amount or token id.
//! - A payer can post one record and note id several times. All copies pass that
//!   comparison, and only one of them can be spent: count each note id once. With the
//!   `bls12-381` feature, `bls12_381::received::ReceivedNotes` makes both checks.
//! - A scan passes over a record of any other length without an error.
//! - Scanning runs on the user's own device. Nothing observable outside the
//!   device (a network request, notification, log line or UI change) depends
//!   on a single announcement before its note id is confirmed on chain, and the
//!   next network request after a scan is scheduled by the clock, not by when
//!   the scan finished.
//! - Scan tags and short record tags are compared in constant time.
//!   Decapsulation is `libcrux-ml-kem`'s, with the expanded matrix kept in the
//!   view key.
//!
//! ## Scan modes
//!
//! With the `mlkem-fast-scan` feature, `MlKem1024ViewKey::set_scan_mode`
//! selects how a view key scans. Both modes give the same result for every announcement
//! and portal record that encapsulates correctly. For a malformed ciphertext, one that
//! ML-KEM.Decaps rejects implicitly, the conformant mode can report a candidate that the
//! fast mode passes over: only a sender who knows the view key's `z`, or a chance of
//! `2^-64`, gives it a matching tag. Such a candidate is no note.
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
use zeroize::{Zeroize, Zeroizing};

use short_records::SelfRecordKey;

use crate::account_secret::{
    self, AccountSecret, MLKEM_SEED_LEN, RandomnessError, clear_to_254_bits,
};

mod account_challenge;
#[cfg(feature = "mlkem-fast-scan")]
mod fast_scan;
mod short_records;

pub use account_challenge::{
    ACCOUNT_CHALLENGE_ANSWER_LEN, ACCOUNT_CHALLENGE_LEN, ACCOUNT_CHALLENGE_SALT, AccountChallenge,
    ChallengeContext, ChallengeError, InvalidChallengeContext, account_challenge,
    verify_account_answer,
};
pub use short_records::{
    FIRST_SHORT_CYCLE, NOTE_SLOTS, NoteSlot, PaymentSecret, SHORT_RECORD_LEN, SHORT_RECORD_TAG_LEN,
    SessionKey, ShortRecords, SlotTags, SpendContext,
};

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
/// Length of an announcement in bytes.
pub const ANNOUNCEMENT_LEN: usize = PORTAL_RECORD_LEN + OUTPUT_LEN;
/// The largest amount of a note: `2^96 - 1`.
pub const MAX_AMOUNT: u128 = (1 << 96) - 1;
/// The HKDF salt of every delivery derivation.
pub const DELIVERY_SALT: &[u8] = b"curvy/mlkem1024/delivery/v1";
/// The label in the payment secret's SP 800-56C fixed info.
pub const PAYMENT_SECRET_LABEL: &[u8] = b"curvy/mlkem1024/delivery/v1/payment-secret";

const LABEL_SCAN_TAG: &[u8] = b"scan-tag";
const LABEL_OUTPUT_KEYS: &[u8] = b"output-keys";
const LABEL_OUTPUT_KEYSTREAM: &[u8] = b"output-keystream";
const LABEL_PORTAL_OWNER_BLINDING: &[u8] = b"portal-owner-blinding";
const LABEL_SESSION_KEY: &[u8] = b"channel-key";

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

/// An amount that is 0 or above [`MAX_AMOUNT`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidAmount;

impl fmt::Display for InvalidAmount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("amount must be from 1 to 2^96 - 1")
    }
}

impl std::error::Error for InvalidAmount {}

/// Why [`send_payment`] built no announcement.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SendError {
    /// The amount is 0 or above [`MAX_AMOUNT`].
    Amount(InvalidAmount),
    /// The system generator could not produce the encapsulation randomness.
    Randomness(RandomnessError),
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Amount(error) => error.fmt(f),
            Self::Randomness(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for SendError {}

impl From<InvalidAmount> for SendError {
    fn from(error: InvalidAmount) -> Self {
        Self::Amount(error)
    }
}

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
/// code elsewhere. Each is boxed and generated in place, so that no copy of the key is
/// left on the stack. libcrux erases the private key when it is dropped.
enum DecapsulationKey {
    #[cfg(not(target_arch = "aarch64"))]
    Portable(Box<mlkem1024::portable::unpacked::MlKem1024KeyPairUnpacked>),
    #[cfg(target_arch = "aarch64")]
    Neon(Box<mlkem1024::neon::unpacked::MlKem1024KeyPairUnpacked>),
    #[cfg(target_arch = "x86_64")]
    Avx2(Box<mlkem1024::avx2::unpacked::MlKem1024KeyPairUnpacked>),
}

impl DecapsulationKey {
    fn generate(seed: &[u8; MLKEM_SEED_LEN]) -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            let mut key = Box::default();
            mlkem1024::neon::unpacked::generate_key_pair_mut(*seed, &mut key);
            Self::Neon(key)
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            #[cfg(target_arch = "x86_64")]
            if std::is_x86_feature_detected!("avx2") {
                let mut key = Box::default();
                mlkem1024::avx2::unpacked::generate_key_pair_mut(*seed, &mut key);
                return Self::Avx2(key);
            }
            let mut key = Box::default();
            mlkem1024::portable::unpacked::generate_key_pair_mut(*seed, &mut key);
            Self::Portable(key)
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
    decapsulation_key: DecapsulationKey,
    view_public_key: MlKem1024ViewPublicKey,
    self_record_key: SelfRecordKey,
    #[cfg(feature = "mlkem-fast-scan")]
    fast_scan: Option<fast_scan::FastScanKey>,
}

/// How a view key scans. Both modes give the same result for every announcement and
/// portal record that encapsulates correctly.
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
        let decapsulation_key = DecapsulationKey::generate(view_key_seed);
        let view_public_key = MlKem1024ViewPublicKey::from_checked(decapsulation_key.public_key());
        Self {
            decapsulation_key,
            view_public_key,
            self_record_key: SelfRecordKey::new(view_key_seed),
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
    /// ([`AccountSecret::mlkem1024_view_key_seed`]). Versions start at 0.
    pub fn from_account_secret(account_secret: &AccountSecret, key_version: u32) -> Self {
        Self::from_view_key_seed(&account_secret.mlkem1024_view_key_seed(key_version))
    }

    /// The view public key payers send to.
    pub fn view_public_key(&self) -> &MlKem1024ViewPublicKey {
        &self.view_public_key
    }

    /// The self records of `spend`: the records of the notes the account makes
    /// for itself in it, such as change.
    pub fn self_records(&self, spend: &SpendContext) -> ShortRecords {
        self.self_record_key.records(spend)
    }

    /// The tags of the self records of each spend, in input order. A spend
    /// whose slot holds a short record with that slot's tag is a candidate: open the
    /// record with [`MlKem1024ViewKey::self_records`], and count it as this account's
    /// only when its note id is the one on chain.
    /// With the `parallel` feature they are computed on rayon's pool.
    pub fn self_record_tags(&self, spends: &[SpendContext]) -> Vec<SlotTags> {
        let tags = |spend: &SpendContext| self.self_record_key.tags(spend);
        #[cfg(feature = "parallel")]
        {
            spends.par_iter().map(tags).collect()
        }
        #[cfg(not(feature = "parallel"))]
        {
            spends.iter().map(tags).collect()
        }
    }

    /// Scans one announcement. Returns `None` when it is not addressed to this
    /// view key, is not [`ANNOUNCEMENT_LEN`] bytes or opens to amount 0, and the
    /// opened output otherwise; see the module contracts for checking it.
    pub fn scan_announcement(&self, announcement: &[u8]) -> Option<ReceivedPayment> {
        let announcement: &[u8; ANNOUNCEMENT_LEN] = announcement.try_into().ok()?;
        let (record, sealed) = announcement.split_at(PORTAL_RECORD_LEN);
        let payment_secret = self.match_payment_secret(record.try_into().expect("1576 bytes"))?;
        let keys = OutputKeys::derive(&payment_secret);
        Some(ReceivedPayment {
            output: open_output(
                sealed.try_into().expect("16 bytes remain"),
                &keys.keystream(),
                keys.note_secret,
            )?,
            payment_secret: PaymentSecret(payment_secret),
        })
    }

    /// Scans a page of announcements and returns the index and output of each
    /// one addressed to this view key, in input order. Records of another length
    /// are skipped. With the `parallel` feature the page is scanned on rayon's
    /// pool.
    pub fn scan_announcements(
        &self,
        announcements: &[&[u8]],
    ) -> Vec<(usize, Box<ReceivedPayment>)> {
        scan_page(announcements, |announcement| {
            self.scan_announcement(announcement)
        })
    }

    /// Scans one portal record. Returns the portal owner blinding when the
    /// record is addressed to this view key, and `None` when it is not or is not
    /// [`PORTAL_RECORD_LEN`] bytes.
    pub fn scan_portal_record(&self, portal_record: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
        let portal_record: &[u8; PORTAL_RECORD_LEN] = portal_record.try_into().ok()?;
        let payment_secret = self.match_payment_secret(portal_record)?;
        Some(portal_owner_blinding(&payment_secret))
    }

    /// Scans a page of portal records and returns the index and portal owner
    /// blinding of each one addressed to this view key, in input order. Records
    /// of another length are skipped. With the `parallel` feature the page is
    /// scanned on rayon's pool.
    pub fn scan_portal_records(
        &self,
        portal_records: &[&[u8]],
    ) -> Vec<(usize, Box<Zeroizing<[u8; 32]>>)> {
        scan_page(portal_records, |record| self.scan_portal_record(record))
    }

    /// Decapsulates, compares the scan tag in constant time, and returns the
    /// payment secret on a match.
    fn match_payment_secret(
        &self,
        portal_record: &[u8; PORTAL_RECORD_LEN],
    ) -> Option<Zeroizing<[u8; 32]>> {
        let (kem_ciphertext, posted_scan_tag) = split_portal_record(portal_record);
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

/// The index and result of each record of a page that `scan` opens, in input
/// order. Results are boxed, so that a growing list leaves no copies of them.
fn scan_page<T: Send>(
    records: &[&[u8]],
    scan: impl Fn(&[u8]) -> Option<T> + Sync,
) -> Vec<(usize, Box<T>)> {
    let scan_one =
        |(index, record): (usize, &&[u8])| scan(record).map(|found| (index, Box::new(found)));
    #[cfg(feature = "parallel")]
    {
        records
            .par_iter()
            .enumerate()
            .filter_map(scan_one)
            .collect()
    }
    #[cfg(not(feature = "parallel"))]
    {
        records.iter().enumerate().filter_map(scan_one).collect()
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

/// What a note holds: an amount from 1 to [`MAX_AMOUNT`] and a 4-byte token id. The
/// amount is erased on drop, and `Debug` does not print it.
#[derive(Clone, PartialEq, Eq)]
pub struct PaymentOutput {
    /// The amount, from 1 to [`MAX_AMOUNT`].
    pub amount: u128,
    /// The token id.
    pub token_id: u32,
}

impl Drop for PaymentOutput {
    fn drop(&mut self) {
        self.amount.zeroize();
    }
}

impl fmt::Debug for PaymentOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PaymentOutput")
            .field("token_id", &self.token_id)
            .finish_non_exhaustive()
    }
}

/// An output that was opened: its amount, token id and note secret. Unverified
/// until the caller has matched its note id on chain. The amount and note secret are
/// erased on drop, and `Debug` prints neither.
#[derive(Clone, PartialEq, Eq)]
pub struct ReceivedOutput {
    /// The opened amount.
    pub amount: u128,
    /// The opened token id.
    pub token_id: u32,
    /// The note secret: 32 big-endian bytes, a 254-bit value.
    pub note_secret: Zeroizing<[u8; 32]>,
}

impl Drop for ReceivedOutput {
    fn drop(&mut self) {
        self.amount.zeroize();
    }
}

impl fmt::Debug for ReceivedOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceivedOutput")
            .field("token_id", &self.token_id)
            .finish_non_exhaustive()
    }
}

/// The output of an announcement addressed to the recipient, and the payment
/// secret it shares with the payer.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReceivedPayment {
    /// The opened output.
    pub output: ReceivedOutput,
    /// The key of the linked records beside this announcement, or of a session.
    pub payment_secret: PaymentSecret,
}

/// What [`send_payment`] built: the announcement to post, the note secret of its
/// output, and the payment secret the recipient will share.
#[non_exhaustive]
pub struct SentPayment {
    /// `kem_ciphertext ‖ scan_tag ‖ output`.
    pub announcement: [u8; ANNOUNCEMENT_LEN],
    /// The note secret: 32 big-endian bytes, a 254-bit value.
    pub note_secret: Zeroizing<[u8; 32]>,
    /// The key of the linked records beside this announcement, or of a session.
    pub payment_secret: PaymentSecret,
}

impl fmt::Debug for SentPayment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SentPayment").finish_non_exhaustive()
    }
}

/// What [`send_portal_record`] built: the portal record to post and the portal
/// owner blinding.
#[non_exhaustive]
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

/// Encapsulates to `recipient` and builds an announcement carrying `output`.
/// The encapsulation randomness is 32 new bytes from the system generator that
/// [`AccountSecret::generate`] uses.
pub fn send_payment(
    recipient: &MlKem1024ViewPublicKey,
    output: &PaymentOutput,
) -> Result<SentPayment, SendError> {
    check_amount(output.amount)?;
    let randomness = random_32()?;
    Ok(announcement(recipient, output, &randomness)?)
}

fn announcement(
    recipient: &MlKem1024ViewPublicKey,
    output: &PaymentOutput,
    randomness: &[u8; 32],
) -> Result<SentPayment, InvalidAmount> {
    let (portal_record, payment_secret) = encapsulate(recipient, randomness);
    let keys = OutputKeys::derive(&payment_secret);
    let mut announcement = [0_u8; ANNOUNCEMENT_LEN];
    announcement[..PORTAL_RECORD_LEN].copy_from_slice(&portal_record);
    announcement[PORTAL_RECORD_LEN..].copy_from_slice(&encode_output(output, &keys.keystream())?);
    Ok(SentPayment {
        announcement,
        note_secret: keys.note_secret,
        payment_secret: PaymentSecret(payment_secret),
    })
}

/// Encapsulates to `recipient` and builds a portal record. Returns the record
/// and the portal owner blinding it delivers. The encapsulation randomness is 32
/// new bytes, as [`send_payment`]'s.
pub fn send_portal_record(
    recipient: &MlKem1024ViewPublicKey,
) -> Result<SentPortalRecord, RandomnessError> {
    let randomness = random_32()?;
    let (portal_record, payment_secret) = encapsulate(recipient, &randomness);
    Ok(SentPortalRecord {
        portal_record,
        portal_owner_blinding: portal_owner_blinding(&payment_secret),
    })
}

fn random_32() -> Result<Zeroizing<[u8; 32]>, RandomnessError> {
    let mut randomness = Zeroizing::new([0_u8; 32]);
    account_secret::fill_random(&mut randomness[..])?;
    Ok(randomness)
}

/// ML-KEM.Encaps_internal with `randomness`: `kem_ciphertext ‖ scan_tag` and the
/// payment secret.
fn encapsulate(
    recipient: &MlKem1024ViewPublicKey,
    randomness: &[u8; 32],
) -> ([u8; PORTAL_RECORD_LEN], Zeroizing<[u8; 32]>) {
    let (ciphertext, shared_secret) = mlkem1024::encapsulate(&recipient.key, *randomness);
    let (kem_ciphertext, shared_secret) = (ciphertext.as_slice(), Zeroizing::new(shared_secret));
    let view_public_key_hash = recipient.hash();
    let mut record = [0_u8; PORTAL_RECORD_LEN];
    record[..KEM_CIPHERTEXT_LEN].copy_from_slice(kem_ciphertext);
    record[KEM_CIPHERTEXT_LEN..].copy_from_slice(&scan_tag(&shared_secret, &view_public_key_hash));
    let payment_secret = payment_secret(&shared_secret, &view_public_key_hash, kem_ciphertext);
    (record, payment_secret)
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

/// The keys of an announcement's output: its payload key and its note secret.
struct OutputKeys {
    output_payload_key: Zeroizing<[u8; 32]>,
    note_secret: Zeroizing<[u8; 32]>,
}

impl OutputKeys {
    fn derive(payment_secret: &[u8; 32]) -> Self {
        let mut okm = Zeroizing::new([0_u8; 64]);
        hkdf_into(
            payment_secret,
            &[LABEL_OUTPUT_KEYS, &[0], &0_u32.to_be_bytes()],
            &mut okm[..],
        );
        let mut output_payload_key = Zeroizing::new([0_u8; 32]);
        output_payload_key.copy_from_slice(&okm[..32]);
        let mut note_secret = Zeroizing::new([0_u8; 32]);
        note_secret.copy_from_slice(&okm[32..]);
        clear_to_254_bits(&mut note_secret);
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
}

/// Refuses an amount that no note has. The only branch is on the result.
pub(crate) fn check_amount(amount: u128) -> Result<(), InvalidAmount> {
    let in_range = (amount != 0) & (amount <= MAX_AMOUNT);
    #[cfg(feature = "leakage")]
    let in_range = crate::leakage::public_flag(in_range);
    if in_range { Ok(()) } else { Err(InvalidAmount) }
}

/// `(amount ‖ token_id) XOR keystream`. Refuses an amount out of range.
fn encode_output(
    output: &PaymentOutput,
    keystream: &[u8; OUTPUT_LEN],
) -> Result<[u8; OUTPUT_LEN], InvalidAmount> {
    check_amount(output.amount)?;
    let mut sealed = [0_u8; OUTPUT_LEN];
    sealed[..AMOUNT_LEN].copy_from_slice(&output.amount.to_be_bytes()[16 - AMOUNT_LEN..]);
    sealed[AMOUNT_LEN..].copy_from_slice(&output.token_id.to_be_bytes());
    for (byte, key) in sealed.iter_mut().zip(keystream) {
        *byte ^= key;
    }
    Ok(sealed)
}

/// Opens an output. `None` for amount 0, which no note has: the record was altered.
fn open_output(
    sealed: &[u8; OUTPUT_LEN],
    keystream: &[u8; OUTPUT_LEN],
    note_secret: Zeroizing<[u8; 32]>,
) -> Option<ReceivedOutput> {
    let mut plain = Zeroizing::new(*sealed);
    for (byte, key) in plain.iter_mut().zip(keystream) {
        *byte ^= key;
    }
    let mut amount = [0_u8; 16];
    amount[16 - AMOUNT_LEN..].copy_from_slice(&plain[..AMOUNT_LEN]);
    let amount = u128::from_be_bytes(amount);
    let is_note = amount != 0;
    #[cfg(feature = "leakage")]
    let is_note = crate::leakage::public_flag(is_note);
    is_note.then(|| ReceivedOutput {
        amount,
        token_id: u32::from_be_bytes(plain[AMOUNT_LEN..].try_into().expect("4 bytes")),
        note_secret,
    })
}

fn sha3_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// HKDF-SHA-256 with [`DELIVERY_SALT`], extracted from `ikm`.
fn hkdf(ikm: &[u8]) -> Hkdf<Sha256> {
    Hkdf::new(Some(DELIVERY_SALT), ikm)
}

/// Expands `key`; `info` is the concatenation of `info_parts`.
fn expand(key: &Hkdf<Sha256>, info_parts: &[&[u8]], okm: &mut [u8]) {
    key.expand_multi_info(info_parts, okm)
        .expect("HKDF-SHA-256 output length is valid");
}

/// [`hkdf`], then [`expand`].
fn hkdf_into(ikm: &[u8], info_parts: &[&[u8]], okm: &mut [u8]) {
    expand(&hkdf(ikm), info_parts, okm);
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

    /// The encapsulation randomness is 32 bytes of the generator, new for every record:
    /// over 64 draws each bit takes both values.
    #[test]
    fn every_bit_of_the_encapsulation_randomness_varies() {
        let (mut ones, mut zeros) = ([0_u8; 32], [0_u8; 32]);
        for _ in 0..64 {
            let randomness = random_32().unwrap();
            for (position, byte) in randomness.iter().enumerate() {
                ones[position] |= byte;
                zeros[position] |= !byte;
            }
        }
        assert_eq!((ones, zeros), ([0xff; 32], [0xff; 32]));

        let key = MlKem1024ViewKey::from_view_key_seed(&[5; 64]);
        let recipient = key.view_public_key();
        let output = PaymentOutput {
            amount: 1,
            token_id: 1,
        };
        let payment = || send_payment(recipient, &output).unwrap();
        let (a, b) = (payment(), payment());
        assert_ne!(
            a.announcement[..KEM_CIPHERTEXT_LEN],
            b.announcement[..KEM_CIPHERTEXT_LEN]
        );
        assert_ne!(a.note_secret, b.note_secret);
        let deposit = || send_portal_record(recipient).unwrap();
        assert_ne!(
            deposit().portal_owner_blinding,
            deposit().portal_owner_blinding
        );
    }

    /// A sender that knows `z` can tag a malformed ciphertext for the implicit rejection
    /// secret. Only the conformant mode reports it, and it is no note.
    #[cfg(feature = "mlkem-fast-scan")]
    #[test]
    fn only_a_malformed_ciphertext_tells_the_scan_modes_apart() {
        let seed = [9; 64];
        let mut key = MlKem1024ViewKey::from_view_key_seed(&seed);
        let mut record = [7_u8; PORTAL_RECORD_LEN];
        let rejected = key
            .decapsulation_key
            .decapsulate(record[..KEM_CIPHERTEXT_LEN].try_into().unwrap());
        let tag = scan_tag(&rejected, &key.view_public_key().hash());
        record[KEM_CIPHERTEXT_LEN..].copy_from_slice(&tag);
        assert!(key.scan_portal_record(&record).is_some());
        key.set_scan_mode(ScanMode::Fast);
        assert!(key.scan_portal_record(&record).is_none());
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
            let output = &payment["output"];
            let keys = OutputKeys::derive(&secret);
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
        }
        for record in v["portalRecords"].as_array().unwrap() {
            let secret: [u8; 32] = array(record["paymentSecret"].as_str().unwrap());
            assert_eq!(
                *portal_owner_blinding(&secret),
                array::<32>(record["portalOwnerBlinding"].as_str().unwrap())
            );
        }
    }

    // `testdata/v4_delivery.json` gives the encapsulation randomness of every
    // record that has one, so whole records are compared.
    #[test]
    fn published_records_come_out_of_their_randomness() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/v4_delivery.json")).unwrap();
        let randomness =
            |i: &str| -> [u8; 32] { array(v["encapsulationRandomness"][i].as_str().unwrap()) };
        let recipient = |name: &str, version: u32| {
            let secret = array(v["accounts"][name]["accountSecret"].as_str().unwrap());
            let secret = AccountSecret::from_device_copy(&secret).unwrap();
            MlKem1024ViewKey::from_account_secret(&secret, version)
                .view_public_key()
                .clone()
        };
        let cases = [
            ("1", "payee", 0, &v["spends"][0]["notes"][0]),
            ("2", "curvy", 0, &v["spends"][0]["notes"][3]),
            ("3", "curvy", 0, &v["spends"][1]["notes"][2]),
        ];
        for (i, name, version, note) in cases {
            let output = PaymentOutput {
                amount: amount_from_dec(note["amount"].as_str().unwrap()).unwrap(),
                token_id: note["token"].as_u64().unwrap() as u32,
            };
            let sent = announcement(&recipient(name, version), &output, &randomness(i)).unwrap();
            assert_eq!(
                sent.announcement[..],
                unhex(note["record"].as_str().unwrap())[..]
            );
            assert_eq!(
                *sent.note_secret,
                array::<32>(note["noteSecret"].as_str().unwrap())
            );
        }
        let first = PaymentOutput {
            amount: 42,
            token_id: 1,
        };
        let sent = announcement(&recipient("payee", 1), &first, &randomness("5")).unwrap();
        assert_eq!(
            sent.announcement[..],
            unhex(v["channel"]["firstRecord"].as_str().unwrap())[..]
        );
        for (i, name, portal) in [("4", "payee", &v["portal"]), ("6", "payer", &v["exit"])] {
            let (record, secret) = encapsulate(&recipient(name, 0), &randomness(i));
            assert_eq!(record[..], unhex(portal["record"].as_str().unwrap())[..]);
            assert_eq!(
                *portal_owner_blinding(&secret),
                array::<32>(portal["blinding"].as_str().unwrap())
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

    fn output(token_id: u32) -> PaymentOutput {
        PaymentOutput {
            amount: 1_000_000,
            token_id,
        }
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

    // Six kinds of announcement: addressed to the key,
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
        let mut random = [0_u8; ANNOUNCEMENT_LEN];
        let (mut found, mut filter_passed_then_rejected) = (0, 0);

        for case in 0..600_u32 {
            let announcement = match case % 6 {
                0 => {
                    send_payment(conformant.view_public_key(), &output(case))
                        .unwrap()
                        .announcement
                }
                1 => {
                    send_payment(other.view_public_key(), &output(1))
                        .unwrap()
                        .announcement
                }
                2 => {
                    let mut a = send_payment(conformant.view_public_key(), &output(1))
                        .unwrap()
                        .announcement;
                    a[(case as usize * 131) % KEM_CIPHERTEXT_LEN] ^= 1 << (case % 8);
                    a
                }
                3 => {
                    account_secret::fill_random(&mut random).unwrap();
                    random
                }
                4 => {
                    let mut a = send_payment(other.view_public_key(), &output(1))
                        .unwrap()
                        .announcement;
                    let tag = candidate_tag(&fast_key, &a);
                    a[KEM_CIPHERTEXT_LEN..PORTAL_RECORD_LEN].copy_from_slice(&tag);
                    a
                }
                _ => {
                    let mut a = send_payment(conformant.view_public_key(), &output(1))
                        .unwrap()
                        .announcement;
                    // The lowest bit of a `u` coefficient: decryption still
                    // gives the same message, re-encryption no longer matches.
                    a[(case as usize * 44) % (4 * 352)] ^= 1;
                    a
                }
            };
            let expected = conformant.scan_announcement(&announcement);
            assert_eq!(
                fast_key.scan_announcement(&announcement),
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
