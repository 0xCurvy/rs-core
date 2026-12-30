//! The parts of note delivery that hold a field element: the word a proof binds
//! a record with, and the address record a payer looks up.

use core::fmt;

use ark_ff::{PrimeField, Zero};
use sha2::{Digest, Sha256};
use sha3::Keccak256;

use super::field::{Fr, fr_from_be_32_checked, fr_to_be_32};
use super::hash_ownership::SpendKey;
use crate::account_secret::AccountSecret;
use crate::mlkem_delivery::{MlKem1024ViewKey, MlKem1024ViewPublicKey, VIEW_PUBLIC_KEY_LEN};

/// Length of an address record in bytes.
pub const ADDRESS_RECORD_LEN: usize = PREFIX_LEN + VIEW_PUBLIC_KEY_LEN;
/// The first byte of an address record.
pub const ADDRESS_RECORD_VERSION: u8 = 0x01;

/// `version (1) ‖ features (1) ‖ key version (4) ‖ pkHash (32)`.
const PREFIX_LEN: usize = 38;

/// The delivery word of a record: `keccak256(record) mod r`, and 0 for the empty
/// record of an empty note slot.
pub fn delivery_word(record: &[u8]) -> Fr {
    if record.is_empty() {
        return Fr::zero();
    }
    Fr::from_be_bytes_mod_order(&Keccak256::digest(record))
}

/// Why bytes or values are no address record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidAddressRecord {
    /// The first byte is not [`ADDRESS_RECORD_VERSION`]; holds the byte found.
    Version(u8),
    /// The length is not [`ADDRESS_RECORD_LEN`]; holds the length found.
    Length(usize),
    /// `pkHash` is 0 or not below the scalar modulus.
    PkHash,
    /// The view public key fails the FIPS 203 encapsulation key check.
    ViewPublicKey,
}

impl fmt::Display for InvalidAddressRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Version(version) => write!(f, "unknown address record version {version}"),
            Self::Length(length) => write!(
                f,
                "address record is {length} bytes; expected {ADDRESS_RECORD_LEN}"
            ),
            Self::PkHash => f.write_str("address record has an invalid pkHash"),
            Self::ViewPublicKey => f.write_str("address record has an invalid view public key"),
        }
    }
}

impl std::error::Error for InvalidAddressRecord {}

impl InvalidAddressRecord {
    /// The stable name of the reason, which the JavaScript binding gives as `code`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Version(_) => "unknown-version",
            Self::Length(_) => "invalid-length",
            Self::PkHash => "invalid-pk-hash",
            Self::ViewPublicKey => "invalid-view-public-key",
        }
    }
}

/// What an account publishes to be paid:
/// `0x01 ‖ features (1) ‖ key version (4) ‖ pkHash (32) ‖ view public key (1568)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressRecord {
    features: u8,
    key_version: u32,
    pk_hash: Fr,
    view_public_key: MlKem1024ViewPublicKey,
}

impl AddressRecord {
    /// The record of an account with its view key of `key_version`, with no features.
    pub fn of_account(account_secret: &AccountSecret, key_version: u32) -> Self {
        let view_key = MlKem1024ViewKey::from_account_secret(account_secret, key_version);
        Self {
            features: 0,
            key_version,
            pk_hash: SpendKey::from_account_secret(account_secret).pk_hash(),
            view_public_key: view_key.view_public_key().clone(),
        }
    }

    /// The record of a `pk_hash` and a view public key of `key_version`, with no
    /// features. Refuses a `pk_hash` of 0. Both keys must be of one account: a payment to
    /// a mixed pair is found by one account, spendable only by the other, and lost to
    /// both. [`AddressRecord::of_account`] takes both from one account.
    pub fn new(
        key_version: u32,
        pk_hash: Fr,
        view_public_key: MlKem1024ViewPublicKey,
    ) -> Result<Self, InvalidAddressRecord> {
        if pk_hash.is_zero() {
            return Err(InvalidAddressRecord::PkHash);
        }
        Ok(Self {
            features: 0,
            key_version,
            pk_hash,
            view_public_key,
        })
    }

    /// Reads an address record. Features are kept and never refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InvalidAddressRecord> {
        if let Some(&version) = bytes.first()
            && version != ADDRESS_RECORD_VERSION
        {
            return Err(InvalidAddressRecord::Version(version));
        }
        let bytes: &[u8; ADDRESS_RECORD_LEN] = bytes
            .try_into()
            .map_err(|_| InvalidAddressRecord::Length(bytes.len()))?;
        let (prefix, view_public_key) = bytes.split_at(PREFIX_LEN);
        let pk_hash = prefix[6..].try_into().expect("32 bytes");
        let view_public_key = view_public_key.try_into().expect("1568 bytes");
        let record = Self::new(
            u32::from_be_bytes(prefix[2..6].try_into().expect("4 bytes")),
            fr_from_be_32_checked(pk_hash).ok_or(InvalidAddressRecord::PkHash)?,
            MlKem1024ViewPublicKey::from_bytes(view_public_key)
                .map_err(|_| InvalidAddressRecord::ViewPublicKey)?,
        )?;
        Ok(Self {
            features: prefix[1],
            ..record
        })
    }

    /// The record's bytes.
    pub fn to_bytes(&self) -> [u8; ADDRESS_RECORD_LEN] {
        let mut out = [0_u8; ADDRESS_RECORD_LEN];
        out[0] = ADDRESS_RECORD_VERSION;
        out[1] = self.features;
        out[2..6].copy_from_slice(&self.key_version.to_be_bytes());
        out[6..PREFIX_LEN].copy_from_slice(&fr_to_be_32(&self.pk_hash));
        out[PREFIX_LEN..].copy_from_slice(self.view_public_key.as_bytes());
        out
    }

    /// The feature byte. A payer ignores features it does not know.
    pub fn features(&self) -> u8 {
        self.features
    }

    /// The version of the view public key.
    pub fn key_version(&self) -> u32 {
        self.key_version
    }

    /// The account's `pkHash`.
    pub fn pk_hash(&self) -> Fr {
        self.pk_hash
    }

    /// The view public key payers send to.
    pub fn view_public_key(&self) -> &MlKem1024ViewPublicKey {
        &self.view_public_key
    }

    /// The code two people compare: the first 100 bits of the record's SHA-256
    /// in Crockford's base 32, five groups of four capitals joined by `-`.
    pub fn code(&self) -> String {
        const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        let digest = Sha256::digest(self.to_bytes());
        let bits = u128::from_be_bytes(digest[..16].try_into().expect("16 bytes"));
        let mut code = String::with_capacity(24);
        for i in 0..20 {
            if i > 0 && i % 4 == 0 {
                code.push('-');
            }
            let digit = (bits >> (123 - 5 * i)) & 31;
            code.push(char::from(ALPHABET[digit as usize]));
        }
        code
    }
}
