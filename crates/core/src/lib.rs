#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
// The test harness names every test function of a deprecated module from the
// crate root, where only a crate-level allow reaches it.
#![cfg_attr(test, allow(deprecated))]

#[cfg(feature = "bn254")]
macro_rules! leakage_phase {
    ($phase:ident, $body:expr) => {{
        #[cfg(feature = "leakage")]
        let _measurement = crate::leakage::phase(crate::leakage::Phase::$phase);
        $body
    }};
}
pub mod account_secret;
pub mod encoding;
pub mod mlkem_delivery;
pub mod protocol;

#[cfg(feature = "bls12-381")]
pub mod bls12_381;
#[cfg(feature = "bls12-381")]
pub mod poseidon_bls12_381;
#[cfg(any(feature = "bn254", feature = "bls12-381"))]
mod secret_field;

// The v2 and v3 protocol over BN254. `allow(deprecated)` silences the uses of one
// deprecated module from another.
macro_rules! bn254_modules {
    ($($(#[$attribute:meta])* $visibility:vis mod $name:ident;)*) => {$(
        $(#[$attribute])*
        #[cfg(feature = "bn254")]
        #[allow(deprecated, missing_docs)]
        $visibility mod $name;
    )*};
}

bn254_modules! {
    #[deprecated(note = "BN254 is removed in a future release")]
    pub mod babyjubjub;
    #[deprecated(note = "used by BN254 only, which is removed in a future release")]
    pub mod blake512;
    #[deprecated(note = "BN254 is removed in a future release")]
    pub mod calldata;
    #[deprecated(note = "BN254 is removed in a future release")]
    pub mod cipher;
    #[deprecated(note = "BN254 is removed in a future release")]
    pub mod eddsa;
    #[deprecated(note = "BN254 is removed in a future release")]
    pub mod field;
    #[deprecated(note = "used by BN254 only, which is removed in a future release")]
    pub mod hash_utils;
    #[deprecated(note = "BN254 is removed in a future release")]
    pub mod imt;
    #[deprecated(note = "BN254 is removed in a future release")]
    pub mod note;
    #[deprecated(note = "BN254 is removed in a future release")]
    pub mod poseidon;
    #[deprecated(note = "BN254 is removed in a future release")]
    pub mod stealth;
    #[deprecated(note = "BN254 is removed in a future release")]
    pub mod witness;
    mod secret_arithmetic;
}

#[cfg(feature = "leakage")]
#[doc(hidden)]
#[allow(deprecated)]
pub mod leakage;

#[cfg(feature = "bn254")]
#[allow(deprecated)]
pub use field::Fr;
#[cfg(feature = "bn254")]
#[allow(deprecated)]
pub use imt::{NOTES_SHARD_HEIGHT, NOTES_SHARD_SIZE, NOTES_TREE_DEPTH, NOTES_TREE_VERSION};
#[cfg(feature = "bn254")]
#[allow(deprecated)]
pub use poseidon::poseidon;
