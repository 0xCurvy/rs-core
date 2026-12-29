#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
// The test harness names every test function of a deprecated module from the
// crate root, where only a crate-level allow reaches it.
#![cfg_attr(test, allow(deprecated))]
//!
//! ## Implementation notes
//!
//! Every function here is pinned to a reference implementation by **golden
//! vectors** (see "Verification" below), so behaviour must stay byte-for-byte
//! identical - even where that means code that looks unusual.
//!
//! ## New here? Read this first
//!
//! The crate is split into two cryptographic *domains*. They are very different;
//! treat them separately.
//!
//! - **Domain B - the circuit/commitment layer.** BabyJubjub + Poseidon over the
//!   BN254 scalar field, a note cipher, note commitments, and the Merkle trees and
//!   witness builders the zk-circuits consume. Start here - it is self-contained
//!   and where most code lives.
//! - **Domain A - the stealth addressing core** ([`stealth`]). The hard part:
//!   *dual-curve* and *pairing-based* (secp256k1 spend keys + BN254 viewing keys),
//!   ported from the Go `curvy-core`.
//!
//! ## Module map
//!
//! | Module | What it is | Mirrors |
//! |---|---|---|
//! | [`field`] | BN254 scalar field `Fr` + decimal⇄`Fr` helpers (the boundary) | - |
//! | [`encoding`] | hex / little-endian / big-endian byte helpers | - |
//! | [`poseidon`](mod@poseidon) | Poseidon hash over `Fr` | `poseidon-lite` |
//! | [`babyjubjub`] | BabyJubjub curve (point add + scalar mul) | `@zk-kit/baby-jubjub` |
//! | `jubjub` (feature `jubjub`) | Jubjub curve over the BLS12-381 scalar field: checked points and scalars, ZIP 216 encoding | - |
//! | [`blake512`] | original BLAKE-512 (not BLAKE2) | `@zk-kit/eddsa-poseidon` |
//! | [`eddsa`] | EdDSA-Poseidon signing + key derivation | `@zk-kit/eddsa-poseidon` |
//! | [`cipher`] | note-data AES-256-CTR additive field-OTP | `balanceCipher.ts` |
//! | [`note`] | note `id` / `ownerHash` / `nullifier` commitments | `note.ts` |
//! | [`hash_utils`] | `sha256BigInt` | `proving/utils.ts` |
//! | [`calldata`] | the calldata binding of the aggregator's bound circuits | `calldataBinding.ts` |
//! | [`imt`] | indexed IMT + stateful bounded sharded tree | `@zk-kit/imt` / `shardedNotesTree.ts` |
//! | [`witness`] | aggregation / withdrawal / pending-commit witness builders, SHA-256 and calldata-bound | `witnessFromNotes.ts` |
//! | [`stealth`] | **Domain A** stealth addressing (pairing) | Go `curvy-core` |
//! | [`account_secret`] | 32-byte account secret: passkey PRF, recovery phrase, passkey wrap, ML-KEM-1024 view key seed | - |
//! | [`mlkem_delivery`] | ML-KEM-1024 view keys, payment announcements, portal records, scanning and channels | - |
//! | [`hash_ownership`] | spend secret, `pkHash`, nullifier key, owner hash, note id and nullifier of hash-owned notes at the BN254 field | - |
//! | [`protocol`] | the field, note, tree, calldata and pending-notes items of the modules above, generic over a BN254 or BLS12-381 scalar field | - |
//! | `poseidon_bls12_381` (feature `poseidon-bls12-381`) | Poseidon over the BLS12-381 scalar field | `zk-circuits` BLS12-381 circuits |
//! | `bls12_381` (feature `poseidon-bls12-381`) | the protocol over BLS12-381: `field`, `note`, `imt`, `calldata`, `witness` (pending-notes builders and ephemeral-key encoding), `stealth`, `cipher` | `zk-circuits` BLS12-381 circuits |
//! | `bls12_381::eddsa`, `bls12_381::witness` builders (feature `bls12-381`) | EdDSA-Poseidon over Jubjub; the withdrawal and aggregation witness builders | `zk-circuits` BLS12-381 circuits |
//!
//! Every module except [`encoding`], [`blake512`], [`hash_utils`], [`protocol`],
//! [`account_secret`], [`mlkem_delivery`], `jubjub`, `poseidon_bls12_381` and
//! `bls12_381` is BN254-specific and deprecated; see "Deprecated: BN254" above. [`field`], [`note`], [`calldata`],
//! [`imt`], [`hash_ownership`] and the pending-commitment items of [`witness`]
//! are the BN254 instances of [`protocol`]; the BLS12-381 counterparts of [`eddsa`],
//! [`cipher`], [`stealth`] and the aggregation and withdrawal builders of
//! [`witness`] are `bls12_381::eddsa`, `bls12_381::cipher`,
//! `bls12_381::stealth` and the builders of `bls12_381::witness`.
//!
//! ## The boundary: how values cross in and out
//!
//! Scalar crypto boundaries speak **decimal strings** (and `"X.Y"` for points),
//! matching the existing TypeScript/Go wire shapes. Bulk tree boundaries use
//! canonical packed 32-byte field elements. Two conversions matter and are easy
//! to get wrong, so they live in exactly one place each:
//!
//! - **Trusted/internal field elements** → [`field::fr_from_dec`] /
//!   [`field::fr_to_dec`], which reduce modulo the field. Use them for amounts,
//!   hashes, and commitments -
//!   anything that *is* a field element.
//! - **Untrusted canonical field elements** → [`field::Bn254Fr`], which rejects
//!   values outside the field instead of reducing them.
//! - **Scalar-native BabyJubJub keys** → [`babyjubjub::BabyJubSecretScalar`] and
//!   [`eddsa::ScalarSigningKey`], which derive `A = scalar·Base8` directly without
//!   the seed-backed profile's hash/prune step.
//! - **Raw 256-bit integers** (the cipher key material, [`hash_utils::sha256_bigint`]
//!   inputs, the EdDSA message) → `num_bigint::BigUint`, packed **without** field
//!   reduction. See [`encoding`].
//! - **Endianness:** big-endian for the cipher / `sha256BigInt`; little-endian for
//!   EdDSA. They are named explicitly in [`encoding`] so the two never get mixed up.
//!
//! ## Error convention
//!
//! Internal boundary parsers **panic** on malformed input (e.g. a non-numeric
//! "decimal"), because callers pass already-validated values and a panic surfaces a
//! programming error loudly. Untrusted input is validated at the wasm boundary
//! before reaching here.
//!
//! ## Signing profiles
//!
//! Seed-backed keys and direct-scalar keys are co-equal supported profiles. Use
//! [`witness::SeedNoteSigner`] for established seed-derived accounts and
//! [`eddsa::ScalarSigningKey`] when the account stores a canonical BabyJubjub
//! subgroup scalar. Both implement [`witness::NoteSigner`] and produce the same
//! Curvy circuit-input shapes. `bls12_381::eddsa` has the same two profiles over
//! Jubjub.
//!
//! ## Verification
//!
//! Committed compatibility vectors from the production TypeScript and Go
//! implementations are asserted in the crate's test suite. Primitive behavior
//! must remain byte-for-byte compatible with those vectors.
//!
//! ## Example
//!
//! ```
//! # #![allow(deprecated)]
//! use curvy_core::field::{fr_from_dec, fr_to_dec};
//! use curvy_core::poseidon::poseidon;
//!
//! // The canonical circomlib test vector: Poseidon([1, 2]).
//! let h = poseidon(&[fr_from_dec("1"), fr_from_dec("2")]);
//! assert_eq!(
//!     fr_to_dec(&h),
//!     "7853200120776062878684798364095072458815029376092732009249414926327459813530",
//! );
//! ```

macro_rules! leakage_phase {
    ($phase:ident, $body:expr) => {{
        #[cfg(feature = "leakage")]
        let _measurement = crate::leakage::phase(crate::leakage::Phase::$phase);
        $body
    }};
}

// Every module below marked `#[deprecated]` is BN254-specific: BabyJubjub,
// Poseidon over BN254 Fr, or a protocol layer built on them. `allow(deprecated)`
// silences the crate's own uses of one deprecated module from another.

// ── Shared: byte encodings ──────────────────────────────────────────────────────
pub mod encoding;
// ── BN254 scalar field (the boundary) ───────────────────────────────────────────
#[deprecated(note = "BN254 is removed in a future release; use `curvy_core::bls12_381::field`")]
#[allow(deprecated)]
pub mod field;

// ── Domain B: circuit/commitment layer (BabyJubjub + Poseidon over BN254 Fr) ────
#[deprecated(note = "BN254 is removed in a future release")]
#[allow(deprecated)]
pub mod babyjubjub;
pub mod blake512;
#[deprecated(note = "BN254 is removed in a future release; use `curvy_core::bls12_381::calldata`")]
#[allow(deprecated)]
pub mod calldata;
#[deprecated(note = "BN254 is removed in a future release")]
#[allow(deprecated)]
pub mod cipher;
#[deprecated(note = "BN254 is removed in a future release")]
#[allow(deprecated)]
pub mod eddsa;
pub mod hash_utils;
#[cfg(feature = "leakage")]
#[doc(hidden)]
#[allow(deprecated)]
pub mod leakage;

#[deprecated(note = "BN254 is removed in a future release")]
#[allow(deprecated)]
pub mod note;
#[deprecated(note = "BN254 is removed in a future release; use `curvy_core::poseidon_bls12_381`")]
#[allow(deprecated)]
pub mod poseidon;

// ── Jubjub (twisted Edwards over BLS12-381 Fr), feature `jubjub` ────────────────
#[cfg(feature = "jubjub")]
pub mod jubjub;

// ── Poseidon over BLS12-381 Fr, feature `poseidon-bls12-381` ───────────────────
#[cfg(feature = "poseidon-bls12-381")]
pub mod poseidon_bls12_381;

// ── EdDSA-Poseidon over Jubjub, published as `bls12_381::eddsa` ─────────────────
#[cfg(feature = "bls12-381")]
mod eddsa_jubjub;

// ── Field-generic protocol layer (BN254 and, with `poseidon-bls12-381`, BLS12-381) ─
pub mod protocol;

// ── The protocol over BLS12-381: `poseidon-bls12-381`, and `bls12-381` for EdDSA ─
#[cfg(feature = "poseidon-bls12-381")]
pub mod bls12_381;

// ── Trees & witness builders (consumed by the v2 zk-circuits) ───────────────────
#[deprecated(note = "BN254 is removed in a future release; use `curvy_core::bls12_381::imt`")]
#[allow(deprecated)]
pub mod imt;
#[deprecated(note = "BN254 is removed in a future release; use `curvy_core::bls12_381::witness`")]
#[allow(deprecated)]
pub mod witness;

// ── Domain A: stealth addressing core (secp256k1 + BN254 pairing) ───────────────
#[deprecated(note = "BN254 is removed in a future release")]
#[allow(deprecated)]
pub mod stealth;
// ── Domain A over BLS12-381; its generic core also serves `stealth` and `cipher` ─
mod stealth_bls12_381;

// ── Account secret: the per-account secret and its recovery encodings ───────────
pub mod account_secret;

// ── ML-KEM-1024 note delivery: view keys, announcements and portal records ─────
pub mod mlkem_delivery;

// ── Hash note ownership: spend secret, pkHash, nullifier key, note ids ──────────
#[deprecated(
    note = "BN254 is removed in a future release; use `curvy_core::bls12_381::hash_ownership`"
)]
#[allow(deprecated)]
pub mod hash_ownership;

// Re-exports of the deprecated BN254 items keep the deprecation of their module.
#[allow(deprecated)]
pub use field::Fr;
#[allow(deprecated)]
pub use imt::{NOTES_SHARD_HEIGHT, NOTES_SHARD_SIZE, NOTES_TREE_DEPTH, NOTES_TREE_VERSION};
#[allow(deprecated)]
pub use poseidon::poseidon;

#[allow(deprecated)]
mod secret_arithmetic;
#[allow(deprecated)]
mod secret_field;
#[cfg(feature = "poseidon-bls12-381")]
mod secret_field_bls12_381;
