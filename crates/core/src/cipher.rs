//! Note-data cipher - a faithful port of `balanceCipher.ts`.
//!
//! The encrypted amount/token are two PUBLIC field signals (each `< r`), so there
//! is no room for an AEAD tag/IV. We use AES-256-CTR as a keystream and add it into
//! the value **in the field** (an additive field-OTP):
//!
//! ```text
//! enc = (value + keystream_field) mod r        dec = (enc − keystream_field) mod r
//! ```
//!
//! Integrity comes from the on-chain `noteId = Poseidon([ownerHash, amount, token])`,
//! not the cipher (the recipient recomputes it and rejects on mismatch).
//!
//! - key   = HKDF-SHA256(ikm = BE32(sharedSecret), salt, info) → 32-byte AES key
//! - nonce = SHA-256(BE32(ephX) ‖ BE32(ephY))[0..16], used as a **64-bit** CTR
//!   counter block (`Ctr64BE`, matching WebCrypto `AES-CTR` with `length: 64`)
//! - keystream = `AES-256-CTR.encrypt(zeros[64])`; `ks[0..32]` → amount, `ks[32..64]` → token

use num_bigint::BigUint;

use crate::encoding::biguint_to_be_32;
use crate::field::Fr;
use crate::stealth_bls12_381::cipher::keystream_fields;

// The `sharedSecret` and `ephemeralKey` coordinates are used purely as key material
// and are packed as RAW 256-bit big-endian integers (no field reduction), matching
// the TS `bigIntToBytes(value, 32)`. In production they are always BabyJubjub field
// coordinates (`< r`), but typing them as `BigUint` keeps the cipher byte-identical
// to the TS for the whole `[0, 2^256)` input domain.
/// The two field-element keystream pads `(ksAmount, ksToken)`.
fn ctr_keystream_fields(shared_secret: &BigUint, ephemeral_key: (&BigUint, &BigUint)) -> (Fr, Fr) {
    let secret = zeroize::Zeroizing::new(biguint_to_be_32(shared_secret));
    keystream_fields::<Fr>(
        &secret,
        &biguint_to_be_32(ephemeral_key.0),
        &biguint_to_be_32(ephemeral_key.1),
    )
}

/// The two encrypted `EncryptedNoteData` field slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncryptedAmountToken {
    pub encrypted_amount: Fr,
    pub encrypted_token: Fr,
}

/// Encrypt `(amount, token)` into the two field slots (`encryptAmountToken`).
/// `amount`/`token` are field elements; `shared_secret`/`ephemeral_key` are raw
/// 256-bit key material (see the module note).
pub fn encrypt_amount_token(
    amount: Fr,
    token: Fr,
    shared_secret: &BigUint,
    ephemeral_key: (&BigUint, &BigUint),
) -> EncryptedAmountToken {
    let (ks_amount, ks_token) = ctr_keystream_fields(shared_secret, ephemeral_key);
    EncryptedAmountToken {
        encrypted_amount: amount + ks_amount,
        encrypted_token: token + ks_token,
    }
}

/// Inverse of [`encrypt_amount_token`] (`decryptAmountToken`). The caller MUST
/// verify the recomputed `noteId`.
pub fn decrypt_amount_token(
    encrypted_amount: Fr,
    encrypted_token: Fr,
    shared_secret: &BigUint,
    ephemeral_key: (&BigUint, &BigUint),
) -> (Fr, Fr) {
    let (ks_amount, ks_token) = ctr_keystream_fields(shared_secret, ephemeral_key);
    (encrypted_amount - ks_amount, encrypted_token - ks_token)
}
