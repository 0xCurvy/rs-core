//! The note-data keystream shared by the BN254 and BLS12-381 ciphers, and the
//! BLS12-381 cipher published as `crate::bls12_381::cipher`.

use aes::Aes256;
use ark_ff::PrimeField;
use ctr::Ctr64BE;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};

const NOTE_KEY_SALT: &[u8] = b"curvy/agg-note/v1";
const NOTE_KEY_INFO: &[u8] = b"curvy/agg-note/v1:amount+token";
const KEYSTREAM_BYTES: usize = 64;

type Aes256Ctr64BE = Ctr64BE<Aes256>;

/// The two field-element keystream pads `(ksAmount, ksToken)` for the packed key
/// material `shared_secret` and the packed ephemeral coordinates.
pub(crate) fn keystream_fields<F: PrimeField>(
    shared_secret: &[u8; 32],
    ephemeral_x: &[u8],
    ephemeral_y: &[u8],
) -> (F, F) {
    let hk = Hkdf::<Sha256>::new(Some(NOTE_KEY_SALT), &shared_secret[..]);
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    hk.expand(NOTE_KEY_INFO, &mut key[..])
        .expect("hkdf expand to 32 bytes");

    let mut hasher = Sha256::new();
    hasher.update(ephemeral_x);
    hasher.update(ephemeral_y);
    let digest = hasher.finalize();
    let mut counter = [0u8; 16];
    counter.copy_from_slice(&digest[0..16]);

    let mut ks = zeroize::Zeroizing::new([0u8; KEYSTREAM_BYTES]);
    let mut cipher =
        Aes256Ctr64BE::new_from_slices(&key[..], &counter).expect("valid AES-256 key + 16-byte IV");
    cipher.apply_keystream(&mut ks[..]);

    (
        F::from_be_bytes_mod_order(&ks[0..32]),
        F::from_be_bytes_mod_order(&ks[32..64]),
    )
}

/// Width in bytes of the packed shared secret: the canonical value as a
/// big-endian integer.
#[cfg(feature = "poseidon-bls12-381")]
pub const SHARED_SECRET_BYTES: usize = 32;
/// Width in bytes of each packed ephemeral-key coordinate.
#[cfg(feature = "poseidon-bls12-381")]
pub const EPHEMERAL_COORDINATE_BYTES: usize = 48;

/// The two encrypted note-data field slots.
#[cfg(feature = "poseidon-bls12-381")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncryptedAmountToken {
    pub encrypted_amount: ark_bls12_381::Fr,
    pub encrypted_token: ark_bls12_381::Fr,
}

/// A base-field coordinate as 48 big-endian bytes.
#[cfg(feature = "poseidon-bls12-381")]
fn coordinate_be_48(value: &ark_bls12_381::Fq) -> [u8; EPHEMERAL_COORDINATE_BYTES] {
    use ark_ff::{BigInteger, PrimeField};

    let mut out = [0u8; EPHEMERAL_COORDINATE_BYTES];
    out.copy_from_slice(&value.into_bigint().to_bytes_be());
    out
}

#[cfg(feature = "poseidon-bls12-381")]
fn pads(
    shared_secret: &crate::bls12_381::field::Bls12381Fr,
    ephemeral_key: &ark_bls12_381::G1Affine,
) -> (ark_bls12_381::Fr, ark_bls12_381::Fr) {
    let secret =
        zeroize::Zeroizing::new(crate::bls12_381::field::fr_to_be_32(shared_secret.as_fr()));
    keystream_fields::<ark_bls12_381::Fr>(
        &secret,
        &coordinate_be_48(&ephemeral_key.x),
        &coordinate_be_48(&ephemeral_key.y),
    )
}

/// Encrypt `(amount, token)` into the two field slots.
///
/// `shared_secret` is the note's shared secret, the canonical value
/// [`crate::bls12_381::stealth::shared_secret`] returns, and `ephemeral_key` the
/// announcement `R`. The key packs the secret as its 32-byte big-endian value
/// and the nonce each coordinate of `R` as 48 big-endian bytes. The function
/// does not check that `ephemeral_key` is a G1 point; a caller passes a point
/// it has validated, such as one from
/// [`crate::bls12_381::witness::decode_ephemeral_key`].
#[cfg(feature = "poseidon-bls12-381")]
pub fn encrypt_amount_token(
    amount: ark_bls12_381::Fr,
    token: ark_bls12_381::Fr,
    shared_secret: &crate::bls12_381::field::Bls12381Fr,
    ephemeral_key: &ark_bls12_381::G1Affine,
) -> EncryptedAmountToken {
    let (ks_amount, ks_token) = pads(shared_secret, ephemeral_key);
    EncryptedAmountToken {
        encrypted_amount: amount + ks_amount,
        encrypted_token: token + ks_token,
    }
}

/// Inverse of [`encrypt_amount_token`], returning `(amount, token)`. The caller
/// must verify the recomputed note id: the cipher does not detect a wrong key or
/// a modified ciphertext.
#[cfg(feature = "poseidon-bls12-381")]
pub fn decrypt_amount_token(
    encrypted_amount: ark_bls12_381::Fr,
    encrypted_token: ark_bls12_381::Fr,
    shared_secret: &crate::bls12_381::field::Bls12381Fr,
    ephemeral_key: &ark_bls12_381::G1Affine,
) -> (ark_bls12_381::Fr, ark_bls12_381::Fr) {
    let (ks_amount, ks_token) = pads(shared_secret, ephemeral_key);
    (encrypted_amount - ks_amount, encrypted_token - ks_token)
}

#[cfg(all(test, feature = "poseidon-bls12-381"))]
mod tests;
