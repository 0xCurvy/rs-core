//! The note-data cipher over the BLS12-381 scalar field: an additive field
//! one-time pad.
//!
//! The encrypted amount and token are two public field signals, each below the
//! scalar-field modulus `r`, so there is no room for an AEAD tag or IV. An
//! AES-256-CTR keystream is added into each value in the field:
//!
//! ```text
//! enc = (value + keystream_field) mod r        dec = (enc − keystream_field) mod r
//! ```
//!
//! Integrity comes from the note commitment, which the recipient recomputes
//! from the decrypted values and compares with the on-chain note id. The
//! cipher is malleable: adding `d` to an encrypted slot adds `d` to the
//! decrypted value.
//!
//! - key = HKDF-SHA256(ikm = `BE32(sharedSecret)`, salt `"curvy/agg-note/v1"`,
//!   info `"curvy/agg-note/v1:amount+token"`), 32 bytes
//! - counter block = `SHA-256(BE48(R.x) ‖ BE48(R.y))[0..16]`, used as a 64-bit
//!   big-endian counter (`Ctr64BE`, WebCrypto `AES-CTR` with `length: 64`)
//! - keystream = AES-256-CTR applied to 64 zero bytes; bytes `0..32` pad the
//!   amount and bytes `32..64` the token, each read as a big-endian integer
//!   and reduced modulo `r`
//!
//! Each keystream word is a uniform 256-bit integer reduced modulo `r`, which
//! is below `2^255`: about 20.8% of residues (those below `2^256 mod r`) have
//! three 256-bit preimages and the rest two, so the pad is not uniform in the
//! field.
//!
//! # Key material
//!
//! | Input | Type | Packing |
//! |---|---|---|
//! | shared secret | [`Bls12381Fr`](super::field::Bls12381Fr): the note's shared secret [`super::stealth::shared_secret`] | its canonical value as 32 big-endian bytes, [`SHARED_SECRET_BYTES`] |
//! | ephemeral key | [`G1Affine`](ark_bls12_381::G1Affine): the announcement `R` of [`super::stealth`] | each coordinate as 48 big-endian bytes, [`EPHEMERAL_COORDINATE_BYTES`] |
//!
//! The shared secret is the one value that the note's owner hash and nullifier
//! take. Both functions are infallible: a field element and a point of the
//! curve's coordinate field always pack. They do not check that the ephemeral
//! key is in the prime-order subgroup; a caller passes a validated point. A note
//! in a witness carries `R` as the two limbs of
//! [`super::witness::encode_ephemeral_key`], and
//! [`super::witness::decode_ephemeral_key`] returns the validated point.

pub use crate::stealth_bls12_381::cipher::{
    EPHEMERAL_COORDINATE_BYTES, EncryptedAmountToken, SHARED_SECRET_BYTES, decrypt_amount_token,
    encrypt_amount_token,
};
