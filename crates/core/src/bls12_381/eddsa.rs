//! EdDSA-Poseidon over Jubjub, feature `bls12-381`.
//!
//! Signatures verify in the BLS12-381 `EdDSAPoseidonVerifier` circuit, whose
//! equation is `S·G = R8 + h·(8·A)` with `h = Poseidon(R8.x, R8.y, A.x, A.y, M)`
//! over the BLS12-381 scalar field `r` ([`crate::poseidon_bls12_381`]), `G` the
//! generator [`JubjubPoint::generator`](crate::jubjub::JubjubPoint::generator)
//! and `l` the order of the prime-order subgroup of [`crate::jubjub`]. `r` is
//! also the modulus of the Jubjub base field, the field of the point
//! coordinates.
//!
//! # Scheme
//!
//! ```text
//! H(tag, data) = BLAKE2b-512(len(tag) as one byte ‖ tag ‖ data)
//!
//! s      = LE(H("curvy.eddsa.jubjub.v1.scalar", seed)) mod l    secret scalar, refused if 0
//! prefix = H("curvy.eddsa.jubjub.v1.prefix", seed)              64 bytes
//! A      = s·G                                                  public key
//! n      = LE(BLAKE2b-512(prefix ‖ LE32(M))) mod l              nonce, refused if 0
//! R8     = n·G
//! h      = Poseidon(R8.x, R8.y, A.x, A.y, M)
//! c      = 8·h mod l
//! S      = (n + c·s) mod l                                      signature (R8, S)
//!
//! verify: S < l, A in the prime-order subgroup and not the identity,
//!         R8 in the prime-order subgroup and not the identity,
//!         S·G = R8 + c·A
//! ```
//!
//! - The seed is 32 bytes. The message `M` is a field element below `r`, and
//!   `LE32(M)` is its 32-byte little-endian encoding.
//! - Keys carry no clamping, pruning or shift: `A = s·G` and the factor 8 sits
//!   in the response, so a group signature with challenge `8·h mod l` (FROST)
//!   satisfies the same equation.
//! - The subgroup check on `A` leaves one public key per secret scalar. Without
//!   it, `A + T` for a point `T` of order 2, 4 or 8 would verify for the owner of
//!   `A`, since `8·(A + T) = 8·A`. [`JubjubPoint`](crate::jubjub::JubjubPoint) values are
//!   subgroup-checked when parsed, and [`verify_affine`] checks raw coordinates.
//! - [`verify`] also refuses `R8` equal to the identity. No signer emits it
//!   (the nonce is non-zero), and the circuit equation accepts it only for a
//!   signature that discloses the secret scalar.
//!
//! # Encodings
//!
//! - A point is 32 bytes, Zcash/ZIP 216
//!   ([`JubjubPoint::to_bytes`](crate::jubjub::JubjubPoint::to_bytes)).
//! - [`Signature::to_bytes`] is 64 bytes: the encoding of `R8`, then `S` as 32
//!   little-endian bytes. [`Signature::from_bytes`] refuses a non-canonical
//!   point, a point outside the subgroup, the identity and `S ≥ l`.
//! - [`Signature::to_dec`] is the canonical decimal triple `[R8.x, R8.y, S]`;
//!   [`Signature::to_witness_dec`] is `[S, R8.x, R8.y]`. Decimals are ASCII
//!   digits without a leading zero.
//!
//! # Signers
//!
//! [`NoteSigner`] is the source of a public key and signatures over a message
//! `M` that the caller has already hashed. Two implementations:
//!
//! - [`SeedNoteSigner`]: a 32-byte seed with the key and nonce derivation above.
//! - [`ScalarSigningKey`]: a stored canonical secret scalar `s` in `[1, l)`. The
//!   nonce is `n = LE(HMAC-SHA512(key = LE32(s), "CURVY_JUBJUB_SCALAR_NONCE_V1"
//!   ‖ LE32(A.x) ‖ LE32(A.y) ‖ LE32(M) ‖ BE4(counter))) mod l`, with `BE4` the
//!   counter as 4 big-endian bytes, taking the first counter from 0 whose
//!   512-bit digest is below the largest multiple of `l` that fits in 512 bits
//!   and whose reduction is non-zero. The response and verification are the
//!   scheme above.
//!
//! Both signers verify the signature before returning it. The aggregation and
//! withdrawal builders of [`super::witness`] take a [`NoteSigner`].
//!
//! # Secrets
//!
//! `A = s·G` and `R8 = n·G` use
//! [`JubjubSecretScalar::public_key`](crate::jubjub::JubjubSecretScalar::public_key),
//! which runs in constant time. The reduction modulo `l`, the response
//! `n + c·s` and the HMAC use fixed-width arithmetic.
//!
//! A [`SeedNoteSigner`] holds its seed, and a [`JubjubSecretScalar`](crate::jubjub::JubjubSecretScalar)
//! (the secret scalar of a [`ScalarSigningKey`], a nonce) holds its bytes, in a
//! heap allocation of its own: moving the owner moves a pointer and leaves no
//! copy of the bytes on the stack. [`SeedNoteSigner::from_bytes`],
//! [`ScalarSigningKey::from_le_bytes`] and
//! [`JubjubSecretScalar::try_from_le_bytes`](crate::jubjub::JubjubSecretScalar::try_from_le_bytes)
//! borrow the caller's array, and the hex and decimal parsers write into
//! zeroizing storage.
//!
//! Cleared: the seed of a [`SeedNoteSigner`] and the scalar of a
//! [`ScalarSigningKey`] when the signer is dropped; the hashes, prefixes,
//! scalars, nonces, HMAC key blocks and Montgomery-form values of the response
//! (`n`, `s`, `c·s`, `n + c·s`) when they leave scope; the SHA-512 state of the
//! HMAC when it is dropped; the chaining value and block buffer of the BLAKE2b
//! hasher after each seed, prefix and nonce hash.
//!
//! Not cleared:
//!
//! - the working variables of the BLAKE2b and SHA-512 compression functions;
//! - the array or string a caller passes to [`SeedNoteSigner::new`],
//!   [`SeedNoteSigner::from_bytes`], [`ScalarSigningKey::from_decimal`],
//!   [`ScalarSigningKey::from_le_bytes`] or the
//!   [`JubjubSecretScalar`](crate::jubjub::JubjubSecretScalar) parsers, which
//!   the caller clears;
//! - the copies that [`JubjubSecretScalar::to_le_32`](crate::jubjub::JubjubSecretScalar::to_le_32)
//!   and [`to_dec`](crate::jubjub::JubjubSecretScalar::to_dec) return, and the
//!   `BigUint` that
//!   [`try_from_biguint`](crate::jubjub::JubjubSecretScalar::try_from_biguint)
//!   takes;
//! - the temporaries of `crypto-bigint`: the integers and byte arrays returned
//!   by `retrieve` and `to_le_bytes`, and the scratch of Montgomery
//!   multiplication and reduction.
//!
//! Public values (points, `h`, `c`, `S`) and verification are variable-time.
//!
//! # Example
//!
//! ```
//! use curvy_core::bls12_381::eddsa::{derive_public_key, sign, verify};
//! use curvy_core::bls12_381::field::Fr;
//!
//! let seed = [7_u8; 32];
//! let public_key = derive_public_key(&seed)?;
//! let message = Fr::from(42_u64);
//! let signature = sign(&seed, message)?;
//! assert!(verify(message, &signature, &public_key));
//! assert!(!verify(Fr::from(43_u64), &signature, &public_key));
//! # Ok::<(), curvy_core::bls12_381::eddsa::EddsaJubjubError>(())
//! ```

pub use crate::eddsa_jubjub::{
    EddsaJubjubError, NONCE_PREFIX_TAG, NoteSigner, SCALAR_NONCE_LABEL, SECRET_SCALAR_TAG,
    SEED_LEN, SIGNATURE_BYTES_LEN, ScalarSigningKey, SeedNoteSigner, Signature, derive_public_key,
    derive_secret_scalar, message_from_dec, message_from_le_bytes, message_to_dec,
    public_key_from_bytes, sign, verify, verify_affine,
};
