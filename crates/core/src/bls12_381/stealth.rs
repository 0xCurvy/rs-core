//! Stealth addressing over BLS12-381.
//!
//! Spending keys live on secp256k1; viewing keys, ephemeral keys and
//! announcements live in BLS12-381 G1 (`y² = x³ + 4` over the 381-bit base
//! field `q`, prime subgroup order `ℓ`, cofactor
//! `76329603384216526031706109802092473003`).
//!
//! | Function | Does |
//! |---|---|
//! | [`new_meta`], [`get_meta`] | generate a meta-key pair `(k, v, K, V)`, derive the public keys `(K, V)` from `(k, v)` |
//! | [`send`], [`send_with_r`] | announce a payment to `(K, V)`: `R`, the view tag and the one-time spending public key |
//! | [`padding_announcement`] | `R` and a view tag for a note that has no recipient |
//! | [`scan`] | the recipient's scan with `(k, v)`: matches with the spending public and private keys |
//! | [`viewer_scan`] | a viewer's scan with `v` and the spend public key: spending public keys only |
//! | [`shared_secret`] | the note's shared secret from the one-time spending public key |
//! | [`g1_point_from_dec`], [`g1_point_to_dec`] | read and write a G1 point as decimal coordinates |
//! | [`is_valid_bls12_381_g1_point`], [`is_valid_secp256k1_point`] | validate an `"X.Y"` point |
//!
//! ## Derivations
//!
//! With `G` the secp256k1 generator, `G1` and `G2` the standard BLS12-381
//! generators (arkworks' `ark_bls12_381`), `n` the secp256k1 group order and
//! `e` the reduced optimal-ate pairing `Bls12_381::pairing`:
//!
//! | Quantity | Definition |
//! |---|---|
//! | Meta keys | `K = k·G`, `V = v·G1`, for `k` in `[1, n)` and `v` in `[1, ℓ)` |
//! | Ephemeral | `R = r·G1`, for `r` in `[1, ℓ)` |
//! | Shared point | `rV = r·V = v·R` |
//! | Secret | `secret = e(rV, G2)`, an element of `Fq12` |
//! | Scalar | `b = secret.c0.c0.c0 mod n` |
//! | Spending public key | `b·K` |
//! | Spending private key | `k·b mod n` |
//! | View tag | the first two characters of the lowercase hexadecimal form of `rV.x`, without leading zeros or prefix |
//!
//! `secret.c0.c0.c0` is the coefficient of the basis element `1` in
//! arkworks' `Fq12 = Fq6[w]/(w² − v)`, `Fq6 = Fq2[v]/(v³ − (u + 1))`,
//! `Fq2 = Fq[u]/(u² + 1)`: an integer in `[0, q)` that is then reduced
//! modulo `n`.
//!
//! `Bls12_381::pairing` is the optimal-ate Miller loop `f` followed by the final
//! exponentiation `f^(3·(q¹² − 1)/ℓ)`: the cube of the reduced pairing.
//! zkcrypto `bls12_381` and `blst` return the same element coordinate by
//! coordinate. An implementation that exponentiates by `(q¹² − 1)/ℓ` obtains a
//! different element and a different `b`.
//!
//! The view tag is taken over the integer `rV.x` (up to 96 hexadecimal
//! digits), not over its fixed-width 48-byte encoding. The tag of an `x` whose
//! hexadecimal form is a single digit has one character and never matches an
//! announcement tag. An announcement tag matches only when its first two bytes
//! equal the computed tag, so uppercase hexadecimal never matches.
//!
//! A tag is two characters of unpadded hexadecimal, so there are 240 tags and
//! their distribution is skewed: the first digit of `x` is `1` for the 38.5% of
//! `x` that have 96 digits. The chance that a foreign announcement carries a
//! recipient's tag is about 1/55, not 1/256. A tag match is a candidate; the note
//! commitment confirms it.
//!
//! The announcements `R` and `−R` (equal `x`, opposite `y`) have the same view
//! tag and the same spending public and private keys: `e(−rV, G2)` is the
//! inverse of `e(rV, G2)`, and the two elements have the same `secret.c0`. One
//! note therefore has two announcement encodings.
//!
//! ## Boundary formats
//!
//! | Value | Format |
//! |---|---|
//! | G1 and secp256k1 points | `"X.Y"`, canonical unsigned decimals (no sign, whitespace or leading zero), each below the field modulus |
//! | Private keys `k`, `v` | exactly 32 bytes of unprefixed big-endian hex, canonical (below the group order), non-zero |
//! | Ephemeral scalar `r` | canonical unsigned decimal in `[1, ℓ)` |
//! | Spending private key output | `"0x"` and 64 lowercase hex digits |
//!
//! ## Validation
//!
//! Every parsed G1 point is checked to be on the curve, in the prime-order
//! subgroup, and not the identity, so off-curve points, the identity and
//! points of order dividing the cofactor are refused as `send` inputs and
//! skipped as announcements. Own-key problems are errors; a bad announcement
//! in [`scan`] and [`viewer_scan`] is a non-match. A match is a candidate: the
//! caller's note-commitment recompute confirms ownership.
//!
//! With the `parallel` feature [`scan`] and [`viewer_scan`] fan the
//! announcements out over rayon; the matches and their order are the same.
//!
//! ## Note shared secret
//!
//! The shared secret of a note is one value: `x mod r`, where `x` is the
//! secp256k1 x coordinate of the one-time spending public key `b·K` and `r` the
//! BLS12-381 scalar-field modulus. [`shared_secret`] computes it from the
//! `"X.Y"` spending public key that [`send`], [`scan`] and [`viewer_scan`]
//! return. Sender and recipient obtain the same value, and the note's owner
//! hash, its nullifier and [`super::cipher`] all take it.
//!
//! ## Padding
//!
//! [`padding_announcement`] returns the `R` and view tag of a note that has no
//! recipient: `R = r·G1` and the view tag of `t·G1` for independent random `r`
//! and `t`. They are distributed as the output of [`send`] to a random
//! recipient, so a padding note that carries both is not recognizable by them.
//!
//! ## Notes
//!
//! The announcement `R` is the ephemeral key of a note: [`super::cipher`]
//! encrypts the note's amount and token under it, and
//! [`super::witness::encode_ephemeral_key`] places it in a witness.

pub use crate::stealth_bls12_381::{
    PaddingAnnouncement, ScanMatch, SendOutput, StealthError, ViewerMatch, g1_point_from_dec,
    g1_point_to_dec, get_meta, is_valid_bls12_381_g1_point, is_valid_secp256k1_point, new_meta,
    padding_announcement, scan, send, send_with_r, shared_secret, viewer_scan,
};
