//! BLS12-381 hashing, Jubjub EdDSA, note-cipher and stealth-addressing exports.
//!
//! Every field element is a canonical decimal below the BLS12-381 scalar
//! modulus, every G1 coordinate a canonical decimal below the base-field modulus,
//! and every Jubjub scalar a canonical decimal below the subgroup order. A
//! non-canonical, over-long or out-of-range decimal fails the call; nothing is
//! reduced.

use std::ffi::{c_char, c_int};

use curvy_core::bls12_381::cipher::{decrypt_amount_token, encrypt_amount_token};
use curvy_core::bls12_381::eddsa::{
    ScalarSigningKey, SeedNoteSigner, Signature, message_from_dec, verify,
};
use curvy_core::bls12_381::field::{Bls12381Fr, Fr, fr_to_dec};
use curvy_core::bls12_381::stealth::{
    g1_point_from_dec, g1_point_to_dec, is_valid_bls12_381_g1_point, padding_announcement,
    shared_secret,
};
use curvy_core::bls12_381::witness::{decode_ephemeral_key, encode_ephemeral_key};
use curvy_core::jubjub::{JubjubPoint, JubjubScalar};

use super::Bls12381;
use crate::abi::{
    CurvyStatus, failed, guard, guard_bool, guard_result, invalid, null_output, set_last_error,
    str_in, str_vec_out,
};
use crate::curve::Curve;
use crate::ops;

// Hashing

/// Poseidon hash of 1 to 16 field elements, as a decimal.
///
/// Every input is a canonical decimal below the scalar modulus.
///
/// # Safety
/// `inputs_json` must be a NUL-terminated JSON array of decimal strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_poseidon(
    inputs_json: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    unsafe { ops::hash::poseidon::<Bls12381>(inputs_json, out) }
}

/// Binds calldata words the way the aggregator's bound circuits and contract
/// do, as the proof's public signals `[commitment, y, x]`.
///
/// Words must be canonical decimals below the scalar modulus: a word and that
/// word plus the modulus are one value to the proof but two to the contract.
/// At most 8,192 words.
///
/// # Safety
/// `words_json` must be a NUL-terminated JSON array of decimal strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_bind_calldata(
    words_json: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    unsafe { ops::hash::bind_calldata_words::<Bls12381>(words_json, out) }
}

/// `Poseidon([pub.x, pub.y, sharedSecret])` of three canonical field-element
/// decimals.
///
/// # Safety
/// All pointers must be NUL-terminated UTF-8 decimal strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_owner_hash(
    pub_x: *const c_char,
    pub_y: *const c_char,
    shared_secret: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    unsafe { ops::hash::owner_hash::<Bls12381>(pub_x, pub_y, shared_secret, out) }
}

/// `Poseidon([ownerHash, amount, token])` of three canonical field-element
/// decimals.
///
/// # Safety
/// All pointers must be NUL-terminated UTF-8 decimal strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_note_id(
    owner_hash: *const c_char,
    amount: *const c_char,
    token: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    unsafe { ops::hash::note_id::<Bls12381>(owner_hash, amount, token, out) }
}

/// `Poseidon([sharedSecret, pub.x, pub.y])` of three canonical field-element
/// decimals.
///
/// # Safety
/// All pointers must be NUL-terminated UTF-8 decimal strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_nullifier(
    shared_secret: *const c_char,
    pub_x: *const c_char,
    pub_y: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    unsafe { ops::hash::nullifier::<Bls12381>(shared_secret, pub_x, pub_y, out) }
}

// Jubjub and EdDSA

/// The signature as `[R8.x, R8.y, S]` decimals.
fn signature_values(signature: &Signature) -> Vec<String> {
    signature.to_dec().into()
}

/// The Jubjub public key as `[x, y]` decimals.
fn public_key_values(public_key: JubjubPoint) -> Vec<String> {
    let (x, y) = public_key.to_dec();
    vec![x, y]
}

/// `[x, y]`, the Jubjub public key of a seed given as 32 bytes of unprefixed hex.
///
/// # Safety
/// `private_key_hex` must be a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_pub_from_private_key(
    private_key_hex: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let hex = match unsafe { str_in(private_key_hex) } {
            Ok(value) => value,
            Err(status) => return status,
        };
        let signer = match SeedNoteSigner::new(hex) {
            Ok(signer) => signer,
            Err(error) => {
                set_last_error(format!("invalid EdDSA private key: {error}"));
                return CurvyStatus::InvalidArgument;
            }
        };
        str_vec_out(public_key_values(*signer.verifying_key()), out)
    })
}

/// `[x, y] = scalar * G` for a canonical non-zero scalar below the Jubjub
/// subgroup order, without seed derivation.
///
/// # Safety
/// `scalar` must be a NUL-terminated UTF-8 decimal string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_pub_from_scalar(
    scalar: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard_result(
        || {
            let scalar = unsafe { str_in(scalar) }.map_err(|_| invalid("invalid scalar string"))?;
            let key = ScalarSigningKey::from_decimal(scalar).map_err(invalid)?;
            Ok(public_key_values(*key.verifying_key()))
        },
        |values| str_vec_out(values, out),
    )
}

/// EdDSA-Poseidon signature `[R8.x, R8.y, S]` over a canonical field-element
/// message from a seed given as 32 bytes of unprefixed hex.
///
/// # Safety
/// Both pointers must be NUL-terminated UTF-8 strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_sign(
    message: *const c_char,
    private_key_hex: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let (message, hex) = match unsafe { (str_in(message), str_in(private_key_hex)) } {
            (Ok(message), Ok(hex)) => (message, hex),
            _ => return CurvyStatus::InvalidArgument,
        };
        let message = checked!(message_from_dec(message));
        let signer = match SeedNoteSigner::new(hex) {
            Ok(signer) => signer,
            Err(error) => {
                set_last_error(format!("invalid EdDSA private key: {error}"));
                return CurvyStatus::InvalidArgument;
            }
        };
        match signer.sign(message) {
            Ok(signature) => str_vec_out(signature_values(&signature), out),
            Err(error) => {
                set_last_error(error.to_string());
                CurvyStatus::Error
            }
        }
    })
}

/// Direct-scalar signature `[R8.x, R8.y, S]` over a canonical field-element
/// message with a canonical non-zero scalar below the Jubjub subgroup order.
///
/// # Safety
/// Both pointers must be NUL-terminated UTF-8 decimal strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_sign_with_scalar(
    message: *const c_char,
    scalar: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard_result(
        || {
            let (message, scalar) = unsafe { (str_in(message), str_in(scalar)) };
            let message = message.map_err(|_| invalid("invalid message string"))?;
            let scalar = scalar.map_err(|_| invalid("invalid scalar string"))?;
            let message = message_from_dec(message).map_err(invalid)?;
            let key = ScalarSigningKey::from_decimal(scalar).map_err(invalid)?;
            let signature = key.sign(message).map_err(failed)?;
            Ok(signature_values(&signature))
        },
        |values| str_vec_out(values, out),
    )
}

/// Verifies a signature of either signer.
///
/// Malformed or non-canonical inputs are an error, as is a public key or `R8`
/// that is off the curve, outside the prime-order subgroup or the identity; a
/// well-formed but invalid signature writes `0` and returns `Ok`.
///
/// # Safety
/// All pointers must be NUL-terminated UTF-8 decimal strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_verify_signature(
    message: *const c_char,
    public_x: *const c_char,
    public_y: *const c_char,
    r8_x: *const c_char,
    r8_y: *const c_char,
    s: *const c_char,
    out: *mut c_int,
) -> CurvyStatus {
    guard_result(
        || {
            let read = |ptr| unsafe { str_in(ptr) }.map_err(|_| invalid("invalid string"));
            let message = message_from_dec(read(message)?).map_err(invalid)?;
            let public =
                JubjubPoint::try_from_dec(read(public_x)?, read(public_y)?).map_err(invalid)?;
            let r8 = JubjubPoint::try_from_dec(read(r8_x)?, read(r8_y)?).map_err(invalid)?;
            let s = JubjubScalar::try_from_dec(read(s)?).map_err(invalid)?;
            let signature = Signature::new(r8, s).map_err(invalid)?;
            Ok(verify(message, &signature, &public))
        },
        |valid| {
            if out.is_null() {
                return null_output();
            }
            unsafe { std::ptr::write_unaligned(out, c_int::from(valid)) };
            CurvyStatus::Ok
        },
    )
}

// G1 points

/// Returns `1` when `point` is `"X.Y"`: canonical decimal coordinates of a
/// BLS12-381 G1 point that is on the curve, in the prime-order subgroup and not
/// the identity, and `0` for any other input.
///
/// # Safety
/// `point` must be a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_is_valid_g1_point(point: *const c_char) -> c_int {
    guard_bool(|| {
        unsafe { str_in(point) }
            .map(is_valid_bls12_381_g1_point)
            .unwrap_or(false)
    })
}

// Note cipher

/// Maps `(amount, token)` to `[encryptedAmount, encryptedToken]`.
///
/// `amount`, `token` and `shared_secret` are canonical decimals below the scalar
/// modulus, and `(ephemeral_key_x, ephemeral_key_y)` is a G1 point: the
/// announcement `R` of `curvy_bls12_381_send`.
///
/// # Safety
/// All pointers must be NUL-terminated UTF-8 decimal strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_encrypt_amount_token(
    amount: *const c_char,
    token: *const c_char,
    shared_secret: *const c_char,
    ephemeral_key_x: *const c_char,
    ephemeral_key_y: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let read = |ptr| unsafe { str_in(ptr) };
        let (Ok(amount), Ok(token), Ok(secret), Ok(ex), Ok(ey)) = (
            read(amount),
            read(token),
            read(shared_secret),
            read(ephemeral_key_x),
            read(ephemeral_key_y),
        ) else {
            return CurvyStatus::InvalidArgument;
        };
        let encrypted = encrypt_amount_token(
            checked!(Bls12381::field_input(amount)),
            checked!(Bls12381::field_input(token)),
            &checked!(Bls12381Fr::try_from_dec(secret)),
            &checked!(g1_point_from_dec(ex, ey)),
        );
        str_vec_out(
            vec![
                fr_to_dec(&encrypted.encrypted_amount),
                fr_to_dec(&encrypted.encrypted_token),
            ],
            out,
        )
    })
}

/// Maps `(encryptedAmount, encryptedToken)` to `[amount, token]`. The arguments
/// are those of `curvy_bls12_381_encrypt_amount_token`.
///
/// # Safety
/// All pointers must be NUL-terminated UTF-8 decimal strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_decrypt_amount_token(
    encrypted_amount: *const c_char,
    encrypted_token: *const c_char,
    shared_secret: *const c_char,
    ephemeral_key_x: *const c_char,
    ephemeral_key_y: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(|| {
        let read = |ptr| unsafe { str_in(ptr) };
        let (Ok(amount), Ok(token), Ok(secret), Ok(ex), Ok(ey)) = (
            read(encrypted_amount),
            read(encrypted_token),
            read(shared_secret),
            read(ephemeral_key_x),
            read(ephemeral_key_y),
        ) else {
            return CurvyStatus::InvalidArgument;
        };
        let (amount, token) = decrypt_amount_token(
            checked!(Bls12381::field_input(amount)),
            checked!(Bls12381::field_input(token)),
            &checked!(Bls12381Fr::try_from_dec(secret)),
            &checked!(g1_point_from_dec(ex, ey)),
        );
        str_vec_out(vec![fr_to_dec(&amount), fr_to_dec(&token)], out)
    })
}

// Stealth addressing

/// Fresh random meta-keys `[k, v, K, V]`: private keys as 64 hex digits, `K` on
/// secp256k1 and `V` in G1 as `"X.Y"`.
#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_new_meta(out: *mut *mut c_char) -> CurvyStatus {
    ops::stealth::new_meta::<Bls12381>(out)
}

/// Public meta-keys `[k, v, K, V]` for the given private spend/view keys, each
/// 32 bytes of unprefixed canonical non-zero hex.
///
/// # Safety
/// Both pointers must be NUL-terminated UTF-8 strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_get_meta(
    k: *const c_char,
    v: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    unsafe { ops::stealth::get_meta::<Bls12381>(k, v, out) }
}

/// Announces a payment to `(K, V)` as `[r, R, viewTag, spendingPubKey]`. `R` is
/// the G1 ephemeral key of the note.
///
/// # Safety
/// Both pointers must be NUL-terminated UTF-8 strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_send(
    big_k: *const c_char,
    big_v: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    unsafe { ops::stealth::send::<Bls12381>(big_k, big_v, out) }
}

/// `[R, viewTag]` of a note that has no recipient, such as the padding of an
/// aggregation's unused outputs: a random G1 point `R` as `"X.Y"` and a
/// two-character view tag, in the form `curvy_bls12_381_send` returns those two
/// values. A padding note takes both `R` and the view tag from it. Takes no
/// input; every call returns a fresh announcement.
#[unsafe(no_mangle)]
pub extern "C" fn curvy_bls12_381_padding_announcement(out: *mut *mut c_char) -> CurvyStatus {
    guard_result(
        || {
            let padding = padding_announcement().map_err(failed)?;
            Ok(vec![padding.big_r, padding.view_tag])
        },
        |values| str_vec_out(values, out),
    )
}

/// Returns `[index, spendingPubKey, spendingPrivKey, ...]`.
///
/// Matches are candidates because the two-character view tag admits false
/// positives. A malformed announcement is a non-match.
///
/// # Safety
/// `k`/`v` must be NUL-terminated strings; `rs_json`/`view_tags_json` must be
/// NUL-terminated JSON arrays of strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_scan(
    k: *const c_char,
    v: *const c_char,
    rs_json: *const c_char,
    view_tags_json: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    unsafe { ops::stealth::scan::<Bls12381>(k, v, rs_json, view_tags_json, out) }
}

/// Returns `[index, spendingPubKey, ...]` for view-only scanning.
///
/// # Safety
/// See [`curvy_bls12_381_scan`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_viewer_scan(
    v: *const c_char,
    big_k: *const c_char,
    rs_json: *const c_char,
    view_tags_json: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    unsafe { ops::stealth::viewer_scan::<Bls12381>(v, big_k, rs_json, view_tags_json, out) }
}

/// The note's shared secret from its one-time spending public key
/// (`"X.Y"` on secp256k1, as `curvy_bls12_381_send` and the scans return it): the
/// secp256k1 x coordinate reduced modulo the scalar modulus, as a decimal. The
/// note's owner hash, nullifier and cipher take this value.
///
/// # Safety
/// `spending_pub_key` must be a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_shared_secret(
    spending_pub_key: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard_result(
        || {
            let key = unsafe { str_in(spending_pub_key) }
                .map_err(|_| invalid("invalid spending public key string"))?;
            Ok(shared_secret(key).map_err(invalid)?.to_dec())
        },
        |secret| crate::abi::string_out(secret, out),
    )
}

/// `[hi, lo]`, the two witness slots of a G1 ephemeral key `(x, y)`: the
/// 48-byte compressed encoding of the point split into two 24-byte big-endian
/// limbs, as decimals. The point must be on the curve, in the prime-order
/// subgroup and not the identity.
///
/// # Safety
/// Both pointers must be NUL-terminated UTF-8 decimal strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_encode_ephemeral_key(
    x: *const c_char,
    y: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard_result(
        || {
            let (x, y) = unsafe { (str_in(x), str_in(y)) };
            let x = x.map_err(|_| invalid("invalid x coordinate string"))?;
            let y = y.map_err(|_| invalid("invalid y coordinate string"))?;
            let point = g1_point_from_dec(x, y).map_err(invalid)?;
            let (hi, lo) = encode_ephemeral_key(&point).map_err(invalid)?;
            Ok(vec![fr_to_dec(&hi), fr_to_dec(&lo)])
        },
        |values| str_vec_out(values, out),
    )
}

/// `[x, y]`, the G1 ephemeral key of the witness slots `(hi, lo)`, as decimals.
/// The slots are canonical decimals below `2^192` that encode a compressed point
/// in the prime-order subgroup that is not the identity.
///
/// # Safety
/// Both pointers must be NUL-terminated UTF-8 decimal strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_bls12_381_decode_ephemeral_key(
    hi: *const c_char,
    lo: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard_result(
        || {
            let (hi, lo) = unsafe { (str_in(hi), str_in(lo)) };
            let hi = hi.map_err(|_| invalid("invalid hi limb string"))?;
            let lo = lo.map_err(|_| invalid("invalid lo limb string"))?;
            let limbs: (Fr, Fr) = (
                Bls12381::field_input(hi).map_err(invalid)?,
                Bls12381::field_input(lo).map_err(invalid)?,
            );
            let point = decode_ephemeral_key(limbs).map_err(invalid)?;
            let (x, y) = g1_point_to_dec(&point)
                .ok_or_else(|| failed("the decoded ephemeral key is the identity"))?;
            Ok(vec![x, y])
        },
        |values| str_vec_out(values, out),
    )
}
