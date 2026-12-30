//! BN254 hashing, BabyJubJub and EdDSA, note-cipher and stealth-addressing
//! exports.

use std::ffi::{c_char, c_int};

use curvy_core::babyjubjub::{BabyJubPoint, BabyJubScalar};
use curvy_core::cipher::{decrypt_amount_token, encrypt_amount_token};
use curvy_core::eddsa::{
    ScalarSignature, ScalarSigningKey, ephemeral_pub_key_bytes, pub_from_private_key_hex, sign_hex,
    verify_scalar_compat,
};
use curvy_core::encoding::{try_dec_to_le_32, try_dec_to_u256};
use curvy_core::field::{Bn254Fr, Fr, fr_to_dec};
use curvy_core::hash_utils::sha256_bigint as core_sha256_bigint;
use curvy_core::{note, stealth};

use super::Bn254;
use crate::abi::{
    CurvyStatus, failed, guard, guard_bool, guard_result, invalid, str_in, str_vec_in, str_vec_out,
    string_out, write_out,
};
use crate::curve::Curve;
use crate::ops;

// Hashing

/// # Safety
/// `inputs_json` must be a NUL-terminated JSON array of decimal strings.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_poseidon(
    inputs_json: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    // SAFETY: this function's contract is that of the body it calls.
    unsafe { ops::hash::poseidon::<Bn254>(inputs_json, out) }
}

/// Binds calldata words the way the aggregator's bound circuits and contract
/// do, as the proof's public signals `[commitment, y, x]`.
///
/// Words must be canonical decimals below the field modulus: a word and that
/// word plus the modulus are one value to the proof but two to the contract.
/// At most 8,192 words.
///
/// # Safety
/// `words_json` must be a NUL-terminated JSON array of decimal strings.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_bind_calldata(
    words_json: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    // SAFETY: this function's contract is that of the body it calls.
    unsafe { ops::hash::bind_calldata_words::<Bn254>(words_json, out) }
}

/// Hashes three field decimals with `hash`.
///
/// # Safety
/// All pointers must be NUL-terminated UTF-8 decimal strings.
unsafe fn hash_three(
    inputs: [*const c_char; 3],
    out: *mut *mut c_char,
    hash: impl FnOnce([Fr; 3]) -> Fr,
) -> CurvyStatus {
    guard(out, || {
        let mut elements = [Fr::from(0_u64); 3];
        for (element, input) in elements.iter_mut().zip(inputs) {
            // SAFETY: the caller's pointers, valid as `# Safety` states.
            let Ok(text) = (unsafe { str_in(input) }) else {
                return CurvyStatus::InvalidArgument;
            };
            *element = checked!(Bn254::field_input(text));
        }
        string_out(fr_to_dec(&hash(elements)), out)
    })
}

/// # Safety
/// All pointers must be NUL-terminated UTF-8 decimal strings.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_owner_hash(
    pub_x: *const c_char,
    pub_y: *const c_char,
    shared_secret: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    // SAFETY: this function's contract is that of the body it calls.
    unsafe {
        hash_three([pub_x, pub_y, shared_secret], out, |[x, y, secret]| {
            note::owner_hash((x, y), secret)
        })
    }
}

/// # Safety
/// All pointers must be NUL-terminated UTF-8 decimal strings.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_note_id(
    owner_hash: *const c_char,
    amount: *const c_char,
    token: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    // SAFETY: this function's contract is that of the body it calls.
    unsafe {
        hash_three(
            [owner_hash, amount, token],
            out,
            |[owner, amount, token]| note::note_id(owner, amount, token),
        )
    }
}

/// # Safety
/// All pointers must be NUL-terminated UTF-8 decimal strings.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_nullifier(
    shared_secret: *const c_char,
    pub_x: *const c_char,
    pub_y: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    // SAFETY: this function's contract is that of the body it calls.
    unsafe {
        hash_three([shared_secret, pub_x, pub_y], out, |[secret, x, y]| {
            note::nullifier(secret, (x, y))
        })
    }
}

/// Hashes raw 256-bit decimal inputs without field reduction.
///
/// # Safety
/// `inputs_json` must be a NUL-terminated JSON array of decimal strings.
#[deprecated(note = "used by BN254 only, which is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_sha256_bigint(
    inputs_json: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(out, || {
        // SAFETY: the caller's pointers, valid as `# Safety` states.
        let inputs = match unsafe { str_vec_in(inputs_json) } {
            Ok(values) => values,
            Err(status) => return status,
        };
        let integers = checked!(
            inputs
                .iter()
                .map(|value| try_dec_to_u256(value))
                .collect::<Result<Vec<_>, _>>()
        );
        string_out(core_sha256_bigint(&integers).to_string(), out)
    })
}

// BabyJubJub and EdDSA

/// `[x, y]` from a hex private key.
///
/// # Safety
/// `private_key_hex` must be a NUL-terminated UTF-8 string.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_pub_from_private_key(
    private_key_hex: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(out, || {
        // SAFETY: the caller's pointers, valid as `# Safety` states.
        let hex = match unsafe { str_in(private_key_hex) } {
            Ok(value) => value,
            Err(status) => return status,
        };
        let (x, y) = match pub_from_private_key_hex(hex) {
            Ok(point) => point,
            Err(error) => {
                crate::abi::set_last_error(format!("invalid EdDSA private key: {error}"));
                return CurvyStatus::InvalidArgument;
            }
        };
        str_vec_out(vec![fr_to_dec(&x), fr_to_dec(&y)], out)
    })
}

/// Returns `[x, y] = scalar * Base8` without seed derivation.
///
/// # Safety
/// `scalar` must be a NUL-terminated UTF-8 decimal string.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_pub_from_scalar(
    scalar: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard_result(
        out,
        || {
            // SAFETY: the caller's pointers, valid as `# Safety` states.
            let scalar = unsafe { str_in(scalar) }.map_err(|_| invalid("invalid scalar string"))?;
            let key = ScalarSigningKey::from_decimal(scalar).map_err(invalid)?;
            let public = key.verifying_key();
            Ok(vec![fr_to_dec(&public.x()), fr_to_dec(&public.y())])
        },
        |values| str_vec_out(values, out),
    )
}

/// Returns `R = scalar * Base8` as `[x, y]`.
///
/// # Safety
/// `scalar` must be a NUL-terminated UTF-8 decimal string.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_ephemeral_pub_key(
    scalar: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(out, || {
        // SAFETY: the caller's pointers, valid as `# Safety` states.
        let scalar = match unsafe { str_in(scalar) } {
            Ok(value) => value,
            Err(status) => return status,
        };
        let bytes = checked!(try_dec_to_le_32(scalar));
        let (x, y) = ephemeral_pub_key_bytes(&bytes);
        str_vec_out(vec![fr_to_dec(&x), fr_to_dec(&y)], out)
    })
}

/// EdDSA-Poseidon signature `[R8.x, R8.y, S]` from a hex private key.
///
/// # Safety
/// Both pointers must be NUL-terminated UTF-8 strings.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_sign(
    message: *const c_char,
    private_key_hex: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(out, || {
        // SAFETY: the caller's pointers, valid as `# Safety` states.
        let (message, hex) = match unsafe { (str_in(message), str_in(private_key_hex)) } {
            (Ok(message), Ok(hex)) => (message, hex),
            _ => return CurvyStatus::InvalidArgument,
        };
        let signature = match sign_hex(&checked!(try_dec_to_u256(message)), hex) {
            Ok(signature) => signature,
            Err(error) => {
                crate::abi::set_last_error(format!("invalid EdDSA private key: {error}"));
                return CurvyStatus::InvalidArgument;
            }
        };
        str_vec_out(
            vec![
                fr_to_dec(&signature.r8.0),
                fr_to_dec(&signature.r8.1),
                signature.s.to_string(),
            ],
            out,
        )
    })
}

/// Direct-scalar Curvy signature `[R8.x, R8.y, S]`.
///
/// # Safety
/// Both pointers must be NUL-terminated UTF-8 decimal strings.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_sign_with_scalar(
    message: *const c_char,
    scalar: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard_result(
        out,
        || {
            // SAFETY: the caller's pointers, valid as `# Safety` states.
            let (message, scalar) = unsafe { (str_in(message), str_in(scalar)) };
            let message = message.map_err(|_| invalid("invalid message string"))?;
            let scalar = scalar.map_err(|_| invalid("invalid scalar string"))?;
            let message = Bn254Fr::try_from_dec(message).map_err(invalid)?;
            let key = ScalarSigningKey::from_decimal(scalar).map_err(invalid)?;
            let signature = key.sign_curvy_v1(message).map_err(failed)?;
            Ok(vec![
                fr_to_dec(&signature.r8.x()),
                fr_to_dec(&signature.r8.y()),
                signature.s.to_dec(),
            ])
        },
        |values| str_vec_out(values, out),
    )
}

/// Verify a scalar-native Curvy signature.
///
/// Malformed or non-canonical inputs are an error; a well-formed but invalid
/// signature writes `0` and returns `Ok`. Conflating the two would let a
/// verification failure look like a parse failure.
///
/// # Safety
/// All pointers must be NUL-terminated UTF-8 decimal strings.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_verify_scalar_signature(
    message: *const c_char,
    public_x: *const c_char,
    public_y: *const c_char,
    r8_x: *const c_char,
    r8_y: *const c_char,
    s: *const c_char,
    out: *mut c_int,
) -> CurvyStatus {
    guard_result(
        out,
        || {
            // SAFETY: the caller's pointers, valid as `# Safety` states.
            let read = |ptr| unsafe { str_in(ptr) }.map_err(|_| invalid("invalid string"));
            let message = Bn254Fr::try_from_dec(read(message)?).map_err(invalid)?;
            let public =
                BabyJubPoint::try_from_dec(read(public_x)?, read(public_y)?).map_err(invalid)?;
            let r8 = BabyJubPoint::try_from_dec(read(r8_x)?, read(r8_y)?).map_err(invalid)?;
            let s = BabyJubScalar::try_from_dec(read(s)?).map_err(invalid)?;
            Ok(verify_scalar_compat(
                message,
                &public,
                &ScalarSignature { r8, s },
            ))
        },
        |valid| write_out(out, c_int::from(valid)),
    )
}

// Note cipher

/// Maps `(amount, token)` to `[encryptedAmount, encryptedToken]`.
///
/// # Safety
/// All pointers must be NUL-terminated UTF-8 decimal strings.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_encrypt_amount_token(
    amount: *const c_char,
    token: *const c_char,
    shared_secret: *const c_char,
    ephemeral_key_x: *const c_char,
    ephemeral_key_y: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(out, || {
        // SAFETY: the caller's pointers, valid as `# Safety` states.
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
        let out_values = encrypt_amount_token(
            checked!(Bn254::field_input(amount)),
            checked!(Bn254::field_input(token)),
            &checked!(try_dec_to_u256(secret)),
            (
                &checked!(try_dec_to_u256(ex)),
                &checked!(try_dec_to_u256(ey)),
            ),
        );
        str_vec_out(
            vec![
                fr_to_dec(&out_values.encrypted_amount),
                fr_to_dec(&out_values.encrypted_token),
            ],
            out,
        )
    })
}

/// Maps `(encryptedAmount, encryptedToken)` to `[amount, token]`.
///
/// # Safety
/// All pointers must be NUL-terminated UTF-8 decimal strings.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_decrypt_amount_token(
    encrypted_amount: *const c_char,
    encrypted_token: *const c_char,
    shared_secret: *const c_char,
    ephemeral_key_x: *const c_char,
    ephemeral_key_y: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard(out, || {
        // SAFETY: the caller's pointers, valid as `# Safety` states.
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
            checked!(Bn254::field_input(amount)),
            checked!(Bn254::field_input(token)),
            &checked!(try_dec_to_u256(secret)),
            (
                &checked!(try_dec_to_u256(ex)),
                &checked!(try_dec_to_u256(ey)),
            ),
        );
        str_vec_out(vec![fr_to_dec(&amount), fr_to_dec(&token)], out)
    })
}

// Stealth addressing

/// Fresh random meta-keys `[k, v, K, V]`.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub extern "C" fn curvy_new_meta(out: *mut *mut c_char) -> CurvyStatus {
    guard_result(
        out,
        || {
            let (k, v, big_k, big_v) = stealth::new_meta().map_err(failed)?;
            Ok(vec![k, v, big_k, big_v])
        },
        |values| str_vec_out(values, out),
    )
}

/// Public meta-keys `[k, v, K, V]` for the given private spend/view keys.
///
/// # Safety
/// Both pointers must be NUL-terminated UTF-8 strings.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_get_meta(
    k: *const c_char,
    v: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard_result(
        out,
        || {
            // SAFETY: the caller's pointers, valid as `# Safety` states.
            let (k, v) = unsafe { (str_in(k), str_in(v)) };
            let k = k.map_err(|_| invalid("invalid spend key"))?;
            let v = v.map_err(|_| invalid("invalid view key"))?;
            let (big_k, big_v) = stealth::get_meta(k, v).map_err(invalid)?;
            Ok(vec![k.to_string(), v.to_string(), big_k, big_v])
        },
        |values| str_vec_out(values, out),
    )
}

/// Announces a payment to `(K, V)` as `[r, R, viewTag, spendingPubKey]`.
///
/// # Safety
/// Both pointers must be NUL-terminated UTF-8 strings.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_send(
    big_k: *const c_char,
    big_v: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard_result(
        out,
        || {
            // SAFETY: the caller's pointers, valid as `# Safety` states.
            let (big_k, big_v) = unsafe { (str_in(big_k), str_in(big_v)) };
            let big_k = big_k.map_err(|_| invalid("invalid spend pub key"))?;
            let big_v = big_v.map_err(|_| invalid("invalid view pub key"))?;
            let (r, out) = stealth::send(big_k, big_v).map_err(|error| {
                // With both recipient keys valid, only randomness can have failed.
                if stealth::is_valid_secp256k1_point(big_k) && stealth::is_valid_bn254_point(big_v)
                {
                    failed(error)
                } else {
                    invalid(error)
                }
            })?;
            Ok(vec![r, out.big_r, out.view_tag, out.spending_pub_key])
        },
        |values| str_vec_out(values, out),
    )
}

/// Returns `[index, spendingPubKey, spendingPrivKey, ...]`.
///
/// Matches are candidates because the one-byte view tag admits false positives.
///
/// # Safety
/// `k`/`v` must be NUL-terminated strings; `rs_json`/`view_tags_json` must be
/// NUL-terminated JSON arrays of strings.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_scan(
    k: *const c_char,
    v: *const c_char,
    rs_json: *const c_char,
    view_tags_json: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard_result(
        out,
        || {
            // SAFETY: the caller's pointers, valid as `# Safety` states.
            let (k, v) = unsafe { (str_in(k), str_in(v)) };
            let k = k.map_err(|_| invalid("invalid spend key"))?;
            let v = v.map_err(|_| invalid("invalid view key"))?;
            // SAFETY: the caller's pointers, valid as `# Safety` states.
            let (rs, view_tags) = unsafe { (str_vec_in(rs_json), str_vec_in(view_tags_json)) };
            let rs = rs.map_err(|_| invalid("invalid rs array"))?;
            let view_tags = view_tags.map_err(|_| invalid("invalid viewTags array"))?;
            // Malformed announcements are skipped; errors are the caller's own inputs.
            let matches = stealth::scan(k, v, &rs, &view_tags).map_err(invalid)?;
            let mut flat = Vec::with_capacity(matches.len() * 3);
            for mut found in matches {
                flat.push(found.index.to_string());
                flat.push(found.spending_pub_key);
                flat.push(std::mem::take(&mut *found.spending_priv_key));
            }
            Ok(flat)
        },
        |values| str_vec_out(values, out),
    )
}

/// Returns `[index, spendingPubKey, ...]` for view-only scanning.
///
/// # Safety
/// See [`curvy_scan`].
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn curvy_viewer_scan(
    v: *const c_char,
    big_k: *const c_char,
    rs_json: *const c_char,
    view_tags_json: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard_result(
        out,
        || {
            // SAFETY: the caller's pointers, valid as `# Safety` states.
            let (v, big_k) = unsafe { (str_in(v), str_in(big_k)) };
            let v = v.map_err(|_| invalid("invalid view key"))?;
            let big_k = big_k.map_err(|_| invalid("invalid spend pub key"))?;
            // SAFETY: the caller's pointers, valid as `# Safety` states.
            let (rs, view_tags) = unsafe { (str_vec_in(rs_json), str_vec_in(view_tags_json)) };
            let rs = rs.map_err(|_| invalid("invalid rs array"))?;
            let view_tags = view_tags.map_err(|_| invalid("invalid viewTags array"))?;
            let matches = stealth::viewer_scan(v, big_k, &rs, &view_tags).map_err(invalid)?;
            let mut flat = Vec::with_capacity(matches.len() * 2);
            for found in matches {
                flat.push(found.index.to_string());
                flat.push(found.spending_pub_key);
            }
            Ok(flat)
        },
        |values| str_vec_out(values, out),
    )
}

/// # Safety
/// `point` must be a NUL-terminated UTF-8 string.
#[deprecated(note = "BN254 is removed in a future release")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_is_valid_bn254_point(point: *const c_char) -> c_int {
    guard_bool(|| {
        // SAFETY: the caller's pointers, valid as `# Safety` states.
        unsafe { str_in(point) }
            .map(stealth::is_valid_bn254_point)
            .unwrap_or(false)
    })
}

/// # Safety
/// `point` must be a NUL-terminated UTF-8 string.
#[deprecated(note = "used by BN254 only, which is removed in a future release")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curvy_is_valid_secp256k1_point(point: *const c_char) -> c_int {
    guard_bool(|| {
        // SAFETY: the caller's pointers, valid as `# Safety` states.
        unsafe { str_in(point) }
            .map(stealth::is_valid_secp256k1_point)
            .unwrap_or(false)
    })
}
