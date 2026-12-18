//! Stealth addressing over a curve's [`Stealth`] suite.

use std::ffi::c_char;

use curvy_core::bls12_381::stealth::is_valid_secp256k1_point;

use crate::abi::{CurvyStatus, failed, guard_result, invalid, str_in, str_vec_in, str_vec_out};
use crate::curve::Stealth;

/// Fresh random meta-keys `[k, v, K, V]`.
pub(crate) fn new_meta<S: Stealth>(out: *mut *mut c_char) -> CurvyStatus {
    guard_result(
        || {
            let (k, v, big_k, big_v) = S::new_meta().map_err(failed)?;
            Ok(vec![k, v, big_k, big_v])
        },
        |values| str_vec_out(values, out),
    )
}

/// # Safety
/// Both pointers must be NUL-terminated UTF-8 strings.
pub(crate) unsafe fn get_meta<S: Stealth>(
    k: *const c_char,
    v: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard_result(
        || {
            let (k, v) = unsafe { (str_in(k), str_in(v)) };
            let k = k.map_err(|_| invalid("invalid spend key"))?;
            let v = v.map_err(|_| invalid("invalid view key"))?;
            let (big_k, big_v) = S::get_meta(k, v).map_err(invalid)?;
            Ok(vec![k.to_string(), v.to_string(), big_k, big_v])
        },
        |values| str_vec_out(values, out),
    )
}

/// # Safety
/// Both pointers must be NUL-terminated UTF-8 strings.
pub(crate) unsafe fn send<S: Stealth>(
    big_k: *const c_char,
    big_v: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard_result(
        || {
            let (big_k, big_v) = unsafe { (str_in(big_k), str_in(big_v)) };
            let big_k = big_k.map_err(|_| invalid("invalid spend pub key"))?;
            let big_v = big_v.map_err(|_| invalid("invalid view pub key"))?;
            let (r, announcement) = S::send(big_k, big_v).map_err(|error| {
                // With both recipient keys valid, only randomness can have failed.
                if is_valid_secp256k1_point(big_k) && S::is_valid_view_key(big_v) {
                    failed(error)
                } else {
                    invalid(error)
                }
            })?;
            Ok(vec![
                r,
                announcement.big_r,
                announcement.view_tag,
                announcement.spending_pub_key,
            ])
        },
        |values| str_vec_out(values, out),
    )
}

/// # Safety
/// `k`/`v` must be NUL-terminated strings; `rs_json`/`view_tags_json` must be
/// NUL-terminated JSON arrays of strings.
pub(crate) unsafe fn scan<S: Stealth>(
    k: *const c_char,
    v: *const c_char,
    rs_json: *const c_char,
    view_tags_json: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard_result(
        || {
            let (k, v) = unsafe { (str_in(k), str_in(v)) };
            let k = k.map_err(|_| invalid("invalid spend key"))?;
            let v = v.map_err(|_| invalid("invalid view key"))?;
            let rs = unsafe { str_vec_in(rs_json) }.map_err(|_| invalid("invalid rs array"))?;
            let view_tags = unsafe { str_vec_in(view_tags_json) }
                .map_err(|_| invalid("invalid viewTags array"))?;
            // Malformed announcements are skipped; errors are the caller's own inputs.
            let matches = S::scan(k, v, &rs, &view_tags).map_err(invalid)?;
            let mut flat = Vec::with_capacity(matches.len() * 3);
            for found in matches {
                flat.push(found.index.to_string());
                flat.push(found.spending_pub_key);
                flat.push(found.spending_priv_key);
            }
            Ok(flat)
        },
        |values| str_vec_out(values, out),
    )
}

/// # Safety
/// See [`scan`].
pub(crate) unsafe fn viewer_scan<S: Stealth>(
    v: *const c_char,
    big_k: *const c_char,
    rs_json: *const c_char,
    view_tags_json: *const c_char,
    out: *mut *mut c_char,
) -> CurvyStatus {
    guard_result(
        || {
            let (v, big_k) = unsafe { (str_in(v), str_in(big_k)) };
            let v = v.map_err(|_| invalid("invalid view key"))?;
            let big_k = big_k.map_err(|_| invalid("invalid spend pub key"))?;
            let rs = unsafe { str_vec_in(rs_json) }.map_err(|_| invalid("invalid rs array"))?;
            let view_tags = unsafe { str_vec_in(view_tags_json) }
                .map_err(|_| invalid("invalid viewTags array"))?;
            let matches = S::viewer_scan(v, big_k, &rs, &view_tags).map_err(invalid)?;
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
