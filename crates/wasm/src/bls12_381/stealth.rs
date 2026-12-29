//! Stealth addressing over BLS12-381: secp256k1 spending keys, BLS12-381 G1
//! viewing and ephemeral keys. Points are `"X.Y"` canonical decimals; private
//! keys are 64 hex characters.

use curvy_core::bls12_381::stealth;
use wasm_bindgen::prelude::*;

use super::params::{StringArrayParam, StringParam, strings};
use crate::{ScanMatch, ViewerMatch};

/// The most announcements one scan takes: the length of a JavaScript array.
const MAX_ANNOUNCEMENTS: usize = u32::MAX as usize;

/// Fresh random meta-keys `[k, v, K, V]` = spend priv, view priv, spend pub
/// (secp256k1), view pub (G1).
#[wasm_bindgen(js_name = bls12381NewMeta)]
pub fn new_meta() -> Result<Vec<String>, JsError> {
    let (k, v, big_k, big_v) = stealth::new_meta()?;
    Ok(vec![k, v, big_k, big_v])
}

/// Public meta-keys `[k, v, K, V]` for the given private spend (`k`) and view
/// (`v`) keys: exactly 32 bytes of unprefixed hex each, below the group order
/// and non-zero. Throws otherwise.
#[wasm_bindgen(js_name = bls12381GetMeta)]
pub fn get_meta(k: &StringParam, v: &StringParam) -> Result<Vec<String>, JsError> {
    strings!(k, v);
    let (big_k, big_v) = stealth::get_meta(&k, &v)?;
    Ok(vec![String::clone(&k), String::clone(&v), big_k, big_v])
}

/// Announces a payment as `[r, R, viewTag, spendingPubKey]`. Throws for a
/// malformed recipient key, a point off the curve or outside its prime-order
/// subgroup, and the identity.
#[wasm_bindgen(js_name = bls12381Send)]
pub fn send(big_k: &StringParam, big_v: &StringParam) -> Result<Vec<String>, JsError> {
    strings!(big_k, big_v);
    let (r, out) = stealth::send(&big_k, &big_v)?;
    Ok(vec![r, out.big_r, out.view_tag, out.spending_pub_key])
}

/// `[R, viewTag]` for a note that has no recipient, such as the padding of an
/// aggregation's unused outputs: a random G1 point and the view tag of an
/// independent one, distributed as `bls12381Send`'s for a random recipient. The
/// note carries both; a constant view tag marks it as padding.
#[wasm_bindgen(js_name = bls12381PaddingAnnouncement)]
pub fn padding_announcement() -> Result<Vec<String>, JsError> {
    let padding = stealth::padding_announcement()?;
    Ok(vec![padding.big_r, padding.view_tag])
}

/// Returns tag-matching announcements in input order.
///
/// Matches are candidates because view tags admit false positives. Malformed
/// announcements are skipped; invalid caller inputs throw.
#[wasm_bindgen(js_name = bls12381Scan)]
pub fn scan(
    k: &StringParam,
    v: &StringParam,
    rs: &StringArrayParam,
    view_tags: &StringArrayParam,
) -> Result<Vec<ScanMatch>, JsError> {
    strings!(k, v);
    let rs = rs.texts("rs", MAX_ANNOUNCEMENTS)?;
    let view_tags = view_tags.texts("view_tags", MAX_ANNOUNCEMENTS)?;
    Ok(stealth::scan(&k, &v, &rs, &view_tags)?
        .into_iter()
        .map(|found| ScanMatch::new(found.index, found.spending_pub_key, found.spending_priv_key))
        .collect())
}

/// Viewer scan (view key `v` + recipient spend pub `K`, no spend key): the same
/// sparse candidate list, spending PUBLIC keys only.
#[wasm_bindgen(js_name = bls12381ViewerScan)]
pub fn viewer_scan(
    v: &StringParam,
    big_k: &StringParam,
    rs: &StringArrayParam,
    view_tags: &StringArrayParam,
) -> Result<Vec<ViewerMatch>, JsError> {
    strings!(v, big_k);
    let rs = rs.texts("rs", MAX_ANNOUNCEMENTS)?;
    let view_tags = view_tags.texts("view_tags", MAX_ANNOUNCEMENTS)?;
    Ok(stealth::viewer_scan(&v, &big_k, &rs, &view_tags)?
        .into_iter()
        .map(|found| ViewerMatch::new(found.index, found.spending_pub_key))
        .collect())
}

/// The note's shared secret as a canonical decimal: `x mod r` for the secp256k1
/// x coordinate `x` of the one-time spending public key `"X.Y"` that `send`,
/// `scan` and `viewerScan` return. The owner hash, the nullifier and the cipher
/// take it.
#[wasm_bindgen(js_name = bls12381SharedSecret)]
pub fn shared_secret(spending_pub_key: &StringParam) -> Result<String, JsError> {
    strings!(spending_pub_key);
    Ok(stealth::shared_secret(&spending_pub_key)?.to_dec())
}

/// Is `"X.Y"` a canonical encoding of a BLS12-381 G1 point on the curve, in the
/// prime-order subgroup and not the identity?
#[wasm_bindgen(js_name = bls12381IsValidG1Point)]
pub fn is_valid_g1_point(point: &StringParam) -> Result<bool, JsError> {
    strings!(point);
    Ok(stealth::is_valid_bls12_381_g1_point(&point))
}
