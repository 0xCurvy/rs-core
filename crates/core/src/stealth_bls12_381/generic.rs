//! Stealth-addressing algorithm generic over the pairing curve.
//!
//! The viewing keys, ephemeral keys and announcements live in G1 of a pairing
//! curve described by a [`Suite`]; the spending keys live on secp256k1. The
//! functions here are the whole algorithm; a curve contributes only its
//! [`Suite`] parameters.
//!
//! - `get_meta`: `K = k·G_secp`, `V = v·G1`.
//! - `send_with_r`: `R = r·G1`, `rV = r·V`, `secret = e(rV, G2)`,
//!   `b = secret.c0.c0.c0 mod n_secp`, `spendingPubKey = b·K`,
//!   `viewTag = first two chars of lowercase unpadded hex(rV.x)`.
//! - `scan`: for each announcement `R_i`, `vR_i = v·R_i`, tag match, then `b`
//!   as above, `spendingPubKey = b·S`, `spendingPrivKey = k·b mod n_secp`.
//!
//! Points cross the boundary as `"X.Y"` canonical decimal strings, private
//! keys as big-endian hex.

use ark_ec::pairing::Pairing;
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{BigInteger, Field, PrimeField, Zero};
use ark_secp256k1::{Affine as SecpG1, Fq as SecpFq, Fr as SecpFr};
use num_bigint::BigUint;
#[cfg(feature = "parallel")]
use rayon::prelude::*;

use crate::encoding::from_hex_exact;

/// Parameters of a pairing curve whose G1 holds the viewing keys.
pub(crate) trait Suite: 'static {
    /// The pairing: `e(rV, G2)` supplies the shared secret.
    type Pairing: Pairing;
    /// Curve name used in error messages.
    const G1_NAME: &'static str;
    /// Longest accepted decimal encoding of one G1 coordinate, in characters.
    const MAX_COORD_DIGITS: usize;
    /// Whether private scalars must be canonical (below the group order)
    /// instead of reduced.
    const CANONICAL_SCALARS: bool;

    fn g1_new_unchecked(x: Fq<Self>, y: Fq<Self>) -> G1<Self>;
    fn g1_is_on_curve(p: &G1<Self>) -> bool;
    /// Membership in the prime-order subgroup, for a point already known to be
    /// on the curve.
    fn g1_in_subgroup(p: &G1<Self>) -> bool;
    /// Parse the ephemeral scalar `r` from its canonical decimal encoding.
    fn parse_ephemeral_scalar(dec: &str) -> Result<Fr<Self>, String>;
}

pub(crate) type G1<S> = <<S as Suite>::Pairing as Pairing>::G1Affine;
pub(crate) type Fq<S> = <<S as Suite>::Pairing as Pairing>::BaseField;
pub(crate) type Fr<S> = <<S as Suite>::Pairing as Pairing>::ScalarField;
type Gt<S> = <<S as Suite>::Pairing as Pairing>::TargetField;

/// Boundary-validation failure: malformed, off-curve, or degenerate input to the
/// stealth core. Own-key problems are hard errors; per-announcement problems in
/// `scan`/`viewer_scan` are treated as non-matches instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StealthError(String);

impl core::fmt::Display for StealthError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "stealth core: {}", self.0)
    }
}
impl std::error::Error for StealthError {}

pub(crate) fn err(msg: impl Into<String>) -> StealthError {
    StealthError(msg.into())
}

/// `send` output `{R, viewTag, spendingPubKey}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendOutput {
    /// Ephemeral public key `R = r·G1` as `"X.Y"`.
    pub big_r: String,
    /// Two-character view tag.
    pub view_tag: String,
    /// One-time spending public key `b·K` as `"X.Y"` on secp256k1.
    pub spending_pub_key: String,
}

/// One matched announcement: `index` into the input `rs`/`view_tags` arrays,
/// plus the derived one-time keys. A tag match is a candidate, not proof of
/// ownership: the view tag is the first two characters of unpadded hexadecimal,
/// so there are 240 tags and the first digit is skewed. A foreign announcement
/// carries a recipient's tag about once in 55 times on BLS12-381 and once in 62
/// on BN254. The caller's note-commitment recompute confirms ownership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanMatch {
    pub index: u32,
    pub spending_pub_key: String,
    pub spending_priv_key: String,
}

/// A viewer-scan candidate: derived spending public key only (no spend key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewerMatch {
    pub index: u32,
    pub spending_pub_key: String,
}

/// How a scan walks its announcements. Both strategies return the same
/// matches in the same order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Strategy {
    /// One thread, in input order. The default without the `parallel` feature.
    #[cfg_attr(feature = "parallel", allow(dead_code))]
    Serial,
    /// Fans the announcements out over rayon.
    #[cfg(feature = "parallel")]
    Parallel,
}

#[cfg(feature = "parallel")]
pub(crate) const DEFAULT_STRATEGY: Strategy = Strategy::Parallel;
#[cfg(not(feature = "parallel"))]
pub(crate) const DEFAULT_STRATEGY: Strategy = Strategy::Serial;

/// Map announcements to the sparse list of matches, in input order. Each item
/// is independent, so the parallel strategy fans out over rayon; rayon's
/// `collect` keeps the input order through `filter_map`.
fn collect_matches<T, F>(strategy: Strategy, rs: &[String], tags: &[String], f: F) -> Vec<T>
where
    T: Send,
    F: Fn(usize, &str, &str) -> Option<T> + Sync + Send,
{
    match strategy {
        Strategy::Serial => rs
            .iter()
            .zip(tags.iter())
            .enumerate()
            .filter_map(|(i, (r, t))| f(i, r, t))
            .collect(),
        #[cfg(feature = "parallel")]
        Strategy::Parallel => rs
            .par_iter()
            .zip(tags.par_iter())
            .enumerate()
            .filter_map(|(i, (r, t))| f(i, r, t))
            .collect(),
    }
}

fn fp_to_biguint<F: PrimeField>(x: F) -> BigUint {
    BigUint::from_bytes_be(&x.into_bigint().to_bytes_be())
}
fn fp_dec<F: PrimeField>(x: F) -> String {
    fp_to_biguint(x).to_str_radix(10)
}

// The identity has no affine `"X.Y"` encoding, so these return `None` for it;
// callers decide whether that is an error or a skip.
pub(crate) fn xy_g1<S: Suite>(p: &G1<S>) -> Option<String> {
    p.xy().map(|(x, y)| format!("{}.{}", fp_dec(x), fp_dec(y)))
}
pub(crate) fn xy_secp(p: &SecpG1) -> Option<String> {
    p.xy().map(|(x, y)| format!("{}.{}", fp_dec(x), fp_dec(y)))
}
fn identity_err(what: &str) -> StealthError {
    err(format!("{what} is the point at infinity"))
}

fn parse_xy<F: PrimeField>(s: &str, max_digits: usize) -> Result<(F, F), StealthError> {
    let max_len = 2 * max_digits + 4;
    if s.len() > max_len {
        return Err(err(format!("point encoding exceeds {max_len} characters")));
    }
    let (x, y) = s.split_once('.').ok_or_else(|| err("point must be X.Y"))?;
    let coordinate = |s: &str| {
        if s.is_empty()
            || s.len() > max_digits
            || !s.bytes().all(|b| b.is_ascii_digit())
            || (s.len() > 1 && s.starts_with('0'))
        {
            return Err(err("point coordinates must be unsigned canonical decimals"));
        }
        let value = BigUint::parse_bytes(s.as_bytes(), 10)
            .ok_or_else(|| err("invalid point coordinate"))?;
        if value >= BigUint::from_bytes_le(&F::MODULUS.to_bytes_le()) {
            return Err(err("point coordinate exceeds field modulus"));
        }
        F::from_str(s).map_err(|_| err("invalid point coordinate"))
    };
    Ok((coordinate(x)?, coordinate(y)?))
}

/// Parse a G1 point. Accepted points are on the curve, in the prime-order
/// subgroup and not the identity. arkworks encodes the identity as affine
/// `(0, 0)`, which `is_on_curve` accepts, so it is rejected explicitly.
pub(crate) fn parse_g1<S: Suite>(s: &str, what: &str) -> Result<G1<S>, StealthError> {
    let (x, y) = parse_xy::<Fq<S>>(s, S::MAX_COORD_DIGITS)?;
    let p = S::g1_new_unchecked(x, y);
    if AffineRepr::is_zero(&p) {
        return Err(identity_err(what));
    }
    if !S::g1_is_on_curve(&p) {
        return Err(err(format!("{what} is not on {}", S::G1_NAME)));
    }
    if !S::g1_in_subgroup(&p) {
        return Err(err(format!(
            "{what} is not in the prime-order subgroup of {}",
            S::G1_NAME
        )));
    }
    Ok(p)
}

/// Parse a secp256k1 point (cofactor 1: on-curve implies the prime-order
/// subgroup). The identity is rejected.
pub(crate) fn parse_secp(s: &str, what: &str) -> Result<SecpG1, StealthError> {
    let (x, y) = parse_xy::<SecpFq>(s, 78)?;
    let p = SecpG1::new_unchecked(x, y);
    if p.is_zero() {
        return Err(identity_err(what));
    }
    if !p.is_on_curve() {
        return Err(err(format!("{what} is not on secp256k1")));
    }
    Ok(p)
}

/// Private scalar from big-endian hex: exactly 32 bytes, unprefixed. With
/// `canonical` the value must be below the group order, otherwise it is
/// reduced. A zero scalar is refused: a zero spend or view key would put every
/// derived point at the identity.
fn parse_scalar_hex<F: PrimeField>(
    hex: &str,
    what: &str,
    canonical: bool,
) -> Result<F, StealthError> {
    let bytes = zeroize::Zeroizing::new(
        from_hex_exact::<32>(hex)
            .map_err(|_| err(format!("{what} must be exactly 32 bytes of unprefixed hex")))?,
    );
    let s = F::from_be_bytes_mod_order(&bytes[..]);
    if canonical {
        if s.into_bigint().to_bytes_be() != bytes[..] {
            return Err(err(format!("{what} must be below the group order")));
        }
        if s.is_zero() {
            return Err(err(format!("{what} must be non-zero")));
        }
    } else if s.is_zero() {
        return Err(err(format!("{what} reduces to zero")));
    }
    Ok(s)
}

pub(crate) fn g1_mul<S: Suite>(p: G1<S>, scalar: Fr<S>) -> G1<S> {
    (p.into_group() * scalar).into_affine()
}
fn secp_mul(p: SecpG1, scalar: SecpFr) -> SecpG1 {
    (p.into_group() * scalar).into_affine()
}

fn g2_generator<S: Suite>() -> <S::Pairing as Pairing>::G2Affine {
    <<S::Pairing as Pairing>::G2Affine as AffineRepr>::generator()
}

/// `e(point, G2)`.
fn pair_with_g2<S: Suite>(point: G1<S>) -> Gt<S> {
    S::Pairing::pairing(point, g2_generator::<S>()).0
}

/// The coordinate `secret.c0.c0.c0` of the target-field element: the first
/// base-prime-field coordinate in tower order.
pub(crate) fn secret_c000<S: Suite>(secret: &Gt<S>) -> BigUint {
    let c000 = secret
        .to_base_prime_field_elements()
        .next()
        .expect("a pairing target field has at least one base-field coordinate");
    BigUint::from_bytes_be(&c000.into_bigint().to_bytes_be())
}

/// `secret.c0.c0.c0` reduced into the secp256k1 scalar field.
pub(crate) fn compute_b<S: Suite>(secret: &Gt<S>) -> SecpFr {
    SecpFr::from_be_bytes_mod_order(&secret_c000::<S>(secret).to_bytes_be())
}

/// View tag: the first two characters of the point's X coordinate as lowercase
/// hexadecimal without leading zeros or a prefix, or `None` for the identity
/// (which has no X coordinate). An X coordinate whose hex form is one
/// character long yields a one-character tag, which never matches an
/// announcement tag.
pub(crate) fn view_tag<S: Suite>(p: &G1<S>) -> Option<String> {
    p.x()
        .map(|x| fp_to_biguint(x).to_str_radix(16).chars().take(2).collect())
}

/// Compare a computed `v·R` tag against an announcement's tag. The
/// announcement tag's first two bytes must equal the computed tag exactly, so
/// letter case matters. A malformed tag (shorter than two bytes, or a prefix
/// that is not a character boundary) is a non-match, not a panic.
pub(crate) fn tag_matches<S: Suite>(vri: &G1<S>, vt: &str) -> bool {
    vt.get(..2)
        .is_some_and(|prefix| view_tag::<S>(vri).is_some_and(|tag| tag == prefix))
}

/// `get_meta`: derive the public meta-keys `(K, V)` from the private `(k, v)` hex.
pub(crate) fn get_meta<S: Suite>(
    k_hex: &str,
    v_hex: &str,
) -> Result<(String, String), StealthError> {
    let s = parse_scalar_hex::<SecpFr>(k_hex, "spend private key", S::CANONICAL_SCALARS)?;
    let big_s = secp_mul(SecpG1::generator(), s);
    let v = parse_scalar_hex::<Fr<S>>(v_hex, "view private key", S::CANONICAL_SCALARS)?;
    let big_v = g1_mul::<S>(G1::<S>::generator(), v);
    Ok((
        xy_secp(&big_s).ok_or_else(|| identity_err("spend public key"))?,
        xy_g1::<S>(&big_v).ok_or_else(|| identity_err("view public key"))?,
    ))
}

/// `send` for a given ephemeral `r` (canonical decimal in `[1, order)`).
pub(crate) fn send_with_r<S: Suite>(
    r_dec: &str,
    big_k: &str,
    big_v: &str,
) -> Result<SendOutput, StealthError> {
    // Canonical scalar: no leading zeros and no reduction of values at or above
    // the group order, so each ephemeral `r` has exactly one encoding.
    let r = S::parse_ephemeral_scalar(r_dec)
        .map_err(|error| err(format!("invalid ephemeral scalar r: {error}")))?;
    if r.is_zero() {
        return Err(err("ephemeral r must be nonzero"));
    }
    // The recipient meta-keys come from the registry and are validated hard: a
    // send computed from an invalid K or V would announce a spending key nobody
    // can derive the private key for.
    let big_v_pt = parse_g1::<S>(big_v, "recipient view key V")?;
    let big_k_pt = parse_secp(big_k, "recipient spend key K")?;
    let big_r = g1_mul::<S>(G1::<S>::generator(), r);
    let rv = g1_mul::<S>(big_v_pt, r);
    let b = compute_b::<S>(&pair_with_g2::<S>(rv));
    let spk = secp_mul(big_k_pt, b);
    // R and r·V are never the identity (r ≠ 0, V ≠ O, prime-order group);
    // b·K is the identity only when b reduces to zero, which is an error.
    Ok(SendOutput {
        big_r: xy_g1::<S>(&big_r).ok_or_else(|| identity_err("ephemeral R"))?,
        view_tag: view_tag::<S>(&rv).ok_or_else(|| identity_err("shared point r·V"))?,
        spending_pub_key: xy_secp(&spk).ok_or_else(|| identity_err("spending public key"))?,
    })
}

fn check_lengths(rs: &[String], view_tags: &[String]) -> Result<(), StealthError> {
    if rs.len() != view_tags.len() {
        return Err(err(format!(
            "Rs.len ({}) != viewTags.len ({})",
            rs.len(),
            view_tags.len()
        )));
    }
    Ok(())
}

/// Tag-matching announcement: returns `b` when `v·R_i` carries the announced
/// tag. A malformed, invalid or identity `R_i`, or a malformed tag, is a
/// non-match.
fn match_announcement<S: Suite>(ri: &str, vt: &str, v: Fr<S>) -> Option<SecpFr> {
    let ri = parse_g1::<S>(ri, "announcement R").ok()?;
    // v ≠ 0 and parse_g1 rejects the identity, so in the prime-order G1 v·R is
    // never the identity.
    let vri = g1_mul::<S>(ri, v);
    if !tag_matches::<S>(&vri, vt) {
        return None;
    }
    Some(compute_b::<S>(&pair_with_g2::<S>(vri)))
}

/// Sparse, input-ordered list of tag-matching announcements. Announcements
/// come off the network, so a malformed, invalid or identity `R_i` (or a
/// malformed tag) is not a match: one hostile announcement does not abort a
/// scan. Errors are reserved for the caller's own inputs (keys, mismatched
/// array lengths).
pub(crate) fn scan<S: Suite>(
    strategy: Strategy,
    k_hex: &str,
    v_hex: &str,
    rs: &[String],
    view_tags: &[String],
) -> Result<Vec<ScanMatch>, StealthError> {
    check_lengths(rs, view_tags)?;
    let s = parse_scalar_hex::<SecpFr>(k_hex, "spend private key", S::CANONICAL_SCALARS)?;
    let big_s = secp_mul(SecpG1::generator(), s);
    let v = parse_scalar_hex::<Fr<S>>(v_hex, "view private key", S::CANONICAL_SCALARS)?;

    Ok(collect_matches(strategy, rs, view_tags, |i, ri, vt| {
        let b = match_announcement::<S>(ri, vt, v)?;
        let sb = s * b;
        Some(ScanMatch {
            index: i as u32,
            spending_pub_key: xy_secp(&secp_mul(big_s, b))?,
            spending_priv_key: format!("0x{:064x}", fp_to_biguint(sb)),
        })
    }))
}

/// Like [`scan`] but the viewer holds only `v` and the spend public key `S`, so
/// it recovers spending public keys only. Same sparse shape and skip semantics
/// for per-announcement inputs; own inputs (`v`, `S`) error hard.
pub(crate) fn viewer_scan<S: Suite>(
    strategy: Strategy,
    v_hex: &str,
    big_s: &str,
    rs: &[String],
    view_tags: &[String],
) -> Result<Vec<ViewerMatch>, StealthError> {
    check_lengths(rs, view_tags)?;
    let v = parse_scalar_hex::<Fr<S>>(v_hex, "view private key", S::CANONICAL_SCALARS)?;
    let s = parse_secp(big_s, "spend public key S")?;
    Ok(collect_matches(strategy, rs, view_tags, |i, ri, vt| {
        let b = match_announcement::<S>(ri, vt, v)?;
        Some(ViewerMatch {
            index: i as u32,
            spending_pub_key: xy_secp(&secp_mul(s, b))?,
        })
    }))
}

fn random_scalar_bytes() -> Result<[u8; 32], StealthError> {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b)
        .map_err(|error| err(format!("secure randomness unavailable: {error}")))?;
    Ok(b)
}

pub(crate) fn random_nonzero<F: PrimeField>() -> Result<F, StealthError> {
    // A zero draw (probability ~2⁻²⁵⁴) is redrawn.
    loop {
        let mut bytes = zeroize::Zeroizing::new(random_scalar_bytes()?);
        // Mask unused top bits, then reject draws at or above the modulus: every
        // accepted nonzero field element has exactly one equally likely encoding.
        let bits = F::MODULUS_BIT_SIZE as usize;
        if bits < 256 {
            bytes[bits / 8] &= (1u8 << (bits % 8)) - 1;
            bytes[bits / 8 + 1..].fill(0);
        }
        let x = F::from_le_bytes_mod_order(&bytes[..]);
        if x.into_bigint().to_bytes_le() != bytes[..] {
            continue;
        }
        if !x.is_zero() {
            return Ok(x);
        }
    }
}

/// `new_meta`: generate a fresh random meta-key pair. Returns `(k, v, K, V)`:
/// private keys as big-endian hex, public keys as `"X.Y"` decimal.
pub(crate) fn new_meta<S: Suite>() -> Result<(String, String, String, String), StealthError> {
    let s = random_nonzero::<SecpFr>()?;
    let v = random_nonzero::<Fr<S>>()?;
    let k_hex = format!("{:064x}", fp_to_biguint(s));
    let v_hex = format!("{:064x}", fp_to_biguint(v));
    Ok((
        k_hex,
        v_hex,
        xy_secp(&secp_mul(SecpG1::generator(), s))
            .ok_or_else(|| identity_err("spend public key"))?,
        xy_g1::<S>(&g1_mul::<S>(G1::<S>::generator(), v))
            .ok_or_else(|| identity_err("view public key"))?,
    ))
}

/// `send`: pick a fresh ephemeral `r` and produce the announcement. Returns
/// `(r_dec, output)`.
pub(crate) fn send<S: Suite>(
    big_k: &str,
    big_v: &str,
) -> Result<(String, SendOutput), StealthError> {
    let r = random_nonzero::<Fr<S>>()?;
    let r_dec = fp_to_biguint(r).to_str_radix(10);
    let out = send_with_r::<S>(&r_dec, big_k, big_v)?;
    Ok((r_dec, out))
}

/// Is `"X.Y"` a valid point of the suite's G1 (on the curve, in the prime-order
/// subgroup, not the identity)?
pub(crate) fn is_valid_g1_point<S: Suite>(point: &str) -> bool {
    parse_g1::<S>(point, "point").is_ok()
}

/// Is `"X.Y"` a valid secp256k1 point?
pub(crate) fn is_valid_secp256k1_point(point: &str) -> bool {
    parse_secp(point, "point").is_ok()
}
