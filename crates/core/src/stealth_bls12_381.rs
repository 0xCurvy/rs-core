//! The stealth algorithm shared by the BN254 and BLS12-381 instances
//! ([`generic`]) and its BLS12-381 instance, published as
//! `crate::bls12_381::stealth` and `crate::bls12_381::cipher`.

pub(crate) mod generic;

pub mod cipher;

pub use generic::{ScanMatch, SendOutput, StealthError, ViewerMatch};

#[cfg(feature = "poseidon-bls12-381")]
use ark_bls12_381::{Bls12_381, G1Affine};
#[cfg(feature = "poseidon-bls12-381")]
use generic::{DEFAULT_STRATEGY, Fq, Fr, G1, Suite};

/// The BLS12-381 instance of the stealth algorithm.
#[cfg(feature = "poseidon-bls12-381")]
pub(crate) struct Bls12_381Suite;

#[cfg(feature = "poseidon-bls12-381")]
impl Suite for Bls12_381Suite {
    type Pairing = Bls12_381;
    const G1_NAME: &'static str = "BLS12-381 G1";
    // `q` has 115 decimal digits.
    const MAX_COORD_DIGITS: usize = 115;
    const CANONICAL_SCALARS: bool = true;

    fn g1_new_unchecked(x: Fq<Self>, y: Fq<Self>) -> G1<Self> {
        G1Affine::new_unchecked(x, y)
    }
    fn g1_is_on_curve(p: &G1<Self>) -> bool {
        p.is_on_curve()
    }
    fn g1_in_subgroup(p: &G1<Self>) -> bool {
        p.is_in_correct_subgroup_assuming_on_curve()
    }
    fn parse_ephemeral_scalar(dec: &str) -> Result<Fr<Self>, String> {
        crate::bls12_381::field::Bls12381Fr::try_from_dec(dec)
            .map(crate::bls12_381::field::Bls12381Fr::into_inner)
            .map_err(|error| error.to_string())
    }
}

/// The shared secret of a BLS12-381 note: `x mod r`, where `x` is the secp256k1
/// x coordinate of the one-time spending public key `spending_pub_key` (`"X.Y"`,
/// as in [`SendOutput::spending_pub_key`] and [`ScanMatch::spending_pub_key`])
/// and `r` the BLS12-381 scalar-field modulus.
///
/// The note's owner hash, its nullifier and the note cipher all take this value.
/// `x` is below `2^256` and `r` is below `2^255`, so for about 55% of notes `x`
/// is at or above `r` and the secret is `x` reduced. The point is validated as
/// [`scan`] validates a spend key: canonical coordinates, on secp256k1, not the
/// identity.
#[cfg(feature = "poseidon-bls12-381")]
pub fn shared_secret(
    spending_pub_key: &str,
) -> Result<crate::bls12_381::field::Bls12381Fr, StealthError> {
    use ark_ff::{BigInteger, PrimeField};

    let point = generic::parse_secp(spending_pub_key, "spending public key")?;
    let x = zeroize::Zeroizing::new(point.x.into_bigint().to_bytes_be());
    Ok(crate::bls12_381::field::Bls12381Fr::from_fr(
        crate::bls12_381::field::fr_from_be_bytes_mod(&x),
    ))
}

/// Derive the public meta-keys `(K, V)` from the private `(k, v)` hex:
/// `K = k·G` on secp256k1 and `V = v·G1` in BLS12-381 G1, both as `"X.Y"`.
#[cfg(feature = "poseidon-bls12-381")]
pub fn get_meta(k_hex: &str, v_hex: &str) -> Result<(String, String), StealthError> {
    generic::get_meta::<Bls12_381Suite>(k_hex, v_hex)
}

/// Announce a payment to the recipient meta-keys `(K, V)` with the given
/// ephemeral scalar `r` (canonical decimal in `[1, ℓ)`). Returns `R`, the view
/// tag and the one-time spending public key `b·K`.
#[cfg(feature = "poseidon-bls12-381")]
pub fn send_with_r(r_dec: &str, big_k: &str, big_v: &str) -> Result<SendOutput, StealthError> {
    generic::send_with_r::<Bls12_381Suite>(r_dec, big_k, big_v)
}

/// [`send_with_r`] with a fresh random `r`. Returns `(r_dec, output)`.
#[cfg(feature = "poseidon-bls12-381")]
pub fn send(big_k: &str, big_v: &str) -> Result<(String, SendOutput), StealthError> {
    generic::send::<Bls12_381Suite>(big_k, big_v)
}

/// The announcement of a note that has no recipient, from [`padding_announcement`].
#[cfg(feature = "poseidon-bls12-381")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaddingAnnouncement {
    /// A random G1 point as `"X.Y"`.
    pub big_r: String,
    /// Two-character view tag.
    pub view_tag: String,
}

/// An announcement for a note that has no recipient, such as the padding of an
/// aggregation's unused outputs: `R = r·G1` and the view tag of `t·G1`, for
/// fresh random `r` and `t` in `[1, ℓ)`, which are discarded.
///
/// [`send`] to a random recipient has the same distribution, with `t = r·v`.
/// A padding note carries both values: an ephemeral key that is not a G1 point,
/// or a constant view tag, marks it as padding.
#[cfg(feature = "poseidon-bls12-381")]
pub fn padding_announcement() -> Result<PaddingAnnouncement, StealthError> {
    padding_announcement_with(generic::random_nonzero()?, generic::random_nonzero()?)
}

/// [`padding_announcement`] for given non-zero scalars.
#[cfg(feature = "poseidon-bls12-381")]
fn padding_announcement_with(
    r: ark_bls12_381::Fr,
    t: ark_bls12_381::Fr,
) -> Result<PaddingAnnouncement, StealthError> {
    use ark_ec::AffineRepr;

    let point = |scalar| generic::g1_mul::<Bls12_381Suite>(G1Affine::generator(), scalar);
    Ok(PaddingAnnouncement {
        big_r: generic::xy_g1::<Bls12_381Suite>(&point(r))
            .ok_or_else(|| generic::err("the padding scalar r is zero"))?,
        view_tag: generic::view_tag::<Bls12_381Suite>(&point(t))
            .ok_or_else(|| generic::err("the padding scalar t is zero"))?,
    })
}

/// Scan announcements `(R_i, viewTag_i)` with the private keys `(k, v)`.
/// Returns the sparse, input-ordered matches; a malformed, invalid or identity
/// `R_i`, or a malformed tag, is a non-match. A match is a candidate: the
/// caller's commitment recompute confirms ownership. With the `parallel`
/// feature the announcements fan out over rayon.
#[cfg(feature = "poseidon-bls12-381")]
pub fn scan(
    k_hex: &str,
    v_hex: &str,
    rs: &[String],
    view_tags: &[String],
) -> Result<Vec<ScanMatch>, StealthError> {
    generic::scan::<Bls12_381Suite>(DEFAULT_STRATEGY, k_hex, v_hex, rs, view_tags)
}

/// [`scan`] for a viewer holding only `v` and the spend public key `S`:
/// returns spending public keys only.
#[cfg(feature = "poseidon-bls12-381")]
pub fn viewer_scan(
    v_hex: &str,
    big_s: &str,
    rs: &[String],
    view_tags: &[String],
) -> Result<Vec<ViewerMatch>, StealthError> {
    generic::viewer_scan::<Bls12_381Suite>(DEFAULT_STRATEGY, v_hex, big_s, rs, view_tags)
}

/// Generate a fresh random meta-key pair `(k, v, K, V)`: private keys as
/// 64-digit big-endian hex, public keys as `"X.Y"` decimal.
#[cfg(feature = "poseidon-bls12-381")]
pub fn new_meta() -> Result<(String, String, String, String), StealthError> {
    generic::new_meta::<Bls12_381Suite>()
}

/// The G1 point with the canonical decimal coordinates `(x, y)`, validated as an
/// announcement is: each coordinate below the base-field modulus, the point on
/// the curve, in the prime-order subgroup and not the identity. The error does
/// not contain the coordinates.
#[cfg(feature = "poseidon-bls12-381")]
pub fn g1_point_from_dec(x: &str, y: &str) -> Result<G1Affine, StealthError> {
    generic::parse_g1::<Bls12_381Suite>(&format!("{x}.{y}"), "the G1 point")
}

/// The canonical decimal coordinates `(x, y)` of a G1 point, which
/// [`g1_point_from_dec`] reads. `None` for the identity, which has none.
#[cfg(feature = "poseidon-bls12-381")]
pub fn g1_point_to_dec(point: &G1Affine) -> Option<(String, String)> {
    let encoded = generic::xy_g1::<Bls12_381Suite>(point)?;
    let (x, y) = encoded.split_once('.')?;
    Some((x.to_owned(), y.to_owned()))
}

/// Is `"X.Y"` a canonical encoding of a BLS12-381 G1 point that is on the
/// curve, in the prime-order subgroup, and not the identity?
#[cfg(feature = "poseidon-bls12-381")]
pub fn is_valid_bls12_381_g1_point(point: &str) -> bool {
    generic::is_valid_g1_point::<Bls12_381Suite>(point)
}

/// Is `"X.Y"` a canonical encoding of a secp256k1 point that is on the curve
/// and not the identity?
#[cfg(feature = "poseidon-bls12-381")]
pub fn is_valid_secp256k1_point(point: &str) -> bool {
    generic::is_valid_secp256k1_point(point)
}

#[cfg(all(test, feature = "poseidon-bls12-381"))]
mod tests;
