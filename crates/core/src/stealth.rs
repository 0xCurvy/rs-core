//! Domain A - stealth addressing core. Native Rust port of `curvy-core` (Go/gnark).
//!
//! Dual-curve & pairing-based:
//! - **secp256k1** spending keys: `s` (priv), `S = s·G` (pub).
//! - **BN254** viewing keys + ephemerals: `v`/`V`, `r`/`R`, with a pairing.
//!
//! Sender: `R = r·G_bn`, `secret = e(r·V, G2)`, `b = secret.c0.c0.c0 (mod secp order)`,
//! `spendingPubKey = b·S`, `viewTag = hex(rV.x)[:2]`.
//! Recipient: for each `(R_i, viewTag_i)`, compute `v·R_i`, match the view tag, then
//! derive `b`, `spendingPubKey = b·S`, `spendingPrivKey = s·b`.
//!
//! Points cross the boundary as `"X.Y"` big-endian **decimal** strings; private keys
//! as big-endian hex.
//!
//! Parity hazard (validated by golden vectors): gnark's GT field
//! tower `C0.B0.A0` must equal arkworks' `Fq12.c0.c0.c0`, and the BN254 G1/G2 + the
//! secp256k1 generators must match gnark's.
//!
//! The algorithm is the one in `stealth_bls12_381::generic`, instantiated with the
//! BN254 pairing.

#[cfg(test)]
use ark_bn254::Fr as BnFr;
use ark_bn254::{Bn254, Fq as BnFq, G1Affine as BnG1};
#[cfg(test)]
use ark_ec::AffineRepr;
#[cfg(test)]
use ark_secp256k1::Affine as SecpG1;
#[cfg(test)]
use num_bigint::BigUint;

use crate::field::{Bn254Fr, Fr as Bn254Scalar};
use crate::stealth_bls12_381::generic::{self, DEFAULT_STRATEGY, Suite};
pub use crate::stealth_bls12_381::{ScanMatch, SendOutput, StealthError, ViewerMatch};

/// BN254 parameters of the generic stealth algorithm. BN254 G1 has cofactor 1,
/// so on-curve already implies the prime-order subgroup.
struct Bn254Suite;

impl Suite for Bn254Suite {
    type Pairing = Bn254;
    const G1_NAME: &'static str = "BN254 G1";
    const MAX_COORD_DIGITS: usize = 78;
    const CANONICAL_SCALARS: bool = false;

    fn g1_new_unchecked(x: BnFq, y: BnFq) -> BnG1 {
        BnG1::new_unchecked(x, y)
    }
    fn g1_is_on_curve(p: &BnG1) -> bool {
        p.is_on_curve()
    }
    fn g1_in_subgroup(_p: &BnG1) -> bool {
        true
    }
    fn parse_ephemeral_scalar(dec: &str) -> Result<Bn254Scalar, String> {
        Bn254Fr::try_from_dec(dec)
            .map(Bn254Fr::into_inner)
            .map_err(|error| error.to_string())
    }
}

#[cfg(test)]
fn xy_bn(p: &BnG1) -> Option<String> {
    generic::xy_g1::<Bn254Suite>(p)
}
#[cfg(test)]
fn xy_secp(p: &SecpG1) -> Option<String> {
    generic::xy_secp(p)
}
#[cfg(test)]
fn view_tag(p: &BnG1) -> Option<String> {
    generic::view_tag::<Bn254Suite>(p)
}
#[cfg(test)]
fn tag_matches(vri: &BnG1, vt: &str) -> bool {
    generic::tag_matches::<Bn254Suite>(vri, vt)
}
#[cfg(test)]
fn bn_mul(p: BnG1, scalar: BnFr) -> BnG1 {
    generic::g1_mul::<Bn254Suite>(p, scalar)
}

/// `get_meta`: derive the public meta-keys `(K, V)` from the private `(k, v)` hex.
pub fn get_meta(k_hex: &str, v_hex: &str) -> Result<(String, String), StealthError> {
    generic::get_meta::<Bn254Suite>(k_hex, v_hex)
}

/// `send` for a **given** ephemeral `r` (canonical decimal in `[1, p)` of the
/// BN254 scalar field). The Go `send` picks `r` randomly; pass the recorded `r`
/// to reproduce.
pub fn send_with_r(r_dec: &str, big_k: &str, big_v: &str) -> Result<SendOutput, StealthError> {
    generic::send_with_r::<Bn254Suite>(r_dec, big_k, big_v)
}

/// Returns the SPARSE, input-ordered list of tag-matching announcements.
/// Announcements (`R_i`, `viewTag_i`) come off the network, so a malformed,
/// off-curve or identity `R_i` (or malformed tag) is simply not a match - one
/// hostile or corrupt announcement must not abort a whole wallet scan. Errors
/// are reserved for the caller's own inputs (keys, mismatched array lengths).
pub fn scan(
    k_hex: &str,
    v_hex: &str,
    rs: &[String],
    view_tags: &[String],
) -> Result<Vec<ScanMatch>, StealthError> {
    generic::scan::<Bn254Suite>(DEFAULT_STRATEGY, k_hex, v_hex, rs, view_tags)
}

/// `viewerScan`: like [`scan`] but the viewer holds only `v` + the spend pubkey `S`
/// (no `k`), so it recovers spending PUBLIC keys only. Same sparse shape and
/// skip semantics for per-announcement inputs; own inputs (`v`, `S`) error hard.
pub fn viewer_scan(
    v_hex: &str,
    big_s: &str,
    rs: &[String],
    view_tags: &[String],
) -> Result<Vec<ViewerMatch>, StealthError> {
    generic::viewer_scan::<Bn254Suite>(DEFAULT_STRATEGY, v_hex, big_s, rs, view_tags)
}

/// `new_meta`: generate a fresh random meta-key pair. Returns `(k, v, K, V)` -
/// private keys as big-endian hex, public keys as `"X.Y"` decimal.
pub fn new_meta() -> Result<(String, String, String, String), StealthError> {
    generic::new_meta::<Bn254Suite>()
}

/// `send`: pick a fresh ephemeral `r` and produce the announcement.
/// Returns `(r_dec, output)`. Errors on malformed / off-curve / identity recipient keys.
pub fn send(big_k: &str, big_v: &str) -> Result<(String, SendOutput), StealthError> {
    generic::send::<Bn254Suite>(big_k, big_v)
}

/// `dbg_isValidBN254Point`: is `"X.Y"` a valid point on BN254 G1?
pub fn is_valid_bn254_point(point: &str) -> bool {
    generic::is_valid_g1_point::<Bn254Suite>(point)
}

/// `dbg_isValidSECP256k1Point`: is `"X.Y"` a valid point on secp256k1?
pub fn is_valid_secp256k1_point(point: &str) -> bool {
    generic::is_valid_secp256k1_point(point)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_hex_is_exact_and_generated_keys_are_fixed_width() {
        let (k, v, _, _) = new_meta().unwrap();
        assert_eq!(k.len(), 64);
        assert_eq!(v.len(), 64);
        for bad in [
            "aabbZ".to_owned() + &"00".repeat(29),
            "aabb".into(),
            "ab".repeat(31),
            "ab".repeat(33),
            "ab".repeat(32) + "f",
            "0x".to_owned() + &k,
        ] {
            assert!(get_meta(&bad, &v).is_err());
            assert!(get_meta(&k, &bad).is_err());
            assert!(scan(&bad, &v, &[], &[]).is_err());
        }
    }

    #[test]
    fn new_meta_round_trips_through_get_meta() {
        // The derived publics must match what get_meta recomputes from the privates,
        // and a self-send must be discoverable by a self-scan.
        let (k, v, big_k, big_v) = new_meta().unwrap();
        let (rk, rv) = get_meta(&k, &v).unwrap();
        assert_eq!((rk, rv), (big_k.clone(), big_v.clone()));

        let (_r, sent) = send(&big_k, &big_v).unwrap();
        let found = scan(&k, &v, &[sent.big_r], &[sent.view_tag]).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].index, 0);
        assert_eq!(found[0].spending_pub_key, sent.spending_pub_key);
        assert!(found[0].spending_priv_key.starts_with("0x"));
    }

    // (1, 2) is the BN254 G1 generator; (1, 3) is on neither curve.
    const OFF_CURVE: &str = "1.3";

    #[test]
    fn scan_skips_bad_announcements_without_aborting() {
        let (k, v, big_k, big_v) = new_meta().unwrap();
        let (_r, sent) = send(&big_k, &big_v).unwrap();

        let rs = vec![
            OFF_CURVE.to_string(),     // off-curve point
            "not-a-point".to_string(), // unparseable
            sent.big_r.clone(),        // real match
            sent.big_r.clone(),        // real point, malformed 1-char tag
        ];
        let tags = vec!["ab".into(), "cd".into(), sent.view_tag.clone(), "a".into()];

        let found = scan(&k, &v, &rs, &tags).unwrap();
        assert_eq!(found.len(), 1, "only the real announcement matches");
        assert_eq!(found[0].index, 2);
        assert_eq!(found[0].spending_pub_key, sent.spending_pub_key);

        let seen = viewer_scan(&v, &big_k, &rs, &tags).unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(
            (seen[0].index, seen[0].spending_pub_key.as_str()),
            (2, sent.spending_pub_key.as_str())
        );
    }

    #[test]
    fn non_canonical_private_keys_give_the_keys_of_their_reduction() {
        use ark_ff::{BigInteger, PrimeField};

        let order = |bytes: Vec<u8>| BigUint::from_bytes_be(&bytes);
        let secp_order = order(ark_secp256k1::Fr::MODULUS.to_bytes_be());
        let bn254_order = order(BnFr::MODULUS.to_bytes_be());
        let hex = |value: &BigUint| format!("{value:064x}");
        let max = (BigUint::from(1u8) << 256usize) - 1u8;

        for (k, v) in [
            (&secp_order + 5u8, BigUint::from(7u8)),
            (BigUint::from(5u8), &bn254_order + 7u8),
            (&secp_order + 5u8, &bn254_order + 7u8),
            (max.clone(), max.clone()),
        ] {
            let reduced = get_meta(&hex(&(&k % &secp_order)), &hex(&(&v % &bn254_order)));
            let given = get_meta(&hex(&k), &hex(&v));
            assert!(given.is_ok(), "a key at or above the order is reduced");
            assert_eq!(given, reduced);
        }
        assert_ne!(
            get_meta(&hex(&(&secp_order + 5u8)), &hex(&BigUint::from(7u8))),
            get_meta(&hex(&BigUint::from(6u8)), &hex(&BigUint::from(7u8))),
        );
    }

    #[test]
    fn send_rejects_malformed_recipient_keys() {
        let (_k, _v, big_k, big_v) = new_meta().unwrap();
        assert!(
            send(OFF_CURVE, &big_v).is_err(),
            "off-curve K must be rejected"
        );
        assert!(
            send(&big_k, OFF_CURVE).is_err(),
            "off-curve V must be rejected"
        );
        assert!(send("garbage", &big_v).is_err());
        assert!(
            send_with_r("0", &big_k, &big_v).is_err(),
            "zero ephemeral r must be rejected"
        );
    }

    #[test]
    fn own_key_and_shape_errors_are_hard() {
        let (k, v, _big_k, _big_v) = new_meta().unwrap();
        assert!(get_meta("00", &v).is_err(), "zero spend key");
        assert!(get_meta(&k, "00").is_err(), "zero view key");
        assert!(
            scan(&k, &v, &["1.2".into()], &[]).is_err(),
            "length mismatch"
        );
        assert!(viewer_scan(&v, OFF_CURVE, &[], &[]).is_err(), "off-curve S");
    }

    #[test]
    fn point_validators_reject_off_curve_and_garbage() {
        assert!(is_valid_bn254_point("1.2")); // the BN254 G1 generator
        assert!(!is_valid_bn254_point(OFF_CURVE));
        assert!(!is_valid_bn254_point("1.2.3"));
        assert!(!is_valid_secp256k1_point("1.3"));
        assert!(!is_valid_secp256k1_point(""));
    }

    // arkworks' affine encoding of the point at infinity on both curves. It is
    // NOT on either curve equation, but `is_on_curve` accepts it.
    const IDENTITY: &str = "0.0";

    #[test]
    fn identity_point_is_rejected_at_every_boundary() {
        assert!(!is_valid_bn254_point(IDENTITY));
        assert!(!is_valid_secp256k1_point(IDENTITY));

        let (k, v, big_k, big_v) = new_meta().unwrap();
        assert!(
            send(IDENTITY, &big_v).is_err(),
            "identity K must be rejected"
        );
        assert!(
            send(&big_k, IDENTITY).is_err(),
            "identity V must be rejected"
        );
        assert!(
            viewer_scan(&v, IDENTITY, &[], &[]).is_err(),
            "identity S must be rejected"
        );

        // A hostile identity announcement must be skipped, not panic the scan.
        let (_r, sent) = send(&big_k, &big_v).unwrap();
        let rs = vec![IDENTITY.to_string(), sent.big_r.clone()];
        let tags = vec!["00".to_string(), sent.view_tag.clone()];
        let found = scan(&k, &v, &rs, &tags).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].index, 1);
        assert_eq!(found[0].spending_pub_key, sent.spending_pub_key);
        let seen = viewer_scan(&v, &big_k, &rs, &tags).unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].index, 1);
    }

    #[test]
    fn identity_formatting_is_none_not_a_panic() {
        assert_eq!(xy_bn(&BnG1::identity()), None);
        assert_eq!(xy_secp(&SecpG1::identity()), None);
        assert_eq!(view_tag(&BnG1::identity()), None);
        assert!(!tag_matches(&BnG1::identity(), "00"));
        assert_eq!(xy_bn(&BnG1::generator()).as_deref(), Some("1.2"));
    }

    #[test]
    fn point_coordinates_reject_leading_zeros() {
        for bad in ["01.2", "1.02", "0001.2", "00.0", "1.00"] {
            assert!(!is_valid_bn254_point(bad), "{bad}");
            assert!(!is_valid_secp256k1_point(bad), "{bad}");
        }
        let (_k, v, big_k, big_v) = new_meta().unwrap();
        let (kx, ky) = big_k.split_once('.').unwrap();
        let (vx, vy) = big_v.split_once('.').unwrap();
        assert!(send(&format!("0{kx}.{ky}"), &big_v).is_err());
        assert!(send(&big_k, &format!("{vx}.0{vy}")).is_err());
        assert!(viewer_scan(&v, &format!("0{kx}.{ky}"), &[], &[]).is_err());
    }

    #[test]
    fn send_with_r_requires_a_canonical_scalar() {
        use crate::field::FIELD_MODULUS_DEC;
        let (_k, _v, big_k, big_v) = new_meta().unwrap();
        let five = send_with_r("5", &big_k, &big_v).unwrap();
        // p - 1 is the largest accepted scalar.
        let p_minus_1 = (BigUint::parse_bytes(FIELD_MODULUS_DEC.as_bytes(), 10).unwrap() - 1u8)
            .to_str_radix(10);
        assert!(send_with_r(&p_minus_1, &big_k, &big_v).is_ok());

        let p_plus_5 = (BigUint::parse_bytes(FIELD_MODULUS_DEC.as_bytes(), 10).unwrap() + 5u8)
            .to_str_radix(10);
        for bad in [
            "05",
            "005",
            "+5",
            "-5",
            " 5",
            "",
            "0",
            "00",
            FIELD_MODULUS_DEC,
            &p_plus_5,
            &"9".repeat(78),
        ] {
            assert!(
                send_with_r(bad, &big_k, &big_v).is_err(),
                "r = {bad:?} must be rejected"
            );
        }
        // The canonical encoding still yields R = 5·G.
        assert_eq!(
            five.big_r,
            xy_bn(&bn_mul(BnG1::generator(), BnFr::from(5u8))).unwrap()
        );
    }
}
