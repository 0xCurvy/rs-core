//! Tests of the BLS12-381 stealth core: pairing identities, sender/recipient
//! agreement, input refusals, scan strategies and regression vectors.
//!
//! `testdata/stealth_bls12_381_vectors.json` holds regression vectors produced
//! by this implementation (no external BLS12-381 reference exists for the
//! protocol). The pairing reference values below come from zkcrypto
//! `bls12_381` 0.7.1 and supranational `blst` 0.3.17, which agree with
//! arkworks on all twelve `Fq12` coordinates.

use ark_bls12_381::{Bls12_381, Fq, Fq12, Fr, G1Affine, G2Affine, G2Projective};
use ark_ec::pairing::Pairing;
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{BigInteger, Field, PrimeField, Zero};
use ark_secp256k1::{Affine as SecpG1, Fr as SecpFr};
use num_bigint::BigUint;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::str::FromStr;

use super::generic::{self, Strategy};
use super::{
    Bls12_381Suite, ScanMatch, g1_point_from_dec, g1_point_to_dec, get_meta,
    is_valid_bls12_381_g1_point, is_valid_secp256k1_point, new_meta, padding_announcement,
    padding_announcement_with, scan, send, send_with_r, shared_secret, viewer_scan,
};

type Suite = Bls12_381Suite;

// ── helpers ─────────────────────────────────────────────────────────────────

fn big<F: PrimeField>(x: F) -> BigUint {
    BigUint::from_bytes_be(&x.into_bigint().to_bytes_be())
}
fn dec<F: PrimeField>(x: F) -> String {
    big(x).to_str_radix(10)
}
fn hex32<F: PrimeField>(x: F) -> String {
    format!("{:064x}", big(x))
}
fn g1_xy(p: &G1Affine) -> String {
    format!("{}.{}", dec(p.x), dec(p.y))
}
fn secp_xy(p: &SecpG1) -> String {
    format!("{}.{}", dec(p.x), dec(p.y))
}
fn g1_mul(s: Fr) -> G1Affine {
    (G1Affine::generator() * s).into_affine()
}
fn secp_pub(priv_hex: &str) -> String {
    let bytes = hex_to_bytes(priv_hex.trim_start_matches("0x"));
    let s = SecpFr::from_be_bytes_mod_order(&bytes);
    secp_xy(&(SecpG1::generator() * s).into_affine())
}
fn hex_to_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}
/// Deterministic scalar derived from `(tag, i)`.
fn derived<F: PrimeField>(tag: &str, i: u32) -> F {
    let mut hasher = Sha256::new();
    hasher.update(tag.as_bytes());
    hasher.update(i.to_be_bytes());
    F::from_be_bytes_mod_order(&hasher.finalize())
}
fn modulus<F: PrimeField>() -> BigUint {
    BigUint::from_bytes_le(&F::MODULUS.to_bytes_le())
}
fn int(s: &str) -> BigUint {
    BigUint::parse_bytes(s.as_bytes(), 10).unwrap()
}
/// `"X.Y"` of an on-curve or off-curve affine point, as arkworks holds it.
fn parse_unchecked(point: &str) -> G1Affine {
    let (x, y) = point.split_once('.').unwrap();
    G1Affine::new_unchecked(Fq::from_str(x).unwrap(), Fq::from_str(y).unwrap())
}
/// The view tag the recipient with view key `v` computes for the announcement
/// point `r`: the tag of `v·R` as `scan` multiplies it.
fn tag_for(r: &G1Affine, v: Fr) -> Option<String> {
    generic::view_tag::<Suite>(&generic::g1_mul::<Suite>(*r, v))
}

struct Recipient {
    k: String,
    v: String,
    big_k: String,
    big_v: String,
}

fn recipient(i: u32) -> Recipient {
    let k = hex32(derived::<SecpFr>("stealth-k", i));
    let v = hex32(derived::<Fr>("stealth-v", i));
    let (big_k, big_v) = get_meta(&k, &v).unwrap();
    Recipient { k, v, big_k, big_v }
}

fn r_dec(i: u32) -> String {
    dec(derived::<Fr>("stealth-r", i))
}

/// On-curve G1 points outside the prime-order subgroup, found by scanning x.
fn cofactor_points(count: usize) -> Vec<G1Affine> {
    let mut out = Vec::new();
    let mut x = 1u64;
    while out.len() < count {
        let xf = Fq::from(x);
        if let Some(y) = (xf.square() * xf + Fq::from(4u8)).sqrt() {
            let p = G1Affine::new_unchecked(xf, y);
            assert!(p.is_on_curve());
            // Independent of the library's subgroup test: [ℓ]P ≠ O.
            if !p.mul_bigint(Fr::MODULUS).into_affine().is_zero() {
                out.push(p);
            }
        }
        x += 1;
    }
    out
}

// ── pairing and tower ───────────────────────────────────────────────────────

#[test]
fn generators_are_the_standard_bls12_381_generators() {
    let hex = |f: Fq| format!("{:096x}", big(f));
    let g1 = G1Affine::generator();
    assert_eq!(
        hex(g1.x),
        "17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"
    );
    assert_eq!(
        hex(g1.y),
        "08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1"
    );
    let g2 = G2Affine::generator();
    assert_eq!(
        hex(g2.x.c0),
        "024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8"
    );
    assert_eq!(
        hex(g2.x.c1),
        "13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e"
    );
    assert_eq!(
        hex(g2.y.c0),
        "0ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801"
    );
    assert_eq!(
        hex(g2.y.c1),
        "0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be"
    );
}

fn tower(e: &Fq12) -> [Fq; 12] {
    [
        e.c0.c0.c0, e.c0.c0.c1, e.c0.c1.c0, e.c0.c1.c1, e.c0.c2.c0, e.c0.c2.c1, e.c1.c0.c0,
        e.c1.c0.c1, e.c1.c1.c0, e.c1.c1.c1, e.c1.c2.c0, e.c1.c2.c1,
    ]
}

/// `e(s·G1, G2)` coordinates from zkcrypto `bls12_381` 0.7.1 and `blst`
/// 0.3.17, in the order `c0.c0.c0, c0.c0.c1, c0.c1.c0, ..., c1.c2.c1`.
const E_G1_G2: [&str; 12] = [
    "1250ebd871fc0a92a7b2d83168d0d727272d441befa15c503dd8e90ce98db3e7b6d194f60839c508a84305aaca1789b6",
    "089a1c5b46e5110b86750ec6a532348868a84045483c92b7af5af689452eafabf1a8943e50439f1d59882a98eaa0170f",
    "1368bb445c7c2d209703f239689ce34c0378a68e72a6b3b216da0e22a5031b54ddff57309396b38c881c4c849ec23e87",
    "193502b86edb8857c273fa075a50512937e0794e1e65a7617c90d8bd66065b1fffe51d7a579973b1315021ec3c19934f",
    "01b2f522473d171391125ba84dc4007cfbf2f8da752f7c74185203fcca589ac719c34dffbbaad8431dad1c1fb597aaa5",
    "018107154f25a764bd3c79937a45b84546da634b8f6be14a8061e55cceba478b23f7dacaa35c8ca78beae9624045b4b6",
    "19f26337d205fb469cd6bd15c3d5a04dc88784fbb3d0b2dbdea54d43b2b73f2cbb12d58386a8703e0f948226e47ee89d",
    "06fba23eb7c5af0d9f80940ca771b6ffd5857baaf222eb95a7d2809d61bfe02e1bfd1b68ff02f0b8102ae1c2d5d5ab1a",
    "11b8b424cd48bf38fcef68083b0b0ec5c81a93b330ee1a677d0d15ff7b984e8978ef48881e32fac91b93b47333e2ba57",
    "03350f55a7aefcd3c31b4fcb6ce5771cc6a0e9786ab5973320c806ad360829107ba810c5a09ffdd9be2291a0c25a99a2",
    "04c581234d086a9902249b64728ffd21a189e87935a954051c7cdba7b3872629a4fafc05066245cb9108f0242d0fe3ef",
    "0f41e58663bf08cf068672cbd01a7ec73baca4d72ca93544deff686bfd6df543d48eaa24afe47e1efde449383b676631",
];

/// `e(5·G1, G2)` coordinates, same source and order.
const E_5G1_G2: [&str; 12] = [
    "13146395211448f4a687a777c604d7749e27a935ad0b6878db242354760cbdd415a60448d750056f4d40d0d67b9064b7",
    "00a51433c6b5380c128c249aa77db74201f0baa006506e121eb4a561801d4e31cad3ebe967b27a7ea896cec250342164",
    "0c0dd7b418052d43ab693363b9dc50d984b0aa858e9b1a61b4f325567d14fdd0a0081196de0df342037284d7cd4b8bd3",
    "15d8a32c3a4dc63053772b2c1ce4cffbb9d6c469316519cf21142e7ac7c39484a1c019396253e1211748bb71725d32bc",
    "057ff9073ba6bd3ca984fb1048160f935504e06db75af2df87f548fcdf4248eacc1a7d94b654c0839e0debceea02d5c6",
    "1953829ead231efdf14bc5084bd9465cfa00aeccfe45075c08ebe8ea5d2055f01239dad90c0e24059a020b16baef8b58",
    "0cac035514234d0a9e25ec72a8f0eaa7c6ca8f3e8c3029a795312061da788bf87befda68f43e7443c0f4cbfb097e2d65",
    "0cb3cae518c19e9a19976eac7ff916831b5a9615976092b292715e9d722b95c846210cb652a189258c72a23ce24abc95",
    "102f22314d07bcd41a526d705a6666244ceadb66c0edf8638be4d1f83146724afd50447cae2b4c3c871fa95cb2c19a09",
    "126b3e9f20a56f99751b762c0a960f3fe7b6bfa703dd48565c018bf89e238517f8edf4ae142c255c3454a8b87b885008",
    "079961bfb6f05645db521c64d2d6ba6ba55ebbe7f75a98c2767405376a5f045f7b72edb4830ef09d3986ee9e71e4b0aa",
    "010d53c3584cd7fa75702c1f9f386c1c81cc0752e8f2246a29fa7541f46efadf54bfbef7010b7e8eb5587ec046783eb2",
];

/// `(s, c0.c0.c0 of e(s·G1, G2))` from the same independent implementations.
const C000_REFERENCE: [(&str, &str); 6] = [
    (
        "1",
        "1250ebd871fc0a92a7b2d83168d0d727272d441befa15c503dd8e90ce98db3e7b6d194f60839c508a84305aaca1789b6",
    ),
    (
        "2",
        "04fb0f149dd925d2c590a960936763e519c2b62e14c7759f96672cd852194325904197b0b19c6b528ab33566946af39b",
    ),
    (
        "3735928559",
        "10f1a60b5edd3d49cc497f0c34ce9f096661c644e025298aedfd7ea3641f6d2fc25f6b33cecb4a51038dbb074e9fc620",
    ),
    (
        "514631507721405306298073637848375664226723355710112857507800679889911926255",
        "19972b44113871f37ab36d8d5c912762ecffc9c359d2cf69c06fdd9bac2ec7a6cae4e7ec8b9451a67a99009f4c967634",
    ),
    (
        "49094489877280076410043920423117036523248852160429165512860163977236600114654",
        "1217bddb1625109b1c1cb0f2b58cec45377e0882d06670a8ceea28a3f05b96bab3756fbaf93c9546018a1eba27351d3d",
    ),
    (
        // ℓ − 1: e(−G1, G2) is the inverse, whose c0 half equals that of e(G1, G2).
        "52435875175126190479447740508185965837690552500527637822603658699938581184512",
        "1250ebd871fc0a92a7b2d83168d0d727272d441befa15c503dd8e90ce98db3e7b6d194f60839c508a84305aaca1789b6",
    ),
];

#[test]
fn pairing_matches_independent_implementations() {
    for (reference, s) in [(&E_G1_G2, 1u64), (&E_5G1_G2, 5)] {
        let e = Bls12_381::pairing(g1_mul(Fr::from(s)), G2Affine::generator()).0;
        for (i, (got, want)) in tower(&e).iter().zip(reference).enumerate() {
            assert_eq!(
                format!("{:096x}", big(*got)),
                *want,
                "e({s}·G1, G2) coordinate {i}"
            );
        }
    }
    for (s, c000) in C000_REFERENCE {
        let s = Fr::from_be_bytes_mod_order(
            &BigUint::parse_bytes(s.as_bytes(), 10)
                .unwrap()
                .to_bytes_be(),
        );
        let e = Bls12_381::pairing(g1_mul(s), G2Affine::generator());
        assert_eq!(
            format!("{:096x}", generic::secret_c000::<Suite>(&e.0)),
            c000
        );
        assert_eq!(generic::secret_c000::<Suite>(&e.0), big(e.0.c0.c0.c0));
    }
}

#[test]
fn pairing_is_the_cube_of_the_reduced_pairing() {
    let q = modulus::<Fq>();
    let exponent = (q.pow(12) - 1u8) / modulus::<Fr>();
    let p = g1_mul(Fr::from(5u8));
    let miller = Bls12_381::miller_loop(p, G2Affine::generator()).0;
    let reduced = miller.pow(exponent.to_u64_digits());
    let pairing = Bls12_381::pairing(p, G2Affine::generator()).0;
    assert_eq!(pairing, reduced.pow([3u64]));
    assert_ne!(pairing, reduced);
}

#[test]
fn b_is_c000_reduced_into_the_secp256k1_scalar_field() {
    let n = modulus::<SecpFr>();
    for i in 0..8 {
        let p = g1_mul(derived::<Fr>("b", i));
        let e = Bls12_381::pairing(p, G2Affine::generator()).0;
        assert_eq!(big(generic::compute_b::<Suite>(&e)), big(e.c0.c0.c0) % &n);
    }
}

#[test]
fn pairing_is_bilinear() {
    let (a, b) = (derived::<Fr>("bil-a", 0), derived::<Fr>("bil-b", 0));
    let p = g1_mul(derived::<Fr>("bil-p", 0));
    let q = (G2Projective::from(G2Affine::generator()) * derived::<Fr>("bil-q", 0)).into_affine();
    let base = Bls12_381::pairing(p, q);
    let aq = (G2Projective::from(q) * b).into_affine();
    let ap = (p * a).into_affine();
    assert!(!base.0.is_zero());
    assert_ne!(base.0, Fq12::ONE);
    assert_eq!(Bls12_381::pairing(ap, aq), base * (a * b));
    assert_eq!(Bls12_381::pairing(ap, q), base * a);
    assert_eq!(Bls12_381::pairing(p, aq), base * b);
}

#[test]
fn shared_point_identity_holds() {
    // e(r·V, G2) = e(R, v·G2) with V = v·G1, R = r·G1, and r·V = v·R.
    for i in 0..4 {
        let (r, v) = (derived::<Fr>("sh-r", i), derived::<Fr>("sh-v", i));
        let (big_r, big_v) = (g1_mul(r), g1_mul(v));
        let rv = (big_v * r).into_affine();
        let vr = (big_r * v).into_affine();
        assert_eq!(rv, vr);
        let v_g2 = (G2Projective::from(G2Affine::generator()) * v).into_affine();
        assert_eq!(
            Bls12_381::pairing(rv, G2Affine::generator()),
            Bls12_381::pairing(big_r, v_g2)
        );
        assert_eq!(
            generic::g1_mul::<Suite>(big_v, r),
            generic::g1_mul::<Suite>(big_r, v)
        );
    }
}

// ── protocol flows ──────────────────────────────────────────────────────────

#[test]
fn get_meta_derives_the_public_keys() {
    let one = format!("{:064x}", 1);
    let (big_k, big_v) = get_meta(&one, &one).unwrap();
    assert_eq!(big_k, secp_xy(&SecpG1::generator()));
    assert_eq!(big_v, g1_xy(&G1Affine::generator()));
    let rec = recipient(0);
    assert!(is_valid_bls12_381_g1_point(&rec.big_v));
    assert!(is_valid_secp256k1_point(&rec.big_k));
}

#[test]
fn send_then_scan_finds_the_note() {
    for i in 0..6 {
        let rec = recipient(i);
        let out = send_with_r(&r_dec(i), &rec.big_k, &rec.big_v).unwrap();
        assert_eq!(out.view_tag.len(), 2);

        let found = scan(
            &rec.k,
            &rec.v,
            std::slice::from_ref(&out.big_r),
            std::slice::from_ref(&out.view_tag),
        )
        .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].index, 0);
        assert_eq!(found[0].spending_pub_key, out.spending_pub_key);

        // The recovered private key opens the announced public key.
        let priv_hex = &found[0].spending_priv_key;
        assert!(priv_hex.starts_with("0x") && priv_hex.len() == 66);
        assert_eq!(secp_pub(priv_hex), out.spending_pub_key);
        assert_ne!(priv_hex[2..], rec.k);
    }
}

#[test]
fn g1_points_round_trip_through_decimals_and_invalid_ones_are_refused() {
    for i in 0..8 {
        let point = g1_mul(derived("g1 decimals", i));
        let (x, y) = g1_point_to_dec(&point).unwrap();
        assert_eq!(format!("{x}.{y}"), g1_xy(&point));
        assert_eq!(g1_point_from_dec(&x, &y).unwrap(), point);

        let q = modulus::<Fq>();
        let over = (int(&x) + &q).to_string();
        for (bad_x, bad_y) in [
            (over.as_str(), y.as_str()),
            (&format!("0{x}"), &y),
            (&format!("+{x}"), &y),
            (&y, &x),
            (&x, ""),
            ("", &y),
            (&format!("{x}.{y}"), ""),
            (&format!("{x}.{y}"), &y),
        ] {
            let error = g1_point_from_dec(bad_x, bad_y).unwrap_err().to_string();
            assert!(!error.contains(&x) && !error.contains(&y), "{error}");
        }
    }
    for point in cofactor_points(3) {
        let (x, y) = g1_point_to_dec(&point).unwrap();
        assert!(g1_point_from_dec(&x, &y).is_err());
    }
    assert!(g1_point_from_dec("0", "0").is_err());
    assert_eq!(g1_point_to_dec(&G1Affine::zero()), None);
}

/// With `t = r·v` the padding announcement is the one `send_with_r` makes for
/// the recipient `(k, v)`, so random `r` and `t` give its distribution.
#[test]
fn padding_announcements_are_those_of_a_recipient_with_view_key_t_over_r() {
    for i in 0..16 {
        let r: Fr = derived("padding r", i);
        let v: Fr = derived("padding v", i);
        let (big_k, big_v) =
            get_meta(&hex32(derived::<SecpFr>("padding k", i)), &hex32(v)).unwrap();
        let sent = send_with_r(&dec(r), &big_k, &big_v).unwrap();
        let padding = padding_announcement_with(r, r * v).unwrap();
        assert_eq!(padding.big_r, sent.big_r);
        assert_eq!(padding.view_tag, sent.view_tag);
    }
}

#[test]
fn padding_announcements_are_fresh_valid_and_have_independent_tags() {
    const COUNT: usize = 64;
    let announcements = (0..COUNT)
        .map(|_| padding_announcement().unwrap())
        .collect::<Vec<_>>();
    let mut points = std::collections::HashSet::new();
    let mut tags = std::collections::HashSet::new();
    let mut own_tags = 0;
    for announcement in &announcements {
        assert!(is_valid_bls12_381_g1_point(&announcement.big_r));
        assert!(points.insert(announcement.big_r.clone()), "R repeats");
        assert_eq!(announcement.view_tag.len(), 2);
        tags.insert(announcement.view_tag.clone());
        let r = parse_unchecked(&announcement.big_r);
        own_tags +=
            usize::from(generic::view_tag::<Suite>(&r).as_ref() == Some(&announcement.view_tag));
    }
    // Two independent tags are equal about once in 55 times.
    assert!(tags.len() > 16, "only {} distinct tags", tags.len());
    assert!(own_tags < 16, "{own_tags} tags are those of their own R");
}

#[test]
fn announced_r_is_the_generator_multiple() {
    let rec = recipient(1);
    let out = send_with_r("5", &rec.big_k, &rec.big_v).unwrap();
    assert_eq!(out.big_r, g1_xy(&g1_mul(Fr::from(5u8))));
}

#[test]
fn viewer_scan_matches_scan() {
    let rec = recipient(2);
    let outs: Vec<_> = (0..5)
        .map(|i| send_with_r(&r_dec(100 + i), &rec.big_k, &rec.big_v).unwrap())
        .collect();
    let rs: Vec<String> = outs.iter().map(|o| o.big_r.clone()).collect();
    let tags: Vec<String> = outs.iter().map(|o| o.view_tag.clone()).collect();
    let full = scan(&rec.k, &rec.v, &rs, &tags).unwrap();
    let viewer = viewer_scan(&rec.v, &rec.big_k, &rs, &tags).unwrap();
    assert_eq!(full.len(), 5);
    assert_eq!(viewer.len(), 5);
    for ((f, v), o) in full.iter().zip(&viewer).zip(&outs) {
        assert_eq!(f.index, v.index);
        assert_eq!(f.spending_pub_key, v.spending_pub_key);
        assert_eq!(v.spending_pub_key, o.spending_pub_key);
    }
}

#[test]
fn view_tag_filters_announcements() {
    let rec = recipient(3);
    let out = send_with_r(&r_dec(7), &rec.big_k, &rec.big_v).unwrap();
    let rs = vec![out.big_r.clone(); 6];
    let wrong = if out.view_tag == "00" { "01" } else { "00" };
    let tags: Vec<String> = vec![
        out.view_tag.clone(),
        wrong.to_owned(),
        out.view_tag.to_uppercase(), // case matters when the tag has a letter
        out.view_tag[..1].to_owned(), // one character
        String::new(),
        format!("{}ff", out.view_tag), // only the first two bytes are compared
    ];
    let found = scan(&rec.k, &rec.v, &rs, &tags).unwrap();
    let indices: Vec<u32> = found.iter().map(|m| m.index).collect();
    let upper_matches = out.view_tag.to_uppercase() == out.view_tag;
    let mut expected = vec![0u32];
    if upper_matches {
        expected.push(2);
    }
    expected.push(5);
    assert_eq!(indices, expected);

    // A non-ASCII tag whose first two bytes split a character is a non-match.
    let tags = vec!["é1".to_owned(), "\u{1F600}".to_owned()];
    assert!(scan(&rec.k, &rec.v, &rs[..2], &tags).unwrap().is_empty());
}

#[test]
fn another_recipient_does_not_recover_the_note() {
    let (alice, bob) = (recipient(4), recipient(5));
    let (v_alice, v_bob) = (derived::<Fr>("stealth-v", 4), derived::<Fr>("stealth-v", 5));
    // Announcements whose view tag for Bob equals the tag Alice's announcement
    // carries: Bob's scan treats them as candidates.
    let colliding: Vec<u32> = (0..4000)
        .filter(|i| {
            let big_r = g1_mul(derived::<Fr>("stealth-r", 200 + i));
            tag_for(&big_r, v_alice) == tag_for(&big_r, v_bob)
        })
        .take(3)
        .collect();
    assert_eq!(colliding.len(), 3, "tags collide about once in 55");

    for i in colliding {
        let out = send_with_r(&r_dec(200 + i), &alice.big_k, &alice.big_v).unwrap();
        let (rs, tags) = ([out.big_r.clone()], [out.view_tag.clone()]);

        let own = scan(&alice.k, &alice.v, &rs, &tags).unwrap();
        assert_eq!(own.len(), 1);
        assert_eq!(own[0].spending_pub_key, out.spending_pub_key);

        let found = scan(&bob.k, &bob.v, &rs, &tags).unwrap();
        assert_eq!(found.len(), 1, "Bob's tag matches: a candidate");
        assert_ne!(found[0].spending_pub_key, out.spending_pub_key);
        assert_eq!(
            secp_pub(&found[0].spending_priv_key),
            found[0].spending_pub_key
        );

        let seen = viewer_scan(&bob.v, &bob.big_k, &rs, &tags).unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].spending_pub_key, found[0].spending_pub_key);
    }
}

#[test]
fn a_negated_announcement_gives_the_same_tag_and_keys() {
    let rec = recipient(14);
    let out = send_with_r("77", &rec.big_k, &rec.big_v).unwrap();
    let (x, y) = out.big_r.split_once('.').unwrap();
    let negated = format!("{x}.{}", (modulus::<Fq>() - int(y)).to_str_radix(10));
    assert!(is_valid_bls12_381_g1_point(&negated));
    assert_ne!(negated, out.big_r);

    let rs = [out.big_r.clone(), negated];
    let tags = [out.view_tag.clone(), out.view_tag.clone()];
    let found = scan(&rec.k, &rec.v, &rs, &tags).unwrap();
    assert_eq!(found.len(), 2, "both encodings match the one tag");
    assert_eq!(found[0].spending_pub_key, out.spending_pub_key);
    assert_eq!(found[1].spending_pub_key, found[0].spending_pub_key);
    assert_eq!(found[1].spending_priv_key, found[0].spending_priv_key);
    let seen = viewer_scan(&rec.v, &rec.big_k, &rs, &tags).unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[1].spending_pub_key, seen[0].spending_pub_key);
}

#[test]
fn view_tag_is_the_first_two_hex_characters_of_x() {
    let mut lengths = std::collections::BTreeSet::new();
    for i in 0..300 {
        let p = g1_mul(derived::<Fr>("tag", i));
        let tag = generic::view_tag::<Suite>(&p).unwrap();
        let full = format!("{:x}", big(p.x));
        assert_eq!(tag, full[..2], "x = {full}");
        assert!(
            tag.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        lengths.insert(full.len());
        assert!(generic::tag_matches::<Suite>(&p, &tag));
        assert!(generic::tag_matches::<Suite>(&p, &format!("{tag}zz")));
        assert!(!generic::tag_matches::<Suite>(&p, &tag[..1]));
    }
    // x is usually 95 or 96 hexadecimal digits; a 96-digit x starts with '1'.
    assert!(lengths.iter().all(|n| *n <= 96));
    let identity = G1Affine::identity();
    assert_eq!(generic::view_tag::<Suite>(&identity), None);
    assert!(!generic::tag_matches::<Suite>(&identity, "00"));
}

#[test]
fn view_tag_uses_unpadded_lowercase_hex() {
    // An x below 2^380 has at most 95 hexadecimal digits: its padded 96-digit
    // form starts with `0`, its unpadded form with a non-zero digit.
    let p = (0..2000)
        .map(|i| g1_mul(derived::<Fr>("tag95", i)))
        .find(|p| (377..=380).contains(&big(p.x).bits()))
        .expect("a 377 to 380-bit x among 2000 points");
    let tag = generic::view_tag::<Suite>(&p).unwrap();
    let unpadded = format!("{:x}", big(p.x));
    let padded = format!("{:096x}", big(p.x));
    assert_eq!(unpadded.len(), 95);
    assert!(padded.starts_with('0'));
    assert_eq!(tag, unpadded[..2]);
    assert_ne!(tag, padded[..2]);
    assert!(!tag.starts_with('0'));
    assert!(generic::tag_matches::<Suite>(&p, &unpadded[..2]));
    assert!(!generic::tag_matches::<Suite>(&p, &padded[..2]));

    // A 381-bit x has 96 digits, so the two forms agree and the first digit is 1.
    let p = (0..2000)
        .map(|i| g1_mul(derived::<Fr>("tag96", i)))
        .find(|p| big(p.x).bits() == 381)
        .expect("a 381-bit x among 2000 points");
    let tag = generic::view_tag::<Suite>(&p).unwrap();
    assert!(tag.starts_with('1'));
    assert_eq!(tag, format!("{:x}", big(p.x))[..2]);
}

/// The probability that two independent uniform `x` in `[0, q)` have the same
/// two-character view tag is `sum(count_t²) / q²`, with `count_t` the number of
/// integers below `q` whose unpadded hexadecimal begins with tag `t`. Returns
/// `(sum(count_t²), q²)`.
fn tag_collision_ratio(q: &BigUint) -> (BigUint, BigUint) {
    let mut counts = vec![BigUint::from(0u8); 256];
    let mut low = BigUint::from(16u8);
    // Integers with `len` hexadecimal digits, `len ≥ 2`, are `[16^(len-1), 16^len)`.
    for len in 2u32.. {
        if &low >= q {
            break;
        }
        let high = (&low * 16u8).min(q.clone());
        let unit = BigUint::from(16u8).pow(len - 2);
        let first = (&low / &unit).to_u64_digits().first().copied().unwrap_or(0);
        let last = ((&high - 1u8) / &unit)
            .to_u64_digits()
            .first()
            .copied()
            .unwrap_or(0);
        for tag in first..=last {
            let from = (&unit * tag).max(low.clone());
            let to = (&unit * (tag + 1)).min(high.clone());
            // The tag of `x` is `x / 16^(len-2)`, the value of its first two digits.
            counts[tag as usize] += to - from;
        }
        low = &low * 16u8;
    }
    let squares = counts.iter().map(|count| count * count).sum();
    (squares, q * q)
}

#[test]
fn view_tag_false_positive_rates_are_one_in_55_and_one_in_62() {
    let rate = |q: &BigUint| {
        let (squares, total) = tag_collision_ratio(q);
        // `total / squares`, as an integer part.
        (&total / &squares).to_u64_digits()[0]
    };
    assert_eq!(rate(&modulus::<Fq>()), 54, "BLS12-381: 1 in 54.5");
    assert_eq!(rate(&modulus::<ark_bn254::Fq>()), 62, "BN254: 1 in 62.4");
}

#[test]
fn new_meta_round_trips() {
    let (k, v, big_k, big_v) = new_meta().unwrap();
    assert_eq!((k.len(), v.len()), (64, 64));
    assert_eq!(get_meta(&k, &v).unwrap(), (big_k.clone(), big_v.clone()));
    let (r, out) = send(&big_k, &big_v).unwrap();
    assert!(
        Fr::from_be_bytes_mod_order(
            &BigUint::parse_bytes(r.as_bytes(), 10)
                .unwrap()
                .to_bytes_be()
        ) != Fr::zero()
    );
    let found = scan(&k, &v, &[out.big_r], &[out.view_tag]).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].spending_pub_key, out.spending_pub_key);
}

#[test]
fn generated_scalars_are_below_the_group_order() {
    for _ in 0..16 {
        let (k, v, _, _) = new_meta().unwrap();
        assert!(BigUint::parse_bytes(k.as_bytes(), 16).unwrap() < modulus::<SecpFr>());
        assert!(BigUint::parse_bytes(v.as_bytes(), 16).unwrap() < modulus::<Fr>());
    }
}

// ── refusals ────────────────────────────────────────────────────────────────

fn invalid_g1_points() -> Vec<(&'static str, String)> {
    let cofactor = cofactor_points(3);
    let g = G1Affine::generator();
    // (0, 2) is a point of order 3 on y² = x³ + 4.
    let order_three = G1Affine::new_unchecked(Fq::zero(), Fq::from(2u8));
    assert!(order_three.is_on_curve());
    let mixed = (g + order_three).into_affine();
    // The ℓ-multiple of a cofactor point lies in the cofactor-order subgroup.
    let torsion = cofactor[0].mul_bigint(Fr::MODULUS).into_affine();
    let mut out = vec![
        ("off-curve (1, 2)", "1.2".to_owned()),
        ("off-curve (1, 3)", "1.3".to_owned()),
        ("identity (0, 0)", "0.0".to_owned()),
        ("order-three point", g1_xy(&order_three)),
        ("generator plus order-three point", g1_xy(&mixed)),
        ("cofactor-order point", g1_xy(&torsion)),
        (
            "generator with y + 1",
            format!("{}.{}", dec(g.x), dec(g.y + Fq::from(1u8))),
        ),
    ];
    for (i, p) in cofactor.iter().enumerate() {
        out.push((
            ["cofactor point 0", "cofactor point 1", "cofactor point 2"][i],
            g1_xy(p),
        ));
    }
    out
}

#[test]
fn cofactor_points_are_outside_the_subgroup() {
    for p in cofactor_points(8) {
        assert!(p.is_on_curve());
        assert!(!p.is_in_correct_subgroup_assuming_on_curve());
        assert!(!is_valid_bls12_381_g1_point(&g1_xy(&p)));
    }
    // A subgroup point, by contrast, passes.
    assert!(is_valid_bls12_381_g1_point(&g1_xy(&g1_mul(Fr::from(7u8)))));
    assert!(is_valid_bls12_381_g1_point(&g1_xy(&G1Affine::generator())));
}

#[test]
fn invalid_g1_points_are_refused_everywhere() {
    let rec = recipient(6);
    let valid = send_with_r("11", &rec.big_k, &rec.big_v).unwrap();
    for (what, point) in invalid_g1_points() {
        assert!(!is_valid_bls12_381_g1_point(&point), "{what}");
        assert!(
            send_with_r("11", &rec.big_k, &point).is_err(),
            "{what} as recipient V"
        );
        assert!(send(&rec.big_k, &point).is_err(), "{what} as V in send");

        // An invalid announcement is skipped, the valid one still found.
        let rs = vec![point.clone(), valid.big_r.clone()];
        let tags = vec![valid.view_tag.clone(), valid.view_tag.clone()];
        let found = scan(&rec.k, &rec.v, &rs, &tags).unwrap();
        assert_eq!(found.len(), 1, "{what} as announcement");
        assert_eq!(found[0].index, 1);
        let seen = viewer_scan(&rec.v, &rec.big_k, &rs, &tags).unwrap();
        assert_eq!(seen.len(), 1, "{what} as announcement (viewer)");
        assert_eq!(seen[0].index, 1);
    }
}

#[test]
fn invalid_announcements_carrying_the_recipients_tag_are_skipped() {
    let rec = recipient(6);
    let v = derived::<Fr>("stealth-v", 6);
    let valid = send_with_r("11", &rec.big_k, &rec.big_v).unwrap();

    // Each invalid point announced with the tag this recipient computes for it,
    // `tag(v·P)`: only the point checks stand between it and a match. A point
    // whose `v·P` is the identity or has a one-digit `x` has no two-character
    // tag to carry.
    let mut carrying = Vec::new();
    for (what, point) in invalid_g1_points() {
        if point == "0.0" {
            continue;
        }
        if let Some(tag) = tag_for(&parse_unchecked(&point), v).filter(|tag| tag.len() == 2) {
            carrying.push((what, point, tag));
        }
    }
    let names: Vec<&str> = carrying.iter().map(|(what, _, _)| *what).collect();
    for expected in [
        "off-curve (1, 2)",
        "generator plus order-three point",
        "cofactor-order point",
        "cofactor point 0",
    ] {
        assert!(names.contains(&expected), "{expected} carries a tag");
    }

    let mut rs: Vec<String> = carrying.iter().map(|(_, point, _)| point.clone()).collect();
    let mut tags: Vec<String> = carrying.iter().map(|(_, _, tag)| tag.clone()).collect();
    for (what, point, tag) in &carrying {
        let (point, tag) = (std::slice::from_ref(point), std::slice::from_ref(tag));
        let found = scan(&rec.k, &rec.v, point, tag).unwrap();
        assert!(found.is_empty(), "{what} is skipped by scan");
        let seen = viewer_scan(&rec.v, &rec.big_k, point, tag).unwrap();
        assert!(seen.is_empty(), "{what} is skipped by viewer_scan");
    }

    rs.push(valid.big_r.clone());
    tags.push(valid.view_tag.clone());
    let last = (rs.len() - 1) as u32;
    let found = scan(&rec.k, &rec.v, &rs, &tags).unwrap();
    assert_eq!(found.iter().map(|m| m.index).collect::<Vec<_>>(), [last]);
    let seen = viewer_scan(&rec.v, &rec.big_k, &rs, &tags).unwrap();
    assert_eq!(seen.iter().map(|m| m.index).collect::<Vec<_>>(), [last]);
}

#[test]
fn shared_secret_is_the_spending_key_x_reduced_modulo_r() {
    let r = modulus::<Fr>();
    let (mut at_or_above, mut below) = (0, 0);
    for i in 0..16 {
        let point = secp_pub(&hex32(derived::<SecpFr>("secret-k", i)));
        let x = int(point.split_once('.').unwrap().0);
        let secret = shared_secret(&point).unwrap();
        assert_eq!(big(*secret.as_fr()), &x % &r, "{point}");
        if x >= r {
            at_or_above += 1;
        } else {
            below += 1;
        }
    }
    assert!(at_or_above > 0 && below > 0, "both sides of r are covered");

    // The generator has x above r: the secret is x - r.
    let generator = secp_xy(&SecpG1::generator());
    let x = int(generator.split_once('.').unwrap().0);
    assert!(x >= r && x < &r * 2u8);
    assert_eq!(big(*shared_secret(&generator).unwrap().as_fr()), &x - &r);
}

#[test]
fn shared_secret_is_what_sender_and_recipient_both_derive() {
    let rec = recipient(15);
    for scalar in 0..6 {
        let out = send_with_r(&r_dec(500 + scalar), &rec.big_k, &rec.big_v).unwrap();
        let found = scan(&rec.k, &rec.v, &[out.big_r], &[out.view_tag]).unwrap();
        assert_eq!(
            shared_secret(&out.spending_pub_key).unwrap(),
            shared_secret(&found[0].spending_pub_key).unwrap()
        );
    }
}

#[test]
fn shared_secret_refuses_what_scan_refuses_as_a_spend_key() {
    let point = secp_xy(&SecpG1::generator());
    let (x, y) = point.split_once('.').unwrap();
    assert!(shared_secret(&point).is_ok());
    for bad in [
        "0.0".to_owned(),
        "1.2".to_owned(),
        g1_xy(&G1Affine::generator()),
        String::new(),
        "garbage".to_owned(),
        format!("0{x}.{y}"),
        format!("{x}.{y}.{y}"),
        format!("+{x}.{y}"),
        format!("{x}.{}", int(y) + modulus::<ark_secp256k1::Fq>()),
        "9".repeat(10_000),
    ] {
        assert!(shared_secret(&bad).is_err(), "input of {} bytes", bad.len());
        assert!(viewer_scan(&recipient(16).v, &bad, &[], &[]).is_err());
    }
}

#[test]
fn an_overlong_ephemeral_scalar_is_refused_without_parsing_it() {
    let rec = recipient(17);
    let start = std::time::Instant::now();
    for digits in [78usize, 1_000, 1_000_000] {
        let r = "9".repeat(digits);
        assert!(send_with_r(&r, &rec.big_k, &rec.big_v).is_err());
        let zeros = format!("{}1", "0".repeat(digits));
        assert!(send_with_r(&zeros, &rec.big_k, &rec.big_v).is_err());
    }
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "the length bound is checked before the digits are parsed"
    );
}

#[test]
fn invalid_secp256k1_points_are_refused() {
    let rec = recipient(7);
    for bad in ["0.0", "1.2", "1.3", "garbage", "", ".", "1.", ".1"] {
        assert!(!is_valid_secp256k1_point(bad), "{bad:?}");
        assert!(send_with_r("5", bad, &rec.big_v).is_err(), "{bad:?} as K");
        assert!(viewer_scan(&rec.v, bad, &[], &[]).is_err(), "{bad:?} as S");
    }
    // A G1 point is not a secp256k1 point and vice versa.
    assert!(send_with_r("5", &rec.big_v, &rec.big_v).is_err());
    assert!(send_with_r("5", &rec.big_k, &rec.big_k).is_err());
    assert!(!is_valid_bls12_381_g1_point(&rec.big_k));
    assert!(!is_valid_secp256k1_point(&rec.big_v));
}

#[test]
fn non_canonical_point_encodings_are_refused() {
    let rec = recipient(8);
    let (x, y) = rec.big_v.split_once('.').unwrap();
    assert!(is_valid_bls12_381_g1_point(&format!("{x}.{y}")));
    let q = modulus::<Fq>();
    let candidates = [
        format!("0{x}.{y}"),
        format!("{x}.0{y}"),
        format!("00.{y}"),
        format!("+{x}.{y}"),
        format!("-{x}.{y}"),
        format!(" {x}.{y}"),
        format!("{x}.{y} "),
        format!("{x}. {y}"),
        format!("{x}.{y}.{y}"),
        format!("{x},{y}"),
        format!("{x}:{y}"),
        format!("0x{x}.{y}"),
        format!("{x}.{y}e0"),
        format!("{x}.\u{0665}"),
        format!(
            "{}.{y}",
            (BigUint::parse_bytes(x.as_bytes(), 10).unwrap() + &q).to_str_radix(10)
        ),
        format!(
            "{x}.{}",
            (BigUint::parse_bytes(y.as_bytes(), 10).unwrap() + &q).to_str_radix(10)
        ),
        format!("{}.{y}", q.to_str_radix(10)),
        format!("{}.{y}", "9".repeat(116)),
        format!("{}.{}", "9".repeat(60), "9".repeat(180)),
        x.to_owned(),
        String::new(),
    ];
    for bad in candidates {
        assert!(!is_valid_bls12_381_g1_point(&bad), "{bad:?}");
        assert!(send_with_r("5", &rec.big_k, &bad).is_err(), "{bad:?} as V");
    }
}

#[test]
fn ephemeral_scalar_must_be_canonical_and_nonzero() {
    let rec = recipient(9);
    let l = modulus::<Fr>();
    let l_minus_1 = (&l - 1u8).to_str_radix(10);
    assert!(send_with_r("1", &rec.big_k, &rec.big_v).is_ok());
    assert!(send_with_r(&l_minus_1, &rec.big_k, &rec.big_v).is_ok());
    let bad = [
        "".to_owned(),
        "0".to_owned(),
        "00".to_owned(),
        "05".to_owned(),
        "+5".to_owned(),
        "-5".to_owned(),
        " 5".to_owned(),
        "5 ".to_owned(),
        "5.0".to_owned(),
        "0x5".to_owned(),
        "5e0".to_owned(),
        "\u{0665}".to_owned(),
        l.to_str_radix(10),
        (&l + 1u8).to_str_radix(10),
        (&l + 5u8).to_str_radix(10),
        (BigUint::from(1u8) << 255usize).to_str_radix(10),
        (BigUint::from(1u8) << 256usize).to_str_radix(10),
        "9".repeat(78),
        "9".repeat(200),
    ];
    for r in bad {
        assert!(
            send_with_r(&r, &rec.big_k, &rec.big_v).is_err(),
            "r = {r:?} must be rejected"
        );
    }
}

#[test]
fn private_keys_must_be_canonical_exact_width_hex() {
    let rec = recipient(10);
    let l = modulus::<Fr>();
    let n = modulus::<SecpFr>();
    let fmt = |v: &BigUint| format!("{:064x}", v);
    // The largest canonical scalars are accepted.
    assert!(get_meta(&fmt(&(&n - 1u8)), &fmt(&(&l - 1u8))).is_ok());
    assert!(scan(&fmt(&(&n - 1u8)), &fmt(&(&l - 1u8)), &[], &[]).is_ok());
    assert!(viewer_scan(&fmt(&(&l - 1u8)), &rec.big_k, &[], &[]).is_ok());

    let zero = "0".repeat(64);
    let bad_v = [
        zero.clone(),
        fmt(&l),
        fmt(&(&l + 1u8)),
        "ff".repeat(32),
        "ab".repeat(31),
        "ab".repeat(33),
        "ab".repeat(32) + "f",
        format!("0x{}", rec.v),
        rec.v.replace(&rec.v[..1], "g"),
        String::new(),
    ];
    for bad in &bad_v {
        assert!(get_meta(&rec.k, bad).is_err(), "v = {bad:?}");
        assert!(scan(&rec.k, bad, &[], &[]).is_err(), "v = {bad:?}");
        assert!(
            viewer_scan(bad, &rec.big_k, &[], &[]).is_err(),
            "v = {bad:?}"
        );
    }
    let bad_k = [
        zero,
        fmt(&n),
        fmt(&(&n + 1u8)),
        "ff".repeat(32),
        "ab".repeat(31),
        format!("0x{}", rec.k),
    ];
    for bad in &bad_k {
        assert!(get_meta(bad, &rec.v).is_err(), "k = {bad:?}");
        assert!(scan(bad, &rec.v, &[], &[]).is_err(), "k = {bad:?}");
    }
    // Uppercase hex is the same number.
    assert_eq!(
        get_meta(&rec.k.to_uppercase(), &rec.v.to_uppercase()).unwrap(),
        (rec.big_k.clone(), rec.big_v.clone())
    );
}

#[test]
fn scan_rejects_mismatched_lengths() {
    let rec = recipient(11);
    let rs = vec!["1.2".to_owned()];
    assert!(scan(&rec.k, &rec.v, &rs, &[]).is_err());
    assert!(viewer_scan(&rec.v, &rec.big_k, &rs, &[]).is_err());
}

// ── scan strategies ─────────────────────────────────────────────────────────

fn mixed_batch() -> (Recipient, Vec<String>, Vec<String>) {
    let (alice, bob) = (recipient(12), recipient(13));
    let mut rs = Vec::new();
    let mut tags = Vec::new();
    for i in 0..48u32 {
        let (target, r) = if i % 3 == 0 {
            (&bob, 300 + i)
        } else {
            (&alice, 300 + i)
        };
        let out = send_with_r(&r_dec(r), &target.big_k, &target.big_v).unwrap();
        rs.push(out.big_r);
        tags.push(out.view_tag);
        if i % 7 == 0 {
            rs.push("1.2".to_owned());
            tags.push("ab".to_owned());
        }
        if i % 11 == 0 {
            rs.push(rs[rs.len() - 1].clone());
            tags.push("zz".to_owned());
        }
    }
    (alice, rs, tags)
}

#[test]
fn serial_and_default_scan_agree() {
    let (alice, rs, tags) = mixed_batch();
    let serial = generic::scan::<Suite>(Strategy::Serial, &alice.k, &alice.v, &rs, &tags).unwrap();
    let default = scan(&alice.k, &alice.v, &rs, &tags).unwrap();
    assert!(serial.len() > 20);
    assert_eq!(serial, default);
    let indices: Vec<u32> = serial.iter().map(|m| m.index).collect();
    assert!(indices.windows(2).all(|w| w[0] < w[1]), "input order");

    let serial_viewer =
        generic::viewer_scan::<Suite>(Strategy::Serial, &alice.v, &alice.big_k, &rs, &tags)
            .unwrap();
    let default_viewer = viewer_scan(&alice.v, &alice.big_k, &rs, &tags).unwrap();
    assert_eq!(serial_viewer, default_viewer);
    let from_scan: Vec<(u32, String)> = serial
        .iter()
        .map(|m| (m.index, m.spending_pub_key.clone()))
        .collect();
    let from_viewer: Vec<(u32, String)> = serial_viewer
        .iter()
        .map(|m| (m.index, m.spending_pub_key.clone()))
        .collect();
    assert_eq!(from_scan, from_viewer);
}

#[cfg(feature = "parallel")]
#[test]
fn parallel_and_serial_scans_agree() {
    let (alice, rs, tags) = mixed_batch();
    let serial = generic::scan::<Suite>(Strategy::Serial, &alice.k, &alice.v, &rs, &tags).unwrap();
    let parallel =
        generic::scan::<Suite>(Strategy::Parallel, &alice.k, &alice.v, &rs, &tags).unwrap();
    assert_eq!(serial, parallel);
    let serial_viewer =
        generic::viewer_scan::<Suite>(Strategy::Serial, &alice.v, &alice.big_k, &rs, &tags)
            .unwrap();
    let parallel_viewer =
        generic::viewer_scan::<Suite>(Strategy::Parallel, &alice.v, &alice.big_k, &rs, &tags)
            .unwrap();
    assert_eq!(serial_viewer, parallel_viewer);
    assert_eq!(generic::DEFAULT_STRATEGY, Strategy::Parallel);
}

// ── regression vectors ──────────────────────────────────────────────────────

const VECTORS_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/testdata/stealth_bls12_381_vectors.json"
);
const VECTORS_JSON: &str = include_str!("../../testdata/stealth_bls12_381_vectors.json");

#[derive(Deserialize)]
struct Keys {
    k: String,
    v: String,
    #[serde(rename = "K")]
    big_k: String,
    #[serde(rename = "V")]
    big_v: String,
}

#[derive(Deserialize)]
struct SendVec {
    #[serde(rename = "K")]
    big_k: String,
    #[serde(rename = "V")]
    big_v: String,
    r: String,
    #[serde(rename = "R")]
    big_r: String,
    #[serde(rename = "viewTag")]
    view_tag: String,
    #[serde(rename = "spendingPubKey")]
    spending_pub_key: String,
}

#[derive(Deserialize)]
struct ScanVec {
    k: String,
    v: String,
    #[serde(rename = "Rs")]
    rs: Vec<String>,
    #[serde(rename = "viewTags")]
    view_tags: Vec<String>,
    #[serde(rename = "spendingPubKeys")]
    spending_pub_keys: Vec<String>,
    #[serde(rename = "spendingPrivKeys")]
    spending_priv_keys: Vec<String>,
}

#[derive(Deserialize)]
struct Vectors {
    keys: Vec<Keys>,
    send: Vec<SendVec>,
    scan: Vec<ScanVec>,
}

fn dense(matches: &[ScanMatch], len: usize) -> (Vec<String>, Vec<String>) {
    let mut pubs = vec![String::new(); len];
    let mut privs = vec![String::new(); len];
    for m in matches {
        pubs[m.index as usize] = m.spending_pub_key.clone();
        privs[m.index as usize] = m.spending_priv_key.clone();
    }
    (pubs, privs)
}

#[test]
fn regression_vectors_hold() {
    let v: Vectors = serde_json::from_str(VECTORS_JSON).unwrap();
    assert!(v.keys.len() >= 4 && v.send.len() >= 8 && v.scan.len() >= 2);
    for (i, key) in v.keys.iter().enumerate() {
        let (big_k, big_v) = get_meta(&key.k, &key.v).unwrap();
        assert_eq!(
            (big_k, big_v),
            (key.big_k.clone(), key.big_v.clone()),
            "keys {i}"
        );
    }
    for (i, s) in v.send.iter().enumerate() {
        let out = send_with_r(&s.r, &s.big_k, &s.big_v).unwrap();
        assert_eq!(out.big_r, s.big_r, "send R {i}");
        assert_eq!(out.view_tag, s.view_tag, "send viewTag {i}");
        assert_eq!(
            out.spending_pub_key, s.spending_pub_key,
            "send spendingPubKey {i}"
        );
    }
    for (i, sc) in v.scan.iter().enumerate() {
        let found = scan(&sc.k, &sc.v, &sc.rs, &sc.view_tags).unwrap();
        let (pubs, privs) = dense(&found, sc.rs.len());
        assert_eq!(pubs, sc.spending_pub_keys, "scan spendingPubKeys {i}");
        assert_eq!(privs, sc.spending_priv_keys, "scan spendingPrivKeys {i}");
        assert!(found.len() >= 2 && found.len() < sc.rs.len());
    }
}

/// Rewrites `testdata/stealth_bls12_381_vectors.json` from this
/// implementation:
/// `cargo test -p curvy-core --features poseidon-bls12-381 --lib -- --ignored regenerate_vectors`.
#[test]
#[ignore = "rewrites testdata/stealth_bls12_381_vectors.json"]
fn regenerate_vectors() {
    use serde_json::json;

    let l = modulus::<Fr>();
    let n = modulus::<SecpFr>();
    let fmt = |v: &BigUint| format!("{:064x}", v);
    let key_sets = [
        (format!("{:064x}", 1), format!("{:064x}", 1)),
        (fmt(&(&n - 1u8)), fmt(&(&l - 1u8))),
        (
            hex32(derived::<SecpFr>("vector-k", 0)),
            hex32(derived::<Fr>("vector-v", 0)),
        ),
        (
            hex32(derived::<SecpFr>("vector-k", 1)),
            hex32(derived::<Fr>("vector-v", 1)),
        ),
    ];
    let keys: Vec<_> = key_sets
        .iter()
        .map(|(k, v)| {
            let (big_k, big_v) = get_meta(k, v).unwrap();
            json!({"k": k, "v": v, "K": big_k, "V": big_v})
        })
        .collect();

    let metas: Vec<_> = key_sets
        .iter()
        .map(|(k, v)| (k.clone(), v.clone(), get_meta(k, v).unwrap()))
        .collect();
    let r_values = [
        "1".to_owned(),
        (&l - 1u8).to_str_radix(10),
        r_dec(1000),
        r_dec(1001),
    ];
    let mut sends = Vec::new();
    for (_, _, (big_k, big_v)) in &metas {
        for r in &r_values {
            let out = send_with_r(r, big_k, big_v).unwrap();
            sends.push(json!({
                "K": big_k, "V": big_v, "r": r, "R": out.big_r,
                "viewTag": out.view_tag, "spendingPubKey": out.spending_pub_key,
            }));
        }
    }

    let mut scans = Vec::new();
    for owner in [2usize, 3] {
        let other = if owner == 2 { 3 } else { 2 };
        let (k, v, (big_k, big_v)) = &metas[owner];
        let (_, _, (other_k, other_v)) = &metas[other];
        let mut rs = Vec::new();
        let mut tags = Vec::new();
        for i in 0..3u32 {
            let out = send_with_r(&r_dec(2000 + i), big_k, big_v).unwrap();
            rs.push(out.big_r);
            tags.push(out.view_tag);
        }
        let foreign = send_with_r(&r_dec(2100), other_k, other_v).unwrap();
        rs.push(foreign.big_r);
        tags.push(foreign.view_tag);
        rs.push("1.2".to_owned());
        tags.push("ab".to_owned());
        rs.push("0.0".to_owned());
        tags.push("00".to_owned());
        let tampered = send_with_r(&r_dec(2200), big_k, big_v).unwrap();
        rs.push(tampered.big_r);
        tags.push(if tampered.view_tag == "00" {
            "01".to_owned()
        } else {
            "00".to_owned()
        });
        let found = scan(k, v, &rs, &tags).unwrap();
        let (pubs, privs) = dense(&found, rs.len());
        scans.push(json!({
            "k": k, "v": v, "Rs": rs, "viewTags": tags,
            "spendingPubKeys": pubs, "spendingPrivKeys": privs,
        }));
    }

    let doc = json!({
        "version": "bls12-381-v1",
        "note": "Regression vectors generated by curvy-core's BLS12-381 stealth implementation; they pin its output. The G1 arithmetic, pairing, view tags and secp256k1 keys of every value were re-derived with zkcrypto bls12_381 0.7.1, blst 0.3.17 and a separate secp256k1 implementation. No external implementation of the protocol exists.",
        "keys": keys,
        "send": sends,
        "scan": scans,
    });
    let text = serde_json::to_string_pretty(&doc).unwrap() + "\n";
    std::fs::write(VECTORS_PATH, text).unwrap();
}
