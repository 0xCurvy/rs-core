//! The BLS12-381 boundary type and parsers, and the calldata binding with its
//! reference vectors and limits (feature `bls12-381`).
#![cfg(feature = "bls12-381")]

use ark_ff::{AdditiveGroup, BigInteger, PrimeField};
use curvy_core::bls12_381::calldata::{
    CALLDATA_WORDS_PER_HASH, CalldataError, MAX_CALLDATA_WORDS, bind_calldata,
    bind_calldata_packed, calldata_challenge, calldata_commitment, calldata_commitment_domain,
    calldata_evaluation,
};
use curvy_core::bls12_381::field::{
    Bls12381Fr, Bls12381FrError, FIELD_MODULUS_DEC, Fr, PackedFieldsError, fr_from_be_32_checked,
    fr_from_be_32_packed, fr_from_be_bytes_mod, fr_from_biguint, fr_from_dec, fr_to_be_32,
    fr_to_be_32_packed, fr_to_biguint, fr_to_dec, try_fr_from_dec,
};
use curvy_core::poseidon_bls12_381::poseidon;
use num_bigint::BigUint;
use serde::Deserialize;

const BN254_MODULUS_DEC: &str =
    "21888242871839275222246405745257275088548364400416034343698204186575808495617";

// ── Field boundary ──────────────────────────────────────────────────────────────

#[test]
fn modulus_constant_matches_arkworks() {
    let modulus = BigUint::from_bytes_be(&<Fr as PrimeField>::MODULUS.to_bytes_be());
    assert_eq!(modulus.to_str_radix(10), FIELD_MODULUS_DEC);
    assert_eq!(
        FIELD_MODULUS_DEC,
        "52435875175126190479447740508185965837690552500527637822603658699938581184513"
    );
}

#[test]
fn trusted_decimal_parser_reduces_modulo_the_field() {
    let plus_five = "52435875175126190479447740508185965837690552500527637822603658699938581184518";
    assert_eq!(fr_from_dec(plus_five), Fr::from(5u64));
    assert_eq!(fr_from_dec("-1"), -Fr::from(1u64));
    assert_eq!(fr_from_dec("-0"), Fr::ZERO);
    assert_eq!(
        fr_to_dec(&-Fr::from(1u64)),
        "52435875175126190479447740508185965837690552500527637822603658699938581184512"
    );
    assert_eq!(
        fr_from_dec(BN254_MODULUS_DEC),
        fr_from_biguint(&BigUint::parse_bytes(BN254_MODULUS_DEC.as_bytes(), 10).unwrap())
    );
    for invalid in ["", "-", "+5", "5_", "1e2", " 5", "5 "] {
        assert_eq!(
            try_fr_from_dec(invalid),
            Err(Bls12381FrError::InvalidDecimal),
            "{invalid:?}"
        );
    }
    for value in [0u64, 1, 42, u64::MAX] {
        assert_eq!(
            fr_to_biguint(&fr_from_dec(&value.to_string())),
            BigUint::from(value)
        );
    }
}

#[test]
fn canonical_parser_rejects_what_it_would_reduce() {
    assert_eq!(Bls12381Fr::try_from_dec("0").unwrap().to_dec(), "0");
    assert_eq!(Bls12381Fr::try_from_dec("42").unwrap().to_dec(), "42");
    assert_eq!(
        Bls12381Fr::try_from_dec("00"),
        Err(Bls12381FrError::NonCanonicalDecimal)
    );
    assert_eq!(
        Bls12381Fr::try_from_dec("042"),
        Err(Bls12381FrError::NonCanonicalDecimal)
    );
    assert_eq!(
        Bls12381Fr::try_from_dec("-1"),
        Err(Bls12381FrError::InvalidDecimal)
    );
    assert_eq!(
        Bls12381Fr::try_from_dec(""),
        Err(Bls12381FrError::InvalidDecimal)
    );
    assert_eq!(
        Bls12381Fr::try_from_dec("12a"),
        Err(Bls12381FrError::InvalidDecimal)
    );
    assert_eq!(
        Bls12381Fr::try_from_dec(FIELD_MODULUS_DEC),
        Err(Bls12381FrError::OutOfRange)
    );
    // 79 digits and a value above 2^256 are both refused as out of range.
    assert_eq!(
        Bls12381Fr::try_from_dec(&"9".repeat(79)),
        Err(Bls12381FrError::OutOfRange)
    );
    assert_eq!(
        Bls12381Fr::try_from_dec(&"9".repeat(78)),
        Err(Bls12381FrError::OutOfRange)
    );

    let largest = "52435875175126190479447740508185965837690552500527637822603658699938581184512";
    let parsed = Bls12381Fr::try_from_dec(largest).unwrap();
    assert_eq!(*parsed.as_fr(), -Fr::from(1u64));
    assert_eq!(parsed.to_dec(), largest);
    assert_eq!(parsed.into_inner(), -Fr::from(1u64));
    assert_eq!(Bls12381Fr::from_fr(Fr::from(5u64)).to_le_32()[0], 5);
    // The BN254 modulus is below this field's modulus.
    assert_eq!(
        Bls12381Fr::try_from_dec(BN254_MODULUS_DEC)
            .unwrap()
            .to_dec(),
        BN254_MODULUS_DEC
    );
}

#[test]
fn error_messages_name_the_boundary_without_echoing_input() {
    assert_eq!(
        Bls12381FrError::OutOfRange.to_string(),
        "field element is greater than or equal to the field modulus"
    );
    let message = Bls12381Fr::try_from_dec("12345x").unwrap_err().to_string();
    assert!(!message.contains("12345"));
}

#[test]
fn byte_codecs_are_canonical_big_endian() {
    let one = fr_to_be_32(&Fr::from(1u64));
    assert_eq!(one[31], 1);
    assert!(one[..31].iter().all(|byte| *byte == 0));
    assert_eq!(fr_from_be_32_checked(&one), Some(Fr::from(1u64)));
    assert_eq!(fr_from_be_32_checked(&one[..31]), None);
    assert_eq!(fr_from_be_32_checked(&[0; 33]), None);

    let modulus = <Fr as PrimeField>::MODULUS.to_bytes_be();
    assert_eq!(fr_from_be_32_checked(&modulus), None);
    let mut below = modulus.clone();
    *below.last_mut().unwrap() -= 1;
    assert_eq!(fr_from_be_32_checked(&below), Some(-Fr::from(1u64)));
    assert_eq!(fr_to_be_32(&-Fr::from(1u64)).as_slice(), below.as_slice());

    // 2^256 - 1 reduces; the checked decoder refuses it.
    assert_eq!(fr_from_be_32_checked(&[0xff; 32]), None);
    let reduced = fr_from_be_bytes_mod(&[0xff; 32]);
    let expected = (BigUint::from(1u8) << 256usize) - 1u8;
    assert_eq!(
        fr_to_biguint(&reduced),
        expected % BigUint::from_bytes_be(&modulus)
    );
    assert_eq!(fr_from_be_bytes_mod(&[]), Fr::ZERO);
}

#[test]
fn packed_fields_round_trip_and_reject_reduction_and_partial_elements() {
    let fields = [Fr::ZERO, Fr::from(5u64), -Fr::from(1u64)];
    let packed = fr_to_be_32_packed(&fields);
    assert_eq!(packed.len(), 96);
    assert_eq!(fr_from_be_32_packed(&packed), Ok(fields.to_vec()));
    assert_eq!(fr_from_be_32_packed(&[]), Ok(Vec::new()));
    assert_eq!(
        fr_from_be_32_packed(&packed[..95]),
        Err(PackedFieldsError::Length(95))
    );
    let mut with_modulus = packed.clone();
    with_modulus[32..64].copy_from_slice(&<Fr as PrimeField>::MODULUS.to_bytes_be());
    assert_eq!(
        fr_from_be_32_packed(&with_modulus),
        Err(PackedFieldsError::NonCanonical(1))
    );
    assert_eq!(
        PackedFieldsError::NonCanonical(1).to_string(),
        "packed element 1 is not canonical: it is at or above the field modulus"
    );
}

// ── Calldata binding ────────────────────────────────────────────────────────────

#[test]
fn calldata_domain_is_the_circuit_constant_of_both_fields() {
    assert_eq!(
        fr_to_dec(&calldata_commitment_domain()),
        "18300137031496085478185388970637918535872325576548268881419552869913137247915"
    );
}

#[test]
fn an_empty_list_and_an_oversized_list_are_errors() {
    assert_eq!(calldata_commitment(&[]), Err(CalldataError::NoWords));
    assert_eq!(
        calldata_challenge(&[], &Fr::ZERO),
        Err(CalldataError::NoWords)
    );
    assert_eq!(bind_calldata(&[]), Err(CalldataError::NoWords));
    assert_eq!(bind_calldata_packed(&[]), Err(CalldataError::NoWords));

    let words = vec![Fr::from(1u64); MAX_CALLDATA_WORDS + 1];
    let too_many = CalldataError::TooManyWords {
        count: MAX_CALLDATA_WORDS + 1,
    };
    assert_eq!(calldata_commitment(&words), Err(too_many));
    assert_eq!(calldata_challenge(&words, &Fr::ZERO), Err(too_many));
    assert_eq!(bind_calldata(&words), Err(too_many));
    assert_eq!(
        bind_calldata_packed(&vec![0; (MAX_CALLDATA_WORDS + 1) * 32]),
        Err(too_many)
    );
    assert!(bind_calldata(&words[..MAX_CALLDATA_WORDS]).is_ok());
}

#[test]
fn packed_words_bind_like_field_words_and_must_be_canonical() {
    let words = [Fr::from(3u64), Fr::ZERO, -Fr::from(1u64)];
    assert_eq!(
        bind_calldata_packed(&fr_to_be_32_packed(&words)),
        bind_calldata(&words)
    );
    assert_eq!(
        bind_calldata_packed(&[0; 33]),
        Err(CalldataError::PackedWords(PackedFieldsError::Length(33)))
    );
    assert_eq!(
        bind_calldata_packed(&[0xff; 64]),
        Err(CalldataError::PackedWords(PackedFieldsError::NonCanonical(
            0
        )))
    );
    // The BN254 modulus is a word here; the BLS12-381 modulus is not.
    let mut bn254_word = [0u8; 32];
    bn254_word.copy_from_slice(
        &BigUint::parse_bytes(BN254_MODULUS_DEC.as_bytes(), 10)
            .unwrap()
            .to_bytes_be(),
    );
    assert!(bind_calldata_packed(&bn254_word).is_ok());
    assert_eq!(
        bind_calldata_packed(&<Fr as PrimeField>::MODULUS.to_bytes_be()),
        Err(CalldataError::PackedWords(PackedFieldsError::NonCanonical(
            0
        )))
    );
}

#[test]
fn the_public_signals_are_commitment_y_x() {
    let binding = bind_calldata(&[Fr::from(3u64), Fr::from(5u64)]).expect("words");
    assert_eq!(
        binding.public_signals(),
        [binding.commitment, binding.y, binding.x]
    );
}

#[test]
fn the_evaluation_is_the_polynomial_at_x() {
    let words = [Fr::from(3u64), Fr::from(5u64), Fr::from(7u64)];
    assert_eq!(
        calldata_evaluation(&words, &Fr::from(10u64)),
        Fr::from(753u64)
    );
    assert_eq!(calldata_evaluation(&[], &Fr::from(10u64)), Fr::ZERO);
}

#[test]
fn the_commitment_absorbs_fifteen_words_per_call_from_the_domain_plus_the_count() {
    assert_eq!(CALLDATA_WORDS_PER_HASH, 15);
    let words: Vec<Fr> = (1..=16u64).map(Fr::from).collect();
    let mut first = vec![calldata_commitment_domain() + Fr::from(16u64)];
    first.extend_from_slice(&words[..15]);
    let state = poseidon(&first);
    let mut second = vec![state, words[15]];
    second.resize(16, Fr::ZERO);
    assert_eq!(calldata_commitment(&words), Ok(poseidon(&second)));

    // A list and the same list followed by a zero fill the same Poseidon call,
    // and the word count keeps their commitments apart.
    let fourteen: Vec<Fr> = (1..=14u64).map(Fr::from).collect();
    let mut padded = fourteen.clone();
    padded.push(Fr::ZERO);
    assert_ne!(calldata_commitment(&fourteen), calldata_commitment(&padded));
}

#[cfg(feature = "bn254")]
#[test]
#[allow(deprecated)]
fn the_binding_differs_between_the_fields() {
    let words = [1u64, 2, 3];
    let bls = bind_calldata(&words.map(Fr::from)).unwrap();
    let bn254 =
        curvy_core::calldata::bind_calldata(&words.map(curvy_core::field::Fr::from)).unwrap();
    assert_ne!(
        fr_to_dec(&bls.commitment),
        curvy_core::field::fr_to_dec(&bn254.commitment)
    );
    assert_ne!(fr_to_dec(&bls.x), curvy_core::field::fr_to_dec(&bn254.x));
}

// ── Calldata binding: reference vectors ─────────────────────────────────────────

#[derive(Deserialize)]
struct Vectors {
    calldata: Vec<CalldataVector>,
}

#[derive(Deserialize)]
struct CalldataVector {
    name: String,
    words: Vec<String>,
    commitment: String,
    x: String,
    y: String,
}

fn vectors() -> Vectors {
    serde_json::from_str(include_str!("../testdata/bls12_381_calldata_vectors.json"))
        .expect("parse vectors")
}

fn frs(values: &[String]) -> Vec<Fr> {
    values.iter().map(|value| fr_from_dec(value)).collect()
}

/// `KNOWN.bls12381` of `calldataBinding.test.ts`.
#[test]
fn calldata_binding_of_the_words_1_2_3_matches_the_circuit_tests() {
    let binding = bind_calldata(&[Fr::from(1u64), Fr::from(2u64), Fr::from(3u64)])
        .expect("words are not empty");
    assert_eq!(
        fr_to_dec(&binding.commitment),
        "10855474731355853343805641235361809991112699948243199371777541276611060055944"
    );
    assert_eq!(
        fr_to_dec(&binding.x),
        "11803849896597247254042521430127988868207229689344086513497377315353929143347"
    );
    assert_eq!(
        fr_to_dec(&binding.y),
        "1508746167632794316697443433512729192768801869667142933033099093731592640806"
    );
}

#[test]
fn calldata_binding_matches_the_definitions() {
    for vector in vectors().calldata {
        let words = frs(&vector.words);
        let binding = bind_calldata(&words).expect("words are not empty");
        let name = &vector.name;
        assert_eq!(fr_to_dec(&binding.commitment), vector.commitment, "{name}");
        assert_eq!(fr_to_dec(&binding.x), vector.x, "{name}");
        assert_eq!(fr_to_dec(&binding.y), vector.y, "{name}");
        assert_eq!(
            bind_calldata_packed(&fr_to_be_32_packed(&words)),
            Ok(binding),
            "{name}"
        );
    }
}
