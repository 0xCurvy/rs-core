//! The BLS12-381 withdrawal and aggregation builders and the ephemeral-key
//! encoding (feature `bls12-381`).
//!
//! `testdata/bls12_381_witness_vectors.json` is written by
//! `testdata/bls12_381_witness_vectors.py`, a standard-library Python model of
//! the definitions: it holds the two signing messages, the encrypted note data,
//! the ephemeral-key limbs and every witness field except the public key and the
//! signature. The signatures are checked here by verifying them over the Python
//! messages with the EdDSA verifier. `bls12_381_vectors.rs` holds the protocol
//! layer's vectors.
#![cfg(feature = "bls12-381")]
#![allow(deprecated)]

use std::str::FromStr;

use ark_bls12_381::{Fq, G1Affine};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{AdditiveGroup, BigInteger, Field, PrimeField};
use curvy_core::bls12_381::cipher::decrypt_amount_token;
use curvy_core::bls12_381::eddsa::{
    EddsaJubjubError, NoteSigner, ScalarSigningKey, SeedNoteSigner, Signature, message_from_dec,
    verify,
};
use curvy_core::bls12_381::field::{
    Bls12381Fr, FIELD_MODULUS_DEC, Fr, fr_from_biguint, fr_from_dec, fr_to_biguint, fr_to_dec,
};
use curvy_core::bls12_381::stealth;
use curvy_core::bls12_381::witness::{
    AggregationWitness, EPHEMERAL_LIMB_BYTES, EphemeralKeyError, KnownOwner,
    MAX_AGGREGATION_OUTPUT_NOTES, MAX_WITHDRAWAL_INPUT_NOTES, MIN_AGGREGATION_OUTPUT_NOTES, Note,
    Proof, WithdrawalWitness, WitnessError, build_aggregation, build_aggregation_with_signer,
    build_withdrawal, build_withdrawal_with_signer, decode_ephemeral_key, encode_ephemeral_key,
};
use curvy_core::jubjub::JubjubPoint;
use curvy_core::poseidon_bls12_381::poseidon;
use num_bigint::BigUint;
use serde::Deserialize;
use serde_json::Value;

const VECTORS: &str = include_str!("../testdata/bls12_381_witness_vectors.json");
const EDDSA_VECTORS: &str = include_str!("../testdata/eddsa_jubjub_vectors.json");

#[derive(Deserialize)]
struct EphemeralVector {
    scalar: String,
    point: [String; 2],
    compressed: String,
    limbs: [String; 2],
}

#[derive(Deserialize)]
struct NoteVector {
    #[serde(rename = "ownerPub")]
    owner_pub: [String; 2],
    #[serde(rename = "spendingKeyX")]
    spending_key_x: String,
    #[serde(rename = "sharedSecret")]
    shared_secret: String,
    amount: String,
    token: String,
    #[serde(rename = "ephemeralKey")]
    ephemeral_key: [String; 2],
    #[serde(rename = "viewTag")]
    view_tag: String,
}

#[derive(Deserialize)]
struct ProofVector {
    #[serde(rename = "leafIndex")]
    leaf_index: String,
    siblings: Vec<String>,
}

#[derive(Deserialize)]
struct WithdrawalVector {
    name: String,
    notes: Vec<NoteVector>,
    proofs: Vec<ProofVector>,
    #[serde(rename = "notesRoot")]
    notes_root: String,
    #[serde(rename = "destinationAddress")]
    destination_address: String,
    #[serde(rename = "tokenId")]
    token_id: String,
    nullifiers: Vec<String>,
    total: String,
    message: String,
    expected: Value,
}

#[derive(Deserialize)]
struct AggregationVector {
    name: String,
    #[serde(rename = "inputNotes")]
    input_notes: Vec<NoteVector>,
    #[serde(rename = "inputProofs")]
    input_proofs: Vec<ProofVector>,
    #[serde(rename = "outputNotes")]
    output_notes: Vec<NoteVector>,
    #[serde(rename = "feeNote")]
    fee_note: NoteVector,
    #[serde(rename = "notesRoot")]
    notes_root: String,
    #[serde(rename = "protocolFeePerThousand")]
    protocol_fee_per_thousand: String,
    #[serde(rename = "gasFee")]
    gas_fee: String,
    #[serde(rename = "feeNotePublicKey")]
    fee_note_public_key: [String; 2],
    #[serde(rename = "outputNoteIds")]
    output_note_ids: Vec<String>,
    #[serde(rename = "outputNoteHash")]
    output_note_hash: String,
    encrypted: Vec<[String; 2]>,
    #[serde(rename = "encryptedNoteDataHash")]
    encrypted_note_data_hash: String,
    message: String,
    expected: Value,
}

#[derive(Deserialize)]
struct Vectors {
    ephemeral: Vec<EphemeralVector>,
    withdrawals: Vec<WithdrawalVector>,
    aggregations: Vec<AggregationVector>,
}

#[derive(Deserialize)]
struct PublicKeyVector {
    x: String,
    y: String,
}

#[derive(Deserialize)]
struct SeedVector {
    seed: String,
    #[serde(rename = "publicKey")]
    public_key: PublicKeyVector,
}

#[derive(Deserialize)]
struct ScalarVector {
    secret: String,
    #[serde(rename = "publicKey")]
    public_key: PublicKeyVector,
}

#[derive(Deserialize)]
struct EddsaVectors {
    #[serde(rename = "seedSignatures")]
    seed_signatures: Vec<SeedVector>,
    #[serde(rename = "scalarSignatures")]
    scalar_signatures: Vec<ScalarVector>,
}

fn vectors() -> Vectors {
    serde_json::from_str(VECTORS).expect("witness vectors parse")
}

fn eddsa_vectors() -> EddsaVectors {
    serde_json::from_str(EDDSA_VECTORS).expect("EdDSA vectors parse")
}

fn fr(s: &str) -> Fr {
    fr_from_dec(s)
}

fn point(key: &PublicKeyVector) -> JubjubPoint {
    JubjubPoint::try_from_dec(&key.x, &key.y).expect("subgroup point")
}

fn note_of(vector: &NoteVector) -> Note {
    let owner = JubjubPoint::try_from_dec(&vector.owner_pub[0], &vector.owner_pub[1])
        .expect("owner is a subgroup point");
    let shared_secret =
        Bls12381Fr::try_from_dec(&vector.shared_secret).expect("canonical shared secret");
    KnownOwner::new(owner, shared_secret).note(
        fr(&vector.amount),
        fr(&vector.token),
        (fr(&vector.ephemeral_key[0]), fr(&vector.ephemeral_key[1])),
        fr(&vector.view_tag),
    )
}

fn proof_of(vector: &ProofVector) -> Proof {
    Proof {
        leaf_index: vector.leaf_index.parse().expect("leaf index"),
        siblings: vector.siblings.iter().map(|s| fr(s)).collect(),
    }
}

fn g1(x: &str, y: &str) -> G1Affine {
    let point = G1Affine::new_unchecked(Fq::from_str(x).unwrap(), Fq::from_str(y).unwrap());
    assert!(point.is_on_curve());
    assert!(point.is_in_correct_subgroup_assuming_on_curve());
    point
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn limbs_of(bytes: &[u8; 48]) -> (Fr, Fr) {
    (
        Fr::from_be_bytes_mod_order(&bytes[..EPHEMERAL_LIMB_BYTES]),
        Fr::from_be_bytes_mod_order(&bytes[EPHEMERAL_LIMB_BYTES..]),
    )
}

fn bytes_of(limbs: (Fr, Fr)) -> [u8; 48] {
    let mut out = [0_u8; 48];
    out[..24].copy_from_slice(&fr_to_biguint(&limbs.0).to_bytes_be());
    let low = fr_to_biguint(&limbs.1).to_bytes_be();
    out[48 - low.len()..].copy_from_slice(&low);
    out
}

/// The compressed encoding of any affine point, subgroup or not.
fn compress_unchecked(x: Fq, y: Fq) -> [u8; 48] {
    let mut bytes = [0_u8; 48];
    bytes.copy_from_slice(&x.into_bigint().to_bytes_be());
    bytes[0] |= 0x80;
    if y.into_bigint() > (-y).into_bigint() {
        bytes[0] |= 0x20;
    }
    bytes
}

fn base_modulus() -> BigUint {
    BigUint::from_bytes_be(&Fq::MODULUS.to_bytes_be())
}

fn biguint_bytes(value: &BigUint) -> [u8; 48] {
    let be = value.to_bytes_be();
    let mut out = [0_u8; 48];
    out[48 - be.len()..].copy_from_slice(&be);
    out
}

/// Points of `y² = x³ + 4` outside the prime-order subgroup, found by scanning x.
fn cofactor_points(count: usize) -> Vec<G1Affine> {
    let mut out = Vec::new();
    let mut x = 1_u64;
    while out.len() < count {
        let xf = Fq::from(x);
        if let Some(y) = (xf.square() * xf + Fq::from(4_u8)).sqrt() {
            let p = G1Affine::new_unchecked(xf, y);
            // Independent of the library's subgroup test: [r]P is not the identity.
            if !p
                .mul_bigint(ark_bls12_381::Fr::MODULUS)
                .into_affine()
                .is_zero()
            {
                out.push(p);
            }
        }
        x += 1;
    }
    out
}

/// A field element that is not the x coordinate of any point of the curve.
fn off_curve_x() -> Fq {
    (1_u64..)
        .map(Fq::from)
        .find(|x| (x.square() * x + Fq::from(4_u8)).sqrt().is_none())
        .expect("a quadratic non-residue exists")
}

// ── Ephemeral key ────────────────────────────────────────────────────────────

#[test]
fn ephemeral_encoding_matches_the_reference_vectors() {
    for vector in vectors().ephemeral {
        let point = g1(&vector.point[0], &vector.point[1]);
        let limbs = (fr(&vector.limbs[0]), fr(&vector.limbs[1]));
        assert_eq!(
            encode_ephemeral_key(&point),
            Ok(limbs),
            "scalar {}",
            vector.scalar
        );
        assert_eq!(hex(&bytes_of(limbs)), vector.compressed);
        assert_eq!(decode_ephemeral_key(limbs), Ok(point));
    }
}

#[test]
fn the_generator_encodes_as_the_zcash_compressed_generator() {
    let (hi, lo) = encode_ephemeral_key(&G1Affine::generator()).unwrap();
    assert_eq!(
        hex(&bytes_of((hi, lo))),
        "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac58\
         6c55e83ff97a1aeffb3af00adb22c6bb"
    );
    let negated = encode_ephemeral_key(&-G1Affine::generator()).unwrap();
    assert_eq!(
        hex(&bytes_of(negated)),
        "b7f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac58\
         6c55e83ff97a1aeffb3af00adb22c6bb"
    );
    assert!(fr_to_biguint(&hi) < BigUint::from(1_u8) << 192);
    assert!(fr_to_biguint(&lo) < BigUint::from(1_u8) << 192);
}

#[test]
fn the_sort_flag_selects_the_sign_of_y() {
    let point = G1Affine::generator();
    let (hi, lo) = encode_ephemeral_key(&point).unwrap();
    let mut bytes = bytes_of((hi, lo));
    bytes[0] ^= 0x20;
    assert_eq!(decode_ephemeral_key(limbs_of(&bytes)), Ok(-point));
    assert_eq!(decode_ephemeral_key((hi, lo)), Ok(point));
}

#[test]
fn encoding_round_trips_over_many_points() {
    let mut point = G1Affine::generator();
    for _ in 0..40 {
        let limbs = encode_ephemeral_key(&point).unwrap();
        assert_eq!(decode_ephemeral_key(limbs), Ok(point));
        point = (point + point + G1Affine::generator()).into_affine();
    }
}

#[test]
fn decoding_refuses_limbs_at_or_above_two_pow_192() {
    let two_192 = fr_from_biguint(&(BigUint::from(1_u8) << 192));
    let valid = encode_ephemeral_key(&G1Affine::generator()).unwrap();
    assert_eq!(
        decode_ephemeral_key((two_192, valid.1)),
        Err(EphemeralKeyError::LimbOutOfRange)
    );
    assert_eq!(
        decode_ephemeral_key((valid.0, two_192)),
        Err(EphemeralKeyError::LimbOutOfRange)
    );
    assert_eq!(
        decode_ephemeral_key((-Fr::ONE, valid.1)),
        Err(EphemeralKeyError::LimbOutOfRange)
    );
    let largest = fr_from_biguint(&((BigUint::from(1_u8) << 192) - 1_u8));
    assert_ne!(
        decode_ephemeral_key((valid.0, largest)),
        Err(EphemeralKeyError::LimbOutOfRange)
    );
}

#[test]
fn decoding_refuses_an_uncompressed_encoding() {
    let valid = bytes_of(encode_ephemeral_key(&G1Affine::generator()).unwrap());
    let mut bytes = valid;
    bytes[0] &= !0x80;
    assert_eq!(
        decode_ephemeral_key(limbs_of(&bytes)),
        Err(EphemeralKeyError::NotCompressed)
    );
    assert_eq!(
        decode_ephemeral_key((Fr::ZERO, Fr::ZERO)),
        Err(EphemeralKeyError::NotCompressed)
    );
}

#[test]
fn decoding_refuses_the_identity() {
    // The Zcash encoding of the point at infinity, and the infinity flag with
    // other bits set.
    let mut infinity = [0_u8; 48];
    infinity[0] = 0xc0;
    assert_eq!(
        decode_ephemeral_key(limbs_of(&infinity)),
        Err(EphemeralKeyError::Identity)
    );
    let mut flagged = bytes_of(encode_ephemeral_key(&G1Affine::generator()).unwrap());
    flagged[0] |= 0x40;
    assert_eq!(
        decode_ephemeral_key(limbs_of(&flagged)),
        Err(EphemeralKeyError::Identity)
    );
    assert_eq!(
        encode_ephemeral_key(&G1Affine::zero()),
        Err(EphemeralKeyError::Identity)
    );
}

#[test]
fn decoding_refuses_a_coordinate_at_or_above_the_base_modulus() {
    let q = base_modulus();
    for x in [
        q.clone(),
        q.clone() + 1_u8,
        (BigUint::from(1_u8) << 381) - 1_u8,
    ] {
        let mut bytes = biguint_bytes(&x);
        bytes[0] |= 0x80;
        assert_eq!(
            decode_ephemeral_key(limbs_of(&bytes)),
            Err(EphemeralKeyError::CoordinateOutOfRange),
            "x = {x}"
        );
    }
    let mut bytes = biguint_bytes(&(q - 1_u8));
    bytes[0] |= 0x80;
    assert_ne!(
        decode_ephemeral_key(limbs_of(&bytes)),
        Err(EphemeralKeyError::CoordinateOutOfRange)
    );
}

#[test]
fn decoding_refuses_an_x_that_is_not_on_the_curve() {
    let mut bytes = [0_u8; 48];
    bytes.copy_from_slice(&off_curve_x().into_bigint().to_bytes_be());
    bytes[0] |= 0x80;
    assert_eq!(
        decode_ephemeral_key(limbs_of(&bytes)),
        Err(EphemeralKeyError::NotOnCurve)
    );
    bytes[0] |= 0x20;
    assert_eq!(
        decode_ephemeral_key(limbs_of(&bytes)),
        Err(EphemeralKeyError::NotOnCurve)
    );
    let off_curve = G1Affine::new_unchecked(Fq::from(1_u8), Fq::from(1_u8));
    assert_eq!(
        encode_ephemeral_key(&off_curve),
        Err(EphemeralKeyError::NotOnCurve)
    );
}

#[test]
fn decoding_refuses_points_outside_the_prime_order_subgroup() {
    for point in cofactor_points(6) {
        assert!(point.is_on_curve());
        let bytes = compress_unchecked(point.x, point.y);
        assert_eq!(
            decode_ephemeral_key(limbs_of(&bytes)),
            Err(EphemeralKeyError::NotInSubgroup),
            "x = {}",
            point.x
        );
        assert_eq!(
            encode_ephemeral_key(&point),
            Err(EphemeralKeyError::NotInSubgroup)
        );
    }
}

#[test]
fn ephemeral_errors_describe_themselves() {
    for (error, text) in [
        (EphemeralKeyError::LimbOutOfRange, "limb"),
        (EphemeralKeyError::NotCompressed, "compressed"),
        (EphemeralKeyError::Identity, "identity"),
        (EphemeralKeyError::CoordinateOutOfRange, "modulus"),
        (EphemeralKeyError::NotOnCurve, "BLS12-381 G1"),
        (EphemeralKeyError::NotInSubgroup, "subgroup"),
    ] {
        assert!(error.to_string().contains(text), "{error}");
    }
}

// ── Withdrawal ───────────────────────────────────────────────────────────────

fn witness_signature_verifies(
    signature: &[String; 3],
    public_key: &[String; 2],
    message: &str,
) -> bool {
    let signature =
        Signature::from_dec(&signature[1], &signature[2], &signature[0]).expect("canonical");
    let public_key = JubjubPoint::try_from_dec(&public_key[0], &public_key[1]).expect("point");
    verify(
        message_from_dec(message).expect("canonical message"),
        &signature,
        &public_key,
    )
}

fn seed_signer() -> (SeedNoteSigner, String, JubjubPoint) {
    let vector = &eddsa_vectors().seed_signatures[0];
    (
        SeedNoteSigner::new(&vector.seed).expect("seed"),
        vector.seed.clone(),
        point(&vector.public_key),
    )
}

fn scalar_signer() -> ScalarSigningKey {
    let vector = &eddsa_vectors().scalar_signatures[0];
    let key = ScalarSigningKey::from_decimal(&vector.secret).expect("scalar");
    assert_eq!(*key.verifying_key(), point(&vector.public_key));
    key
}

fn decs(values: &[Fr]) -> Vec<String> {
    values.iter().map(fr_to_dec).collect()
}

fn assert_withdrawal(
    vector: &WithdrawalVector,
    witness: &WithdrawalWitness,
    signer: &impl NoteSigner,
) {
    let name = &vector.name;
    let value = serde_json::to_value(witness).unwrap();
    for (key, expected) in vector.expected.as_object().unwrap() {
        assert_eq!(&value[key], expected, "{name}: {key}");
    }
    let (x, y) = signer.public_key().to_dec();
    assert_eq!(witness.public_key, [x, y], "{name}");
    assert!(
        witness_signature_verifies(&witness.signature, &witness.public_key, &vector.message),
        "{name}: the signature verifies over the reference message"
    );
    assert!(
        !witness_signature_verifies(&witness.signature, &witness.public_key, "1"),
        "{name}: and over nothing else"
    );
}

#[test]
fn withdrawals_match_the_reference_vectors() {
    let (seed, seed_hex, seed_public_key) = seed_signer();
    let scalar = scalar_signer();
    for vector in vectors().withdrawals {
        let notes: Vec<Note> = vector.notes.iter().map(note_of).collect();
        let proofs: Vec<Proof> = vector.proofs.iter().map(proof_of).collect();
        let args = (
            fr(&vector.notes_root),
            fr(&vector.destination_address),
            fr(&vector.token_id),
        );

        let nullifiers: Vec<String> = notes.iter().map(|n| fr_to_dec(&n.nullifier())).collect();
        assert_eq!(nullifiers, vector.nullifiers, "{}", vector.name);
        let total = notes.iter().fold(Fr::ZERO, |sum, n| sum + n.amount);
        assert_eq!(fr_to_dec(&total), vector.total, "{}", vector.name);

        let by_seed = build_withdrawal(
            &notes,
            &seed_hex,
            seed_public_key,
            &proofs,
            args.0,
            args.1,
            args.2,
        )
        .unwrap();
        assert_withdrawal(&vector, &by_seed, &seed);
        let by_signer =
            build_withdrawal_with_signer(&notes, &seed, &proofs, args.0, args.1, args.2).unwrap();
        assert_eq!(by_signer, by_seed, "{}", vector.name);
        let by_scalar =
            build_withdrawal_with_signer(&notes, &scalar, &proofs, args.0, args.1, args.2).unwrap();
        assert_withdrawal(&vector, &by_scalar, &scalar);
        assert_ne!(by_scalar.public_key, by_seed.public_key);
    }
}

#[test]
fn withdrawal_witness_has_the_circuit_field_names() {
    let vector = vectors().withdrawals.remove(1);
    let (seed, _, _) = seed_signer();
    let notes: Vec<Note> = vector.notes.iter().map(note_of).collect();
    let witness =
        build_withdrawal_with_signer(&notes, &seed, &[], Fr::ZERO, Fr::ONE, Fr::ONE).unwrap();
    let value = serde_json::to_value(&witness).unwrap();
    let mut keys: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "destinationAddress",
            "inputNoteInclusionProofs",
            "inputNotes",
            "notesRoot",
            "publicKey",
            "signature",
            "tokenId"
        ]
    );
}

#[test]
fn withdrawal_takes_the_maximum_note_count_and_refuses_one_more() {
    let (seed, _, _) = seed_signer();
    let template = note_of(&vectors().withdrawals[1].notes[0]);
    let notes = vec![template; MAX_WITHDRAWAL_INPUT_NOTES + 1];
    let build = |count: usize| {
        build_withdrawal_with_signer(&notes[..count], &seed, &[], Fr::ZERO, Fr::ONE, Fr::ONE)
    };
    assert!(build(MAX_WITHDRAWAL_INPUT_NOTES).is_ok());
    let error = build(MAX_WITHDRAWAL_INPUT_NOTES + 1).unwrap_err();
    assert_eq!(
        error,
        WitnessError::UnsupportedNoteCount {
            notes: 14,
            min: 0,
            max: 13
        }
    );
    assert!(error.to_string().contains("unsupported note count 14"));
}

#[test]
fn seed_keyed_builders_refuse_a_mismatched_or_malformed_key() {
    let (_, seed_hex, seed_public_key) = seed_signer();
    let other = point(&eddsa_vectors().seed_signatures[1].public_key);
    let withdraw = |seed: &str, public_key: JubjubPoint| {
        build_withdrawal(&[], seed, public_key, &[], Fr::ZERO, Fr::ONE, Fr::ONE)
    };
    assert!(withdraw(&seed_hex, seed_public_key).is_ok());
    assert_eq!(
        withdraw(&seed_hex, other).unwrap_err(),
        WitnessError::Signature(EddsaJubjubError::PublicKeyMismatch)
    );
    let malformed = withdraw("0xab", seed_public_key).unwrap_err();
    assert!(matches!(
        malformed,
        WitnessError::Signature(EddsaJubjubError::InvalidSeedKey(_))
    ));
    assert!(malformed.to_string().contains("signing failed"));
}

// ── Aggregation ──────────────────────────────────────────────────────────────

fn assert_aggregation(
    vector: &AggregationVector,
    witness: &AggregationWitness,
    signer: &impl NoteSigner,
) {
    let name = &vector.name;
    let value = serde_json::to_value(witness).unwrap();
    for (key, expected) in vector.expected.as_object().unwrap() {
        assert_eq!(&value[key], expected, "{name}: {key}");
    }
    let (x, y) = signer.public_key().to_dec();
    assert_eq!(witness.public_key, [x, y], "{name}");
    assert!(
        witness_signature_verifies(&witness.signature, &witness.public_key, &vector.message),
        "{name}: the signature verifies over the reference message"
    );
    assert!(
        !witness_signature_verifies(&witness.signature, &witness.public_key, "1"),
        "{name}: and over nothing else"
    );
}

#[test]
fn aggregations_match_the_reference_vectors() {
    let (seed, seed_hex, seed_public_key) = seed_signer();
    let scalar = scalar_signer();
    for vector in vectors().aggregations {
        let name = &vector.name;
        let input_notes: Vec<Note> = vector.input_notes.iter().map(note_of).collect();
        let input_proofs: Vec<Proof> = vector.input_proofs.iter().map(proof_of).collect();
        let output_notes: Vec<Note> = vector.output_notes.iter().map(note_of).collect();
        let fee_note = note_of(&vector.fee_note);
        let fee_key = JubjubPoint::try_from_dec(
            &vector.fee_note_public_key[0],
            &vector.fee_note_public_key[1],
        )
        .unwrap();

        let ids: Vec<String> = output_notes.iter().map(|n| fr_to_dec(&n.id())).collect();
        assert_eq!(ids, vector.output_note_ids, "{name}");
        let encrypted: Vec<[String; 2]> = output_notes
            .iter()
            .chain(Some(&fee_note))
            .map(|n| {
                let (amount, token) = n.encrypted().unwrap();
                [fr_to_dec(&amount), fr_to_dec(&token)]
            })
            .collect();
        assert_eq!(encrypted, vector.encrypted, "{name}");
        let output_note_hash = poseidon(&output_notes.iter().map(Note::id).collect::<Vec<_>>());
        assert_eq!(
            fr_to_dec(&output_note_hash),
            vector.output_note_hash,
            "{name}"
        );
        let encrypted_fields: Vec<Fr> = output_notes
            .iter()
            .chain(Some(&fee_note))
            .flat_map(|n| {
                let (amount, token) = n.encrypted().unwrap();
                [amount, token]
            })
            .collect();
        assert_eq!(
            fr_to_dec(&poseidon(&encrypted_fields)),
            vector.encrypted_note_data_hash,
            "{name}"
        );

        let by_seed = build_aggregation(
            &input_notes,
            &input_proofs,
            &output_notes,
            &fee_note,
            &seed_hex,
            seed_public_key,
            fr(&vector.notes_root),
            fr(&vector.protocol_fee_per_thousand),
            fr(&vector.gas_fee),
            fee_key,
        )
        .unwrap();
        assert_aggregation(&vector, &by_seed, &seed);

        let by_signer = build_aggregation_with_signer(
            &input_notes,
            &input_proofs,
            &output_notes,
            &fee_note,
            &seed,
            fr(&vector.notes_root),
            fr(&vector.protocol_fee_per_thousand),
            fr(&vector.gas_fee),
            fee_key,
        )
        .unwrap();
        assert_eq!(by_signer, by_seed, "{name}");

        let by_scalar = build_aggregation_with_signer(
            &input_notes,
            &input_proofs,
            &output_notes,
            &fee_note,
            &scalar,
            fr(&vector.notes_root),
            fr(&vector.protocol_fee_per_thousand),
            fr(&vector.gas_fee),
            fee_key,
        )
        .unwrap();
        assert_aggregation(&vector, &by_scalar, &scalar);
    }
}

#[test]
fn aggregation_witness_has_the_circuit_field_names() {
    let vector = vectors().aggregations.remove(1);
    let (seed, _, seed_public_key) = seed_signer();
    let outputs: Vec<Note> = vector.output_notes.iter().map(note_of).collect();
    let witness = build_aggregation_with_signer(
        &[],
        &[],
        &outputs,
        &note_of(&vector.fee_note),
        &seed,
        Fr::ZERO,
        Fr::ZERO,
        Fr::ZERO,
        seed_public_key,
    )
    .unwrap();
    let value = serde_json::to_value(&witness).unwrap();
    let mut keys: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "encryptedNoteData",
            "feeNote",
            "feeNotePublicKey",
            "gasFee",
            "inputNoteInclusionProofs",
            "inputNotes",
            "notesRoot",
            "outputNotes",
            "protocolFeePerThousand",
            "publicKey",
            "signature"
        ]
    );
    assert!(witness.encrypted_note_data.iter().all(|row| row.len() == 5));
}

fn aggregate(
    signer: &impl NoteSigner,
    outputs: &[Note],
    fee_note: &Note,
) -> Result<AggregationWitness, WitnessError> {
    build_aggregation_with_signer(
        &[],
        &[],
        outputs,
        fee_note,
        signer,
        Fr::ZERO,
        Fr::ZERO,
        Fr::ZERO,
        point(&eddsa_vectors().seed_signatures[0].public_key),
    )
}

#[test]
fn aggregation_takes_the_supported_output_counts_and_refuses_the_rest() {
    let (seed, _, _) = seed_signer();
    let vector = vectors().aggregations.remove(2);
    let outputs: Vec<Note> = vector.output_notes.iter().map(note_of).collect();
    let fee_note = note_of(&vector.fee_note);
    assert_eq!(outputs.len(), MAX_AGGREGATION_OUTPUT_NOTES);
    assert!(aggregate(&seed, &outputs, &fee_note).is_ok());
    assert!(aggregate(&seed, &outputs[..MIN_AGGREGATION_OUTPUT_NOTES], &fee_note).is_ok());

    let mut too_many = outputs.clone();
    too_many.push(outputs[0].clone());
    assert_eq!(
        aggregate(&seed, &too_many, &fee_note).unwrap_err(),
        WitnessError::UnsupportedNoteCount {
            notes: 8,
            min: 1,
            max: 7
        }
    );
    assert_eq!(
        aggregate(&seed, &[], &fee_note).unwrap_err(),
        WitnessError::UnsupportedNoteCount {
            notes: 0,
            min: 1,
            max: 7
        }
    );
}

#[test]
fn aggregation_refuses_an_ephemeral_key_that_is_not_a_g1_point() {
    let (seed, _, _) = seed_signer();
    let vector = vectors().aggregations.remove(1);
    let outputs: Vec<Note> = vector.output_notes.iter().map(note_of).collect();
    let fee_note = note_of(&vector.fee_note);
    assert!(aggregate(&seed, &outputs, &fee_note).is_ok());

    let mut broken_output = outputs.clone();
    broken_output[1].ephemeral_key = (Fr::ZERO, Fr::ZERO);
    assert_eq!(
        aggregate(&seed, &broken_output, &fee_note).unwrap_err(),
        WitnessError::InvalidEphemeralKey {
            note: 1,
            error: EphemeralKeyError::NotCompressed
        }
    );

    let mut broken_fee = fee_note.clone();
    let mut identity = [0_u8; 48];
    identity[0] = 0xc0;
    broken_fee.ephemeral_key = limbs_of(&identity);
    let error = aggregate(&seed, &outputs, &broken_fee).unwrap_err();
    assert_eq!(
        error,
        WitnessError::InvalidEphemeralKey {
            note: outputs.len(),
            error: EphemeralKeyError::Identity
        }
    );
    assert!(error.to_string().contains("note 2"));

    assert_eq!(
        broken_fee.encrypted(),
        Err(EphemeralKeyError::Identity),
        "the note helper refuses it too"
    );
    assert_eq!(
        broken_fee.flat_encrypted(),
        Err(EphemeralKeyError::Identity)
    );
}

#[test]
fn encrypted_notes_decrypt_with_the_cipher_of_the_facade() {
    let vector = vectors().aggregations.remove(1);
    let note = note_of(&vector.output_notes[0]);
    let (amount, token) = note.encrypted().unwrap();
    let point = decode_ephemeral_key(note.ephemeral_key).unwrap();
    let decrypted = decrypt_amount_token(
        amount,
        token,
        &Bls12381Fr::from_fr(note.shared_secret),
        &point,
    );
    assert_eq!(decrypted, (note.amount, note.token));
    let row = note.flat_encrypted().unwrap();
    assert_eq!(
        row,
        [
            fr_to_dec(&amount),
            fr_to_dec(&token),
            fr_to_dec(&note.ephemeral_key.0),
            fr_to_dec(&note.ephemeral_key.1),
            fr_to_dec(&note.view_tag),
        ]
    );
}

#[test]
fn known_owner_debug_shows_the_owner_and_redacts_the_shared_secret() {
    let signer = scalar_signer();
    let secret = "8123456789012345678901234567890123456789";
    let owner = KnownOwner::new(
        *signer.verifying_key(),
        Bls12381Fr::try_from_dec(secret).unwrap(),
    );
    for shown in [format!("{owner:?}"), format!("{owner:#?}")] {
        assert!(shown.starts_with("KnownOwner"), "{shown}");
        assert!(shown.contains("owner"), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");
        assert!(!shown.contains(secret), "{shown}");
        assert!(!shown.contains("CanonicalFr"), "{shown}");
        let owner_x = signer.verifying_key().x().to_string();
        assert!(
            shown.contains(&owner_x),
            "the owner point is shown: {shown}"
        );
    }
}

#[test]
fn vector_secrets_are_the_spending_key_x_reduced_modulo_r() {
    let modulus = BigUint::from_str(FIELD_MODULUS_DEC).unwrap();
    let vectors = vectors();
    let mut notes: Vec<&NoteVector> = vectors
        .withdrawals
        .iter()
        .flat_map(|vector| &vector.notes)
        .collect();
    for vector in &vectors.aggregations {
        notes.extend(&vector.input_notes);
        notes.extend(&vector.output_notes);
        notes.push(&vector.fee_note);
    }
    let (mut at_or_above, mut below) = (0, 0);
    for note in notes {
        let x = BigUint::from_str(&note.spending_key_x).unwrap();
        assert!(x.bits() <= 256);
        assert_eq!(
            BigUint::from_str(&note.shared_secret).unwrap(),
            &x % &modulus
        );
        if x >= modulus {
            at_or_above += 1;
        } else {
            below += 1;
        }
    }
    assert!(at_or_above >= 4, "notes whose secret is reduced");
    assert!(below >= 4, "notes whose secret is x itself");
}

// ── Shape parity with the BN254 builders ─────────────────────────────────────

/// A JSON value with every string replaced by the empty string: the field
/// names, nesting and array lengths of a witness.
fn shape(value: &Value) -> Value {
    match value {
        Value::String(_) => Value::String(String::new()),
        Value::Array(items) => Value::Array(items.iter().map(shape).collect()),
        Value::Object(fields) => Value::Object(
            fields
                .iter()
                .map(|(name, item)| (name.clone(), shape(item)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn assert_decimals(value: &Value) {
    match value {
        Value::String(s) => assert!(
            !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()),
            "{s:?} is a decimal"
        ),
        Value::Array(items) => items.iter().for_each(assert_decimals),
        Value::Object(fields) => fields.values().for_each(assert_decimals),
        other => panic!("unexpected {other}"),
    }
}

mod bn254 {
    use curvy_core::eddsa::ScalarSigningKey;
    use curvy_core::field::Fr;
    use curvy_core::witness::{
        AggregationWitness, Note, Proof, WithdrawalWitness, build_aggregation_with_signer,
        build_withdrawal_with_signer,
    };

    fn key() -> ScalarSigningKey {
        ScalarSigningKey::from_decimal("123456789012345678901234567890").expect("scalar")
    }

    fn note(index: u64) -> Note {
        Note {
            amount: Fr::from(index + 1),
            token: Fr::from(7_u64),
            owner_pub: (Fr::from(index + 11), Fr::from(index + 12)),
            shared_secret: Fr::from(index + 13),
            ephemeral_key: (Fr::from(index + 14), Fr::from(index + 15)),
            view_tag: Fr::from(index),
        }
    }

    fn proofs(count: usize, depth: usize) -> Vec<Proof> {
        (0..count)
            .map(|i| Proof {
                leaf_index: i as u64,
                siblings: vec![Fr::from(9_u64); depth],
            })
            .collect()
    }

    pub fn withdrawal(notes: usize, depth: usize) -> WithdrawalWitness {
        let notes: Vec<Note> = (0..notes as u64).map(note).collect();
        build_withdrawal_with_signer(
            &notes,
            &key(),
            &proofs(notes.len(), depth),
            Fr::from(1_u64),
            Fr::from(2_u64),
            Fr::from(3_u64),
        )
        .expect("builds")
    }

    pub fn aggregation(inputs: usize, outputs: usize, depth: usize) -> AggregationWitness {
        let input_notes: Vec<Note> = (0..inputs as u64).map(note).collect();
        let output_notes: Vec<Note> = (0..outputs as u64).map(|i| note(100 + i)).collect();
        build_aggregation_with_signer(
            &input_notes,
            &proofs(inputs, depth),
            &output_notes,
            &note(200),
            &key(),
            Fr::from(1_u64),
            Fr::from(3_u64),
            Fr::from(4_u64),
            (Fr::from(5_u64), Fr::from(6_u64)),
        )
        .expect("builds")
    }
}

#[test]
fn withdrawal_shape_matches_the_bn254_builder() {
    let (seed, _, _) = seed_signer();
    for vector in vectors().withdrawals {
        let notes: Vec<Note> = vector.notes.iter().map(note_of).collect();
        let proofs: Vec<Proof> = vector.proofs.iter().map(proof_of).collect();
        let bls = build_withdrawal_with_signer(
            &notes,
            &seed,
            &proofs,
            fr(&vector.notes_root),
            fr(&vector.destination_address),
            fr(&vector.token_id),
        )
        .unwrap();
        let reference = bn254::withdrawal(
            notes.len(),
            vector.proofs.first().map_or(4, |p| p.siblings.len()),
        );
        let bls = serde_json::to_value(&bls).unwrap();
        assert_decimals(&bls);
        assert_eq!(
            shape(&bls),
            shape(&serde_json::to_value(&reference).unwrap()),
            "{}",
            vector.name
        );
    }
}

#[test]
fn aggregation_shape_matches_the_bn254_builder() {
    let (seed, _, seed_public_key) = seed_signer();
    for vector in vectors().aggregations {
        let input_notes: Vec<Note> = vector.input_notes.iter().map(note_of).collect();
        let input_proofs: Vec<Proof> = vector.input_proofs.iter().map(proof_of).collect();
        let output_notes: Vec<Note> = vector.output_notes.iter().map(note_of).collect();
        let bls = build_aggregation_with_signer(
            &input_notes,
            &input_proofs,
            &output_notes,
            &note_of(&vector.fee_note),
            &seed,
            fr(&vector.notes_root),
            fr(&vector.protocol_fee_per_thousand),
            fr(&vector.gas_fee),
            seed_public_key,
        )
        .unwrap();
        let reference = bn254::aggregation(
            input_notes.len(),
            output_notes.len(),
            vector.input_proofs[0].siblings.len(),
        );
        let bls = serde_json::to_value(&bls).unwrap();
        assert_decimals(&bls);
        assert_eq!(
            shape(&bls),
            shape(&serde_json::to_value(&reference).unwrap()),
            "{}",
            vector.name
        );
    }
}

#[test]
fn the_witness_structs_are_shared_with_the_bn254_module() {
    fn same<T>(_: &T, _: &T) {}
    let (seed, _, _) = seed_signer();
    let vector = vectors().aggregations.remove(0);
    let outputs: Vec<Note> = vector.output_notes.iter().map(note_of).collect();
    let bls = aggregate(&seed, &outputs, &note_of(&vector.fee_note)).unwrap();
    same(&bls, &bn254::aggregation(0, 1, 4));
    let withdrawal = build_withdrawal_with_signer(&[], &seed, &[], Fr::ZERO, Fr::ONE, Fr::ONE);
    same(&withdrawal.unwrap(), &bn254::withdrawal(0, 0));
}

// ── End to end with the stealth announcement ─────────────────────────────────

#[test]
fn a_stealth_announcement_travels_through_a_signed_aggregation() {
    let k = "11".repeat(32);
    let v = "22".repeat(32);
    let (big_k, big_v) = stealth::get_meta(&k, &v).unwrap();
    // The x of this announcement's spending public key is at or above `r`: the
    // note's secret is `x mod r`, and the sender and the recipient both use it.
    let announcement = stealth::send_with_r("1001", &big_k, &big_v).unwrap();
    let (spend_x, _) = announcement.spending_pub_key.split_once('.').unwrap();
    let modulus = BigUint::from_str(FIELD_MODULUS_DEC).unwrap();
    assert!(BigUint::from_str(spend_x).unwrap() >= modulus);

    let (rx, ry) = announcement.big_r.split_once('.').unwrap();
    let big_r = g1(rx, ry);
    let ephemeral_key = encode_ephemeral_key(&big_r).unwrap();
    let shared_secret = stealth::shared_secret(&announcement.spending_pub_key).unwrap();
    assert_eq!(
        fr_to_dec(shared_secret.as_fr()),
        (BigUint::from_str(spend_x).unwrap() % &modulus).to_string()
    );
    let view_tag = Fr::from(u64::from_str_radix(&announcement.view_tag, 16).unwrap());

    let (signer, _, _) = seed_signer();
    let owner = KnownOwner::new(signer.public_key(), shared_secret);
    let output = owner.note(
        Fr::from(1_000_000_u64),
        Fr::from(5_u64),
        ephemeral_key,
        view_tag,
    );
    let fee_note = owner.note(Fr::from(3_u64), Fr::from(5_u64), ephemeral_key, view_tag);
    let witness = aggregate(&signer, std::slice::from_ref(&output), &fee_note).unwrap();

    // The recipient reads R back from the encryptedNoteData row of the output.
    let row = &witness.encrypted_note_data[0];
    let decoded = decode_ephemeral_key((fr(&row[2]), fr(&row[3]))).unwrap();
    assert_eq!(decoded, big_r);
    let matches = stealth::scan(
        &k,
        &v,
        std::slice::from_ref(&announcement.big_r),
        std::slice::from_ref(&announcement.view_tag),
    )
    .unwrap();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].spending_pub_key, announcement.spending_pub_key);

    // The recipient derives the secret from the scanned spending public key.
    let recipient_secret = stealth::shared_secret(&matches[0].spending_pub_key).unwrap();
    assert_eq!(recipient_secret, shared_secret);
    let (amount, token) =
        decrypt_amount_token(fr(&row[0]), fr(&row[1]), &recipient_secret, &decoded);
    assert_eq!(decs(&[amount, token]), ["1000000", "5"]);

    // The note the recipient rebuilds has the sender's owner hash and nullifier.
    let rebuilt = KnownOwner::new(signer.public_key(), recipient_secret).note(
        amount,
        token,
        ephemeral_key,
        view_tag,
    );
    assert_eq!(rebuilt.id(), output.id());
    assert_eq!(rebuilt.nullifier(), output.nullifier());

    // The signing message of the aggregation, recomputed from the definition.
    let outputs_hash = poseidon(&[output.id()]);
    let (output_amount, output_token) = output.encrypted().unwrap();
    let (fee_amount, fee_token) = fee_note.encrypted().unwrap();
    let encrypted_hash = poseidon(&[output_amount, output_token, fee_amount, fee_token]);
    let message = fr_to_dec(&poseidon(&[outputs_hash, encrypted_hash]));
    assert!(witness_signature_verifies(
        &witness.signature,
        &witness.public_key,
        &message
    ));
}
