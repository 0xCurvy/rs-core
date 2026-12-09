//! BLS12-381 proving against snarkjs 0.7.6 artifacts: the zkey, witness,
//! verification key and proof in `testdata/bls12-381`.
#![cfg(feature = "bls12-381")]

use std::io::Cursor;
use std::str::FromStr;

use ark_bls12_381::{Bls12_381, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_groth16::{Groth16, Proof, VerifyingKey, prepare_verifying_key};
use curvy_prover::{ProverError, bls12_381, wtns::WtnsError};
use serde_json::Value;

mod common;

const ZKEY: &[u8] = include_bytes!("../testdata/bls12-381/fixture.zkey");
const ZKEY_SHA256: &str = "d68b16b09429c080600b98c00227476021b6fc1f6fa33d0c16baa1709dd51503";
const WTNS: &[u8] = include_bytes!("../testdata/bls12-381/fixture.wtns");
const VK_JSON: &str = include_str!("../testdata/bls12-381/fixture.vk.json");
const SNARKJS_PROOF: &str = include_str!("../testdata/bls12-381/snarkjs-proof.json");
const SNARKJS_PUBLIC: &str = include_str!("../testdata/bls12-381/snarkjs-public.json");

const BN254_ZKEY: &[u8] = include_bytes!("../testdata/multiplier.zkey");
const BN254_ZKEY_SHA256: &str = "320819c1761ecd5edc2d0f6978889457ea402e28d984c42b29153d0f7e81b21f";

fn json(text: &str) -> Value {
    serde_json::from_str(text).expect("fixture JSON")
}

fn fq(value: &Value) -> Fq {
    Fq::from_str(value.as_str().expect("decimal string")).expect("canonical Fq")
}

fn fr(value: &Value) -> Fr {
    Fr::from_str(value.as_str().expect("decimal string")).expect("canonical Fr")
}

/// A projective snarkjs G1 point with `z = 1`, checked on the curve and in the
/// subgroup.
fn g1(value: &Value) -> G1Affine {
    assert_eq!(value[2], "1");
    G1Affine::new(fq(&value[0]), fq(&value[1]))
}

fn g2(value: &Value) -> G2Affine {
    assert_eq!(value[2], serde_json::json!(["1", "0"]));
    let coordinate = |pair: &Value| Fq2::new(fq(&pair[0]), fq(&pair[1]));
    G2Affine::new(coordinate(&value[0]), coordinate(&value[1]))
}

fn snarkjs_vk() -> VerifyingKey<Bls12_381> {
    let vk = json(VK_JSON);
    assert_eq!(vk["curve"], "bls12381");
    VerifyingKey {
        alpha_g1: g1(&vk["vk_alpha_1"]),
        beta_g2: g2(&vk["vk_beta_2"]),
        gamma_g2: g2(&vk["vk_gamma_2"]),
        delta_g2: g2(&vk["vk_delta_2"]),
        gamma_abc_g1: vk["IC"].as_array().expect("IC").iter().map(g1).collect(),
    }
}

fn proof(value: &Value) -> Proof<Bls12_381> {
    assert_eq!(value["protocol"], "groth16");
    assert_eq!(value["curve"], "bls12381");
    Proof {
        a: g1(&value["pi_a"]),
        b: g2(&value["pi_b"]),
        c: g1(&value["pi_c"]),
    }
}

fn publics(value: &Value) -> Vec<Fr> {
    value.as_array().expect("signals").iter().map(fr).collect()
}

fn prover() -> bls12_381::Prover {
    bls12_381::Prover::from_zkey_bytes(ZKEY, ZKEY_SHA256).expect("pinned fixture zkey")
}

#[test]
fn a_proof_of_a_snarkjs_witness_verifies_under_the_snarkjs_verifying_key() {
    let prover = prover();
    assert_eq!(prover.num_constraints(), 9);
    assert_eq!(prover.num_public(), 3);

    let bundle = prover.prove_wtns(WTNS).expect("prove and self-verify");
    assert_eq!(json(&bundle.public_signals_json), json(SNARKJS_PUBLIC));

    let ours = proof(&json(&bundle.proof_json));
    let signals = publics(&json(SNARKJS_PUBLIC));
    let pvk = prepare_verifying_key(&snarkjs_vk());
    assert!(Groth16::<Bls12_381>::verify_proof(&pvk, &ours, &signals).unwrap());
}

#[test]
fn the_snarkjs_proof_verifies_under_the_parsed_key() {
    let prover = prover();
    let theirs = proof(&json(SNARKJS_PROOF));
    let signals = publics(&json(SNARKJS_PUBLIC));
    assert!(prover.verify(&theirs, &signals).unwrap());

    let mut wrong = signals.clone();
    wrong[1] += Fr::from(1_u64);
    assert!(!prover.verify(&theirs, &wrong).unwrap());
}

#[test]
fn the_parsed_key_is_snarkjs_s_and_passes_full_validation() {
    let (key, matrices) = bls12_381::read_zkey(&mut Cursor::new(ZKEY)).expect("parse fixture");
    assert_eq!(key.vk, snarkjs_vk());
    drop(matrices);
    curvy_prover::zkey::validate_proving_key(&key).expect("every point is valid");
    curvy_prover::zkey::validate_crs_consistency(&key).expect("the CRS is consistent");

    let mut inconsistent = key.clone();
    let index = inconsistent
        .b_g2_query
        .iter()
        .position(|point| !ark_ec::AffineRepr::is_zero(point))
        .expect("a non-trivial B entry");
    inconsistent.b_g2_query[index] = -inconsistent.b_g2_query[index];
    curvy_prover::zkey::validate_proving_key(&inconsistent).expect("negation keeps points valid");
    assert!(curvy_prover::zkey::validate_crs_consistency(&inconsistent).is_err());
}

#[test]
fn the_witness_is_the_circuit_s_assignment() {
    let assignment = bls12_381::read_wtns(WTNS).expect("BLS12-381 witness");
    assert_eq!(assignment.len(), 12);
    assert_eq!(assignment[0], Fr::from(1_u64));
    // Outputs, then public inputs: out, sum = 3 * 11 + 7, y.
    assert_eq!(&assignment[1..4], publics(&json(SNARKJS_PUBLIC)).as_slice());
    assert_eq!(assignment[2], Fr::from(40_u64));

    let prover = prover();
    let bundle = prover
        .prove_assignment(&assignment)
        .expect("prove assignment");
    assert_eq!(json(&bundle.public_signals_json), json(SNARKJS_PUBLIC));
}

#[test]
fn an_unsatisfied_or_malformed_assignment_is_refused() {
    let prover = prover();
    let assignment = bls12_381::read_wtns(WTNS).unwrap();

    let mut unsatisfied = assignment.clone();
    unsatisfied[2] += Fr::from(1_u64);
    assert!(matches!(
        prover.prove_assignment(&unsatisfied),
        Err(ProverError::SelfVerificationFailed)
    ));

    let mut constant = assignment.clone();
    constant[0] = Fr::from(2_u64);
    assert!(matches!(
        prover.prove(&constant),
        Err(ProverError::AssignmentConstant)
    ));
    assert!(matches!(
        prover.prove(&assignment[..11]),
        Err(ProverError::AssignmentLength {
            expected: 12,
            actual: 11
        })
    ));
}

#[test]
fn the_seekable_reader_loads_the_same_key() {
    let from_reader = bls12_381::Prover::from_zkey_reader(&mut Cursor::new(ZKEY), ZKEY_SHA256)
        .expect("authenticated reader");
    assert_eq!(
        from_reader.verifying_key_digest(),
        prover().verifying_key_digest()
    );
    from_reader
        .prove_wtns(WTNS)
        .expect("prove from the reader's key");
}

#[test]
fn a_wrong_pin_is_refused_before_parsing() {
    assert!(matches!(
        bls12_381::Prover::from_zkey_bytes(ZKEY, BN254_ZKEY_SHA256),
        Err(ProverError::ZkeyHashMismatch { .. })
    ));
}

/// Each curve's prover refuses the other curve's artifacts, even under their
/// correct pins.
#[test]
fn artifacts_for_the_other_curve_are_refused() {
    assert!(matches!(
        bls12_381::Prover::from_zkey_bytes(BN254_ZKEY, BN254_ZKEY_SHA256),
        Err(ProverError::InvalidZkey(_))
    ));
    assert!(matches!(
        curvy_prover::Prover::from_zkey_bytes(ZKEY, ZKEY_SHA256),
        Err(ProverError::InvalidZkey(_))
    ));
    assert!(matches!(
        curvy_prover::wtns::read_wtns(WTNS),
        Err(WtnsError::WrongField)
    ));
    let bn254 = curvy_prover::Prover::from_zkey_bytes(BN254_ZKEY, BN254_ZKEY_SHA256).unwrap();
    assert!(matches!(
        bn254.prove_wtns(WTNS),
        Err(ProverError::InvalidWitness(WtnsError::WrongField))
    ));

    // The BLS12-381 fixture's witness header with BN254's scalar modulus.
    let mut bn254_wtns = WTNS.to_vec();
    let modulus = &mut bn254_wtns[28..60];
    assert_eq!(
        modulus,
        ark_ff::BigInteger::to_bytes_le(&<Fr as ark_ff::PrimeField>::MODULUS)
    );
    modulus.copy_from_slice(&ark_ff::BigInteger::to_bytes_le(
        &<ark_bn254::Fr as ark_ff::PrimeField>::MODULUS,
    ));
    assert!(matches!(
        bls12_381::read_wtns(&bn254_wtns),
        Err(WtnsError::WrongField)
    ));
}

/// SHA-256 of `CVYVK381`, the snarkjs verification key's points as 48-byte
/// big-endian coordinates and its IC length, computed from `fixture.vk.json`
/// independently of this crate.
#[test]
fn the_verifying_key_digest_matches_one_computed_from_the_snarkjs_json() {
    assert_eq!(
        prover().verifying_key_digest(),
        "b9a201f161c8c400a6a155c98728b83d0196702ba74ef4569a76057ef0ded688"
    );
}

/// A witness graph over BLS12-381 computes circom's witness, and the resident
/// prover's proof from input JSON verifies under snarkjs's verifying key.
#[test]
fn the_resident_prover_proves_from_input_json() {
    let graph = common::bls12_381_fixture_graph();
    let graph_pin = common::digest(&graph);
    let prover = bls12_381::ResidentProver::from_artifacts(ZKEY, ZKEY_SHA256, &graph, &graph_pin)
        .expect("BLS12-381 key and graph");
    assert_eq!(prover.witness_backend(), "graph");
    let input = r#"{"x":"3","y":"11"}"#;
    let assignment = prover.calculate_witness_json(input).expect("evaluate");
    assert_eq!(assignment, bls12_381::read_wtns(WTNS).unwrap());

    let bundle = prover.prove_json(input).expect("prove and self-verify");
    assert_eq!(json(&bundle.public_signals_json), json(SNARKJS_PUBLIC));
    let pvk = prepare_verifying_key(&snarkjs_vk());
    let signals = publics(&json(SNARKJS_PUBLIC));
    assert!(
        Groth16::<Bls12_381>::verify_proof(&pvk, &proof(&json(&bundle.proof_json)), &signals)
            .unwrap()
    );

    let from_reader = bls12_381::ResidentProver::from_artifacts_reader(
        &mut Cursor::new(ZKEY),
        ZKEY_SHA256,
        &graph,
        &graph_pin,
    )
    .expect("reader");
    assert_eq!(
        from_reader.calculate_witness_json(input).unwrap(),
        assignment
    );

    #[cfg(feature = "sage")]
    {
        let sage = curvy_witness::bls12_381::SageGraph::from_bytes(&graph, &graph_pin).unwrap();
        let program = sage.to_compiled_bytes().unwrap();
        let resident = bls12_381::ResidentProver::from_compiled_sage(
            bls12_381::Prover::from_zkey_bytes(ZKEY, ZKEY_SHA256).unwrap(),
            &program,
            &common::digest(&program),
            &graph_pin,
            curvy_witness::Limits::client(),
        )
        .expect("compiled SAGE");
        assert_eq!(resident.witness_backend(), "sage");
        assert_eq!(resident.calculate_witness_json(input).unwrap(), assignment);
        resident.prove_json(input).expect("prove with SAGE");
    }
}

/// Each curve's resident prover refuses a graph over the other field.
#[test]
fn resident_provers_refuse_the_other_fields_graph() {
    use curvy_witness::{WitnessError, wire};
    let bls_graph = common::bls12_381_fixture_graph();
    let bn254_graph = common::multiplier_graph();
    assert!(matches!(
        bls12_381::ResidentProver::from_artifacts(
            ZKEY,
            ZKEY_SHA256,
            &bn254_graph,
            &common::digest(&bn254_graph)
        ),
        Err(ProverError::InvalidWitnessGraph(
            WitnessError::UnsupportedField(wire::FIELD_BN254_FR)
        ))
    ));
    assert!(matches!(
        curvy_prover::ResidentProver::from_artifacts(
            BN254_ZKEY,
            BN254_ZKEY_SHA256,
            &bls_graph,
            &common::digest(&bls_graph)
        ),
        Err(ProverError::InvalidWitnessGraph(
            WitnessError::UnsupportedField(wire::FIELD_BLS12_381_FR)
        ))
    ));
}

/// SPARROW proves BLS12-381 keys read once, whole-file authenticated, through
/// a pinned manifest and through externally framed chunks; every proof
/// verifies under snarkjs's verifying key.
#[cfg(feature = "sparrow")]
#[test]
fn sparrow_streams_bls12_381_keys() {
    use curvy_prover::StreamingConfig;
    use curvy_prover::sparrow::manifest::ZkeyChunkManifest;

    let graph = common::bls12_381_fixture_graph();
    let graph_pin = common::digest(&graph);
    let input = r#"{"x":"3","y":"11"}"#;
    let pvk = prepare_verifying_key(&snarkjs_vk());
    let signals = publics(&json(SNARKJS_PUBLIC));
    let verifies = |bundle: &curvy_prover::ProofBundle| {
        assert_eq!(json(&bundle.public_signals_json), json(SNARKJS_PUBLIC));
        assert!(
            Groth16::<Bls12_381>::verify_proof(&pvk, &proof(&json(&bundle.proof_json)), &signals)
                .unwrap()
        );
    };

    for config in [
        StreamingConfig::default(),
        StreamingConfig {
            window_bits: 5,
            msm_chunk_points: 3,
            io_chunk_bytes: 97,
        },
    ] {
        let prover = bls12_381::StreamingProver::from_signet_bytes(
            &graph,
            &graph_pin,
            ZKEY_SHA256,
            curvy_witness::Limits::client(),
            config,
        )
        .expect("BLS12-381 SAGE graph");
        assert_eq!(
            prover.calculate_witness_json(input).unwrap(),
            bls12_381::read_wtns(WTNS).unwrap()
        );
        verifies(
            &prover
                .prove_json(input, &mut Cursor::new(ZKEY))
                .expect("whole-file pass"),
        );

        let (manifest, manifest_pin) =
            ZkeyChunkManifest::generate(&mut Cursor::new(ZKEY), 64 * 1024).expect("manifest");
        verifies(
            &prover
                .prove_json_with_manifest(input, &mut Cursor::new(ZKEY), &manifest, &manifest_pin)
                .expect("manifest pass"),
        );

        let mut builder = bls12_381::StreamingProofBuilder::new(
            bls12_381::read_wtns(WTNS).unwrap(),
            ZKEY_SHA256,
            config,
        )
        .unwrap();
        builder.begin_zkey(&ZKEY[..12]).unwrap();
        let mut offset = 12;
        while offset < ZKEY.len() {
            let header = &ZKEY[offset..offset + 12];
            let length = u64::from_le_bytes(header[4..12].try_into().unwrap()) as usize;
            builder.begin_section(header).unwrap();
            for chunk in ZKEY[offset + 12..offset + 12 + length].chunks(41) {
                builder.push_section_chunk(chunk).unwrap();
            }
            builder.end_section().unwrap();
            offset += 12 + length;
        }
        verifies(&builder.finish().expect("framed pass"));
    }

    // A BN254 key in the BLS12-381 streaming prover is refused at its header.
    let prover = bls12_381::StreamingProver::from_signet_bytes(
        &graph,
        &graph_pin,
        BN254_ZKEY_SHA256,
        curvy_witness::Limits::client(),
        StreamingConfig::default(),
    )
    .unwrap();
    assert!(
        prover
            .prove_json(input, &mut Cursor::new(BN254_ZKEY))
            .is_err()
    );
}

/// A compact BLS12-381 zkey carries the `CVYZKB01` magic, decodes back to the
/// zkey byte for byte and proves; the BN254 prover refuses it.
#[cfg(feature = "compact-zkey")]
#[test]
fn compact_bls12_381_zkeys_round_trip_and_prove() {
    use curvy_prover::compact_zkey;

    let fast = |body: &[u8]| {
        ruzstd::encoding::compress_to_vec(body, ruzstd::encoding::CompressionLevel::Fastest)
    };
    let compact = compact_zkey::encode(ZKEY, fast).expect("encode the BLS12-381 fixture");
    assert_eq!(&compact[..8], compact_zkey::BLS12_381_MAGIC);
    assert!(compact_zkey::is_compact(&compact));
    assert!(compact.len() < ZKEY.len());
    let header = compact_zkey::describe(compact.as_slice()).expect("describe");
    assert_eq!(header.curve, "bls12-381");
    assert_eq!(
        compact_zkey::inflate(compact.as_slice(), ZKEY.len() as u64).unwrap(),
        ZKEY
    );

    let pin = common::digest(&compact);
    let prover = bls12_381::Prover::from_compact_zkey_bytes(&compact, &pin).expect("load");
    assert_eq!(
        prover.verifying_key_digest(),
        self::prover().verifying_key_digest()
    );
    let bundle = prover.prove_wtns(WTNS).expect("prove");
    assert_eq!(json(&bundle.public_signals_json), json(SNARKJS_PUBLIC));
    let reader = bls12_381::Prover::from_compact_zkey_reader(&mut Cursor::new(&compact), &pin)
        .expect("reader");
    reader.prove_wtns(WTNS).expect("prove from the reader");

    let graph = common::bls12_381_fixture_graph();
    let resident = bls12_381::ResidentProver::from_compact_artifacts(
        &compact,
        &pin,
        &graph,
        &common::digest(&graph),
    )
    .expect("resident from compact");
    resident
        .prove_json(r#"{"x":"3","y":"11"}"#)
        .expect("resident proof");

    assert!(matches!(
        curvy_prover::Prover::from_compact_zkey_bytes(&compact, &pin),
        Err(ProverError::InvalidZkey(_))
    ));
    let bn254 = compact_zkey::encode(BN254_ZKEY, fast).unwrap();
    assert_eq!(&bn254[..8], compact_zkey::MAGIC);
    assert_eq!(
        compact_zkey::describe(bn254.as_slice()).unwrap().curve,
        "bn254"
    );
    assert!(matches!(
        bls12_381::Prover::from_compact_zkey_bytes(&bn254, &common::digest(&bn254)),
        Err(ProverError::InvalidZkey(_))
    ));
}
