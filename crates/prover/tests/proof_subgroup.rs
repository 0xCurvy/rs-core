//! A proving key with the genuine verifying key and a cofactor-order point in
//! one of its queries: no proving path returns a proof made with it.
#![cfg(any(feature = "bn254", feature = "bls12-381"))]
#![allow(deprecated)]

#[cfg(feature = "bn254")]
use ark_bn254::{Fq2 as Bn254Fq2, Fr as Bn254Fr, G2Affine as Bn254G2};
use ark_ec::{AffineRepr, CurveGroup};
#[cfg(feature = "bn254")]
use ark_ff::MontFp;
use ark_ff::{AdditiveGroup, Field, PrimeField, UniformRand};
#[cfg(feature = "bn254")]
use curvy_prover::Prover;
use curvy_prover::ProverError;

mod common;

#[cfg(feature = "bn254")]
const MULTIPLIER: &[u8] = include_bytes!("../testdata/multiplier.zkey");

/// Offset of point `index` of `section` in a raw zkey.
fn point_offset(zkey: &[u8], section: u32, index: usize, width: usize) -> usize {
    let mut at = 12;
    loop {
        let id = u32::from_le_bytes(zkey[at..at + 4].try_into().unwrap());
        let length = u64::from_le_bytes(zkey[at + 4..at + 12].try_into().unwrap()) as usize;
        at += 12;
        if id == section {
            assert!((index + 1) * width <= length);
            return at + index * width;
        }
        at += length;
    }
}

/// The zkey's Montgomery-form little-endian coordinates.
fn read<const N: usize>(bytes: &[u8]) -> ark_ff::BigInt<N> {
    let mut limbs = [0_u64; N];
    for (limb, chunk) in limbs.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *limb = u64::from_le_bytes(*chunk);
    }
    ark_ff::BigInt(limbs)
}

fn write(bytes: &mut [u8], limbs: &[u64]) {
    for (chunk, limb) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(limbs) {
        *chunk = limb.to_le_bytes();
    }
}

/// A BN254 G2 point outside the prime-order subgroup.
#[cfg(feature = "bn254")]
fn bn254_g2_cofactor_point() -> Bn254G2 {
    const B: Bn254Fq2 = Bn254Fq2::new(
        MontFp!("19485874751759354771024239261021720505790618469301721065564631296452457478373"),
        MontFp!("266929791119991161246907387137283842545076965332900288569378510910307636690"),
    );
    let mut rng = ark_std::test_rng();
    loop {
        let x = Bn254Fq2::rand(&mut rng);
        if let Some(y) = (x.square() * x + B).sqrt() {
            let point = Bn254G2::new_unchecked(x, y)
                .mul_bigint(Bn254Fr::MODULUS)
                .into_affine();
            if !point.is_zero() {
                return point;
            }
        }
    }
}

#[cfg(feature = "bn254")]
fn tampered_bn254() -> Vec<u8> {
    use ark_bn254::Fq;
    let mut zkey = MULTIPLIER.to_vec();
    // B2 query, signal 2: an interior point of the query.
    let at = point_offset(&zkey, 7, 2, 128);
    let coordinate = |i: usize| Fq::new_unchecked(read(&zkey[at + 32 * i..at + 32 * (i + 1)]));
    let x = Bn254Fq2::new(coordinate(0), coordinate(1));
    let y = Bn254Fq2::new(coordinate(2), coordinate(3));
    let point = if x == Bn254Fq2::ZERO && y == Bn254Fq2::ZERO {
        Bn254G2::identity()
    } else {
        Bn254G2::new_unchecked(x, y)
    };
    let moved = (point + bn254_g2_cofactor_point()).into_affine();
    for (i, value) in [moved.x.c0, moved.x.c1, moved.y.c0, moved.y.c1]
        .into_iter()
        .enumerate()
    {
        write(&mut zkey[at + 32 * i..at + 32 * (i + 1)], &value.0.0);
    }
    zkey
}

#[cfg(feature = "bn254")]
#[test]
fn bn254_unverified_proofs_outside_the_subgroup_are_refused() {
    let zkey = tampered_bn254();
    let prover = Prover::from_zkey_bytes(&zkey, &common::digest(&zkey)).unwrap();
    let assignment = [1_u64, 33, 3, 11].map(Bn254Fr::from);
    assert!(matches!(
        prover.prove(&assignment),
        Err(ProverError::ProofNotInSubgroup)
    ));
    assert!(matches!(
        prover.prove_assignment(&assignment),
        Err(ProverError::ProofNotInSubgroup)
    ));
    #[cfg(feature = "scratch")]
    {
        let mut workspace = curvy_prover::ProofWorkspace::new(1 << 20);
        assert!(matches!(
            prover.prove_with_workspace(&assignment, &mut workspace),
            Err(ProverError::ProofNotInSubgroup)
        ));
    }
}

#[cfg(feature = "bn254")]
#[test]
fn bn254_proofs_of_the_genuine_key_pass() {
    let prover = Prover::from_zkey_bytes(MULTIPLIER, &common::digest(MULTIPLIER)).unwrap();
    let assignment = [1_u64, 33, 3, 11].map(Bn254Fr::from);
    prover.prove_assignment(&assignment).unwrap();
}

#[cfg(feature = "bls12-381")]
mod bls12_381 {
    use ark_bls12_381::{Fq, Fr, G1Affine};
    use curvy_prover::bls12_381::{Prover, ResidentProver, read_wtns};

    use super::*;

    const ZKEY: &[u8] = include_bytes!("../testdata/bls12-381/fixture.zkey");
    const WTNS: &[u8] = include_bytes!("../testdata/bls12-381/fixture.wtns");
    const INPUT: &str = r#"{"x":"3","y":"11"}"#;

    /// A G1 point of the cofactor subgroup.
    fn g1_cofactor_point() -> G1Affine {
        let mut rng = ark_std::test_rng();
        loop {
            let x = Fq::rand(&mut rng);
            if let Some(y) = (x.square() * x + Fq::from(4_u64)).sqrt() {
                let point = G1Affine::new_unchecked(x, y)
                    .mul_bigint(Fr::MODULUS)
                    .into_affine();
                if !point.is_zero() {
                    return point;
                }
            }
        }
    }

    /// The fixture key with a cofactor point added to one interior point of a
    /// G1 query whose witness value is not zero. A query `5` enters `A`, and
    /// query `8` (which starts after the public signals) enters `C`.
    fn tampered(section: u32) -> Vec<u8> {
        let mut zkey = ZKEY.to_vec();
        let witness = read_wtns(WTNS).unwrap();
        let publics = Prover::from_zkey_bytes(ZKEY, &common::digest(ZKEY))
            .unwrap()
            .num_public();
        let signal = 5;
        assert!(signal > publics && witness[signal] != Fr::from(0_u64));
        let index = if section == 8 {
            signal - publics - 1
        } else {
            signal
        };
        let at = point_offset(&zkey, section, index, 96);
        let x = Fq::new_unchecked(read(&zkey[at..at + 48]));
        let y = Fq::new_unchecked(read(&zkey[at + 48..at + 96]));
        let point = if x == Fq::ZERO && y == Fq::ZERO {
            G1Affine::identity()
        } else {
            G1Affine::new_unchecked(x, y)
        };
        let moved = (point + g1_cofactor_point()).into_affine();
        write(&mut zkey[at..at + 48], &moved.x.0.0);
        write(&mut zkey[at + 48..at + 96], &moved.y.0.0);
        zkey
    }

    fn refused<T>(result: Result<T, ProverError>) {
        assert!(matches!(result, Err(ProverError::ProofNotInSubgroup)));
    }

    #[test]
    fn resident_paths_refuse_proofs_outside_the_subgroup() {
        let genuine = Prover::from_zkey_bytes(ZKEY, &common::digest(ZKEY)).unwrap();
        genuine.prove_wtns(WTNS).unwrap();
        for section in [5, 8] {
            let zkey = tampered(section);
            let digest = common::digest(&zkey);
            let prover = Prover::from_zkey_bytes(&zkey, &digest).unwrap();
            assert_eq!(
                prover.verifying_key_digest(),
                genuine.verifying_key_digest()
            );
            refused(prover.prove(&read_wtns(WTNS).unwrap()));
            refused(prover.prove_assignment(&read_wtns(WTNS).unwrap()));
            refused(prover.prove_wtns(WTNS));
            let graph = common::bls12_381_fixture_graph();
            let resident =
                ResidentProver::from_artifacts(&zkey, &digest, &graph, &common::digest(&graph))
                    .unwrap();
            refused(resident.prove_json(INPUT));
        }
    }

    #[cfg(feature = "sparrow")]
    #[test]
    fn streaming_paths_refuse_proofs_outside_the_subgroup() {
        use std::io::Cursor;

        use curvy_prover::bls12_381::{StreamingProofBuilder, StreamingProver};
        use curvy_prover::sparrow::manifest::ZkeyChunkManifest;
        use curvy_prover::{StreamingConfig, StreamingError};

        let graph = common::bls12_381_fixture_graph();
        for section in [5, 8] {
            let zkey = tampered(section);
            let digest = common::digest(&zkey);
            let prover = StreamingProver::from_signet_bytes(
                &graph,
                &common::digest(&graph),
                &digest,
                curvy_witness::Limits::client(),
                StreamingConfig::default(),
            )
            .unwrap();
            let refused = |result: Result<curvy_prover::ProofBundle, StreamingError>| {
                assert!(matches!(result, Err(StreamingError::ProofNotInSubgroup)));
            };
            refused(prover.prove_json(INPUT, &mut Cursor::new(&zkey)));
            refused(prover.prove_assignment(&read_wtns(WTNS).unwrap(), &mut Cursor::new(&zkey)));
            let (manifest, pin) =
                ZkeyChunkManifest::generate(&mut Cursor::new(&zkey), 64 * 1024).unwrap();
            refused(prover.prove_json_with_manifest(
                INPUT,
                &mut Cursor::new(&zkey),
                &manifest,
                &pin,
            ));

            let mut builder = StreamingProofBuilder::new(
                read_wtns(WTNS).unwrap(),
                &digest,
                StreamingConfig::default(),
            )
            .unwrap();
            builder.begin_zkey(&zkey[..12]).unwrap();
            let mut offset = 12;
            while offset < zkey.len() {
                let header = &zkey[offset..offset + 12];
                let length = u64::from_le_bytes(header[4..].try_into().unwrap()) as usize;
                builder.begin_section(header).unwrap();
                builder
                    .push_section_chunk(&zkey[offset + 12..offset + 12 + length])
                    .unwrap();
                builder.end_section().unwrap();
                offset += 12 + length;
            }
            refused(builder.finish());
        }
    }
}
