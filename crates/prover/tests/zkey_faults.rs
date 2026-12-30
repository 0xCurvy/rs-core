//! Every zkey reader refuses one fault with the same [`ZkeyError`].
#![allow(deprecated)]
#![cfg(any(feature = "bn254", feature = "bls12-381"))]
use std::io::Cursor;

use curvy_prover::{CircomCurve, Groth16Prover, ProverError, ZkeyError};

mod common;

#[cfg(feature = "bn254")]
const BN254: &[u8] = include_bytes!("../testdata/multiplier.zkey");

/// The zkey's sections, in file order.
fn split(zkey: &[u8]) -> Vec<(u32, Vec<u8>)> {
    let mut at = 12;
    let mut sections = Vec::new();
    while at < zkey.len() {
        let id = u32::from_le_bytes(zkey[at..at + 4].try_into().unwrap());
        let length = u64::from_le_bytes(zkey[at + 4..at + 12].try_into().unwrap()) as usize;
        sections.push((id, zkey[at + 12..at + 12 + length].to_vec()));
        at += 12 + length;
    }
    sections
}

fn join(header: &[u8], sections: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut zkey = header[..12].to_vec();
    for (id, body) in sections {
        zkey.extend_from_slice(&id.to_le_bytes());
        zkey.extend_from_slice(&(body.len() as u64).to_le_bytes());
        zkey.extend_from_slice(body);
    }
    zkey
}

fn edit(zkey: &[u8], change: impl FnOnce(&mut Vec<(u32, Vec<u8>)>)) -> Vec<u8> {
    let mut sections = split(zkey);
    change(&mut sections);
    join(zkey, &sections)
}

fn body(sections: &mut [(u32, Vec<u8>)], wanted: u32) -> &mut Vec<u8> {
    &mut sections.iter_mut().find(|(id, _)| *id == wanted).unwrap().1
}

/// The zkey with one fault each, and the error every reader must give.
fn faults(zkey: &[u8], fq: usize) -> Vec<(&'static str, Vec<u8>, &'static str)> {
    let patched = |at: usize, value: u8| {
        let mut bytes = zkey.to_vec();
        bytes[at] = value;
        bytes
    };
    let last = split(zkey).last().unwrap().0;
    assert_eq!(last, 10, "the contributions section comes last");
    vec![
        ("magic", patched(0, b'x'), "Magic"),
        ("version", patched(4, 2), "Version(2)"),
        ("count", patched(8, 9), "SectionCount(9)"),
        ("protocol", edit(zkey, |s| body(s, 1)[0] = 2), "Protocol(2)"),
        (
            "protocol width",
            edit(zkey, |s| body(s, 1).push(0)),
            "SectionSize { section: 1",
        ),
        (
            "unknown section",
            edit(zkey, |s| s[0].0 = 11),
            "UnknownSection(11)",
        ),
        (
            "duplicate section",
            edit(zkey, |s| s[9].0 = 1),
            "DuplicateSection(1)",
        ),
        (
            "long header",
            edit(zkey, |s| body(s, 2).push(0)),
            "SectionSize { section: 2",
        ),
        (
            "short header",
            edit(zkey, |s| {
                body(s, 2).pop();
            }),
            "SectionSize { section: 2",
        ),
        (
            "dimensions",
            edit(zkey, |s| body(s, 2)[4 + fq + 4 + 32 + 8 + 3] = 0x80),
            "Dimensions",
        ),
        (
            "anchor",
            edit(zkey, |s| {
                let at = 4 + fq + 4 + 32 + 12;
                body(s, 2)[at] ^= 1;
            }),
            "InvalidPoint { section: 2 }",
        ),
        (
            "short query",
            edit(zkey, |s| {
                body(s, 9).pop();
            }),
            "SectionSize { section: 9",
        ),
        (
            "coefficient count",
            edit(zkey, |s| body(s, 4)[0] += 1),
            "SectionSize { section: 4",
        ),
        (
            "coefficient index",
            edit(zkey, |s| body(s, 4)[4] = 2),
            "Coefficient",
        ),
        (
            "noncanonical coefficient",
            edit(zkey, |s| body(s, 4)[16..48].fill(0xff)),
            "NonCanonical { section: 4 }",
        ),
        ("trailing byte", [zkey, &[0]].concat(), "TrailingBytes"),
        (
            "truncated",
            zkey[..zkey.len() - 1].to_vec(),
            "Truncated { section: Some(10)",
        ),
        (
            "truncated section header",
            zkey[..zkey.len() - split(zkey)[9].1.len() - 1].to_vec(),
            "Truncated { section: None",
        ),
        (
            "truncated file header",
            zkey[..7].to_vec(),
            "Truncated { section: None",
        ),
        ("compact", b"CVYZKC01 and more".to_vec(), "Compact"),
    ]
}

fn name(error: ZkeyError) -> String {
    format!("{error:?}")
}

fn prover_error<T>(result: Result<T, ProverError>) -> String {
    match result {
        Ok(_) => "accepted".into(),
        Err(ProverError::InvalidZkey(error)) => name(error),
        Err(error) => format!("{error:?}"),
    }
}

/// What each reader of this build says about `zkey`.
fn refusals<E: CircomCurve>(zkey: &[u8]) -> Vec<(&'static str, String)> {
    let digest = common::digest(zkey);
    #[allow(unused_mut)]
    let mut refusals = vec![
        (
            "bytes",
            prover_error(Groth16Prover::<E>::from_zkey_bytes(zkey, &digest)),
        ),
        (
            "reader",
            prover_error(Groth16Prover::<E>::from_zkey_reader(
                &mut Cursor::new(zkey),
                &digest,
            )),
        ),
    ];
    #[cfg(feature = "zkey-single-pass")]
    refusals.push((
        "single pass",
        prover_error(Groth16Prover::<E>::from_zkey_reader_single_pass(
            &mut Cursor::new(zkey),
            &digest,
        )),
    ));
    #[cfg(feature = "zkey-manifest")]
    {
        use curvy_prover::artifacts::manifest::{ArtifactError, ZkeyChunkManifest};
        let (manifest, pin) =
            ZkeyChunkManifest::generate(&mut Cursor::new(zkey), 64 * 1024).unwrap();
        let manifest = ZkeyChunkManifest::from_bytes(&manifest, &pin, &digest).unwrap();
        refusals.push((
            "manifest",
            match Groth16Prover::<E>::from_zkey_manifest_reader(&mut &zkey[..], &manifest) {
                Ok(_) => "accepted".into(),
                Err(ArtifactError::InvalidZkey(error)) => name(error),
                Err(error) => format!("{error:?}"),
            },
        ));
    }
    refusals
}

#[cfg(feature = "sparrow")]
fn streaming_refusals<E: CircomCurve>(
    graph: &[u8],
    input: &str,
    zkey: &[u8],
) -> Vec<(&'static str, String)> {
    use curvy_prover::sparrow::StreamingGroth16Prover;
    use curvy_prover::sparrow::manifest::ZkeyChunkManifest;
    use curvy_prover::{StreamingConfig, StreamingError};

    let prover = StreamingGroth16Prover::<E>::from_signet_bytes(
        graph,
        &common::digest(graph),
        &common::digest(zkey),
        curvy_witness::Limits::client(),
        StreamingConfig::default(),
    )
    .unwrap();
    let said = |result: Result<curvy_prover::ProofBundle, StreamingError>| match result {
        Ok(_) => "accepted".into(),
        Err(StreamingError::InvalidZkey(error)) => name(error),
        Err(error) => format!("{error:?}"),
    };
    let (manifest, pin) = ZkeyChunkManifest::generate(&mut Cursor::new(zkey), 64 * 1024).unwrap();
    vec![
        (
            "streaming",
            said(prover.prove_json(input, &mut Cursor::new(zkey))),
        ),
        (
            "streaming manifest",
            said(prover.prove_json_with_manifest(input, &mut Cursor::new(zkey), &manifest, &pin)),
        ),
    ]
}

fn check<E: CircomCurve>(zkey: &[u8], fq: usize, graph: &[u8], input: &str) {
    let _ = (graph, input);
    #[allow(unused_mut)]
    let mut cases = faults(zkey, fq);
    for (fault, bytes, expected) in &mut cases {
        #[allow(unused_mut)]
        let mut said = refusals::<E>(bytes);
        #[cfg(feature = "sparrow")]
        said.extend(streaming_refusals::<E>(graph, input, bytes));
        for (reader, error) in said {
            assert!(
                error.starts_with(*expected),
                "{fault}, {reader} reader: expected {expected}, got {error}"
            );
        }
    }
    for (reader, outcome) in refusals::<E>(zkey) {
        assert_eq!(outcome, "accepted", "the genuine key, {reader} reader");
    }
}

#[cfg(feature = "bn254")]
#[test]
fn every_reader_gives_the_same_error_bn254() {
    check::<ark_bn254::Bn254>(
        BN254,
        32,
        &common::multiplier_graph(),
        r#"{"a":"3","b":"11"}"#,
    );
}

#[cfg(feature = "bls12-381")]
#[test]
fn every_reader_gives_the_same_error_bls12_381() {
    check::<ark_bls12_381::Bls12_381>(
        include_bytes!("../testdata/bls12-381/fixture.zkey"),
        48,
        &common::bls12_381_fixture_graph(),
        r#"{"x":"3","y":"11"}"#,
    );
}

/// A key of the other curve is named as such.
#[cfg(all(feature = "bn254", feature = "bls12-381"))]
#[test]
fn a_key_of_the_other_curve_names_the_curve_found() {
    let bls = include_bytes!("../testdata/bls12-381/fixture.zkey");
    for (reader, error) in refusals::<ark_bls12_381::Bls12_381>(BN254) {
        assert_eq!(
            error, r#"Curve { expected: "BLS12-381", found: "BN254" }"#,
            "{reader}"
        );
    }
    for (reader, error) in refusals::<ark_bn254::Bn254>(bls) {
        assert_eq!(
            error, r#"Curve { expected: "BN254", found: "BLS12-381" }"#,
            "{reader}"
        );
    }
}
