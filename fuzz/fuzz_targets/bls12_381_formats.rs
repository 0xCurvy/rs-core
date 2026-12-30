#![no_main]
//! BLS12-381 proving formats: the first byte picks a parser. The fixture's own
//! bytes must load and prove the fixture's public signals on every path.
//!
//! | `byte % 8` | input after the selector |
//! |---|---|
//! | 0 | a `.wtns` witness |
//! | 1 | a zkey, read whole |
//! | 2 | a zkey, loaded by both whole-key loaders and proved with |
//! | 3 | a witness graph, which both evaluators must evaluate alike |
//! | 4 | a zkey chunk manifest, authenticating the fixture's zkey |
//! | 5 | a zkey with a manifest generated from it, loaded one-pass and pushed as a manifest stream |
//! | 6 | a zkey, proved with by the SPARROW streaming prover, seekable and manifest-fed |
//! | 7 | one piece-size byte, then a zkey framed by hand into the SPARROW proof builder |
use std::io::Cursor;
use std::sync::LazyLock;

use curvy_prover::StreamingConfig;
use curvy_prover::artifacts::manifest::ZkeyChunkManifest;
use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};

const WTNS: &[u8] = include_bytes!("../../crates/prover/testdata/bls12-381/fixture.wtns");
const ZKEY: &[u8] = include_bytes!("../../crates/prover/testdata/bls12-381/fixture.zkey");
const GRAPH: &[u8] = include_bytes!("../../crates/prover/testdata/bls12-381/fixture.graph.v1.bin");
const INPUT: &str = r#"{"x":"3","y":"11"}"#;

// Small windows, chunks and I/O reads put every boundary inside a tiny key.
const STREAMING: StreamingConfig =
    StreamingConfig { window_bits: 4, msm_chunk_points: 3, io_chunk_bytes: 97 };

static GRAPH_PIN: LazyLock<String> = LazyLock::new(|| hex(&Sha256::digest(GRAPH)));

/// The fixture's `[out, sum, y]` for `INPUT`.
static PUBLICS: LazyLock<String> = LazyLock::new(|| {
    curvy_prover::bls12_381::Prover::from_zkey_bytes(ZKEY, &hex(&Sha256::digest(ZKEY)))
        .and_then(|prover| prover.prove_wtns(WTNS))
        .expect("the fixture proves")
        .public_signals_json
});

/// A result over mutated input may be an error; over the intact fixture it must
/// be a proof of the fixture's public signals.
fn check<E: std::fmt::Display>(intact: bool, result: Result<curvy_prover::ProofBundle, E>) {
    match result {
        Ok(bundle) if intact => assert_eq!(bundle.public_signals_json, *PUBLICS),
        Err(error) if intact => panic!("the fixture was refused: {error}"),
        _ => {}
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

static WITNESS: LazyLock<curvy_witness::bls12_381::WitnessGraph> =
    LazyLock::new(|| curvy_witness::bls12_381::WitnessGraph::from_bytes(GRAPH, &GRAPH_PIN).unwrap());

/// A manifest of the (mutated) key itself, its encoding and its pin. Every chunk
/// hash matches, so the key's bytes reach the manifest-authenticated parsers.
fn manifest_for(zkey: &[u8]) -> Option<(ZkeyChunkManifest, Vec<u8>, String)> {
    let (encoded, pin) = ZkeyChunkManifest::generate(&mut Cursor::new(zkey), 64 * 1024).ok()?;
    let manifest = ZkeyChunkManifest::from_bytes(&encoded, &pin, &hex(&encoded[24..56]))
        .expect("a generated manifest parses");
    assert_eq!(manifest.zkey_sha256(), hex(&Sha256::digest(zkey)));
    Some((manifest, encoded, pin))
}

/// Frame `zkey` into a proof builder as an external reader would: the file
/// header, then each section's header and its bytes `piece` at a time.
fn frame(zkey: &[u8], piece: usize) {
    let intact = zkey == ZKEY;
    let pin = hex(&Sha256::digest(zkey));
    let Ok(mut builder) =
        curvy_prover::bls12_381::StreamingProofBuilder::new(WITNESS.calculate_json(INPUT).unwrap(), &pin, STREAMING)
    else {
        return;
    };
    if zkey.len() < 12 || builder.begin_zkey(&zkey[..12]).is_err() {
        return;
    }
    let mut offset = 12;
    while offset + 12 <= zkey.len() {
        let header = &zkey[offset..offset + 12];
        let length = u64::from_le_bytes(header[4..12].try_into().unwrap());
        let end = usize::try_from(length)
            .map_or(zkey.len(), |length| (offset + 12).saturating_add(length).min(zkey.len()));
        if builder.begin_section(header).is_err() {
            return;
        }
        for chunk in zkey[offset + 12..end].chunks(piece) {
            if builder.push_section_chunk(chunk).is_err() {
                return;
            }
        }
        if builder.end_section().is_err() {
            return;
        }
        offset = end;
    }
    check(intact, builder.finish());
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 65536 { return; }
    let Some((&format, data)) = data.split_first() else { return; };
    match format % 8 {
        0 => { let _ = curvy_prover::bls12_381::read_wtns(data); }
        1 => { let _ = curvy_prover::bls12_381::read_zkey(&mut Cursor::new(data)); }
        // A BLS12-381 witness graph under its own pin: both evaluators must accept
        // the same artifacts and compute the same witness for the fixture's input.
        3 => {
            let pin = hex(&Sha256::digest(data));
            let limits = curvy_witness::Limits::client();
            let graph = curvy_witness::bls12_381::WitnessGraph::from_bytes_with_limits(data, &pin, limits);
            let sage = curvy_witness::bls12_381::SageGraph::from_bytes_with_limits(data, &pin, limits);
            assert_eq!(graph.is_ok(), sage.is_ok(), "the evaluators disagree on acceptance");
            if let (Ok(graph), Ok(sage)) = (graph, sage) {
                let (left, right) = (graph.calculate_json(INPUT), sage.calculate_json(INPUT));
                assert_eq!(left.is_ok(), right.is_ok(), "the evaluators disagree on evaluation");
                if let (Ok(left), Ok(right)) = (left, right) {
                    assert_eq!(left, right, "the evaluators compute different witnesses");
                }
                // The compiled program round-trips for every graph SAGE accepts.
                let program = sage.to_compiled_bytes().expect("a compiled program encodes");
                let cached = curvy_witness::bls12_381::SageGraph::from_compiled_bytes_with_limits(
                    &program,
                    &hex(&Sha256::digest(&program)),
                    &pin,
                    limits,
                )
                .expect("a compiled program decodes");
                assert_eq!(
                    cached.calculate_json(INPUT).map_err(|e| e.to_string()),
                    sage.calculate_json(INPUT).map_err(|e| e.to_string())
                );
            }
        }
        // A mutated manifest over the fixture key: the manifest pin is the only
        // authentication, so a manifest that parses must authenticate the key.
        4 => {
            let pin = hex(&Sha256::digest(data));
            let key_pin = data.get(24..56).map_or_else(|| "00".repeat(32), hex);
            if let Ok(manifest) = ZkeyChunkManifest::from_bytes(data, &pin, &key_pin) {
                let mut key = ZKEY;
                let _ = curvy_prover::bls12_381::Prover::from_zkey_manifest_reader(&mut key, &manifest);
                if let Ok(mut stream) = curvy_prover::bls12_381::ManifestProofStream::new(WITNESS.calculate_json(INPUT).unwrap(), manifest, STREAMING) {
                    for piece in ZKEY.chunks(777) {
                        if stream.push(piece).is_err() { return; }
                    }
                    // A manifest that parses may still carry wrong chunk hashes.
                    let _ = stream.finish();
                }
            }
        }
        // The mutated key under a manifest generated from it, so the manifest
        // authenticates every byte: the one-pass resident loader and the manifest
        // stream the SPARROW builder frames from.
        5 => {
            if let Some((manifest, _, _)) = manifest_for(data) {
                if let Ok(prover) =
                    curvy_prover::bls12_381::Prover::from_zkey_manifest_reader(&mut Cursor::new(data), &manifest)
                {
                    check(data == ZKEY, prover.prove_wtns(WTNS));
                }
                if let Ok(mut stream) = curvy_prover::bls12_381::ManifestProofStream::new(WITNESS.calculate_json(INPUT).unwrap(), manifest, STREAMING) {
                    for piece in data.chunks(777) {
                        if stream.push(piece).is_err() {
                            assert!(data != ZKEY, "the fixture was refused");
                            return;
                        }
                    }
                    check(data == ZKEY, stream.finish());
                }
            }
        }
        // SPARROW streaming proofs over the mutated key, seekable and manifest-fed.
        6 => {
            let key_pin = hex(&Sha256::digest(data));
            if let Ok(prover) = curvy_prover::bls12_381::StreamingProver::from_signet_bytes(
                GRAPH,
                &GRAPH_PIN,
                &key_pin,
                curvy_witness::Limits::client(),
                STREAMING,
            ) {
                check(data == ZKEY, prover.prove_json(INPUT, &mut Cursor::new(data)));
                if let Some((_, encoded, pin)) = manifest_for(data) {
                    check(data == ZKEY, prover.prove_json_with_manifest(INPUT, &mut Cursor::new(data), &encoded, &pin));
                }
            }
        }
        7 => {
            let Some((&piece, zkey)) = data.split_first() else { return; };
            frame(zkey, usize::from(piece).max(1));
        }
        // The mutated key under its own pin through both whole-key loaders (the
        // second is the forward walk with `zkey-single-pass`), then a proof of the
        // fixture's witness and its self-verification.
        _ => {
            let pin = hex(&Sha256::digest(data));
            for loaded in [
                curvy_prover::bls12_381::Prover::from_zkey_bytes(data, &pin),
                curvy_prover::bls12_381::Prover::from_zkey_reader(&mut Cursor::new(data), &pin),
            ] {
                match loaded {
                    Ok(prover) => check(data == ZKEY, prover.prove_wtns(WTNS)),
                    Err(error) => assert!(data != ZKEY, "the fixture was refused: {error}"),
                }
            }
        }
    }
});
