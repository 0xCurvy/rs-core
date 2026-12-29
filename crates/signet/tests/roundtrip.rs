//! Encode → authenticate → evaluate, in both encodings.
//!
//! The operation-tag test in `encode` proves the two sides share one table. This
//! proves the bytes in between are right: a graph exported here is accepted by the
//! shipped evaluator and computes what the graph says it computes. Without it, a
//! header field written at the wrong offset or a varint emitted with the wrong sign
//! would pass every unit test and fail only when a real artifact is published.
#![allow(deprecated)]

use ark_bn254::Fr;
use ark_ff::PrimeField;
use curvy_signet::postcard::{Graph, InputMapping, Node, Operation};
use curvy_signet::{Compression, Envelope, FormatVersion, encode, hex};
use curvy_witness::WitnessGraph;
use ruint::aliases::U256;
use sha2::{Digest, Sha256};

fn fnv1a(value: &str) -> u64 {
    value.bytes().fold(0xCBF2_9CE4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01B3)
    })
}

/// `signal[1] = (a * a) + 7`, with a black-box inverse and an unread node so the
/// exporter has to handle every node kind it supports.
fn graph() -> Graph {
    Graph {
        nodes: vec![
            Node::Constant(U256::from(1_u64)),          // 0: the constant one
            Node::Input(1),                             // 1: a
            Node::Op(Operation::Mul, 1, 1),             // 2: a * a
            Node::Constant(U256::from(7_u64)),          // 3
            Node::Op(Operation::Add, 2, 3),             // 4: a*a + 7
            Node::Bbf("bbf_inv_3".to_owned(), vec![1]), // 5: 1/a, never read
        ],
        signals: vec![0, 4],
        input_mapping: vec![
            // Upstream's zero-hash placeholder; the exporter drops it.
            InputMapping {
                hash: 0,
                signal_id: 0,
                signal_size: 1,
            },
            InputMapping {
                hash: fnv1a("a"),
                signal_id: 1,
                signal_size: 1,
            },
        ],
    }
}

fn evaluate(envelope: Envelope, version: FormatVersion) -> Vec<Fr> {
    let bytes = encode(&graph(), [0xAB; 32], envelope, version).expect("encode");
    let digest = hex(&Sha256::digest(&bytes));
    WitnessGraph::from_bytes(&bytes, &digest)
        .expect("the shipped evaluator must accept what we export")
        .calculate_json(r#"{"a":"6"}"#)
        .expect("evaluate")
}

#[test]
fn every_encoding_round_trips_through_the_evaluator() {
    for envelope in [Envelope::Cvywit, Envelope::Signet] {
        for version in [FormatVersion::V1, FormatVersion::V2] {
            let assignment = evaluate(envelope, version);
            assert_eq!(
                assignment.len(),
                2,
                "{envelope:?}/{version:?}: signal count"
            );
            assert_eq!(
                assignment[0],
                Fr::from(1_u64),
                "{envelope:?}/{version:?}: assignment must begin with one"
            );
            assert_eq!(
                assignment[1].into_bigint().0[0],
                43,
                "{envelope:?}/{version:?}: 6*6 + 7"
            );
        }
    }
}

/// The two encodings are the same graph, so they must produce the same witness -
/// and version 2 must actually be denser, or it is not worth its decoder.
#[test]
fn the_two_encodings_agree_and_v2_is_smaller() {
    assert_eq!(
        evaluate(Envelope::Cvywit, FormatVersion::V1),
        evaluate(Envelope::Cvywit, FormatVersion::V2),
    );
    let v1 = encode(&graph(), [0; 32], Envelope::Cvywit, FormatVersion::V1).expect("v1");
    let v2 = encode(&graph(), [0; 32], Envelope::Cvywit, FormatVersion::V2).expect("v2");
    assert!(v2.len() < v1.len(), "v2 {} !< v1 {}", v2.len(), v1.len());
}

/// The default is the only combination a client without the `signet` feature
/// accepts, so an artifact built with no flags has to be publishable as-is.
#[test]
fn the_default_encoding_is_the_publishable_one() {
    assert_eq!(Envelope::default(), Envelope::Signet);
    assert_eq!(FormatVersion::default(), FormatVersion::V1);
    assert_eq!(Compression::default(), Compression::Zstd);
    let bytes = encode(
        &graph(),
        [0; 32],
        Envelope::default(),
        FormatVersion::default(),
    )
    .expect("encode");
    assert_eq!(&bytes[..8], b"SIGNET01");
}

/// The placeholder mapping must not reach the artifact: the evaluator rejects a
/// zero `signal_id`, so leaving it in would make every graph unloadable.
#[test]
fn the_upstream_placeholder_mapping_is_dropped() {
    let bytes = encode(&graph(), [0; 32], Envelope::Cvywit, FormatVersion::V1).expect("encode");
    assert_eq!(u32::from_le_bytes(bytes[56..60].try_into().unwrap()), 1);
}

/// Optimization drops input nodes nothing reads. A graph whose last input is unused
/// still needs a buffer that covers every named input, or the evaluator refuses the
/// input table.
#[test]
fn unused_trailing_inputs_are_covered_by_the_input_buffer() {
    let mut graph = graph();
    graph.input_mapping.push(InputMapping {
        hash: fnv1a("b"),
        signal_id: 2,
        signal_size: 3,
    });
    assert_eq!(graph.input_buffer_len(), 5);
    for version in [FormatVersion::V1, FormatVersion::V2] {
        let bytes = encode(&graph, [0; 32], Envelope::Signet, version).expect("encode");
        let digest = hex(&Sha256::digest(&bytes));
        let assignment = WitnessGraph::from_bytes(&bytes, &digest)
            .expect("the evaluator must accept a buffer covering every input")
            .calculate_json(r#"{"a":"6","b":["1","2","3"]}"#)
            .expect("evaluate");
        assert_eq!(assignment[1].into_bigint().0[0], 43, "{version:?}");
    }
}

/// Input nodes need not come first: the buffer covers an input read late.
#[test]
fn input_nodes_after_other_nodes_count() {
    let mut graph = graph();
    graph.nodes.push(Node::Input(4));
    assert_eq!(graph.input_buffer_len(), 5);
}

/// A graph the exporter cannot faithfully represent must fail loudly rather than
/// emit something that evaluates differently.
#[test]
fn unknown_black_box_functions_are_refused() {
    let mut graph = graph();
    graph.nodes[5] = Node::Bbf("bbf_sqrt_1".to_owned(), vec![1]);
    let Err(error) = encode(&graph, [0; 32], Envelope::Cvywit, FormatVersion::V1) else {
        panic!("unknown black box must fail");
    };
    assert!(error.to_string().contains("bbf_sqrt_1"), "{error}");
}

/// A compressed artifact must survive the consumer's whole zstd policy: the window
/// cap, the declared-size check, the dictionary and trailing-frame refusals, and the
/// checksum. Producing frames our own evaluator rejects is the obvious way for a
/// generator to be quietly useless.
#[test]
fn zstd_artifacts_round_trip_through_the_evaluator() {
    for envelope in [Envelope::Cvywit, Envelope::Signet] {
        for version in [FormatVersion::V1, FormatVersion::V2] {
            let raw = encode(&graph(), [0x11; 32], envelope, version).expect("encode");
            let (artifact, _) =
                curvy_signet::compress(&raw, curvy_signet::DEFAULT_COMPRESSION_LEVEL);

            assert_eq!(
                &artifact[..4],
                &[0x28, 0xb5, 0x2f, 0xfd],
                "{envelope:?}/{version:?}: not a zstd frame"
            );

            // The digest to pin is the compressed one - that is what the evaluator
            // is handed and therefore what it authenticates.
            let digest = hex(&Sha256::digest(&artifact));
            let assignment = WitnessGraph::from_bytes(&artifact, &digest)
                .expect("the evaluator must accept our compressed artifact")
                .calculate_json(r#"{"a":"6"}"#)
                .expect("evaluate");

            assert_eq!(
                assignment[1].into_bigint().0[0],
                43,
                "{envelope:?}/{version:?}"
            );
        }
    }
}

/// Every strict prefix of a valid v2 artifact is malformed. Testing every byte
/// boundary catches truncation inside fixed-width constants, varints, signal
/// deltas, and the final mapping table without coupling the test to decoder
/// implementation details.
#[test]
fn every_raw_v2_truncation_is_rejected() {
    let bytes = encode(&graph(), [0x22; 32], Envelope::Signet, FormatVersion::V2).expect("encode");
    for length in 0..bytes.len() {
        let truncated = &bytes[..length];
        let digest = hex(&Sha256::digest(truncated));
        assert!(
            WitnessGraph::from_bytes(truncated, &digest).is_err(),
            "accepted v2 prefix of {length}/{} bytes",
            bytes.len()
        );
    }
}

/// Truncation must also be rejected when it occurs in the shipping zstd
/// envelope, including cuts in the frame header and checksum.
#[test]
fn every_compressed_v2_truncation_is_rejected() {
    let raw = encode(&graph(), [0x33; 32], Envelope::Signet, FormatVersion::V2).expect("encode");
    let (bytes, _) = curvy_signet::compress(&raw, curvy_signet::DEFAULT_COMPRESSION_LEVEL);
    for length in 0..bytes.len() {
        let truncated = &bytes[..length];
        let digest = hex(&Sha256::digest(truncated));
        assert!(
            WitnessGraph::from_bytes(truncated, &digest).is_err(),
            "accepted compressed v2 prefix of {length}/{} bytes",
            bytes.len()
        );
    }
}

/// Authentication detects ordinary storage/transit corruption before any v2
/// body field is interpreted.
#[test]
fn v2_corruption_fails_the_pinned_digest() {
    let mut bytes =
        encode(&graph(), [0x44; 32], Envelope::Signet, FormatVersion::V2).expect("encode");
    let pinned = hex(&Sha256::digest(&bytes));
    bytes[100] ^= 1;
    let error = WitnessGraph::from_bytes(&bytes, &pinned)
        .err()
        .expect("changed bytes must not match the pin");
    assert!(error.to_string().contains("mismatch"), "{error}");
}

/// Even a corrupt artifact paired with a newly computed digest must still pass
/// the v2 structural checks. These mutations cover its compact-only fields:
/// node tags, backward distances, signal deltas, canonical varints, mappings,
/// and exact body consumption.
#[test]
fn malformed_v2_structures_are_rejected_after_authentication() {
    let original =
        encode(&graph(), [0x55; 32], Envelope::Signet, FormatVersion::V2).expect("encode");
    let mut malformed = Vec::new();

    let mut invalid_tag = original.clone();
    invalid_tag[99] = 0xff;
    malformed.push(("invalid node tag", invalid_tag));

    let mut zero_distance = original.clone();
    zero_distance[100] = 0;
    malformed.push(("zero backward distance", zero_distance));

    let mut non_canonical = original.clone();
    non_canonical.splice(98..=98, [0x81, 0x00]);
    malformed.push(("non-canonical input varint", non_canonical));

    let mut bad_signal = original.clone();
    bad_signal[141] = 0x7e;
    malformed.push(("out-of-range signal delta", bad_signal));

    let mut bad_mapping = original.clone();
    let signal_id = bad_mapping.len() - 8;
    bad_mapping[signal_id..signal_id + 4].copy_from_slice(&0_u32.to_le_bytes());
    malformed.push(("zero mapping signal id", bad_mapping));

    let mut trailing = original;
    trailing.push(0);
    malformed.push(("trailing byte", trailing));

    for (case, bytes) in malformed {
        let digest = hex(&Sha256::digest(&bytes));
        assert!(
            WitnessGraph::from_bytes(&bytes, &digest).is_err(),
            "accepted {case}"
        );
    }
}

/// Compressing changes which digest authenticates the artifact. Pinning the
/// uncompressed one against a compressed file must fail, not silently pass.
#[test]
fn a_compressed_artifact_is_pinned_by_its_compressed_digest() {
    let raw = encode(&graph(), [0; 32], Envelope::Cvywit, FormatVersion::V1).expect("encode");
    let (artifact, _) = curvy_signet::compress(&raw, curvy_signet::DEFAULT_COMPRESSION_LEVEL);
    let uncompressed_digest = hex(&Sha256::digest(&raw));

    let Err(error) = WitnessGraph::from_bytes(&artifact, &uncompressed_digest) else {
        panic!("the raw digest must not authenticate the compressed file");
    };
    assert!(error.to_string().contains("mismatch"), "{error}");
}

/// Compression has to actually pay for the decoder it costs.
#[test]
fn compression_shrinks_a_realistic_graph() {
    // Repetitive structure, like a real circuit's fan-out.
    let mut nodes = vec![Node::Constant(U256::from(1_u64)), Node::Input(1)];
    for index in 2..4_000 {
        nodes.push(Node::Op(Operation::Add, index - 1, index - 2));
    }
    let graph = Graph {
        nodes,
        signals: vec![0, 3_999],
        input_mapping: vec![InputMapping {
            hash: fnv1a("a"),
            signal_id: 1,
            signal_size: 1,
        }],
    };

    let raw = encode(&graph, [0; 32], Envelope::Signet, FormatVersion::V2).expect("encode");
    let (artifact, _) = curvy_signet::compress(&raw, curvy_signet::DEFAULT_COMPRESSION_LEVEL);
    assert!(
        artifact.len() < raw.len(),
        "compressed {} !< raw {}",
        artifact.len(),
        raw.len()
    );

    let digest = hex(&Sha256::digest(&artifact));
    WitnessGraph::from_bytes(&artifact, &digest).expect("compressed large graph must load");
}

/// Whatever compressor ran, the frame has to stay inside the consumer's window cap.
/// A generator that silently produced un-loadable artifacts would be worse than one
/// that produced none.
#[test]
fn the_default_level_stays_within_the_consumer_window_cap() {
    let mut nodes = vec![Node::Constant(U256::from(1_u64)), Node::Input(1)];
    for index in 2..50_000 {
        nodes.push(Node::Op(Operation::Add, index - 1, index - 2));
    }
    let graph = Graph {
        nodes,
        signals: vec![0, 49_999],
        input_mapping: vec![InputMapping {
            hash: fnv1a("a"),
            signal_id: 1,
            signal_size: 1,
        }],
    };

    let raw = encode(&graph, [0; 32], Envelope::Signet, FormatVersion::V2).expect("encode");
    let (artifact, compressor) =
        curvy_signet::compress(&raw, curvy_signet::DEFAULT_COMPRESSION_LEVEL);
    let digest = hex(&Sha256::digest(&artifact));

    let loaded = WitnessGraph::from_bytes(&artifact, &digest)
        .unwrap_or_else(|e| panic!("{compressor:?} produced an artifact we cannot load: {e}"));
    assert_eq!(loaded.assignment_size(), 2);
}

/// The invariant `reseal` rests on. If a future header field ever varied with the
/// envelope, resealing would silently produce a mislabelled artifact, and this is
/// the test that would stop it being written.
#[test]
fn the_envelope_only_changes_the_magic() {
    for version in [FormatVersion::V1, FormatVersion::V2] {
        let cvywit = encode(&graph(), [0x5A; 32], Envelope::Cvywit, version).expect("encode");
        let signet = encode(&graph(), [0x5A; 32], Envelope::Signet, version).expect("encode");

        assert_ne!(cvywit[..8], signet[..8], "{version:?}: magic must differ");
        assert_eq!(
            cvywit[8..],
            signet[8..],
            "{version:?}: the body must not depend on the envelope"
        );
    }
}

/// Resealing has to land on exactly the bytes a native export would have produced,
/// because the three profiles it is used for have no postcard source left to check
/// against. The two that do have one are checked this way for real in `rs-sdk`.
#[test]
fn resealing_reproduces_a_native_export() {
    for version in [FormatVersion::V1, FormatVersion::V2] {
        let cvywit = encode(&graph(), [0x33; 32], Envelope::Cvywit, version).expect("encode");
        let native = encode(&graph(), [0x33; 32], Envelope::Signet, version).expect("encode");

        let resealed = curvy_signet::reseal(&cvywit, Envelope::Signet).expect("reseal");
        assert_eq!(resealed, native, "{version:?}");

        // And back again, so the operation is not one-way.
        let restored = curvy_signet::reseal(&resealed, Envelope::Cvywit).expect("reseal");
        assert_eq!(restored, cvywit, "{version:?}");
    }
}

/// The shipped artifacts are compressed, so resealing one starts by unwrapping a
/// zstd frame. What comes out the far end still has to evaluate identically.
#[test]
fn a_compressed_artifact_reseals_through_its_frame() {
    let cvywit = encode(&graph(), [0x77; 32], Envelope::Cvywit, FormatVersion::V1).expect("encode");
    let (compressed, _) = curvy_signet::compress(&cvywit, curvy_signet::DEFAULT_COMPRESSION_LEVEL);

    let raw = curvy_signet::to_raw(&compressed).expect("decompress");
    assert_eq!(raw, cvywit);

    let resealed = curvy_signet::reseal(&raw, Envelope::Signet).expect("reseal");
    let (artifact, _) = curvy_signet::compress(&resealed, curvy_signet::DEFAULT_COMPRESSION_LEVEL);
    let digest = hex(&Sha256::digest(&artifact));

    let assignment = WitnessGraph::from_bytes(&artifact, &digest)
        .expect("a resealed compressed artifact must load")
        .calculate_json(r#"{"a":"6"}"#)
        .expect("evaluate");
    assert_eq!(assignment[1].into_bigint().0[0], 43);
}

/// Resealing arbitrary bytes would turn this into a tool for minting artifacts out
/// of nothing. It has to refuse anything it cannot identify as one already.
#[test]
fn reseal_refuses_bytes_that_are_not_an_artifact() {
    let valid = encode(&graph(), [0; 32], Envelope::Signet, FormatVersion::V1).expect("encode");

    let mut wrong_magic = valid.clone();
    wrong_magic[..8].copy_from_slice(b"NOTAGRPH");

    let mut wrong_version = valid.clone();
    wrong_version[8..10].copy_from_slice(&99_u16.to_le_bytes());

    let mut wrong_field = valid.clone();
    wrong_field[10..12].copy_from_slice(&7_u16.to_le_bytes());

    for (label, bytes) in [
        ("empty", Vec::new()),
        ("truncated header", valid[..32].to_vec()),
        ("wrong magic", wrong_magic),
        ("unknown version", wrong_version),
        ("unknown field", wrong_field),
    ] {
        assert!(
            curvy_signet::reseal(&bytes, Envelope::Signet).is_err(),
            "{label} must be refused"
        );
    }
}

/// `transcode` writes through the encoder's own record emitter, so going from one
/// body version to the other has to land on exactly what `export` writes for the
/// target version from the postcard source - in every direction, both envelopes.
#[test]
fn transcoding_reproduces_a_native_export() {
    for envelope in [Envelope::Cvywit, Envelope::Signet] {
        for source in [FormatVersion::V1, FormatVersion::V2] {
            for target in [FormatVersion::V1, FormatVersion::V2] {
                let from = encode(&graph(), [0x33; 32], envelope, source).expect("encode");
                let native = encode(&graph(), [0x33; 32], envelope, target).expect("encode");
                let transcoded = curvy_signet::transcode(&from, target).expect("transcode");
                assert_eq!(transcoded, native, "{envelope:?}: {source:?} -> {target:?}");
            }
        }
    }
}

/// A graph wide enough that backward distances need two- and three-byte varints and
/// output references jump backwards, which the four-node fixture never exercises.
fn wide_graph() -> Graph {
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut next = |bound: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % bound as u64) as usize
    };
    let mut nodes = vec![
        Node::Constant(U256::from(1_u64)),
        Node::Input(1),
        Node::Input(2),
        Node::Input(3),
        Node::Constant(U256::from(0xDEAD_BEEF_u64)),
    ];
    for index in nodes.len()..70_000 {
        let left = index - 1 - next(index.min(25_000));
        let right = index - 1 - next(index);
        nodes.push(match next(8) {
            0..=2 => Node::Op(Operation::Add, left, right),
            3..=4 => Node::Op(Operation::Mul, left, right),
            5 => Node::Op(Operation::Sub, left, right),
            6 => Node::Bbf(format!("bbf_inv_{index}"), vec![left]),
            _ => Node::Constant(U256::from(index as u64 * 7919)),
        });
    }
    let mut signals = vec![0];
    for _ in 0..500 {
        signals.push(next(nodes.len()));
    }
    let input_mapping = ["a", "b", "c"]
        .iter()
        .enumerate()
        .map(|(offset, name)| InputMapping {
            hash: fnv1a(name),
            signal_id: offset as u64 + 1,
            signal_size: 1,
        })
        .collect();
    Graph {
        nodes,
        signals,
        input_mapping,
    }
}

#[test]
fn a_transcoded_wide_graph_is_the_native_export_and_evaluates_like_its_source() {
    let graph = wide_graph();
    let v1 = encode(&graph, [0x42; 32], Envelope::Signet, FormatVersion::V1).expect("encode");
    let v2 = encode(&graph, [0x42; 32], Envelope::Signet, FormatVersion::V2).expect("encode");
    let transcoded = curvy_signet::transcode(&v1, FormatVersion::V2).expect("transcode");
    assert_eq!(transcoded, v2);
    assert_eq!(
        curvy_signet::transcode(&transcoded, FormatVersion::V1).expect("back"),
        v1
    );

    let input = r#"{"a":"6","b":"11","c":"123456789"}"#;
    let evaluate = |bytes: &[u8]| {
        WitnessGraph::from_bytes(bytes, &hex(&Sha256::digest(bytes)))
            .expect("load")
            .calculate_json(input)
            .expect("evaluate")
    };
    let expected = evaluate(&v1);
    assert_eq!(expected.len(), 501);
    assert_eq!(evaluate(&transcoded), expected);
}

/// Shipped artifacts are zstd frames. Transcoding starts by unwrapping one and the
/// result is wrapped again; what loads at the far end has to compute the same thing.
#[test]
fn a_compressed_artifact_transcodes_through_its_frame() {
    let v1 = encode(&graph(), [0x77; 32], Envelope::Signet, FormatVersion::V1).expect("encode");
    let (shipped, _) = curvy_signet::compress(&v1, curvy_signet::DEFAULT_COMPRESSION_LEVEL);

    let raw = curvy_signet::to_raw(&shipped).expect("decompress");
    let v2 = curvy_signet::transcode(&raw, FormatVersion::V2).expect("transcode");
    let (artifact, _) = curvy_signet::compress(&v2, curvy_signet::DEFAULT_COMPRESSION_LEVEL);
    let digest = hex(&Sha256::digest(&artifact));

    let loaded = WitnessGraph::from_bytes(&artifact, &digest).expect("load");
    assert_eq!(loaded.r1cs_sha256(), [0x77; 32]);
    let assignment = loaded.calculate_json(r#"{"a":"6"}"#).expect("evaluate");
    assert_eq!(assignment[1].into_bigint().0[0], 43);
}

#[test]
fn transcode_refuses_bytes_that_are_not_an_artifact() {
    let valid = encode(&graph(), [0; 32], Envelope::Signet, FormatVersion::V1).expect("encode");
    let mut wrong_version = valid.clone();
    wrong_version[8..10].copy_from_slice(&99_u16.to_le_bytes());
    let mut wrong_header_size = valid.clone();
    wrong_header_size[12..16].copy_from_slice(&65_u32.to_le_bytes());
    for (label, bytes) in [
        ("empty", Vec::new()),
        ("truncated header", valid[..32].to_vec()),
        ("unknown version", wrong_version),
        ("wrong header size", wrong_header_size),
    ] {
        assert!(
            curvy_signet::transcode(&bytes, FormatVersion::V2).is_err(),
            "{label} must be refused"
        );
    }
}
