//! Writes the seeds of the BLS12-381 fuzz targets into `fuzz/corpus`.
//!
//! ```text
//! cargo run --manifest-path fuzz/Cargo.toml --example bls12_381_seeds
//! ```
//!
//! Every seed is derived from `crates/prover/testdata/bls12-381`, the BN254
//! `signet_parity` seeds or constants in this file, so rerunning it writes the
//! committed files byte for byte. The seeds of `bls12_381_formats` that predate
//! it (`wtns`, `zkey`, `prove`, `graph`) are not written.
#![allow(deprecated)]
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use curvy_signet::postcard::{ALL_OPERATIONS, Graph, InputMapping, Node, Operation};
use curvy_signet::{Envelope, Field, FormatVersion, encode_for};
use curvy_witness::Limits;
use curvy_witness::bls12_381::WitnessGraph;
use ruint::aliases::U256;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use sha2::{Digest, Sha256};

const TESTDATA: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../crates/prover/testdata/bls12-381"
);

fn testdata(name: &str) -> Vec<u8> {
    fs::read(Path::new(TESTDATA).join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn fnv1a(value: &str) -> u64 {
    value.bytes().fold(0xCBF2_9CE4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01B3)
    })
}

/// `selector` followed by each part.
fn with(selector: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    [selector, &parts.concat()].concat()
}

struct Corpus(PathBuf);

impl Corpus {
    fn write(&self, target: &str, name: &str, bytes: &[u8]) {
        let directory = self.0.join(target);
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join(name), bytes).unwrap();
        println!("{target}/{name}: {} bytes", bytes.len());
    }
}

/// A graph over BLS12-381 with inputs `a` and `b` that uses every operation, on
/// the inputs and on a constant between BN254's modulus and BLS12-381's. Each
/// operation's second node takes the first node's result and the constant; the
/// shifts shift the constant by one. The graph evaluates on `{"a":"3","b":"11"}`.
fn all_operations(version: FormatVersion) -> Vec<u8> {
    let bn254 = U256::from_le_bytes(Field::Bn254.modulus_le());
    let mut nodes = vec![
        Node::Constant(U256::from(1_u64)),
        Node::Input(1),
        Node::Input(2),
        Node::Constant(bn254 + U256::from(7_u64)),
    ];
    for operation in ALL_OPERATIONS {
        nodes.push(Node::Op(operation, 1, 2));
        let previous = nodes.len() - 1;
        nodes.push(match operation {
            Operation::Shl | Operation::Shr => Node::Op(operation, 3, 0),
            _ => Node::Op(operation, previous, 3),
        });
    }
    let signals = (0..nodes.len()).collect();
    let graph = Graph {
        nodes,
        signals,
        input_mapping: vec![
            InputMapping {
                hash: fnv1a("a"),
                signal_id: 1,
                signal_size: 1,
            },
            InputMapping {
                hash: fnv1a("b"),
                signal_id: 2,
                signal_size: 1,
            },
        ],
    };
    encode_for(
        &graph,
        [0x5E; 32],
        Envelope::Signet,
        version,
        Field::Bls12_381,
    )
    .unwrap()
}

fn main() {
    let corpus = Corpus(Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus"));
    let zkey = testdata("fixture.zkey");
    let compact = testdata("fixture.czkey");
    let manifest = testdata("fixture.manifest");
    let graph = testdata("fixture.graph.v1.bin");
    let graph_v2 = testdata("fixture.graph.v2.bin");

    // bls12_381_formats: the selectors after the original four.
    corpus.write("bls12_381_formats", "manifest", &with(&[4], &[&manifest]));
    corpus.write("bls12_381_formats", "zkey-manifest", &with(&[5], &[&zkey]));
    corpus.write("bls12_381_formats", "zkey-sparrow", &with(&[6], &[&zkey]));
    corpus.write(
        "bls12_381_formats",
        "zkey-framed",
        &with(&[7, 41], &[&zkey]),
    );

    // bls12_381_compact_zkey: the header and the decompressed body, the file, a zkey,
    // and a table that claims more sections than the format allows.
    let mut body = Vec::new();
    ruzstd::decoding::StreamingDecoder::new(&compact[48..])
        .expect("the fixture's frame")
        .read_to_end(&mut body)
        .expect("the fixture's body");
    let split = with(&[0], &[&compact[..48], &body]);
    let mut oversized = split.clone();
    oversized[1 + 48 + 4..1 + 48 + 8].copy_from_slice(&u32::MAX.to_le_bytes());
    oversized.truncate(1 + 48 + 8 + 13);
    corpus.write("bls12_381_compact_zkey", "body", &split);
    corpus.write("bls12_381_compact_zkey", "file", &with(&[1], &[&compact]));
    corpus.write("bls12_381_compact_zkey", "zkey", &with(&[2], &[&zkey]));
    corpus.write(
        "bls12_381_compact_zkey",
        "oversized-section-count",
        &oversized,
    );

    // bls12_381_sage: the fixture graph's compiled program, raw and compressed.
    let pin = hex(&Sha256::digest(&graph));
    let program = curvy_witness::bls12_381::SageGraph::from_bytes(&graph, &pin)
        .expect("the fixture graph")
        .to_compiled_bytes()
        .expect("the fixture program");
    corpus.write("bls12_381_sage", "fixture", &program);
    corpus.write(
        "bls12_381_sage",
        "fixture.zst",
        &compress_to_vec(program.as_slice(), CompressionLevel::Fastest),
    );

    // bls12_381_input_json: the fixture graph's inputs, then arrays and malformed values.
    for (name, json) in [
        ("valid", r#"{"x":"3","y":"11"}"#),
        (
            "negative",
            r#"{"x":"-1","y":"52435875175126190479447740508185965837690552500527637822603658699938581184513"}"#,
        ),
        ("hex-and-numbers", r#"{"x":"0x2a","y":7}"#),
        ("duplicate", r#"{"x":"3","x":"4"}"#),
        ("invalid", r#"{"x":"PRIVATE_SENTINEL!"}"#),
        ("arrays", r#"{"a":"7","b":[1,"-2",3],"c":[[4,5],["6",-0]]}"#),
        (
            "arrays-private",
            r#"{"b":[1,"PRIVATE_SENTINEL",3],"c":[[1],[2,3,"PRIVATE_SENTINEL"]]}"#,
        ),
        (
            "arrays-short",
            r#"{"c":[[1,2],[3]],"x":[["PRIVATE_SENTINEL"]]}"#,
        ),
        ("nested", r#"{"a":[[["123"]]],"b":null}"#),
    ] {
        corpus.write("bls12_381_input_json", name, json.as_bytes());
    }

    // bls12_381_signet_parity: bytes the generator reads, as the BN254 target's seeds.
    for name in ["ops-bytes", "ops-v2-bytes"] {
        let bytes = fs::read(corpus.0.join("signet_parity").join(name)).unwrap();
        corpus.write("bls12_381_signet_parity", name, &bytes);
    }

    // bls12_381_signet_transcode: the fixture graph and the all-operations graph,
    // as body versions 1 and 2.
    corpus.write("bls12_381_signet_transcode", "fixture", &graph);
    corpus.write("bls12_381_signet_transcode", "fixture.v2", &graph_v2);
    for (name, version) in [("ops", FormatVersion::V1), ("ops.v2", FormatVersion::V2)] {
        let ops = all_operations(version);
        let evaluator = WitnessGraph::from_bytes_with_limits(
            &ops,
            &hex(&Sha256::digest(&ops)),
            Limits::client(),
        )
        .expect("the all-operations graph loads");
        evaluator
            .calculate_json(r#"{"a":"3","b":"11"}"#)
            .expect("the all-operations graph evaluates");
        corpus.write("bls12_381_signet_transcode", name, &ops);
    }
}
