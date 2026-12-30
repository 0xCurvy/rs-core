//! The bytes and lines the `signet` command writes for its options.

use std::path::{Path, PathBuf};
use std::process::Command;

use curvy_signet::postcard::{Graph, InputMapping, Node, Operation};
use curvy_signet::{Envelope, Field, FormatVersion, encode_for, hex};
use sha2::{Digest, Sha256};

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let directory =
            std::env::temp_dir().join(format!("curvy-signet-cli-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("create scratch directory");
        Self(directory)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().expect("UTF-8 path").to_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs `signet`, requires success and returns its standard output.
fn signet(arguments: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(arguments)
        .output()
        .expect("run signet");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("stdout is UTF-8")
}

fn sha256(path: &str) -> String {
    hex(&Sha256::digest(std::fs::read(path).expect("read artifact")))
}

/// The body version in an uncompressed artifact's header.
fn version_of(path: &str) -> u16 {
    let bytes = std::fs::read(path).expect("read artifact");
    u16::from_le_bytes([bytes[8], bytes[9]])
}

fn line<'a>(output: &'a str, key: &str) -> &'a str {
    output
        .lines()
        .find_map(|line| line.strip_prefix(key))
        .unwrap_or_else(|| panic!("no {key} line in {output}"))
}

#[test]
fn the_requested_version_is_written_and_the_signals_are_counted() {
    let scratch = Scratch::new("version");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir-builder-smoke");
    let graph = fixtures.join("graph.bin");
    let witness = std::fs::read(fixtures.join("witness-1.wtns")).expect("read witness");
    // The value count closes the 40-byte header section.
    let signals = u32::from_le_bytes(witness[60..64].try_into().unwrap()).to_string();

    for version in [1_u16, 2] {
        let exported = scratch.path(&format!("export-{version}"));
        let output = signet(&[
            "export",
            graph.to_str().expect("UTF-8 path"),
            &exported,
            &"00".repeat(32),
            "--field",
            "bls12-381",
            "--compress",
            "none",
            "--version",
            &version.to_string(),
        ]);
        assert_eq!(line(&output, "signals="), signals);
        assert_eq!(version_of(&exported), version);

        let digest = sha256(&exported);
        assert_eq!(
            line(&signet(&["inspect", &exported, &digest]), "signals="),
            signals
        );

        let other = 3 - version;
        let transcoded = scratch.path(&format!("transcode-{version}"));
        signet(&[
            "transcode",
            &exported,
            &digest,
            &transcoded,
            "--version",
            &other.to_string(),
            "--compress",
            "none",
        ]);
        assert_eq!(version_of(&transcoded), other);
    }
}

/// `x \ x`, which has no witness for the all-zero input.
#[test]
fn a_transcode_that_compares_no_signal_says_so() {
    let hash = (0xCBF2_9CE4_8422_2325_u64 ^ u64::from(b'x')).wrapping_mul(0x0000_0100_0000_01B3);
    let graph = Graph {
        nodes: vec![
            Node::Input(0),
            Node::Input(1),
            Node::Op(Operation::IDiv, 1, 1),
        ],
        signals: vec![0, 2],
        input_mapping: vec![InputMapping {
            hash,
            signal_id: 1,
            signal_size: 1,
        }],
    };
    let scratch = Scratch::new("parity");
    let artifact = scratch.path("artifact");
    let bytes = encode_for(
        &graph,
        [0; 32],
        Envelope::Signet,
        FormatVersion::V1,
        Field::Bls12_381,
    )
    .expect("encode");
    std::fs::write(&artifact, &bytes).expect("write artifact");

    let output = signet(&[
        "transcode",
        &artifact,
        &sha256(&artifact),
        &scratch.path("out"),
        "--compress",
        "none",
    ]);
    assert_eq!(line(&output, "parity="), "skipped");
}

#[test]
fn a_postcard_graph_with_trailing_bytes_is_refused() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir-builder-smoke/graph.bin");
    let mut bytes = std::fs::read(path).expect("read graph");
    assert!(Graph::from_postcard(&bytes, Default::default()).is_ok());
    bytes.push(0);
    assert!(Graph::from_postcard(&bytes, Default::default()).is_err());
}
