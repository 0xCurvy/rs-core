//! `curvy-native-prover` proves a BN254 circuit and prints one deprecation
//! warning on stderr.
#![cfg(feature = "bn254")]
#![cfg(feature = "std")]

mod common;

use std::process::Command;

use common::{digest, multiplier_graph};

const ZKEY: &[u8] = include_bytes!("../testdata/multiplier.zkey");
const ZKEY_SHA256: &str = "320819c1761ecd5edc2d0f6978889457ea402e28d984c42b29153d0f7e81b21f";

#[test]
fn proving_warns_on_stderr_and_keeps_stdout_and_files() {
    let directory = std::env::temp_dir().join(format!(
        "curvy-native-prover-deprecation-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&directory).expect("create scratch directory");
    let graph = multiplier_graph();
    std::fs::write(directory.join("circuit.zkey"), ZKEY).expect("write zkey");
    std::fs::write(directory.join("circuit.graph.bin"), &graph).expect("write graph");
    std::fs::write(directory.join("input.json"), r#"{"a":"3","b":"11"}"#).expect("write input");

    let output = Command::new(env!("CARGO_BIN_EXE_curvy-native-prover"))
        .arg(directory.join("circuit.zkey"))
        .arg(ZKEY_SHA256)
        .arg(directory.join("circuit.graph.bin"))
        .arg(digest(&graph))
        .arg(directory.join("input.json"))
        .arg(directory.join("proof.json"))
        .arg(directory.join("public.json"))
        .output()
        .expect("run curvy-native-prover");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "warning: BN254 is deprecated and is removed in a future release\n"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains(r#""proverMode":"resident""#), "{stdout}");
    assert_eq!(
        std::fs::read_to_string(directory.join("public.json")).expect("read public signals"),
        r#"["33"]"#
    );
    std::fs::remove_dir_all(directory).expect("remove scratch directory");
}
