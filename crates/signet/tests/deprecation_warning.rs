//! The `signet` command prints one BN254 deprecation warning on stderr when it
//! handles a BN254 graph, and none for BLS12-381.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use sha2::{Digest, Sha256};

const WARNING: &str = "warning: BN254 is deprecated and is removed in a future release";

fn signet(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(arguments)
        .output()
        .expect("run signet")
}

fn scratch_directory(name: &str) -> PathBuf {
    let directory = std::env::temp_dir().join(format!(
        "curvy-signet-deprecation-{name}-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&directory).expect("create scratch directory");
    directory
}

fn warnings(output: &Output) -> usize {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stderr.clone())
        .expect("stderr is UTF-8")
        .matches(WARNING)
        .count()
}

fn export(directory: &Path, field: Option<&str>) -> (PathBuf, String, Output) {
    let graph =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir-builder-smoke/graph.bin");
    let artifact = directory.join("artifact.bin");
    let mut arguments = vec![
        "export",
        graph.to_str().expect("UTF-8 path"),
        artifact.to_str().expect("UTF-8 path"),
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--compress",
        "none",
    ];
    if let Some(field) = field {
        arguments.extend(["--field", field]);
    }
    let output = signet(&arguments);
    let sha256 = if output.status.success() {
        let bytes = std::fs::read(&artifact).expect("read artifact");
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    } else {
        String::new()
    };
    (artifact, sha256, output)
}

#[cfg(feature = "bn254")]
#[test]
fn bn254_commands_warn_once() {
    for (name, field) in [("default", None), ("flag", Some("bn254"))] {
        let directory = scratch_directory(name);
        let (artifact, sha256, output) = export(&directory, field);
        assert_eq!(warnings(&output), 1);
        assert!(String::from_utf8_lossy(&output.stdout).starts_with("field=bn254\n"));

        let artifact = artifact.to_str().expect("UTF-8 path");
        assert_eq!(warnings(&signet(&["inspect", artifact, &sha256])), 1);
        std::fs::remove_dir_all(directory).expect("remove scratch directory");
    }
}

#[test]
fn bls12_381_commands_do_not_warn() {
    let directory = scratch_directory("bls12-381");
    let (artifact, sha256, output) = export(&directory, Some("bls12-381"));
    assert_eq!(warnings(&output), 0);
    assert!(String::from_utf8_lossy(&output.stdout).starts_with("field=bls12-381\n"));

    let artifact = artifact.to_str().expect("UTF-8 path");
    assert_eq!(warnings(&signet(&["inspect", artifact, &sha256])), 0);
    std::fs::remove_dir_all(directory).expect("remove scratch directory");
}
