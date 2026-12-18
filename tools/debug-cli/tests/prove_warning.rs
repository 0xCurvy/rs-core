//! `curvy-debug` prints one BN254 deprecation warning on stderr when it proves.

use std::process::{Command, Output};

const WARNING: &str = "warning: BN254 is deprecated and is removed in a future release\n";

fn curvy_debug(arguments: &[&str]) -> Output {
    let output = Command::new(env!("CARGO_BIN_EXE_curvy-debug"))
        .args(arguments)
        .output()
        .expect("run curvy-debug");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[test]
fn prove_warns_and_other_commands_do_not() {
    let proved = curvy_debug(&["prove", "demo"]);
    assert_eq!(String::from_utf8_lossy(&proved.stderr), WARNING);
    assert!(String::from_utf8_lossy(&proved.stdout).contains(r#"publicSignals=["33"]"#));

    let hashed = curvy_debug(&["poseidon", "1", "2"]);
    assert!(hashed.stderr.is_empty());
}
