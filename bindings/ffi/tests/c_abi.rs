//! `curvy.h` and the library as a C or C++ host uses them: the header compiles
//! without warnings, every failed call leaves its outputs empty, and the example
//! links and runs. A test passes without checking anything where the compiler it
//! needs is not installed.
#![cfg(unix)]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

fn manifest(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
}

fn scratch(name: &str) -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join(name)
}

fn installed(compiler: &str) -> bool {
    Command::new(compiler).arg("--version").output().is_ok()
}

fn compiler(name: &str, standard: &str) -> Command {
    let mut command = Command::new(name);
    command
        .arg(format!("-std={standard}"))
        .args(["-Wall", "-Wextra", "-pedantic", "-Werror"])
        .arg("-I")
        .arg(manifest("include"));
    command
}

#[track_caller]
fn succeed(command: &mut Command) -> String {
    let output = command.output().expect("the command runs");
    assert!(
        output.status.success(),
        "{command:?} failed:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The directory the test build writes `libcurvy_ffi` to.
fn library_dir() -> PathBuf {
    let test = std::env::current_exe().expect("the path of this test");
    let dir = test.parent().expect("a directory");
    dir.to_owned()
}

/// Compiles `source` against the header, links it with the library and runs it.
#[track_caller]
fn run(source: &Path, name: &str) -> String {
    let library = library_dir();
    let binary = scratch(name);
    succeed(
        compiler("cc", "c11")
            .arg(source)
            .arg("-L")
            .arg(&library)
            .args(["-lcurvy_ffi", "-o"])
            .arg(&binary),
    );
    succeed(
        Command::new(&binary)
            .env("LD_LIBRARY_PATH", &library)
            .env("DYLD_LIBRARY_PATH", &library),
    )
}

#[test]
fn the_header_compiles_without_warnings() {
    let source = scratch("header_only.c");
    std::fs::write(
        &source,
        "#include \"curvy.h\"\n#include \"curvy.h\"\nint main(void) { return 0; }\n",
    )
    .unwrap();
    for (name, language, standard) in [
        ("cc", "c", "c11"),
        ("c++", "c++", "c++11"),
        ("c++", "c++", "c++14"),
        ("c++", "c++", "c++17"),
    ] {
        if installed(name) {
            succeed(
                compiler(name, standard)
                    .args(["-fsyntax-only", "-x", language])
                    .arg(&source),
            );
        }
    }
}

#[test]
fn an_ignored_status_is_a_warning() {
    let source = scratch("ignored_status.c");
    std::fs::write(
        &source,
        "#include \"curvy.h\"\nint main(void) { curvy_init(); return 0; }\n",
    )
    .unwrap();
    for (name, language, standard) in [("cc", "c", "c11"), ("c++", "c++", "c++17")] {
        if installed(name) {
            // GCC reports an ignored result only when it generates code.
            let output = compiler(name, standard)
                .args(["-c", "-x", language])
                .arg(&source)
                .arg("-o")
                .arg(scratch("ignored_status.o"))
                .output()
                .unwrap();
            assert!(
                !output.status.success(),
                "{name} accepted an ignored status"
            );
        }
    }
}

/// A declaration of `curvy.h` that returns a status.
struct Call {
    name: String,
    deprecated: bool,
    parameters: Vec<String>,
}

fn status_calls(header: &str) -> Vec<Call> {
    let mut calls = Vec::new();
    let mut rest = header;
    while let Some(at) = rest.find("enum CurvyStatus curvy_") {
        let deprecated = rest[..at]
            .trim_end()
            .lines()
            .next_back()
            .is_some_and(|line| line.starts_with("CURVY_DEPRECATED"));
        rest = &rest[at + "enum CurvyStatus ".len()..];
        let open = rest.find('(').expect("a parameter list");
        let close = rest.find(");").expect("the end of a declaration");
        let parameters = rest[open + 1..close]
            .split(',')
            .map(|parameter| parameter.trim().to_owned())
            .filter(|parameter| parameter != "void")
            .collect();
        calls.push(Call {
            name: rest[..open].to_owned(),
            deprecated,
            parameters,
        });
        rest = &rest[close..];
    }
    calls
}

/// A C program that makes every call with null and zero inputs and outputs filled
/// with `0xAA`, and reports each failed call that left an output or no error code.
fn failing_calls_program(calls: &[Call]) -> String {
    let mut program = String::from(
        "#define CURVY_DEPRECATED(note)\n\
         #include <stdio.h>\n#include <string.h>\n#include \"curvy.h\"\n\
         static int bad = 0;\n\
         static void check(const char *name, const void *out, size_t size) {\n\
         \x20 static const unsigned char zero[64];\n\
         \x20 if (memcmp(out, zero, size) != 0) { printf(\"%s kept an output\\n\", name); bad = 1; }\n\
         }\n\
         int main(void) {\n",
    );
    for call in calls {
        let mut declarations = String::new();
        let mut arguments = Vec::new();
        let mut checks = String::new();
        for (index, parameter) in call.parameters.iter().enumerate() {
            let name_at = parameter
                .rfind(|c: char| c != '_' && !c.is_ascii_alphanumeric())
                .expect("a type before the name");
            let (kind, name) = parameter.split_at(name_at + 1);
            let kind = kind.trim();
            let output = kind.ends_with('*') && !kind.starts_with("const ");
            if !output {
                arguments.push("0".to_owned());
                continue;
            }
            let pointee = kind.strip_suffix('*').unwrap().trim();
            let variable = format!("out{index}");
            let length = if name == "out_lengths" { 4 } else { 1 };
            writeln!(
                declarations,
                "    {pointee} {variable}[{length}]; memset({variable}, 0xAA, sizeof {variable});"
            )
            .unwrap();
            writeln!(
                checks,
                "      check(\"{}\", {variable}, sizeof {variable});",
                call.name
            )
            .unwrap();
            arguments.push(variable);
        }
        writeln!(
            program,
            "  {{\n{declarations}    if ({name}({arguments}) != CurvyStatus_Ok) {{\n{checks}      \
             if (curvy_last_error_code() == CurvyErrorCode_None) {{ \
             printf(\"{name} has no code\\n\"); bad = 1; }}\n    }}\n  }}",
            name = call.name,
            arguments = arguments.join(", "),
        )
        .unwrap();
    }
    program.push_str("  return bad;\n}\n");
    program
}

#[test]
fn every_failed_call_leaves_its_outputs_empty() {
    if !installed("cc") {
        return;
    }
    let header = std::fs::read_to_string(manifest("include/curvy.h")).unwrap();
    let mut calls = status_calls(&header);
    let declared = header.matches("enum CurvyStatus curvy_").count();
    assert_eq!(calls.len(), declared, "a declaration was not read");
    // A library without BN254 has none of the deprecated functions.
    calls.retain(|call| cfg!(feature = "bn254") || !call.deprecated);
    let source = scratch("failing_calls.c");
    std::fs::write(&source, failing_calls_program(&calls)).unwrap();
    run(&source, "failing_calls");
}

#[test]
fn the_v4_payment_example_runs() {
    if !installed("cc") {
        return;
    }
    let printed = run(&manifest("examples/v4_payment.c"), "v4_payment");
    assert_eq!(printed, "the payee received 600 of token 7 once\n");
}
