//! Every `curvy_bls12_381_*` function that `include/curvy.h` declares is used by
//! code in `tests/`: called, or passed to a helper as a function pointer.
//! Comments, string literals and `use` items do not count.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const PREFIX: &str = "curvy_bls12_381_";

/// `source` with comments, string literals and character literals replaced by
/// spaces.
fn blank_literals(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    let blank = |out: &mut String, from: usize, to: usize| {
        for byte in &bytes[from..to] {
            out.push(if *byte == b'\n' { '\n' } else { ' ' });
        }
    };
    while i < bytes.len() {
        let rest = &source[i..];
        if rest.starts_with("//") {
            let end = rest.find('\n').map_or(bytes.len(), |n| i + n);
            blank(&mut out, i, end);
            i = end;
        } else if rest.starts_with("/*") {
            let mut depth = 0;
            let mut end = i;
            while end < bytes.len() {
                if bytes[end..].starts_with(b"/*") {
                    depth += 1;
                    end += 2;
                } else if bytes[end..].starts_with(b"*/") {
                    depth -= 1;
                    end += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    end += 1;
                }
            }
            blank(&mut out, i, end);
            i = end;
        } else if rest.starts_with('"') || rest.starts_with("r\"") || rest.starts_with("r#") {
            let raw = !rest.starts_with('"');
            let hashes = if raw {
                rest[1..].bytes().take_while(|byte| *byte == b'#').count()
            } else {
                0
            };
            let opening = if raw { 2 + hashes } else { 1 };
            let closing = format!("\"{}", "#".repeat(hashes));
            let mut end = i + opening;
            while end < bytes.len() {
                if !raw && bytes[end] == b'\\' {
                    end += 2;
                } else if bytes[end..].starts_with(closing.as_bytes()) {
                    end += closing.len();
                    break;
                } else {
                    end += 1;
                }
            }
            let end = end.min(bytes.len());
            blank(&mut out, i, end);
            i = end;
        } else if let Some(after_quote) = rest.strip_prefix('\'') {
            // A character literal, unless it is a lifetime.
            let literal = if let Some(escaped) = after_quote.strip_prefix('\\') {
                escaped.find('\'').map(|n| n + 3)
            } else {
                let mut characters = after_quote.chars();
                match (characters.next(), characters.next()) {
                    (Some(character), Some('\'')) => Some(character.len_utf8() + 2),
                    _ => None,
                }
            };
            match literal {
                Some(length) => {
                    blank(&mut out, i, i + length);
                    i += length;
                }
                None => {
                    out.push('\'');
                    i += 1;
                }
            }
        } else {
            let character = rest.chars().next().unwrap();
            out.push(character);
            i += character.len_utf8();
        }
    }
    out
}

/// `code` without `use ... ;` items.
fn without_use_items(code: &str) -> String {
    let mut out = String::new();
    let mut rest = code;
    while let Some(start) = find_keyword(rest, "use") {
        out.push_str(&rest[..start]);
        match rest[start..].find(';') {
            Some(end) => rest = &rest[start + end + 1..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

fn is_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn find_keyword(code: &str, keyword: &str) -> Option<usize> {
    let bytes = code.as_bytes();
    code.match_indices(keyword)
        .map(|(start, _)| start)
        .find(|start| {
            let before = *start == 0 || !is_identifier_byte(bytes[start - 1]);
            let after = bytes
                .get(start + keyword.len())
                .is_none_or(|byte| !is_identifier_byte(*byte));
            before && after
        })
}

/// The `curvy_bls12_381_*` identifiers in `code`, with whether a `(` follows.
fn names(code: &str) -> Vec<(String, bool)> {
    let bytes = code.as_bytes();
    let mut found = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if is_identifier_byte(bytes[i]) && (i == 0 || !is_identifier_byte(bytes[i - 1])) {
            let end = (i..bytes.len())
                .find(|j| !is_identifier_byte(bytes[*j]))
                .unwrap_or(bytes.len());
            let word = &code[i..end];
            if word.starts_with(PREFIX) {
                let called = code[end..].trim_start().starts_with('(');
                found.push((word.to_string(), called));
            }
            i = end;
        } else {
            i += 1;
        }
    }
    found
}

/// The functions `header` declares.
fn declared(header: &str) -> BTreeSet<String> {
    names(&blank_literals(header))
        .into_iter()
        .filter(|(_, followed_by_paren)| *followed_by_paren)
        .map(|(name, _)| name)
        .collect()
}

/// The `curvy_bls12_381_*` names that `source` calls or passes as values.
fn used(source: &str) -> BTreeSet<String> {
    names(&without_use_items(&blank_literals(source)))
        .into_iter()
        .map(|(name, _)| name)
        .collect()
}

fn test_sources(dir: &Path, own: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("tests directory") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            test_sources(&path, own, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") && path != own {
            out.push(path);
        }
    }
}

#[test]
fn the_scanner_counts_calls_and_function_pointers_only() {
    let source = r##"
        use curvy_ffi::{curvy_bls12_381_imported, curvy_bls12_381_also_imported};
        // curvy_bls12_381_in_a_comment(1);
        /* curvy_bls12_381_in_a_block(1); /* nested */ curvy_bls12_381_still_in_it(); */
        fn check<'a>(x: &'a str) {
            let message = "curvy_bls12_381_in_a_string(";
            let raw = r#"curvy_bls12_381_in_a_raw_string("quoted")"#;
            let quote = '"';
            curvy_bls12_381_called(1);
            count(curvy_bls12_381_passed, 2);
            let f = curvy_bls12_381_cast as extern "C" fn();
        }
    "##;
    let names: Vec<_> = used(source).into_iter().collect();
    assert_eq!(
        names,
        [
            "curvy_bls12_381_called",
            "curvy_bls12_381_cast",
            "curvy_bls12_381_passed"
        ]
    );
    let header =
        "/** curvy_bls12_381_documented(x) */\nenum CurvyStatus curvy_bls12_381_declared(int x);\n";
    assert_eq!(
        declared(header).into_iter().collect::<Vec<_>>(),
        ["curvy_bls12_381_declared"]
    );
}

#[test]
fn every_declared_bls12_381_function_is_used_by_a_test() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let header = fs::read_to_string(root.join("include/curvy.h")).expect("include/curvy.h");
    let declared = declared(&header);
    assert!(
        declared.len() > 100 && declared.contains("curvy_bls12_381_poseidon"),
        "the header scan found {} functions",
        declared.len()
    );

    let mut sources = Vec::new();
    test_sources(
        &root.join("tests"),
        &root.join("tests/header_coverage.rs"),
        &mut sources,
    );
    let used: BTreeSet<String> = sources
        .iter()
        .flat_map(|path| used(&fs::read_to_string(path).expect("test source")))
        .collect();

    let untested: Vec<_> = declared.difference(&used).collect();
    assert!(
        untested.is_empty(),
        "declared in curvy.h and used by no test: {untested:?}"
    );
}
