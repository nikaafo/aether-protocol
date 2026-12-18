//! Documentation that must not drift: `spec/errors-v1.md` is the public list of
//! codes, and every code a vector expects must exist in the crate.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

fn spec_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../spec")
}

fn codes_in(text: &str) -> BTreeSet<String> {
    text.split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
        .filter(|token| token.starts_with("E_") && token.len() > 2)
        .map(str::to_string)
        .collect()
}

#[test]
fn documented_codes_match_the_implemented_codes() {
    let document = fs::read_to_string(spec_dir().join("errors-v1.md")).expect("read errors-v1.md");
    let documented = codes_in(&document);
    let implemented: BTreeSet<String> = evidence_core::all_codes()
        .iter()
        .map(|code| (*code).to_string())
        .collect();

    let missing_in_code: Vec<&String> = documented.difference(&implemented).collect();
    let undocumented: Vec<&String> = implemented.difference(&documented).collect();
    assert!(
        missing_in_code.is_empty(),
        "documented but not implemented: {missing_in_code:?}"
    );
    assert!(
        undocumented.is_empty(),
        "implemented but not documented: {undocumented:?}"
    );
}

#[test]
fn every_code_a_vector_expects_exists() {
    let implemented: BTreeSet<String> = evidence_core::all_codes()
        .iter()
        .map(|code| (*code).to_string())
        .collect();
    let negative = spec_dir().join("vectors/negative");

    for entry in fs::read_dir(&negative).expect("read negative vectors") {
        let path = entry.expect("dir entry").path();
        let is_json = match path.extension() {
            Some(ext) => ext == "json",
            None => false,
        };
        if !is_json {
            continue;
        }
        let raw = fs::read_to_string(&path).expect("read vector");
        let vector: Value = serde_json::from_str(&raw).expect("vector json");
        let Some(errors) = vector
            .get("expect")
            .and_then(|expect| expect.get("errors"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        for code in errors {
            let code = code.as_str().expect("code is a string");
            assert!(
                implemented.contains(code),
                "{} expects unknown code {code}",
                path.display()
            );
        }
    }
}
