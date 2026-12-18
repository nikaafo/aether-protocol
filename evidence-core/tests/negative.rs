//! Negative conformance vectors: every documented defect has a data file and a
//! stable code. `spec/errors-v1.md` and `spec/conformance-v1.md` are normative.
//!
//! The test walks `spec/vectors/negative/` so a new vector is covered by adding
//! a file, not by editing Rust.

use std::fs;
use std::path::{Path, PathBuf};

use evidence_core::{check_json, check_value, CheckOptions};
use serde_json::Value;

fn vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../spec/vectors")
}

fn vector_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|error| panic!("read {}: {error}", dir.display()))
        .map(|entry| entry.expect("dir entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    files.sort();
    files
}

#[test]
fn every_negative_vector_fails_with_its_documented_code() {
    let dir = vectors_dir().join("negative");
    let files = vector_files(&dir);
    assert!(files.len() >= 15, "expected at least 15 negative vectors");

    for path in files {
        let raw = fs::read_to_string(&path).expect("read vector");
        let vector: Value = serde_json::from_str(&raw).expect("vector json");
        let name = vector
            .get("vector")
            .and_then(Value::as_str)
            .unwrap_or_else(|| path.to_str().expect("path"));

        let options = vector.get("options");
        let require_proof = options
            .and_then(|value| value.get("require_proof"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let require_signature = options
            .and_then(|value| value.get("require_signature"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let public_key = options
            .and_then(|value| value.get("public_key"))
            .and_then(Value::as_str);
        let expected_key_id = options
            .and_then(|value| value.get("expected_key_id"))
            .and_then(Value::as_str);

        let check_options = CheckOptions {
            public_key_hex: public_key,
            expected_key_id,
            require_signature,
            require_proof,
            ..CheckOptions::default()
        };

        let report = match vector.get("raw").and_then(Value::as_str) {
            Some(raw_document) => check_json(raw_document, &check_options),
            None => {
                let document = vector.get("receipt").expect("receipt or raw member");
                check_value(document, &check_options)
            }
        };

        let expect = vector.get("expect").expect("expect member");
        let accepted = expect
            .get("accepted")
            .and_then(Value::as_bool)
            .expect("expect.accepted");
        assert_eq!(
            report.ok(),
            accepted,
            "{name}: accepted={} but expected {accepted}; problems: {:?}",
            report.ok(),
            report.problems
        );

        let expected_codes = expect
            .get("errors")
            .and_then(Value::as_array)
            .expect("expect.errors");
        for code in expected_codes {
            let code = code.as_str().expect("error code is a string");
            assert!(
                report.codes().contains(&code),
                "{name}: missing {code}; got {:?}",
                report.codes()
            );
        }
    }
}

#[test]
fn positive_vectors_pass_an_integrity_only_check() {
    let dir = vectors_dir().join("action-receipt");
    for path in vector_files(&dir) {
        let raw = fs::read_to_string(&path).expect("read vector");
        let vector: Value = serde_json::from_str(&raw).expect("vector json");
        let Some(receipt) = vector.get("receipt") else {
            continue;
        };
        // Positive vectors are digest vectors: no proof, no signature.
        let options = CheckOptions {
            require_proof: false,
            ..CheckOptions::default()
        };
        let report = check_value(receipt, &options);
        assert!(report.ok(), "{}: {:?}", path.display(), report.problems);
    }
}
