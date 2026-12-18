//! Run every conformance vector and print a report (`spec/conformance-v1.md` §4).
//!
//! ```bash
//! cargo run -q -p evidence-core --example conformance -- spec/vectors
//! ```
//!
//! Exit code 0 when every vector passes, 1 otherwise. The report is JSON so the
//! conformance runner can merge several implementations into one matrix.

use std::fs;
use std::path::{Path, PathBuf};

use evidence_core::{check_json, check_value, CheckOptions};
use serde_json::{json, Value};

fn main() {
    let root = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "spec/vectors".to_string());
    let root = PathBuf::from(root);

    let mut results = Vec::new();
    let mut failed = 0;

    // Positive vectors: canonical form and digest must match byte for byte.
    for path in json_files(&root.join("action-receipt"))
        .into_iter()
        .chain(json_files(&root.join("usage-receipt")))
        .chain(json_files(&root.join("verification-receipt")))
    {
        let vector: Value = match read(&path) {
            Ok(vector) => vector,
            Err(error) => {
                failed += 1;
                results.push(json!({"vector": name(&path), "result": "fail", "error": error}));
                continue;
            }
        };
        let Some(receipt) = vector.get("receipt") else {
            continue;
        };
        let options = CheckOptions {
            require_proof: false,
            ..CheckOptions::default()
        };
        let report = check_value(receipt, &options);
        let expected = vector.get("sha256").and_then(Value::as_str);
        let digest_ok = match (expected, report.digest.as_deref()) {
            (Some(expected), Some(digest)) => evidence_core::matches(expected, digest),
            _ => report.ok(),
        };
        let pass = report.ok() && digest_ok;
        if !pass {
            failed += 1;
        }
        results.push(json!({
            "vector": name(&path),
            "kind": "positive",
            "result": if pass { "pass" } else { "fail" },
            "codes": report.codes(),
        }));
    }

    // Negative vectors: refused, with the documented codes.
    for path in json_files(&root.join("negative")) {
        let vector: Value = match read(&path) {
            Ok(vector) => vector,
            Err(error) => {
                failed += 1;
                results.push(json!({"vector": name(&path), "result": "fail", "error": error}));
                continue;
            }
        };
        let options_doc = vector.get("options");
        let text = |key: &str| {
            options_doc
                .and_then(|value| value.get(key))
                .and_then(Value::as_str)
        };
        let flag = |key: &str, default: bool| {
            options_doc
                .and_then(|value| value.get(key))
                .and_then(Value::as_bool)
                .unwrap_or(default)
        };
        let options = CheckOptions {
            public_key_hex: text("public_key"),
            expected_key_id: text("expected_key_id"),
            require_signature: flag("require_signature", false),
            require_proof: flag("require_proof", true),
            ..CheckOptions::default()
        };
        let report = match vector.get("raw").and_then(Value::as_str) {
            Some(raw) => check_json(raw, &options),
            None => match vector.get("receipt") {
                Some(receipt) => check_value(receipt, &options),
                None => {
                    failed += 1;
                    results.push(json!({"vector": name(&path), "result": "fail", "error": "no receipt or raw"}));
                    continue;
                }
            },
        };
        let accepted = vector
            .get("expect")
            .and_then(|expect| expect.get("accepted"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let wanted: Vec<&str> = vector
            .get("expect")
            .and_then(|expect| expect.get("errors"))
            .and_then(Value::as_array)
            .map(|errors| errors.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let codes = report.codes();
        let pass = report.ok() == accepted && wanted.iter().all(|code| codes.contains(code));
        if !pass {
            failed += 1;
        }
        results.push(json!({
            "vector": name(&path),
            "kind": "negative",
            "result": if pass { "pass" } else { "fail" },
            "accepted": report.ok(),
            "expected": accepted,
            "codes": codes,
            "wanted": wanted,
        }));
    }

    let total = results.len();
    let report = json!({
        "implementation": "evidence-core",
        "version": env!("CARGO_PKG_VERSION"),
        "profiles": evidence_core::KNOWN_SPECS,
        "vectors": {"total": total, "passed": total - failed, "failed": failed},
        "results": results,
    });
    println!("{}", serde_json::to_string_pretty(&report).expect("json"));

    if failed > 0 {
        std::process::exit(1);
    }
}

fn json_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    files.sort();
    files
}

fn read(path: &Path) -> Result<Value, String> {
    let raw = fs::read_to_string(path).map_err(|error| error.to_string())?;
    serde_json::from_str(&raw).map_err(|error| error.to_string())
}

fn name(path: &Path) -> String {
    path.file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("unknown")
        .to_string()
}
