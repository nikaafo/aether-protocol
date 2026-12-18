//! Producer and verifier must agree: every receipt the control plane shipped as
//! an example must pass the **normative** check in `evidence-core`, not only the
//! local `receipt::verify`.
//!
//! This is the test that would have caught the "three implementations diverge"
//! risk: the producer's own verifier is not evidence that a third party can
//! verify the same bytes.

use std::fs;
use std::path::PathBuf;

use sha2::{Digest, Sha256};

use aether_control::model::ActionReceipt;
use aether_control::receipt::{ReceiptProfile, ReceiptSigner};
use evidence_core::{check_value, CheckOptions};

const PHRASE: &[u8] = b"aether-demo-signing-key-v1";
const KEY_ID: &str = "aether-demo-2026";

fn demo_public_key() -> String {
    let seed = Sha256::digest(PHRASE);
    ReceiptSigner::from_hex(KEY_ID, &hex::encode(seed))
        .expect("demo signer")
        .public_hex()
}

fn receipt_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../examples/policy-gate/receipts")
}

#[test]
fn example_receipts_pass_the_normative_check() {
    let key = demo_public_key();
    let options = CheckOptions::with_key(&key);
    let mut checked = 0;

    for entry in fs::read_dir(receipt_dir()).expect("read receipts dir") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let raw = fs::read(&path).expect("read receipt");
        let receipt: ActionReceipt = serde_json::from_slice(&raw).expect("receipt model");
        let value = serde_json::to_value(&receipt).expect("receipt json");
        let name = path.file_name().unwrap().to_string_lossy().to_string();

        let report = check_value(&value, &options);
        assert!(
            report.ok(),
            "{name}: refused by the normative check: {:?}",
            report.problems
        );
        assert_eq!(report.spec.as_deref(), Some("aether-action-receipt/0.1"));
        checked += 1;
    }

    assert!(checked > 0, "no example receipts found");
}

#[test]
fn profile_three_is_selectable_and_named_correctly() {
    assert_eq!(ReceiptProfile::parse("0.3"), Some(ReceiptProfile::V03));
    assert_eq!(
        ReceiptProfile::parse("aether-action-receipt/0.3"),
        Some(ReceiptProfile::V03)
    );
    assert_eq!(ReceiptProfile::V03.spec(), "aether-action-receipt/0.3");
    assert_eq!(ReceiptProfile::parse("0.4"), None);
}
