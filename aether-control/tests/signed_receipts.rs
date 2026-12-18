//! Cross-implementation check: receipts signed by the **Python** SDK must verify
//! in the **Rust** implementation.
//!
//! The demo key is derived from a public phrase, so no secret is committed and
//! the signature is reproducible. If Rust and Python canonicalize the "signable"
//! form (spec §4 step 4) differently, this test fails — which is exactly the
//! drift we want to catch before an auditor finds it.

use std::fs;
use std::path::PathBuf;

use sha2::{Digest, Sha256};

use aether_control::model::ActionReceipt;
use aether_control::receipt::{self, ReceiptSigner};

const PHRASE: &[u8] = b"aether-demo-signing-key-v1";
const KEY_ID: &str = "aether-demo-2026";
const PUBLIC_KEY_HEX: &str = "66dab217a3ebf510eab576e25405499c70beb64bfe1ab526e0c348fe13f2b9e3";

fn demo_signer() -> ReceiptSigner {
    let seed = Sha256::digest(PHRASE);
    ReceiptSigner::from_hex(KEY_ID, &hex::encode(seed)).expect("demo seed")
}

fn receipt_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../examples/policy-gate/receipts")
}

#[test]
fn demo_public_key_is_published_and_stable() {
    assert_eq!(
        demo_signer().public_hex(),
        PUBLIC_KEY_HEX,
        "demo public key изменился — обновите examples/policy-gate/README.md"
    );
}

#[test]
fn python_signed_examples_verify_in_rust() {
    let signer = demo_signer();
    let verifying = signer.verifying_key();
    let mut checked = 0;

    for entry in fs::read_dir(receipt_dir()).expect("read receipts dir") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let raw = fs::read(&path).expect("read receipt");
        let receipt: ActionReceipt = serde_json::from_slice(&raw).expect("receipt model");
        let name = path.file_name().unwrap().to_string_lossy().to_string();

        let signature = receipt
            .signature
            .as_ref()
            .unwrap_or_else(|| panic!("{name} is not signed"));
        assert_eq!(signature.alg, "ed25519", "{name}");
        assert_eq!(signature.key_id, KEY_ID, "{name}");

        assert!(receipt::verify(&receipt), "digest mismatch in {name}");
        receipt::verify_signature(&receipt, &verifying)
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        checked += 1;

        // Подмена issued_at: digest сходится (он не зависит от времени),
        // подпись — нет.
        let mut moved = receipt.clone();
        moved.issued_at = "2030-01-01T00:00:00Z".into();
        assert!(receipt::verify(&moved), "{name}");
        assert!(
            receipt::verify_signature(&moved, &verifying).is_err(),
            "{name}: подмена issued_at должна ломать подпись"
        );
    }

    assert!(
        checked >= 3,
        "expected at least 3 signed example receipts, got {checked}"
    );
}
