//! Tests for the transparency receipt (inclusion proof + signed checkpoint).
//!
//! Run: `cargo test -p proof-registry --test transparency`

use evidence_core::sign::Signer;
use proof_registry::checkpoint::sign as sign_checkpoint;
use proof_registry::merkle::MerkleLog;
use proof_registry::transparency::{issue, verify};

fn signer(id: &str) -> Signer {
    let mut acc: u64 = 0x9E37_79B9;
    for byte in id.bytes() {
        acc = acc.wrapping_mul(31).wrapping_add(byte as u64);
    }
    let seed = format!("{acc:016x}").repeat(4);
    Signer::from_hex_seed(id, &seed).unwrap()
}

fn log_and_checkpoint(index: usize) -> (MerkleLog, proof_registry::checkpoint::Checkpoint, Signer) {
    let key = signer("registry-2026");
    let mut log = MerkleLog::new();
    let mut want = 0;
    for (i, leaf) in [b"receipt-1".as_slice(), b"receipt-2", b"receipt-3"]
        .into_iter()
        .enumerate()
    {
        let at = log.append(leaf);
        if i == index {
            want = at;
        }
    }
    let _ = want;
    let checkpoint = sign_checkpoint(log.len(), log.root(), 1_767_225_600, &key);
    (log, checkpoint, key)
}

#[test]
fn a_transparency_receipt_verifies_offline() {
    let (log, checkpoint, key) = log_and_checkpoint(1);
    let receipt = issue(&log, 1, checkpoint).expect("issue");

    verify(&receipt, b"receipt-2", &key.public_hex())
        .expect("the transparency receipt must verify");
    assert_eq!(receipt.inclusion.index, 1);
    assert_eq!(receipt.inclusion.size, 3);
    assert_eq!(receipt.checkpoint.tree_size, 3);
}

#[test]
fn a_different_payload_is_refused() {
    let (log, checkpoint, key) = log_and_checkpoint(1);
    let receipt = issue(&log, 1, checkpoint).expect("issue");

    assert!(verify(&receipt, b"receipt-9", &key.public_hex()).is_err());
}

#[test]
fn a_tampered_inclusion_path_is_refused() {
    let (log, checkpoint, key) = log_and_checkpoint(2);
    let mut receipt = issue(&log, 2, checkpoint).expect("issue");
    if let Some(first) = receipt.inclusion.path.first_mut() {
        *first = "00".repeat(32);
    }

    assert!(verify(&receipt, b"receipt-3", &key.public_hex()).is_err());
}

#[test]
fn a_foreign_checkpoint_key_is_refused() {
    let (log, checkpoint, _key) = log_and_checkpoint(1);
    let other = signer("someone-else-2026");
    let receipt = issue(&log, 1, checkpoint).expect("issue");

    assert!(verify(&receipt, b"receipt-2", &other.public_hex()).is_err());
}

#[test]
fn an_edited_root_in_the_checkpoint_is_refused() {
    let (log, checkpoint, key) = log_and_checkpoint(1);
    let mut receipt = issue(&log, 1, checkpoint).expect("issue");
    let mut chars: Vec<char> = receipt.checkpoint.root_hex.chars().collect();
    chars[0] = if chars[0] == 'a' { 'b' } else { 'a' };
    receipt.checkpoint.root_hex = chars.into_iter().collect();

    assert!(verify(&receipt, b"receipt-2", &key.public_hex()).is_err());
}

#[test]
fn a_checkpoint_from_another_tree_is_refused_on_issue() {
    let key = signer("registry-2026");
    let mut log = MerkleLog::new();
    log.append(b"receipt-1");
    log.append(b"receipt-2");

    // A head for a *different* tree (size 5, not 2) must not pair with this log.
    let foreign = sign_checkpoint(5, [9u8; 32], 1_767_225_600, &key);
    assert!(issue(&log, 0, foreign).is_err());
}
