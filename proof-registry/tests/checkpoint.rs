//! Tests for signed log checkpoints (the transparent-log tree head).
//!
//! Run: `cargo test -p proof-registry --test checkpoint`

use evidence_core::sign::Signer;
use proof_registry::checkpoint::{sign, verify};
use proof_registry::merkle::MerkleLog;

fn signer(id: &str) -> Signer {
    let mut acc: u64 = 0x9E37_79B9;
    for byte in id.bytes() {
        acc = acc.wrapping_mul(31).wrapping_add(byte as u64);
    }
    let seed = format!("{acc:016x}").repeat(4);
    Signer::from_hex_seed(id, &seed).unwrap()
}

fn log_root() -> (usize, [u8; 32]) {
    let mut log = MerkleLog::new();
    for leaf in [b"receipt-1".as_slice(), b"receipt-2", b"receipt-3"] {
        log.append(leaf);
    }
    (log.len(), log.root())
}

#[test]
fn a_checkpoint_signs_and_verifies() {
    let key = signer("registry-2026");
    let (size, root) = log_root();
    let checkpoint = sign(size, root, 1_767_225_600, &key);

    verify(&checkpoint, &key.public_hex()).expect("the checkpoint must verify");
    assert_eq!(checkpoint.tree_size, 3);
    assert_eq!(checkpoint.root_hex, hex::encode(root));
    assert_eq!(checkpoint.key_id, "registry-2026");
    assert_eq!(checkpoint.digest().len(), 64);
}

#[test]
fn an_edited_root_is_refused() {
    let key = signer("registry-2026");
    let (size, root) = log_root();
    let mut checkpoint = sign(size, root, 1_767_225_600, &key);
    // Swap one hex character in the root.
    let mut chars: Vec<char> = checkpoint.root_hex.chars().collect();
    chars[0] = if chars[0] == 'a' { 'b' } else { 'a' };
    checkpoint.root_hex = chars.into_iter().collect();

    assert!(verify(&checkpoint, &key.public_hex()).is_err());
}

#[test]
fn an_edited_tree_size_is_refused() {
    let key = signer("registry-2026");
    let (size, root) = log_root();
    let mut checkpoint = sign(size, root, 1_767_225_600, &key);
    checkpoint.tree_size += 1;

    assert!(verify(&checkpoint, &key.public_hex()).is_err());
}

#[test]
fn a_foreign_key_is_refused() {
    let key = signer("registry-2026");
    let other = signer("someone-else-2026");
    let (size, root) = log_root();
    let checkpoint = sign(size, root, 1_767_225_600, &key);

    assert!(verify(&checkpoint, &other.public_hex()).is_err());
}

#[test]
fn a_malformed_public_key_is_refused() {
    let key = signer("registry-2026");
    let (size, root) = log_root();
    let checkpoint = sign(size, root, 1_767_225_600, &key);

    assert!(verify(&checkpoint, "not-a-key").is_err());
}

#[test]
fn two_checkpoints_over_the_same_root_differ_by_time() {
    let key = signer("registry-2026");
    let (size, root) = log_root();
    let early = sign(size, root, 1_767_225_600, &key);
    let late = sign(size, root, 1_767_225_900, &key);

    // The root is the same, the anchored digest is not: time is part of the head.
    assert_eq!(early.root_hex, late.root_hex);
    assert_ne!(early.digest(), late.digest());
}
