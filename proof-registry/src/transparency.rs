//! Transparency receipt — the inclusion proof a transparency service returns.
//!
//! Per `spec/action-receipt-v0.1.md` §5.1 it is transported **outside** the
//! action receipt: the receipt's digest must stay stable, and the transparency
//! service is a property of the log, not of the receipt. A verifier checks two
//! things, offline: that the receipt's leaf is in the tree, and that the tree
//! head (the checkpoint) is signed by a trusted key.

use crate::checkpoint::{self, Checkpoint};
use crate::merkle::{hash_leaf, Inclusion, MerkleLog};
use serde::{Deserialize, Serialize};

/// A transparency receipt: the leaf, its inclusion proof, and the signed head.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransparencyReceipt {
    /// Hex of `hash_leaf(payload)` — the leaf this proof is about.
    pub leaf_hash: String,
    /// The inclusion proof against the checkpoint's root.
    pub inclusion: Inclusion,
    /// The signed tree head the proof is against.
    pub checkpoint: Checkpoint,
}

/// Issue a transparency receipt for the leaf at `index` in `log`.
///
/// The checkpoint must describe the **same** log: the root and the tree size are
/// compared, so a proof cannot be paired with a head from another tree.
pub fn issue(
    log: &MerkleLog,
    index: usize,
    checkpoint: Checkpoint,
) -> Result<TransparencyReceipt, String> {
    let leaf = log.leaf(index).ok_or("leaf index out of range")?;
    let inclusion = log.prove(index).ok_or("leaf index out of range")?;
    if inclusion.size != checkpoint.tree_size {
        return Err("checkpoint tree_size does not match the log".to_string());
    }
    if checkpoint.root_hex != log.root_hex() {
        return Err("checkpoint root does not match the log".to_string());
    }
    Ok(TransparencyReceipt {
        leaf_hash: hex::encode(leaf),
        inclusion,
        checkpoint,
    })
}

/// Verify a transparency receipt offline: the leaf is the payload, the checkpoint
/// is signed, and the inclusion proof reconstructs the checkpoint's root.
pub fn verify(
    receipt: &TransparencyReceipt,
    payload: &[u8],
    public_key_hex: &str,
) -> Result<(), String> {
    // 1. The leaf is this payload.
    let leaf = hash_leaf(payload);
    if hex::encode(leaf) != receipt.leaf_hash {
        return Err("leaf hash does not match the payload".to_string());
    }
    // 2. The tree head is signed by the trusted key.
    checkpoint::verify(&receipt.checkpoint, public_key_hex)?;
    // 3. The inclusion proof is against the same tree size as the head.
    if receipt.inclusion.size != receipt.checkpoint.tree_size {
        return Err("inclusion tree size does not match the checkpoint".to_string());
    }
    let root_bytes = hex::decode(&receipt.checkpoint.root_hex)
        .map_err(|_| "checkpoint root is not hex".to_string())?;
    let root: [u8; 32] = root_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "checkpoint root must be 32 bytes".to_string())?;
    // 4. The leaf is in the tree.
    if !receipt.inclusion.verify(&leaf, &root) {
        return Err("inclusion proof does not verify against the checkpoint root".to_string());
    }
    Ok(())
}
