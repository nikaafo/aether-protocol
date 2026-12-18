//! Append-only Merkle log with inclusion proofs (RFC 6962 hashing).
//!
//! A signed receipt proves *who* and *what*. It does not prove that the
//! receipts of one day cannot be quietly dropped later. That is what a log adds:
//! a root over every leaf, and a short path proving one leaf is inside it.
//!
//! ```text
//! leaf  = SHA-256(0x00 || data)
//! node  = SHA-256(0x01 || left || right)
//! empty = SHA-256()
//! ```
//!
//! The tree is the certificate-transparency tree: split at the largest power of
//! two below the size, so the root depends on the leaf order and nothing else.
//! Wiring the log into a receipt profile (`proof.inclusion`) is the next step;
//! this module is deliberately storage- and transport-free.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// One inclusion proof: where the leaf sits and the sibling hashes to combine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inclusion {
    pub index: usize,
    pub size: usize,
    /// Sibling hashes, hex, in the order the verifier combines them.
    pub path: Vec<String>,
}

impl Inclusion {
    /// Recompute the root from `leaf` and compare it with `expected_root`.
    pub fn verify(&self, leaf: &[u8; 32], expected_root: &[u8; 32]) -> bool {
        if self.size == 0 || self.index >= self.size {
            return false;
        }
        let mut path = Vec::with_capacity(self.path.len());
        for item in &self.path {
            let Ok(bytes) = hex::decode(item) else {
                return false;
            };
            let Ok(node) = <[u8; 32]>::try_from(bytes.as_slice()) else {
                return false;
            };
            path.push(node);
        }
        let mut cursor = path.into_iter();
        match recompute(self.index, self.size, *leaf, &mut cursor) {
            Some(root) => &root == expected_root,
            None => false,
        }
    }
}

/// An in-memory log. Persistence and anchoring are the caller's job.
#[derive(Debug, Clone, Default)]
pub struct MerkleLog {
    leaves: Vec<[u8; 32]>,
}

impl MerkleLog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Append one record; returns its index.
    pub fn append(&mut self, data: &[u8]) -> usize {
        self.leaves.push(hash_leaf(data));
        self.leaves.len() - 1
    }

    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// The root over every leaf appended so far.
    pub fn root(&self) -> [u8; 32] {
        subtree_root(&self.leaves)
    }

    /// Hex form of [`Self::root`] — what gets anchored to a TSA or a chain.
    pub fn root_hex(&self) -> String {
        hex::encode(self.root())
    }

    pub fn leaf(&self, index: usize) -> Option<[u8; 32]> {
        self.leaves.get(index).copied()
    }

    /// Prove that the leaf at `index` belongs to the current root.
    pub fn prove(&self, index: usize) -> Option<Inclusion> {
        if index >= self.leaves.len() {
            return None;
        }
        let mut path = Vec::new();
        collect_path(index, &self.leaves, &mut path);
        Some(Inclusion {
            index,
            size: self.leaves.len(),
            path: path.iter().map(hex::encode).collect(),
        })
    }
}

/// `SHA-256(0x00 || data)`.
pub fn hash_leaf(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(data);
    hasher.finalize().into()
}

/// `SHA-256(0x01 || left || right)`.
pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Largest power of two strictly below `n` (n >= 2).
fn split(n: usize) -> usize {
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

fn subtree_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => Sha256::digest([]).into(),
        1 => leaves[0],
        n => {
            let k = split(n);
            hash_node(&subtree_root(&leaves[..k]), &subtree_root(&leaves[k..n]))
        }
    }
}

fn collect_path(index: usize, leaves: &[[u8; 32]], path: &mut Vec<[u8; 32]>) {
    if leaves.len() <= 1 {
        return;
    }
    let k = split(leaves.len());
    if index < k {
        collect_path(index, &leaves[..k], path);
        path.push(subtree_root(&leaves[k..]));
    } else {
        path.push(subtree_root(&leaves[..k]));
        collect_path(index - k, &leaves[k..], path);
    }
}

fn recompute(
    index: usize,
    size: usize,
    leaf: [u8; 32],
    path: &mut impl Iterator<Item = [u8; 32]>,
) -> Option<[u8; 32]> {
    if size == 1 {
        return Some(leaf);
    }
    let k = split(size);
    if index < k {
        let left = recompute(index, k, leaf, path)?;
        let right = path.next()?;
        Some(hash_node(&left, &right))
    } else {
        let left = path.next()?;
        let right = recompute(index - k, size - k, leaf, path)?;
        Some(hash_node(&left, &right))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log(count: usize) -> MerkleLog {
        let mut log = MerkleLog::new();
        for index in 0..count {
            log.append(format!("receipt-{index}").as_bytes());
        }
        log
    }

    #[test]
    fn empty_root_is_the_hash_of_nothing() {
        let log = MerkleLog::new();
        assert!(log.is_empty());
        assert_eq!(log.root(), <[u8; 32]>::from(Sha256::digest([])));
    }

    #[test]
    fn root_changes_with_every_append() {
        let mut previous = MerkleLog::new().root();
        for count in 1..=8 {
            let current = log(count).root();
            assert_ne!(current, previous, "root did not change at {count}");
            previous = current;
        }
    }

    #[test]
    fn every_leaf_proves_against_the_root() {
        for count in 1..=9 {
            let log = log(count);
            let root = log.root();
            for index in 0..count {
                let inclusion = log.prove(index).expect("proof");
                let leaf = log.leaf(index).expect("leaf");
                assert!(
                    inclusion.verify(&leaf, &root),
                    "index {index} of {count} did not verify"
                );
            }
        }
    }

    #[test]
    fn a_withheld_leaf_is_detectable() {
        let log = log(5);
        let root = log.root();
        let inclusion = log.prove(2).expect("proof");
        let other = hash_leaf(b"receipt-9");
        assert!(!inclusion.verify(&other, &root));
    }

    #[test]
    fn a_forged_path_is_detectable() {
        let log = log(5);
        let root = log.root();
        let mut inclusion = log.prove(2).expect("proof");
        inclusion.path[0] = hex::encode(hash_leaf(b"forged"));
        let leaf = log.leaf(2).expect("leaf");
        assert!(!inclusion.verify(&leaf, &root));
    }

    #[test]
    fn out_of_range_and_malformed_proofs_are_refused() {
        let log = log(3);
        let root = log.root();
        assert!(log.prove(3).is_none());

        let leaf = log.leaf(0).expect("leaf");
        let mut malformed = log.prove(0).expect("proof");
        malformed.path.push("not-hex".to_string());
        assert!(!malformed.verify(&leaf, &root));

        let mut wrong_size = log.prove(0).expect("proof");
        wrong_size.size = 0;
        assert!(!wrong_size.verify(&leaf, &root));
    }

    #[test]
    fn inclusion_round_trips_through_json() {
        let log = log(4);
        let inclusion = log.prove(1).expect("proof");
        let json = serde_json::to_string(&inclusion).expect("serialize");
        let parsed: Inclusion = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, inclusion);
        assert!(parsed.verify(&log.leaf(1).expect("leaf"), &log.root()));
    }
}
