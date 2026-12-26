//! Append-only evidence ledger — the WORM fallback.
//!
//! A regulated buyer wants immutability of evidence. The production answer is a
//! managed object-lock bucket (S3 Object Lock); this module is the fallback a single
//! node can run today: every entry is **appended** and chained by a hash of itself
//! plus the previous entry's hash. Nothing is updated or deleted, and tampering with
//! any entry breaks the chain from that point — `verify` reports the sequence number.
//!
//! It is a primitive: the store appends on execute, and `verify` is what an auditor
//! (or the `evidence/export` manifest) runs to show the trail was not rewritten.

use serde::{Deserialize, Serialize};

/// A chained, append-only entry. `hash` covers every other field plus `prev_hash`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct WormEntry {
    pub seq: u64,
    pub at: String,
    pub org_id: String,
    pub action_id: String,
    pub receipt_sha256: Option<String>,
    pub prev_hash: String,
    pub hash: String,
}

/// The `prev_hash` of the first entry.
pub const GENESIS: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Default)]
pub struct WormLedger {
    entries: Vec<WormEntry>,
}

impl WormLedger {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    fn tip(&self) -> &str {
        self.entries
            .last()
            .map(|entry| entry.hash.as_str())
            .unwrap_or(GENESIS)
    }

    /// Append an entry and return it sealed (with its `hash` and `prev_hash`).
    pub fn append(
        &mut self,
        org_id: &str,
        action_id: &str,
        receipt_sha256: Option<&str>,
        at: &str,
    ) -> WormEntry {
        let mut entry = WormEntry {
            seq: self.entries.len() as u64 + 1,
            at: at.to_string(),
            org_id: org_id.to_string(),
            action_id: action_id.to_string(),
            receipt_sha256: receipt_sha256.map(str::to_string),
            prev_hash: self.tip().to_string(),
            hash: String::new(),
        };
        entry.hash = entry_hash(&entry);
        self.entries.push(entry.clone());
        entry
    }

    pub fn entries(&self) -> &[WormEntry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Verify the whole chain. `Err(seq)` is the first entry that does not link or
    /// whose hash does not match — an append-only trail cannot be edited silently.
    pub fn verify(&self) -> Result<(), u64> {
        verify_chain(&self.entries)
    }
}

/// Verify a slice of entries as an append-only chain. `Err(seq)` is the first entry
/// that does not link to its predecessor or whose hash does not match — used by the
/// ledger and by the evidence export, so an auditor recomputes the same result.
pub fn verify_chain(entries: &[WormEntry]) -> Result<(), u64> {
    let mut prev = GENESIS.to_string();
    for entry in entries {
        if entry.prev_hash != prev {
            return Err(entry.seq);
        }
        if entry.hash != entry_hash(entry) {
            return Err(entry.seq);
        }
        prev = entry.hash.clone();
    }
    Ok(())
}

/// The hash of an entry — over its canonical form without the `hash` field itself.
fn entry_hash(entry: &WormEntry) -> String {
    let value = serde_json::json!({
        "seq": entry.seq,
        "at": entry.at,
        "org_id": entry.org_id,
        "action_id": entry.action_id,
        "receipt_sha256": entry.receipt_sha256,
        "prev_hash": entry.prev_hash,
    });
    let canonical = evidence_core::canonical_bytes(&value);
    format!("sha256:{}", evidence_core::sha256_hex(&canonical))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_and_verifies_a_chain() {
        let mut ledger = WormLedger::new();
        ledger.append("org_1", "act-1", Some(&"a".repeat(64)), "t1");
        ledger.append("org_1", "act-2", Some(&"b".repeat(64)), "t2");
        let third = ledger.append("org_1", "act-3", None, "t3");

        assert_eq!(third.seq, 3);
        assert_eq!(third.prev_hash, ledger.entries()[1].hash);
        assert_eq!(ledger.len(), 3);
        assert!(ledger.verify().is_ok());
    }

    #[test]
    fn the_first_entry_links_to_genesis() {
        let mut ledger = WormLedger::new();
        let first = ledger.append("org_1", "act-1", None, "t1");
        assert_eq!(first.prev_hash, GENESIS);
        assert!(first.hash.starts_with("sha256:"));
        assert_eq!(first.hash.len(), "sha256:".len() + 64);
    }

    #[test]
    fn tampering_breaks_the_chain_at_that_entry() {
        let mut ledger = WormLedger::new();
        ledger.append("org_1", "act-1", None, "t1");
        ledger.append("org_1", "act-2", None, "t2");
        ledger.append("org_1", "act-3", None, "t3");

        // Edit an entry in place — the chain must refuse from there on.
        ledger.entries[1].action_id = "act-2-tampered".to_string();
        assert_eq!(ledger.verify(), Err(2));
    }

    #[test]
    fn an_empty_ledger_verifies() {
        assert!(WormLedger::new().verify().is_ok());
    }
}
