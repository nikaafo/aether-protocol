//! Turning the registry's public artifacts into a signed checkpoint.
//!
//! Leaves are the artifacts' digests, ordered by artifact id, so the root is a
//! deterministic function of what the registry holds. `GET /v1/checkpoint`
//! returns the signed head; `GET /v1/checkpoint/inclusion/:id` returns the
//! transparency receipt for one artifact.

use chrono::Utc;
use evidence_core::sign::Signer;

use crate::checkpoint::{self, Checkpoint};
use crate::domain::Artifact;
use crate::merkle::MerkleLog;
use crate::transparency::{self, TransparencyReceipt};

/// Issues checkpoints over the public artifact set.
pub struct CheckpointService {
    signer: Signer,
}

impl CheckpointService {
    pub fn new(signer: Signer) -> Self {
        Self { signer }
    }

    /// Configured by `PLATFORM_SIGNING_KEY` (64 hex chars) and, optionally,
    /// `PLATFORM_SIGNING_KEY_ID`. Absent key means checkpoint signing is off.
    pub fn from_env() -> Option<Self> {
        let seed = std::env::var("PLATFORM_SIGNING_KEY").ok()?;
        let key_id = std::env::var("PLATFORM_SIGNING_KEY_ID")
            .unwrap_or_else(|_| "registry-2026".to_string());
        Signer::from_hex_seed(key_id, seed.trim())
            .ok()
            .map(Self::new)
    }

    pub fn public_hex(&self) -> String {
        self.signer.public_hex()
    }

    pub fn key_id(&self) -> &str {
        self.signer.key_id()
    }

    /// One leaf per artifact digest, ordered by artifact id.
    fn log(&self, artifacts: &[Artifact]) -> (MerkleLog, Vec<String>) {
        let mut ordered: Vec<&Artifact> = artifacts.iter().collect();
        ordered.sort_by(|a, b| a.id.cmp(&b.id));
        let mut log = MerkleLog::new();
        let ids = ordered
            .iter()
            .map(|artifact| {
                log.append(artifact.digest.as_bytes());
                artifact.id.clone()
            })
            .collect();
        (log, ids)
    }

    /// The current signed tree head.
    pub fn checkpoint(&self, artifacts: &[Artifact]) -> Checkpoint {
        let (log, _ids) = self.log(artifacts);
        checkpoint::sign(log.len(), log.root(), Utc::now().timestamp(), &self.signer)
    }

    /// The transparency receipt for one artifact, or `None` when it is not public.
    pub fn inclusion(
        &self,
        artifacts: &[Artifact],
        artifact_id: &str,
    ) -> Option<TransparencyReceipt> {
        let (log, ids) = self.log(artifacts);
        let index = ids.iter().position(|id| id == artifact_id)?;
        let head = checkpoint::sign(log.len(), log.root(), Utc::now().timestamp(), &self.signer);
        transparency::issue(&log, index, head).ok()
    }
}
