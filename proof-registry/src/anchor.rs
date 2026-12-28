//! Anchoring a signed checkpoint in an external transparency log.
//!
//! The checkpoint already verifies offline; anchoring adds "this head existed at
//! time T and was not rewritten afterwards". The wire contract is deliberately
//! generic: POST a deterministic JSON document (the checkpoint plus its digest)
//! to `ANCHOR_URL`, and read back an id and (optionally) the log's timestamp.
//!
//! Nothing here is on the verification path: a verifier trusts the checkpoint
//! signature, not the anchor. The anchor is what a third party can look up.

use crate::checkpoint::Checkpoint;
use serde::{Deserialize, Serialize};

/// Where to send the checkpoint. Absent `ANCHOR_URL` means "anchoring is off".
#[derive(Clone, Debug)]
pub struct AnchorConfig {
    pub url: String,
}

impl AnchorConfig {
    pub fn from_env() -> Option<Self> {
        let url = std::env::var("ANCHOR_URL")
            .ok()
            .filter(|value| !value.trim().is_empty())?;
        Some(Self { url })
    }
}

/// What is POSTed to the log: deterministic JSON, no clock and no random.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnchorRequest {
    /// `checkpoint.digest()` — what an external log should pin.
    pub digest: String,
    pub checkpoint: Checkpoint,
}

impl AnchorRequest {
    pub fn for_checkpoint(checkpoint: &Checkpoint) -> Self {
        Self {
            digest: checkpoint.digest(),
            checkpoint: checkpoint.clone(),
        }
    }

    pub fn body(&self) -> String {
        serde_json::to_string(self).expect("AnchorRequest is serializable")
    }
}

/// The log's answer. `id` is required; everything else is optional.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorAck {
    pub id: String,
    #[serde(default)]
    pub logged_at: Option<String>,
}

/// POST the checkpoint to the configured log and return its acknowledgement.
pub fn anchor(checkpoint: &Checkpoint, config: &AnchorConfig) -> Result<AnchorAck, String> {
    let request = AnchorRequest::for_checkpoint(checkpoint);
    let response = ureq::post(&config.url)
        .set("content-type", "application/json")
        .send_string(&request.body())
        .map_err(|error| format!("anchor request failed: {error}"))?;
    let ack: AnchorAck = response
        .into_json()
        .map_err(|error| format!("anchor response is not an ack: {error}"))?;
    if ack.id.trim().is_empty() {
        return Err("anchor returned an empty id".to_string());
    }
    Ok(ack)
}
