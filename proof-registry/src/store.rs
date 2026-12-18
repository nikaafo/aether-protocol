use std::collections::HashMap;
use std::sync::RwLock;

use async_trait::async_trait;
use chrono::Utc;
use serde_json::json;
use uuid::Uuid;

use evidence_core::{canonical_bytes_without, digest_without, parse_public_key, verify_bytes};

use crate::domain::*;
use crate::worm::WormStore;

#[async_trait]
pub trait ProofStore: Send + Sync {
    async fn authenticate_key(&self, presented: &str) -> Option<AuthContext>;
    async fn create(&self, req: CreateArtifact) -> Result<Artifact, StoreError>;
    async fn get(&self, id: &str) -> Option<Artifact>;
    async fn list(&self, org_id: &str, public_only: bool) -> Vec<Artifact>;
    async fn public_registry(&self) -> Vec<Artifact>;
    async fn attest(&self, id: &str, req: CreateAttestation) -> Result<Artifact, StoreError>;
    async fn verify(&self, id: &str) -> Result<VerificationReport, StoreError>;
    async fn usage(&self, org_id: &str) -> Result<Usage, StoreError>;
    async fn set_timestamp(&self, id: &str, timestamp: Timestamp) -> Result<Artifact, StoreError>;
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("invalid request: {0}")]
    Invalid(String),
    #[error("proof not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("quota exceeded: {0}/{1}")]
    QuotaExceeded(u64, u64),
    #[error("internal error: {0}")]
    Internal(String),
}

enum AuthMode {
    Deny,
    Anonymous { org_id: String },
    Key { key: String, org_id: String },
}

pub struct Store {
    inner: RwLock<HashMap<String, Artifact>>,
    auth: AuthMode,
    worm: Option<WormStore>,
}

impl Default for Store {
    fn default() -> Self {
        Self {
            inner: RwLock::new(HashMap::new()),
            auth: AuthMode::Deny,
            worm: None,
        }
    }
}

impl Store {
    pub fn for_tests() -> Self {
        Self::anonymous("org_demo")
    }

    pub fn anonymous(org_id: &str) -> Self {
        Self {
            inner: RwLock::new(HashMap::new()),
            auth: AuthMode::Anonymous {
                org_id: org_id.into(),
            },
            worm: None,
        }
    }

    pub fn with_key(key: &str, org_id: &str) -> Self {
        Self {
            inner: RwLock::new(HashMap::new()),
            auth: AuthMode::Key {
                key: key.into(),
                org_id: org_id.into(),
            },
            worm: None,
        }
    }

    pub fn with_worm(mut self, worm: WormStore) -> Self {
        self.worm = Some(worm);
        self
    }
}

impl Store {
    pub fn create(&self, req: CreateArtifact) -> Result<Artifact, StoreError> {
        if req.org_id.trim().is_empty() {
            return Err(StoreError::Invalid("org_id is required".into()));
        }
        let used = self
            .inner
            .read()
            .expect("store lock")
            .values()
            .filter(|artifact| artifact.org_id == req.org_id)
            .count() as u64;
        let limit = proof_limit();
        if used >= limit {
            return Err(StoreError::QuotaExceeded(limit, used));
        }
        let (profile, expected) = validate_create(&req)?;

        let id = format!("proof_{}", Uuid::new_v4().simple());
        let profile_version = profile.code().to_string();
        let artifact = Artifact {
            id: id.clone(),
            org_id: req.org_id,
            profile,
            profile_version,
            subject_type: req.subject_type,
            subject_id: if req.subject_id.trim().is_empty() {
                id.clone()
            } else {
                req.subject_id
            },
            public: req.public,
            payload: req.payload,
            digest: expected,
            signature: req.signature,
            key_id: req.key_id,
            public_key_hex: req.public_key_hex,
            status: ArtifactStatus::Claimed,
            attestations: Vec::new(),
            timestamp: None,
            created_at: Utc::now(),
        };
        if let Some(worm) = &self.worm {
            let bytes = serde_json::to_vec(&artifact)
                .map_err(|error| StoreError::Internal(error.to_string()))?;
            worm.put(&format!("proofs/{}.json", artifact.id), &bytes)
                .map_err(StoreError::Internal)?;
        }
        self.inner
            .write()
            .expect("store lock")
            .insert(id, artifact.clone());
        Ok(artifact)
    }

    pub fn get(&self, id: &str) -> Option<Artifact> {
        self.inner.read().expect("store lock").get(id).cloned()
    }

    pub fn list(&self, org_id: &str, public_only: bool) -> Vec<Artifact> {
        let inner = self.inner.read().expect("store lock");
        let mut items: Vec<Artifact> = inner
            .values()
            .filter(|artifact| artifact.org_id == org_id || (public_only && artifact.public))
            .filter(|artifact| !public_only || artifact.public)
            .filter(|artifact| artifact.status != ArtifactStatus::Retracted)
            .cloned()
            .collect();
        items.sort_by_key(|b| std::cmp::Reverse(b.created_at));
        items
    }

    pub fn public_registry(&self) -> Vec<Artifact> {
        let inner = self.inner.read().expect("store lock");
        let mut items: Vec<Artifact> = inner
            .values()
            .filter(|artifact| artifact.public && artifact.status != ArtifactStatus::Retracted)
            .cloned()
            .collect();
        items.sort_by_key(|b| std::cmp::Reverse(b.created_at));
        items
    }

    pub fn attest(&self, id: &str, req: CreateAttestation) -> Result<Artifact, StoreError> {
        let mut inner = self.inner.write().expect("store lock");
        let artifact = inner.get_mut(id).ok_or(StoreError::NotFound(id.into()))?;
        if artifact.status == ArtifactStatus::Retracted {
            return Err(StoreError::Conflict(
                "a retracted artifact cannot be attested".into(),
            ));
        }
        if artifact
            .attestations
            .iter()
            .any(|item| item.verifier == req.verifier && item.status == req.status)
        {
            return Err(StoreError::Conflict(
                "this verifier already attested with the same status".into(),
            ));
        }

        let body = json!({
            "artifact_id": artifact.id.clone(),
            "digest": artifact.digest.clone(),
            "verifier": req.verifier.clone(),
            "status": req.status,
            "comment": req.comment.clone(),
        });
        let key = parse_public_key(&req.public_key_hex)
            .map_err(|error| StoreError::Invalid(format!("public_key_hex: {error}")))?;
        verify_bytes(&key, &evidence_core::canonical_bytes(&body), &req.signature)
            .map_err(StoreError::Invalid)?;

        let attestation = Attestation {
            id: format!("att_{}", Uuid::new_v4().simple()),
            artifact_id: artifact.id.clone(),
            verifier: req.verifier,
            status: req.status,
            comment: req.comment,
            key_id: req.key_id,
            public_key_hex: req.public_key_hex,
            signature: req.signature,
            created_at: Utc::now(),
        };
        artifact.attestations.push(attestation);
        artifact.status = if artifact
            .attestations
            .iter()
            .any(|item| item.status == AttestationStatus::Disputed)
        {
            ArtifactStatus::Disputed
        } else if artifact
            .attestations
            .iter()
            .any(|item| item.status == AttestationStatus::Verified)
        {
            ArtifactStatus::Verified
        } else {
            ArtifactStatus::Attested
        };
        Ok(artifact.clone())
    }

    pub fn set_timestamp(&self, id: &str, timestamp: Timestamp) -> Result<Artifact, StoreError> {
        let mut inner = self.inner.write().expect("store lock");
        let artifact = inner
            .get_mut(id)
            .ok_or_else(|| StoreError::NotFound(id.into()))?;
        artifact.timestamp = Some(timestamp);
        Ok(artifact.clone())
    }

    pub fn verify(&self, id: &str) -> Result<VerificationReport, StoreError> {
        let artifact = self
            .get(id)
            .ok_or_else(|| StoreError::NotFound(id.into()))?;
        Ok(verify_artifact(&artifact))
    }
}

pub fn profiles() -> Vec<ProfileInfo> {
    [
        Profile::ActionReceiptV10,
        Profile::ActionReceiptV11,
        Profile::DisputePacketV10,
        Profile::DisputePacketV11,
        Profile::WebCaptureV10,
        Profile::MathResultV10,
        Profile::NewsProvenanceV10,
        Profile::ModelCardV10,
    ]
    .into_iter()
    .map(|profile| ProfileInfo {
        code: profile.code().into(),
        version: profile.code().rsplit('/').next().unwrap_or("1.0").into(),
        description: profile.description().into(),
        skip_fields: profile
            .skip_fields()
            .iter()
            .map(|item| (*item).to_string())
            .collect(),
    })
    .collect()
}

#[async_trait]
impl ProofStore for Store {
    async fn authenticate_key(&self, presented: &str) -> Option<AuthContext> {
        match &self.auth {
            AuthMode::Deny => None,
            AuthMode::Anonymous { org_id } => Some(AuthContext::owner(org_id.clone())),
            AuthMode::Key { key, org_id } if key == presented => {
                Some(AuthContext::owner(org_id.clone()))
            }
            AuthMode::Key { .. } => None,
        }
    }

    async fn create(&self, req: CreateArtifact) -> Result<Artifact, StoreError> {
        Store::create(self, req)
    }

    async fn get(&self, id: &str) -> Option<Artifact> {
        Store::get(self, id)
    }

    async fn list(&self, org_id: &str, public_only: bool) -> Vec<Artifact> {
        Store::list(self, org_id, public_only)
    }

    async fn public_registry(&self) -> Vec<Artifact> {
        Store::public_registry(self)
    }

    async fn attest(&self, id: &str, req: CreateAttestation) -> Result<Artifact, StoreError> {
        Store::attest(self, id, req)
    }

    async fn verify(&self, id: &str) -> Result<VerificationReport, StoreError> {
        Store::verify(self, id)
    }

    async fn set_timestamp(&self, id: &str, timestamp: Timestamp) -> Result<Artifact, StoreError> {
        Store::set_timestamp(self, id, timestamp)
    }

    async fn usage(&self, org_id: &str) -> Result<Usage, StoreError> {
        let used = self
            .inner
            .read()
            .expect("store lock")
            .values()
            .filter(|artifact| artifact.org_id == org_id)
            .count() as u64;
        Ok(Usage {
            org_id: org_id.into(),
            used,
            limit: proof_limit(),
        })
    }
}

pub(crate) fn proof_limit() -> u64 {
    std::env::var("PLATFORM_PROOF_LIMIT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(1_000)
}

pub fn verify_artifact(artifact: &Artifact) -> VerificationReport {
    let skip = artifact.profile.skip_fields();
    let expected = digest_without(&artifact.payload, skip);
    let signed = canonical_bytes_without(&artifact.payload, skip);
    let mut problems = Vec::new();
    let signature_ok = match parse_public_key(&artifact.public_key_hex) {
        Ok(key) => match verify_bytes(&key, &signed, &artifact.signature) {
            Ok(()) => true,
            Err(error) => {
                problems.push(error);
                false
            }
        },
        Err(error) => {
            problems.push(format!("public_key_hex: {error}"));
            false
        }
    };
    if !evidence_core::matches(&artifact.digest, &expected) {
        problems.push("stored digest does not match the canonical payload".into());
    }
    match artifact.status {
        ArtifactStatus::Disputed => problems.push("artifact is disputed".into()),
        ArtifactStatus::Retracted => problems.push("artifact is retracted".into()),
        _ => {}
    }
    VerificationReport {
        proof_id: artifact.id.clone(),
        valid: signature_ok
            && evidence_core::matches(&artifact.digest, &expected)
            && !matches!(
                artifact.status,
                ArtifactStatus::Disputed | ArtifactStatus::Retracted
            ),
        digest: artifact.digest.clone(),
        expected_digest: expected,
        signature_ok,
        status: artifact.status,
        problems,
    }
}

pub fn validate_create(req: &CreateArtifact) -> Result<(Profile, String), StoreError> {
    let profile: Profile = req.profile.parse().map_err(StoreError::Invalid)?;
    let key = parse_public_key(&req.public_key_hex)
        .map_err(|error| StoreError::Invalid(format!("public_key_hex: {error}")))?;
    let skip = profile.skip_fields();
    let expected = digest_without(&req.payload, skip);
    let signed = canonical_bytes_without(&req.payload, skip);
    verify_bytes(&key, &signed, &req.signature).map_err(StoreError::Invalid)?;
    if let Some(stored) = req.payload.get("digest").and_then(|value| value.as_str()) {
        if !evidence_core::matches(stored, &expected) {
            return Err(StoreError::Invalid(
                "payload.digest does not match the canonical payload".into(),
            ));
        }
    }
    Ok((profile, expected))
}
