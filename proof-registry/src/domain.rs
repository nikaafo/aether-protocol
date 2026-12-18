use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Profile {
    #[serde(rename = "action-receipt/1.0")]
    ActionReceiptV10,
    #[serde(rename = "action-receipt/1.1")]
    ActionReceiptV11,
    #[serde(rename = "dispute-packet/1.0")]
    DisputePacketV10,
    #[serde(rename = "dispute-packet/1.1")]
    DisputePacketV11,
    #[serde(rename = "web-capture/1.0")]
    WebCaptureV10,
    #[serde(rename = "math-result/1.0")]
    MathResultV10,
    #[serde(rename = "news-provenance/1.0")]
    NewsProvenanceV10,
    #[serde(rename = "model-card/1.0")]
    ModelCardV10,
}

impl Profile {
    pub fn code(self) -> &'static str {
        match self {
            Self::ActionReceiptV10 => "action-receipt/1.0",
            Self::ActionReceiptV11 => "action-receipt/1.1",
            Self::DisputePacketV10 => "dispute-packet/1.0",
            Self::DisputePacketV11 => "dispute-packet/1.1",
            Self::WebCaptureV10 => "web-capture/1.0",
            Self::MathResultV10 => "math-result/1.0",
            Self::NewsProvenanceV10 => "news-provenance/1.0",
            Self::ModelCardV10 => "model-card/1.0",
        }
    }

    pub fn skip_fields(self) -> &'static [&'static str] {
        match self {
            Self::ActionReceiptV10 | Self::ActionReceiptV11 => &["signature", "digest"],
            Self::DisputePacketV10 | Self::DisputePacketV11 => {
                &["signature", "bundle_hash", "digest"]
            }
            Self::WebCaptureV10 => &["signature", "digest"],
            Self::MathResultV10 => &["signature", "digest", "attestations"],
            Self::NewsProvenanceV10 => &["signature", "digest"],
            Self::ModelCardV10 => &["signature", "digest"],
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::ActionReceiptV10 | Self::ActionReceiptV11 => {
                "A signed proof of an AI agent action, policy verdict and execution."
            }
            Self::DisputePacketV10 | Self::DisputePacketV11 => {
                "A signed retail deduction dispute packet with evidence and rule version."
            }
            Self::WebCaptureV10 => {
                "A timestamped capture of a web page, headers and rendered artifacts."
            }
            Self::MathResultV10 => {
                "A theorem/proof/code/environment bundle with verifier attestations."
            }
            Self::NewsProvenanceV10 => "A source and edit history for a published news artifact.",
            Self::ModelCardV10 => "A model/version/eval/limitations card for an AI system.",
        }
    }
}

impl std::str::FromStr for Profile {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim() {
            "action-receipt/1.0" => Ok(Self::ActionReceiptV10),
            "action-receipt/1.1" => Ok(Self::ActionReceiptV11),
            "dispute-packet/1.0" => Ok(Self::DisputePacketV10),
            "dispute-packet/1.1" => Ok(Self::DisputePacketV11),
            "web-capture/1.0" => Ok(Self::WebCaptureV10),
            "math-result/1.0" => Ok(Self::MathResultV10),
            "news-provenance/1.0" => Ok(Self::NewsProvenanceV10),
            "model-card/1.0" => Ok(Self::ModelCardV10),
            other => Err(format!("unknown profile '{other}'")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactStatus {
    Claimed,
    Attested,
    Verified,
    Disputed,
    Retracted,
}

impl ArtifactStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claimed => "claimed",
            Self::Attested => "attested",
            Self::Verified => "verified",
            Self::Disputed => "disputed",
            Self::Retracted => "retracted",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationStatus {
    Verified,
    Disputed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Attestation {
    pub id: String,
    pub artifact_id: String,
    pub verifier: String,
    pub status: AttestationStatus,
    pub comment: String,
    pub key_id: String,
    pub public_key_hex: String,
    pub signature: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Timestamp {
    pub authority: String,
    pub token: String,
    pub digest: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Artifact {
    pub id: String,
    pub org_id: String,
    pub profile: Profile,
    pub profile_version: String,
    pub subject_type: String,
    pub subject_id: String,
    pub public: bool,
    pub payload: Value,
    pub digest: String,
    pub signature: String,
    pub key_id: String,
    pub public_key_hex: String,
    pub status: ArtifactStatus,
    pub attestations: Vec<Attestation>,
    #[serde(default)]
    pub timestamp: Option<Timestamp>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreateArtifact {
    pub org_id: String,
    #[serde(default = "default_subject_type")]
    pub subject_type: String,
    #[serde(default)]
    pub subject_id: String,
    #[serde(default)]
    pub public: bool,
    pub profile: String,
    pub payload: Value,
    pub signature: String,
    pub key_id: String,
    pub public_key_hex: String,
}

fn default_subject_type() -> String {
    "artifact".into()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreateAttestation {
    pub verifier: String,
    pub status: AttestationStatus,
    #[serde(default)]
    pub comment: String,
    pub key_id: String,
    pub public_key_hex: String,
    pub signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerificationReport {
    pub proof_id: String,
    pub valid: bool,
    pub digest: String,
    pub expected_digest: String,
    pub signature_ok: bool,
    pub status: ArtifactStatus,
    pub problems: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct AuthContext {
    pub org_id: String,
    pub role: String,
    /// Set when the key was verified by `platform-identity`; `None` for the
    /// offline static key.
    pub user_id: Option<String>,
    /// `proof:*`, `aether:*`, or `*`. Empty means "offline key, full access".
    pub scopes: Vec<String>,
}

impl AuthContext {
    pub fn owner(org_id: impl Into<String>) -> Self {
        Self {
            org_id: org_id.into(),
            role: "owner".into(),
            user_id: None,
            scopes: vec!["*".into()],
        }
    }

    /// A key may reach a product when its scope prefix matches, or when it is
    /// the wildcard. An offline key has `*`.
    pub fn allows(&self, product: &str) -> bool {
        self.scopes.iter().any(|scope| {
            let prefix = scope.split(':').next().unwrap_or_default();
            prefix == "*" || prefix == product
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Usage {
    pub org_id: String,
    pub used: u64,
    pub limit: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProfileInfo {
    pub code: String,
    pub version: String,
    pub description: String,
    pub skip_fields: Vec<String>,
}
