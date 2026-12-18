//! Stable verification error codes.
//!
//! Every implementation — Rust, Python, TypeScript, the browser verifier and any
//! third party — MUST report the same code for the same defect. The human message
//! may be translated; the code is the contract. `spec/errors-v1.md` is normative.

use std::fmt;

/// One reason a document is not acceptable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProblemCode {
    /// A floating point number where an integer is required (money is cents).
    CanonFloat,
    /// A non-ASCII object key.
    CanonNonAsciiKey,
    /// The same key appears twice in one object.
    CanonDuplicateKey,
    /// An integer outside the safe range ±(2^53 − 1).
    CanonIntRange,
    /// Nesting deeper than `Limits::max_depth`.
    LimitDepth,
    /// The document is larger than `Limits::max_bytes`.
    LimitSize,
    /// The bytes are not valid JSON.
    JsonInvalid,
    /// A receipt must name its profile in `spec`.
    SpecMissing,
    /// `spec` is not a profile this verifier implements.
    SpecUnsupported,
    /// `proof` is absent (or not an object).
    ProofMissing,
    /// `proof.alg` is not `sha256`.
    ProofAlg,
    /// `proof.canon` is present and is not the canonicalisation this verifier runs.
    ProofCanon,
    /// `proof.hash` is absent or is not 64 hex characters.
    ProofHash,
    /// `proof.hash` does not match the canonical form.
    DigestMismatch,
    /// `signature.alg` is not `ed25519`.
    SigAlg,
    /// A signature is required by policy and absent.
    SigMissing,
    /// The signature does not decode or does not verify.
    SigInvalid,
    /// A signature is present but no issuer key is configured.
    KeyUnknown,
    /// `signature.key_id` is not the expected issuer.
    KeyMismatch,
    /// `policy.rule_text_sha256` is present and is not 64 hex characters.
    PolicyRuleHash,
    /// `actor.agent_id` is present and is not a URI.
    ActorId,
    /// `actor.agent_id_method` names a method this verifier cannot resolve.
    ActorMethodUnsupported,
    /// Neither `intent.idempotency_key` nor its hash is present.
    IntentKeyMissing,
    /// `intent.idempotency_key_sha256` is present and is not 64 hex characters.
    IntentKeyHash,
    /// A `links` digest does not match the referenced artifact.
    LinksMismatch,
    /// A member the profile does not define, at the top level or inside a defined object.
    MemberUnknown,
}

impl ProblemCode {
    /// The wire-stable code. Never change a string here; add a new variant.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CanonFloat => "E_CANON_FLOAT",
            Self::CanonNonAsciiKey => "E_CANON_NON_ASCII",
            Self::CanonDuplicateKey => "E_CANON_DUPLICATE_KEY",
            Self::CanonIntRange => "E_CANON_INT_RANGE",
            Self::LimitDepth => "E_LIMIT_DEPTH",
            Self::LimitSize => "E_LIMIT_SIZE",
            Self::JsonInvalid => "E_JSON_INVALID",
            Self::SpecMissing => "E_SPEC_MISSING",
            Self::SpecUnsupported => "E_SPEC_UNSUPPORTED",
            Self::ProofMissing => "E_PROOF_MISSING",
            Self::ProofAlg => "E_PROOF_ALG",
            Self::ProofCanon => "E_PROOF_CANON",
            Self::ProofHash => "E_PROOF_HASH",
            Self::DigestMismatch => "E_DIGEST_MISMATCH",
            Self::SigAlg => "E_SIG_ALG",
            Self::SigMissing => "E_SIG_MISSING",
            Self::SigInvalid => "E_SIG_INVALID",
            Self::KeyUnknown => "E_KEY_UNKNOWN",
            Self::KeyMismatch => "E_KEY_MISMATCH",
            Self::PolicyRuleHash => "E_POLICY_RULE_HASH",
            Self::ActorId => "E_ACTOR_ID",
            Self::ActorMethodUnsupported => "E_ACTOR_METHOD_UNSUPPORTED",
            Self::IntentKeyMissing => "E_INTENT_KEY_MISSING",
            Self::IntentKeyHash => "E_INTENT_KEY_HASH",
            Self::LinksMismatch => "E_LINKS_MISMATCH",
            Self::MemberUnknown => "E_MEMBER_UNKNOWN",
        }
    }
}

impl fmt::Display for ProblemCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A code plus a human-readable explanation and, when known, the JSON path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub code: ProblemCode,
    pub message: String,
    pub path: Option<String>,
}

impl Problem {
    pub fn new(code: ProblemCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            path: None,
        }
    }

    pub fn at(code: ProblemCode, path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            path: Some(path.into()),
        }
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.path {
            Some(path) => write!(f, "{} at {}: {}", self.code, path, self.message),
            None => write!(f, "{}: {}", self.code, self.message),
        }
    }
}

/// All codes, in the order they are documented in `spec/errors-v1.md`.
pub fn all_codes() -> Vec<&'static str> {
    [
        ProblemCode::CanonFloat,
        ProblemCode::CanonNonAsciiKey,
        ProblemCode::CanonDuplicateKey,
        ProblemCode::CanonIntRange,
        ProblemCode::LimitDepth,
        ProblemCode::LimitSize,
        ProblemCode::JsonInvalid,
        ProblemCode::SpecMissing,
        ProblemCode::SpecUnsupported,
        ProblemCode::ProofMissing,
        ProblemCode::ProofAlg,
        ProblemCode::ProofCanon,
        ProblemCode::ProofHash,
        ProblemCode::DigestMismatch,
        ProblemCode::SigAlg,
        ProblemCode::SigMissing,
        ProblemCode::SigInvalid,
        ProblemCode::KeyUnknown,
        ProblemCode::KeyMismatch,
        ProblemCode::PolicyRuleHash,
        ProblemCode::ActorId,
        ProblemCode::ActorMethodUnsupported,
        ProblemCode::IntentKeyMissing,
        ProblemCode::IntentKeyHash,
        ProblemCode::LinksMismatch,
        ProblemCode::MemberUnknown,
    ]
    .iter()
    .map(|code| code.as_str())
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_unique_and_prefixed() {
        let codes = all_codes();
        let mut seen = std::collections::HashSet::new();
        for code in &codes {
            assert!(code.starts_with("E_"), "{code}");
            assert!(seen.insert(*code), "duplicate code {code}");
        }
        assert_eq!(codes.len(), 26);
    }

    #[test]
    fn display_contains_code_and_path() {
        let problem = Problem::at(
            ProblemCode::CanonFloat,
            "$.intent.amount_cents",
            "floating point",
        );
        assert_eq!(
            problem.to_string(),
            "E_CANON_FLOAT at $.intent.amount_cents: floating point"
        );
    }
}
