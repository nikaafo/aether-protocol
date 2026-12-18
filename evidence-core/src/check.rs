//! The normative receipt check: one entry point, stable error codes.
//!
//! [`crate::digest`] answers "what are the bytes"; this module answers "may I
//! accept this document". Every verifier — CLI, WASM, server, third party —
//! MUST agree on the outcome, so the checks live in one place and report codes
//! from [`crate::error`] instead of prose.
//!
//! Order of checks (all stages run, so one document can report several defects):
//!
//! 1. size and duplicate keys (raw bytes only, see [`check_json`]);
//! 2. nesting depth, integer range, floats, non-ASCII keys;
//! 3. `spec` present and implemented;
//! 4. `proof` present, `alg`, `canon`, `hash`, digest;
//! 5. `signature` alg, issuer key, key id, cryptographic verification.

use std::collections::HashSet;

use serde_json::Value;

use crate::canonical::{canonical_bytes_without, validate, CanonicalError};
use crate::error::{Problem, ProblemCode};
use crate::hash::{matches, sha256_hex};
use crate::profile::{detect_profile, Profile};
use crate::sign::decode_signature;
use crate::verify::{parse_public_key, verify_raw};

/// Maximum nesting depth of a receipt. Deeper documents are rejected, not
/// flattened: recursion without a limit is a denial-of-service surface.
pub const MAX_DEPTH: usize = 64;

/// Maximum size of a receipt in bytes (4 MiB).
pub const MAX_BYTES: usize = 4 * 1024 * 1024;

/// Largest integer a JSON parser is required to carry without loss.
///
/// JavaScript `JSON.parse` loses precision above this value, so a receipt that
/// uses a larger number cannot be verified in a browser. Money is integer cents
/// and never approaches the boundary; counters that might are encoded as strings.
pub const MAX_SAFE_INTEGER: i128 = 9_007_199_254_740_991;

/// Profiles this verifier implements. `spec/action-receipt-v0.4.md` §2.
pub const KNOWN_SPECS: &[&str] = &[
    "aether-action-receipt/0.1",
    "aether-action-receipt/0.2",
    "aether-action-receipt/0.3",
    "aether-action-receipt/0.4",
    "aether-action-receipt/1.0",
    "aether-usage-receipt/0.1",
    "aether-verification-receipt/0.1",
];

/// Members excluded from the digest, per profile.
///
/// Action receipts v0.1–v1.0 exclude `issued_at` for historical reasons (the
/// document is sealed before the time is known). Usage and verification receipts
/// cover their timestamp: a fact without time is meaningless.
pub fn digest_scope(spec: &str) -> &'static [&'static str] {
    match spec {
        "aether-action-receipt/0.1"
        | "aether-action-receipt/0.2"
        | "aether-action-receipt/0.3"
        | "aether-action-receipt/0.4"
        | "aether-action-receipt/1.0" => &["issued_at", "proof", "signature"],
        "aether-usage-receipt/0.1" | "aether-verification-receipt/0.1" => &["proof", "signature"],
        _ => &["proof", "signature"],
    }
}

/// Limits applied to a single document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_depth: usize,
    pub max_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_depth: MAX_DEPTH,
            max_bytes: MAX_BYTES,
        }
    }
}

/// What the verifier knows besides the document.
#[derive(Debug, Clone, Default)]
pub struct CheckOptions<'a> {
    /// Issuer public key, 64 hex characters (`0x` allowed).
    pub public_key_hex: Option<&'a str>,
    /// When set, a signature from another `key_id` is a defect.
    pub expected_key_id: Option<&'a str>,
    /// Refuse a receipt without a signature. Off by default: an unsigned receipt
    /// still proves integrity, not authorship.
    pub require_signature: bool,
    /// Refuse a receipt without `proof`. On by default.
    pub require_proof: bool,
    pub limits: Limits,
}

impl<'a> CheckOptions<'a> {
    pub fn with_key(public_key_hex: &'a str) -> Self {
        Self {
            public_key_hex: Some(public_key_hex),
            ..Self::default()
        }
    }
}

/// The outcome of a check. `problems` is empty exactly when `ok()` is true.
#[derive(Debug, Clone, Default)]
pub struct CheckReport {
    pub spec: Option<String>,
    pub profile: Option<Profile>,
    /// Digest of the canonical form under the profile's scope, when computable.
    pub digest: Option<String>,
    pub problems: Vec<Problem>,
}

impl CheckReport {
    pub fn ok(&self) -> bool {
        self.problems.is_empty()
    }

    pub fn codes(&self) -> Vec<&'static str> {
        self.problems
            .iter()
            .map(|problem| problem.code.as_str())
            .collect()
    }

    pub fn has(&self, code: ProblemCode) -> bool {
        self.problems.iter().any(|problem| problem.code == code)
    }
}

/// Check a raw document. Size and duplicate keys are visible only in bytes.
///
/// Duplicate-key detection compares keys as written; `"\u0061"` and `"a"` are
/// different at this layer. Producers MUST NOT escape ASCII keys
/// (`spec/evidence-canon-v1.md` §4).
pub fn check_json(raw: &str, options: &CheckOptions<'_>) -> CheckReport {
    let mut problems = Vec::new();

    if raw.len() > options.limits.max_bytes {
        problems.push(Problem::new(
            ProblemCode::LimitSize,
            format!(
                "document is {} bytes, limit is {}",
                raw.len(),
                options.limits.max_bytes
            ),
        ));
    }
    if let Some(key) = find_duplicate_key(raw) {
        problems.push(Problem::at(
            ProblemCode::CanonDuplicateKey,
            "$",
            format!("object key {key:?} appears more than once"),
        ));
    }

    match serde_json::from_str::<Value>(raw) {
        Ok(document) => {
            let mut report = check_value(&document, options);
            problems.append(&mut report.problems);
            CheckReport { problems, ..report }
        }
        Err(error) => {
            problems.insert(
                0,
                Problem::new(ProblemCode::JsonInvalid, format!("invalid JSON: {error}")),
            );
            CheckReport {
                problems,
                ..CheckReport::default()
            }
        }
    }
}

/// Check an already parsed document. Duplicate keys and byte size are not
/// observable here; use [`check_json`] when the original bytes are available.
pub fn check_value(document: &Value, options: &CheckOptions<'_>) -> CheckReport {
    let mut report = CheckReport {
        spec: document
            .get("spec")
            .and_then(Value::as_str)
            .map(str::to_string),
        profile: Some(detect_profile(document)),
        ..CheckReport::default()
    };
    let mut problems = Vec::new();

    // 2. Canonical rules.
    if depth_of(document) > options.limits.max_depth {
        problems.push(Problem::new(
            ProblemCode::LimitDepth,
            format!("nesting deeper than {} levels", options.limits.max_depth),
        ));
    }
    collect_number_range(document, &mut problems);
    match validate(document) {
        Ok(()) => {}
        Err(CanonicalError::FloatingPoint(path)) => problems.push(Problem::at(
            ProblemCode::CanonFloat,
            path,
            "floating point numbers are invalid in receipts (money is integer cents)",
        )),
        Err(CanonicalError::NonAsciiKey(path)) => problems.push(Problem::at(
            ProblemCode::CanonNonAsciiKey,
            path,
            "object keys must be ASCII",
        )),
    }

    // 3. Profile.
    let supported = match report.spec.as_deref() {
        None => {
            problems.push(Problem::new(
                ProblemCode::SpecMissing,
                "a receipt must name its profile in `spec`",
            ));
            None
        }
        Some(spec) if KNOWN_SPECS.contains(&spec) => Some(spec),
        Some(spec) => {
            problems.push(Problem::new(
                ProblemCode::SpecUnsupported,
                format!("unsupported spec {spec:?}; this verifier implements {KNOWN_SPECS:?}"),
            ));
            None
        }
    };

    // 4. Proof and digest.
    if let Some(spec) = supported {
        let canonical = canonical_bytes_without(document, digest_scope(spec));
        let digest = sha256_hex(&canonical);
        report.digest = Some(digest.clone());
        check_proof(document, &digest, options, &mut problems);
    }

    // 5. Members the profile defines, and the rules the frozen 1.x profile adds.
    if let Some(spec) = supported {
        if spec.starts_with("aether-action-receipt/") {
            check_known_members(document, spec, &mut problems);
        }
        if spec == "aether-action-receipt/1.0" {
            check_members(document, &mut problems);
        }
    }

    // 6. Signature.
    check_signature(document, options, &mut problems);

    report.problems = problems;
    report
}

fn check_proof(
    document: &Value,
    digest: &str,
    options: &CheckOptions<'_>,
    problems: &mut Vec<Problem>,
) {
    let proof = match document.get("proof") {
        None | Some(Value::Null) => {
            if options.require_proof {
                problems.push(Problem::new(
                    ProblemCode::ProofMissing,
                    "proof is absent; an executed action carries one",
                ));
            }
            return;
        }
        Some(Value::Object(proof)) => proof,
        Some(_) => {
            problems.push(Problem::new(
                ProblemCode::ProofMissing,
                "proof must be an object",
            ));
            return;
        }
    };

    match proof.get("alg").and_then(Value::as_str) {
        Some("sha256") => {}
        Some(other) => problems.push(Problem::new(
            ProblemCode::ProofAlg,
            format!("proof.alg {other:?} is not sha256"),
        )),
        None => problems.push(Problem::new(ProblemCode::ProofAlg, "proof.alg is missing")),
    }

    if let Some(canon) = proof.get("canon").and_then(Value::as_str) {
        if canon != crate::CANONICAL_VERSION {
            problems.push(Problem::new(
                ProblemCode::ProofCanon,
                format!("proof.canon {canon:?} is not {}", crate::CANONICAL_VERSION),
            ));
        }
    }

    match proof.get("hash").and_then(Value::as_str) {
        Some(hash) if is_sha256_hex(hash) => {
            if !matches(hash, digest) {
                problems.push(Problem::new(
                    ProblemCode::DigestMismatch,
                    "proof.hash does not match the canonical form",
                ));
            }
        }
        Some(_) => problems.push(Problem::new(
            ProblemCode::ProofHash,
            "proof.hash must be 64 hex characters",
        )),
        None => problems.push(Problem::new(
            ProblemCode::ProofHash,
            "proof.hash is missing",
        )),
    }
}

/// Identity methods this verifier can resolve. `did:key` is the recommended form;
/// the list is deliberately short and explicit, because an unknown method must be
/// refused (`E_ACTOR_METHOD_UNSUPPORTED`) rather than guessed.
const SUPPORTED_AGENT_ID_METHODS: &[&str] = &["did:key"];

/// A minimal URI test: a scheme, then something, and no whitespace.
///
/// Deliberately not an RFC 3986 parser: the profile needs "is this a URI at all",
/// not "is this URI routable".
fn is_uri(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once(':') else {
        return false;
    };
    !scheme.is_empty()
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.')
        && !rest.is_empty()
        && !value.contains(char::is_whitespace)
}

/// Members each action-receipt profile defines, top level.
///
/// `ext` is present in every list and is never descended into: it is the extension
/// point and carries arbitrary JSON by design.
const ACTION_RECEIPT_TOP: &[&str] = &[
    "spec",
    "task_id",
    "action_id",
    "actor",
    "intent",
    "policy",
    "journal",
    "issued_at",
    "proof",
    "human_decision",
    "evidence_refs",
    "signature",
    "ext",
];

fn unknown_members(
    object: &serde_json::Map<String, Value>,
    allowed: &[&str],
    path: &str,
    problems: &mut Vec<Problem>,
) {
    for key in object.keys() {
        if !allowed.contains(&key.as_str()) {
            problems.push(Problem::at(
                ProblemCode::MemberUnknown,
                format!("{path}.{key}"),
                format!("{key:?} is not defined by this profile; put it in `ext`"),
            ));
        }
    }
}

/// Refuse a document that carries a member the profile does not define.
///
/// The rule exists because the digest covers the document, not a projection of it
/// (`spec/action-receipt-v1.0.md` §5.1): an undefined member changes the digest for
/// one implementation and not for another, which makes the same receipt produce two
/// different digests. Two reference implementations of v0.1 disagreed exactly here,
/// and agreed on every published vector only because no vector carried one.
fn check_known_members(document: &Value, spec: &str, problems: &mut Vec<Problem>) {
    let v10 = spec == "aether-action-receipt/1.0";

    let mut top: Vec<&str> = ACTION_RECEIPT_TOP.to_vec();
    if v10 {
        top.push("links");
    }
    if let Some(object) = document.as_object() {
        unknown_members(object, &top, "$", problems);
    }

    let mut actor = vec!["agent", "org"];
    let mut intent = vec![
        "action",
        "target",
        "amount_cents",
        "effect",
        "basis",
        "idempotency_key",
    ];
    let mut policy = vec!["id", "version", "verdict", "rule"];
    if v10 {
        actor.extend(["agent_id", "agent_id_method"]);
        intent.push("idempotency_key_sha256");
        policy.extend(["rule_id", "rule_text_sha256"]);
    }

    // `links` is profile-gated, so it is handled separately rather than hidden
    // inside this array.
    let nested: [(&str, &[&str]); 6] = [
        ("actor", &actor),
        ("intent", &intent),
        ("policy", &policy),
        ("human_decision", &["by", "at", "decision", "note"]),
        ("proof", &["alg", "canon", "hash"]),
        ("signature", &["alg", "key_id", "value"]),
    ];
    for (member, allowed) in nested {
        if let Some(object) = document.get(member).and_then(Value::as_object) {
            unknown_members(object, allowed, &format!("$.{member}"), problems);
        }
    }
    if v10 {
        if let Some(object) = document.get("links").and_then(Value::as_object) {
            unknown_members(
                object,
                &["delegation_sha256", "approval_sha256", "execution_sha256"],
                "$.links",
                problems,
            );
        }
    }

    if let Some(entries) = document.get("journal").and_then(Value::as_array) {
        for (index, entry) in entries.iter().enumerate() {
            if let Some(object) = entry.as_object() {
                unknown_members(
                    object,
                    &["agent", "attempt", "status", "reason"],
                    &format!("$.journal[{index}]"),
                    problems,
                );
            }
        }
    }
}

/// Member rules of the frozen 1.x profile (`spec/action-receipt-v1.0.md` §4).
///
/// Applied only to `aether-action-receipt/1.0`: earlier profiles predate these
/// members, and a member that is absent cannot break its own rule.
fn check_members(document: &Value, problems: &mut Vec<Problem>) {
    let intent = document.get("intent");
    let key = intent
        .and_then(|value| value.get("idempotency_key"))
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty());
    let key_hash = intent
        .and_then(|value| value.get("idempotency_key_sha256"))
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty());

    if key.is_none() && key_hash.is_none() {
        problems.push(Problem::at(
            ProblemCode::IntentKeyMissing,
            "$.intent",
            "one of idempotency_key or idempotency_key_sha256 is required",
        ));
    }
    if let Some(hash) = key_hash {
        if !is_sha256_hex(hash) {
            problems.push(Problem::at(
                ProblemCode::IntentKeyHash,
                "$.intent.idempotency_key_sha256",
                "the idempotency key hash must be 64 hex characters",
            ));
        }
    }

    if let Some(rule_hash) = document
        .get("policy")
        .and_then(|value| value.get("rule_text_sha256"))
        .and_then(Value::as_str)
    {
        if !is_sha256_hex(rule_hash) {
            problems.push(Problem::at(
                ProblemCode::PolicyRuleHash,
                "$.policy.rule_text_sha256",
                "the rule text hash must be 64 hex characters",
            ));
        }
    }

    if let Some(agent_id) = document
        .get("actor")
        .and_then(|value| value.get("agent_id"))
        .and_then(Value::as_str)
    {
        if !is_uri(agent_id) {
            problems.push(Problem::at(
                ProblemCode::ActorId,
                "$.actor.agent_id",
                "actor.agent_id must be a URI",
            ));
        } else if let Some(method) = document
            .get("actor")
            .and_then(|value| value.get("agent_id_method"))
            .and_then(Value::as_str)
        {
            if !SUPPORTED_AGENT_ID_METHODS.contains(&method) {
                problems.push(Problem::at(
                    ProblemCode::ActorMethodUnsupported,
                    "$.actor.agent_id_method",
                    format!("unsupported agent id method {method:?}"),
                ));
            }
        }
    }

    if let Some(links) = document.get("links").and_then(Value::as_object) {
        for (name, value) in links {
            if !value.as_str().map(is_sha256_hex).unwrap_or(false) {
                problems.push(Problem::at(
                    ProblemCode::LinksMismatch,
                    format!("$.links.{name}"),
                    "a link must be a 64-hex-digit digest of the referenced artifact",
                ));
            }
        }
    }
}

fn check_signature(document: &Value, options: &CheckOptions<'_>, problems: &mut Vec<Problem>) {
    let signature = match document.get("signature") {
        None | Some(Value::Null) => {
            if options.require_signature {
                problems.push(Problem::new(
                    ProblemCode::SigMissing,
                    "signature is required by policy and absent",
                ));
            }
            return;
        }
        Some(Value::Object(signature)) => signature,
        Some(_) => {
            problems.push(Problem::new(
                ProblemCode::SigInvalid,
                "signature must be an object",
            ));
            return;
        }
    };

    let alg = signature.get("alg").and_then(Value::as_str).unwrap_or("");
    if alg != "ed25519" {
        problems.push(Problem::new(
            ProblemCode::SigAlg,
            format!("signature.alg {alg:?} is not ed25519"),
        ));
        return;
    }

    let key_id = signature
        .get("key_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    let value = signature.get("value").and_then(Value::as_str).unwrap_or("");

    let Some(key_hex) = options.public_key_hex else {
        problems.push(Problem::new(
            ProblemCode::KeyUnknown,
            format!("signature present (key_id {key_id:?}) but no issuer public key is configured"),
        ));
        return;
    };

    if let Some(expected) = options.expected_key_id {
        if key_id != expected {
            problems.push(Problem::new(
                ProblemCode::KeyMismatch,
                format!("signature key_id {key_id:?} is not the expected issuer {expected:?}"),
            ));
        }
    }

    let key = match parse_public_key(key_hex) {
        Ok(key) => key,
        Err(error) => {
            problems.push(Problem::new(
                ProblemCode::SigInvalid,
                format!("issuer public key is invalid: {error}"),
            ));
            return;
        }
    };

    let raw = match decode_signature(value) {
        Ok(raw) => raw,
        Err(error) => {
            problems.push(Problem::new(
                ProblemCode::SigInvalid,
                format!("signature does not decode: {error}"),
            ));
            return;
        }
    };

    let signed = canonical_bytes_without(document, &["signature"]);
    if let Err(error) = verify_raw(&key, &signed, &raw) {
        problems.push(Problem::new(ProblemCode::SigInvalid, error));
    }
}

fn is_sha256_hex(value: &str) -> bool {
    let trimmed = value.trim();
    let trimmed = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    trimmed.len() == 64 && trimmed.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn depth_of(value: &Value) -> usize {
    let mut deepest = 0;
    let mut stack = vec![(value, 1usize)];
    while let Some((value, depth)) = stack.pop() {
        deepest = deepest.max(depth);
        match value {
            Value::Array(items) => {
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            Value::Object(object) => {
                for item in object.values() {
                    stack.push((item, depth + 1));
                }
            }
            _ => {}
        }
    }
    deepest
}

fn collect_number_range(value: &Value, problems: &mut Vec<Problem>) {
    let mut stack = vec![value];
    while let Some(value) = stack.pop() {
        match value {
            Value::Array(items) => stack.extend(items.iter()),
            Value::Object(object) => stack.extend(object.values()),
            Value::Number(number) => {
                let out_of_range = match (number.as_i64(), number.as_u64()) {
                    (_, Some(unsigned)) => i128::from(unsigned) > MAX_SAFE_INTEGER,
                    (Some(signed), None) => i128::from(signed).abs() > MAX_SAFE_INTEGER,
                    (None, None) => false, // floats are reported by `validate`
                };
                if out_of_range {
                    problems.push(Problem::new(
                        ProblemCode::CanonIntRange,
                        format!("integer {number} exceeds the safe range +-{MAX_SAFE_INTEGER}; encode it as a string"),
                    ));
                }
            }
            _ => {}
        }
    }
}

/// Find the first object key that appears twice in the raw bytes.
///
/// A duplicate key is an attack on a signature: two parsers may keep different
/// occurrences and produce different canonical bytes from the same file.
pub fn find_duplicate_key(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut stack: Vec<Option<HashSet<String>>> = Vec::new();
    let mut index = 0;

    while index < bytes.len() {
        match bytes[index] {
            b'{' => {
                stack.push(Some(HashSet::new()));
                index += 1;
            }
            b'[' => {
                stack.push(None);
                index += 1;
            }
            b'}' | b']' => {
                stack.pop();
                index += 1;
            }
            b'"' => {
                let (text, next) = read_string(raw, index);
                let mut after = next;
                while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                    after += 1;
                }
                if after < bytes.len() && bytes[after] == b':' {
                    if let Some(Some(keys)) = stack.last_mut() {
                        if !keys.insert(text.clone()) {
                            return Some(text);
                        }
                    }
                }
                index = next;
            }
            _ => index += 1,
        }
    }
    None
}

/// Read a JSON string starting at `start` (which must be `"`).
/// Returns the raw inner text and the index just past the closing quote.
fn read_string(raw: &str, start: usize) -> (String, usize) {
    let bytes = raw.as_bytes();
    let mut index = start + 1;
    let mut escaped = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if escaped {
            escaped = false;
            index += 1;
            continue;
        }
        match byte {
            b'\\' => {
                escaped = true;
                index += 1;
            }
            b'"' => return (raw[start + 1..index].to_string(), index + 1),
            _ => index += 1,
        }
    }
    (raw[start + 1..].to_string(), bytes.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn action_receipt() -> Value {
        json!({
            "spec": "aether-action-receipt/0.1",
            "task_id": 1,
            "action_id": "act-1",
            "actor": {"agent": "a", "org": "o"},
            "intent": {
                "action": "issue_credit",
                "target": "order-1",
                "amount_cents": 100,
                "effect": "irreversible",
                "basis": [],
                "idempotency_key": "k"
            },
            "policy": {"id": "p", "version": "v1", "verdict": "allow", "rule": "r"},
            "journal": [],
            "issued_at": "2026-11-26T00:00:00Z"
        })
    }

    fn seal(receipt: &mut Value, seed: &str) -> String {
        let digest = sha256_hex(&canonical_bytes_without(
            receipt,
            digest_scope("aether-action-receipt/0.1"),
        ));
        receipt["proof"] =
            json!({"alg": "sha256", "canon": crate::CANONICAL_VERSION, "hash": digest});
        let signer = crate::Signer::from_hex_seed("k1", seed).expect("signer");
        let signature = signer.sign_bytes(&canonical_bytes_without(receipt, &["signature"]));
        receipt["signature"] = json!({"alg": "ed25519", "key_id": "k1", "value": signature});
        signer.public_hex()
    }

    #[test]
    fn a_sealed_receipt_passes() {
        let mut receipt = action_receipt();
        let key = seal(&mut receipt, &"11".repeat(32));
        let report = check_value(&receipt, &CheckOptions::with_key(&key));
        assert!(report.ok(), "{:?}", report.problems);
        assert_eq!(report.spec.as_deref(), Some("aether-action-receipt/0.1"));
        assert_eq!(report.profile, Some(Profile::ActionReceiptV01));
    }

    #[test]
    fn a_float_is_rejected_even_when_it_could_be_signed() {
        let mut receipt = action_receipt();
        receipt["intent"]["amount_cents"] = json!(1.5);
        let report = check_value(&receipt, &CheckOptions::default());
        assert!(report.has(ProblemCode::CanonFloat), "{:?}", report.problems);
    }

    #[test]
    fn an_unknown_spec_is_unsupported_not_generic() {
        let mut receipt = action_receipt();
        receipt["spec"] = json!("aether-action-receipt/9.9");
        let report = check_value(&receipt, &CheckOptions::default());
        assert!(report.has(ProblemCode::SpecUnsupported));
        assert!(report.digest.is_none());
    }

    #[test]
    fn a_foreign_canonicalisation_is_reported() {
        let mut receipt = action_receipt();
        let digest = sha256_hex(&canonical_bytes_without(
            &receipt,
            digest_scope("aether-action-receipt/0.1"),
        ));
        receipt["proof"] = json!({"alg": "sha256", "canon": "evidence-core/2", "hash": digest});
        let report = check_value(&receipt, &CheckOptions::default());
        assert!(report.has(ProblemCode::ProofCanon));
    }

    #[test]
    fn duplicate_keys_are_found_in_raw_bytes() {
        assert_eq!(
            find_duplicate_key(r#"{"a":1,"b":{"c":2,"c":3}}"#),
            Some("c".to_string())
        );
        assert_eq!(find_duplicate_key(r#"{"a":1,"b":{"c":2}}"#), None);
        assert_eq!(find_duplicate_key(r#"[{"a":1},{"a":2}]"#), None);
        assert!(find_duplicate_key(r#"{"a\"b":1,"a\"b":2}"#).is_some());
        // A string value that looks like a key is not a key.
        assert_eq!(find_duplicate_key(r#"{"a":"b:c","d":1}"#), None);
    }

    #[test]
    fn integers_above_the_js_safe_range_are_rejected() {
        let mut receipt = action_receipt();
        receipt["task_id"] = json!(9_007_199_254_740_992u64);
        let report = check_value(&receipt, &CheckOptions::default());
        assert!(
            report.has(ProblemCode::CanonIntRange),
            "{:?}",
            report.problems
        );
    }

    #[test]
    fn deep_nesting_is_rejected_without_overflow() {
        let mut value = json!(0);
        for _ in 0..(MAX_DEPTH + 2) {
            value = json!([value]);
        }
        let report = check_value(&value, &CheckOptions::default());
        assert!(report.has(ProblemCode::LimitDepth));
    }

    #[test]
    fn invalid_json_is_reported_once() {
        let report = check_json("{\"a\":", &CheckOptions::default());
        assert!(report.has(ProblemCode::JsonInvalid));
        assert_eq!(report.codes().len(), 1);
    }
}
