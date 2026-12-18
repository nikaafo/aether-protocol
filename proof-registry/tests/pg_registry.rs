//! Postgres registry round-trip. Runs only with `TEST_DATABASE_URL` and
//! `--features postgres`.

#![cfg(feature = "postgres")]

use evidence_core::{canonical_bytes, canonical_bytes_without, Signer};
use proof_registry::domain::*;
use proof_registry::pg::PgStore;
use proof_registry::store::ProofStore;
use serde_json::json;

fn signer() -> Signer {
    Signer::from_hex_seed("issuer-pg", &"33".repeat(32)).unwrap()
}

fn request(org: &str) -> CreateArtifact {
    let payload = json!({"action":"issue_credit","amount_cents":42000});
    let skip = Profile::ActionReceiptV10.skip_fields();
    CreateArtifact {
        org_id: org.into(),
        subject_type: "action".into(),
        subject_id: "act_pg".into(),
        public: true,
        profile: "action-receipt/1.0".into(),
        signature: signer().sign_bytes_hex_prefixed(&canonical_bytes_without(&payload, skip)),
        payload,
        key_id: "issuer-pg".into(),
        public_key_hex: signer().public_hex(),
    }
}

#[tokio::test]
async fn pg_registry_create_attest_and_verify() {
    let url = match std::env::var("TEST_DATABASE_URL") {
        Ok(value) if !value.trim().is_empty() => value,
        _ => {
            eprintln!("skipping proof-registry Postgres test: TEST_DATABASE_URL is not set");
            return;
        }
    };
    let store = PgStore::connect(&url).await.expect("open PgStore");
    let org = format!("org_pg_{}", uuid::Uuid::new_v4().simple());
    let artifact = store.create(request(&org)).await.expect("create");
    assert_eq!(artifact.org_id, org);
    assert!(store.verify(&artifact.id).await.unwrap().valid);

    let verifier = Signer::from_hex_seed("verifier-pg", &"44".repeat(32)).unwrap();
    let body = json!({
        "artifact_id": artifact.id,
        "digest": artifact.digest,
        "verifier": "lab-pg",
        "status": AttestationStatus::Verified,
        "comment": "checked"
    });
    let attestation = CreateAttestation {
        verifier: "lab-pg".into(),
        status: AttestationStatus::Verified,
        comment: "checked".into(),
        key_id: "verifier-pg".into(),
        public_key_hex: verifier.public_hex(),
        signature: verifier.sign_bytes_hex_prefixed(&canonical_bytes(&body)),
    };
    let attested = store
        .attest(&artifact.id, attestation)
        .await
        .expect("attest");
    assert_eq!(attested.status, ArtifactStatus::Verified);
    assert_eq!(attested.attestations.len(), 1);
    assert!(store
        .public_registry()
        .await
        .iter()
        .any(|item| item.id == artifact.id));
}
