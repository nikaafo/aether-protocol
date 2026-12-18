//! Postgres-backed proof registry (feature `postgres`).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::postgres::{PgPool, PgPoolOptions, PgRow};
use sqlx::Row;

use evidence_core::{canonical_bytes, parse_public_key, sha256_hex, verify_bytes};

use crate::domain::*;
use crate::store::{proof_limit, validate_create, verify_artifact, ProofStore, StoreError};
use crate::worm::WormStore;

pub struct PgStore {
    pool: PgPool,
    worm: Option<WormStore>,
}

impl PgStore {
    pub async fn connect(url: &str) -> Result<Self, String> {
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .connect(url)
            .await
            .map_err(|error| error.to_string())?;
        sqlx::migrate!()
            .run(&pool)
            .await
            .map_err(|error| error.to_string())?;
        let store = Self {
            pool,
            worm: WormStore::from_env(),
        };
        store.bootstrap_key().await?;
        Ok(store)
    }

    async fn bootstrap_key(&self) -> Result<(), String> {
        let Ok(key) = std::env::var("PLATFORM_API_KEY") else {
            return Ok(());
        };
        if key.trim().is_empty() {
            return Ok(());
        }
        let org = std::env::var("PLATFORM_ORG_ID").unwrap_or_else(|_| "org_demo".into());
        let hash = sha256_hex(key.as_bytes());
        let prefix: String = key.chars().take(8).collect();
        sqlx::query(
            "insert into proof_api_keys (id, org_id, name, prefix, hash, role)
             values ($1,$2,$3,$4,$5,'owner') on conflict (hash) do nothing",
        )
        .bind(format!("key_{}", &hash[..16]))
        .bind(&org)
        .bind("bootstrap")
        .bind(prefix)
        .bind(hash)
        .execute(&self.pool)
        .await
        .map_err(|error| error.to_string())?;
        Ok(())
    }

    async fn load_attestations(&self, artifact_id: &str) -> Result<Vec<Attestation>, StoreError> {
        let rows = sqlx::query(
            "select id, artifact_id, verifier, status, comment, key_id, public_key_hex,
                    signature, created_at
             from proof_attestations where artifact_id = $1 order by created_at asc",
        )
        .bind(artifact_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        Ok(rows.into_iter().map(attestation_from_row).collect())
    }

    async fn load_artifact(&self, row: PgRow) -> Result<Artifact, StoreError> {
        let id: String = row.get("id");
        let attestations = self.load_attestations(&id).await?;
        artifact_from_row(row, attestations)
    }
}

fn db(error: sqlx::Error) -> StoreError {
    StoreError::Invalid(format!("postgres: {error}"))
}

fn parse_artifact_status(value: &str) -> ArtifactStatus {
    match value {
        "attested" => ArtifactStatus::Attested,
        "verified" => ArtifactStatus::Verified,
        "disputed" => ArtifactStatus::Disputed,
        "retracted" => ArtifactStatus::Retracted,
        _ => ArtifactStatus::Claimed,
    }
}

fn parse_attestation_status(value: &str) -> AttestationStatus {
    match value {
        "verified" => AttestationStatus::Verified,
        _ => AttestationStatus::Disputed,
    }
}

fn artifact_from_row(row: PgRow, attestations: Vec<Attestation>) -> Result<Artifact, StoreError> {
    let profile: Profile = row
        .get::<String, _>("profile")
        .parse()
        .map_err(StoreError::Invalid)?;
    let status: String = row.get("status");
    let timestamp: Option<Value> = row.try_get("timestamp").unwrap_or(None);
    Ok(Artifact {
        id: row.get("id"),
        org_id: row.get("org_id"),
        profile,
        profile_version: row.get("profile_version"),
        subject_type: row.get("subject_type"),
        subject_id: row.get("subject_id"),
        public: row.get("public"),
        payload: row.get::<Value, _>("payload"),
        digest: row.get("digest"),
        signature: row.get("signature"),
        key_id: row.get("key_id"),
        public_key_hex: row.get("public_key_hex"),
        status: parse_artifact_status(&status),
        attestations,
        timestamp: timestamp.and_then(|value| serde_json::from_value(value).ok()),
        created_at: row.get::<DateTime<Utc>, _>("created_at"),
    })
}

fn attestation_from_row(row: PgRow) -> Attestation {
    let status: String = row.get("status");
    Attestation {
        id: row.get("id"),
        artifact_id: row.get("artifact_id"),
        verifier: row.get("verifier"),
        status: parse_attestation_status(&status),
        comment: row.get("comment"),
        key_id: row.get("key_id"),
        public_key_hex: row.get("public_key_hex"),
        signature: row.get("signature"),
        created_at: row.get("created_at"),
    }
}

#[async_trait]
impl ProofStore for PgStore {
    async fn authenticate_key(&self, presented: &str) -> Option<AuthContext> {
        self.authenticate_key_async(presented).await
    }

    async fn create(&self, req: CreateArtifact) -> Result<Artifact, StoreError> {
        let (profile, expected) = validate_create(&req)?;
        let used: i64 = sqlx::query_scalar(
            "select count(*) from proof_artifacts
             where org_id = $1 and created_at >= date_trunc('month', now())",
        )
        .bind(&req.org_id)
        .fetch_one(&self.pool)
        .await
        .map_err(db)?;
        let limit = proof_limit();
        if used as u64 >= limit {
            return Err(StoreError::QuotaExceeded(limit, used as u64));
        }
        let id = format!("proof_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(
            "insert into proof_artifacts
               (id, org_id, profile, profile_version, subject_type, subject_id, public,
                payload, digest, signature, key_id, public_key_hex, status)
             values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'claimed')",
        )
        .bind(&id)
        .bind(&req.org_id)
        .bind(profile.code())
        .bind(profile.code())
        .bind(&req.subject_type)
        .bind(if req.subject_id.trim().is_empty() {
            &id
        } else {
            &req.subject_id
        })
        .bind(req.public)
        .bind(&req.payload)
        .bind(&expected)
        .bind(&req.signature)
        .bind(&req.key_id)
        .bind(&req.public_key_hex)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        let artifact = self.get(&id).await.ok_or(StoreError::NotFound(id))?;
        if let Some(worm) = self.worm.clone() {
            let bytes = serde_json::to_vec(&artifact)
                .map_err(|error| StoreError::Internal(error.to_string()))?;
            let key = format!("proofs/{}.json", artifact.id);
            tokio::task::spawn_blocking(move || worm.put(&key, &bytes))
                .await
                .map_err(|error| StoreError::Internal(error.to_string()))?
                .map_err(StoreError::Internal)?;
        }
        Ok(artifact)
    }

    async fn get(&self, id: &str) -> Option<Artifact> {
        let row = sqlx::query("select * from proof_artifacts where id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .ok()??;
        self.load_artifact(row).await.ok()
    }

    async fn list(&self, org_id: &str, public_only: bool) -> Vec<Artifact> {
        let rows = if public_only {
            sqlx::query(
                "select * from proof_artifacts where public = true and status <> 'retracted'
                 order by created_at desc",
            )
            .fetch_all(&self.pool)
            .await
        } else {
            sqlx::query(
                "select * from proof_artifacts where org_id = $1 and status <> 'retracted'
                 order by created_at desc",
            )
            .bind(org_id)
            .fetch_all(&self.pool)
            .await
        };
        let Ok(rows) = rows else {
            return Vec::new();
        };
        let mut items = Vec::with_capacity(rows.len());
        for row in rows {
            if let Ok(artifact) = self.load_artifact(row).await {
                items.push(artifact);
            }
        }
        items
    }

    async fn public_registry(&self) -> Vec<Artifact> {
        self.list("public", true).await
    }

    async fn attest(&self, id: &str, req: CreateAttestation) -> Result<Artifact, StoreError> {
        let artifact = self.get(id).await.ok_or(StoreError::NotFound(id.into()))?;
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
        let body = serde_json::json!({
            "artifact_id": artifact.id,
            "digest": artifact.digest,
            "verifier": req.verifier,
            "status": req.status,
            "comment": req.comment,
        });
        let key = parse_public_key(&req.public_key_hex)
            .map_err(|error| StoreError::Invalid(format!("public_key_hex: {error}")))?;
        verify_bytes(&key, &canonical_bytes(&body), &req.signature).map_err(StoreError::Invalid)?;

        let attestation_id = format!("att_{}", uuid::Uuid::new_v4().simple());
        let status = match req.status {
            AttestationStatus::Verified => "verified",
            AttestationStatus::Disputed => "disputed",
        };
        let mut tx = self.pool.begin().await.map_err(db)?;
        sqlx::query("select set_config('app.org_id', $1, true)")
            .bind(&artifact.org_id)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        sqlx::query(
            "insert into proof_attestations
               (id, artifact_id, verifier, status, comment, key_id, public_key_hex, signature)
             values ($1,$2,$3,$4,$5,$6,$7,$8)",
        )
        .bind(&attestation_id)
        .bind(&artifact.id)
        .bind(&req.verifier)
        .bind(status)
        .bind(&req.comment)
        .bind(&req.key_id)
        .bind(&req.public_key_hex)
        .bind(&req.signature)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        let has_dispute: bool = sqlx::query_scalar(
            "select exists(select 1 from proof_attestations where artifact_id=$1 and status='disputed')",
        )
        .bind(&artifact.id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        let has_verified: bool = sqlx::query_scalar(
            "select exists(select 1 from proof_attestations where artifact_id=$1 and status='verified')",
        )
        .bind(&artifact.id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        let next = if has_dispute {
            "disputed"
        } else if has_verified {
            "verified"
        } else {
            "attested"
        };
        sqlx::query("update proof_artifacts set status=$2 where id=$1")
            .bind(&artifact.id)
            .bind(next)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)?;
        self.get(&artifact.id)
            .await
            .ok_or(StoreError::NotFound(artifact.id))
    }

    async fn verify(&self, id: &str) -> Result<VerificationReport, StoreError> {
        let artifact = self.get(id).await.ok_or(StoreError::NotFound(id.into()))?;
        Ok(verify_artifact(&artifact))
    }

    async fn set_timestamp(&self, id: &str, timestamp: Timestamp) -> Result<Artifact, StoreError> {
        let value = serde_json::to_value(&timestamp)
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        sqlx::query("update proof_artifacts set timestamp = $2 where id = $1")
            .bind(id)
            .bind(value)
            .execute(&self.pool)
            .await
            .map_err(db)?;
        self.get(id).await.ok_or(StoreError::NotFound(id.into()))
    }

    async fn usage(&self, org_id: &str) -> Result<Usage, StoreError> {
        let used: i64 = sqlx::query_scalar(
            "select count(*) from proof_artifacts
             where org_id = $1 and created_at >= date_trunc('month', now())",
        )
        .bind(org_id)
        .fetch_one(&self.pool)
        .await
        .map_err(db)?;
        Ok(Usage {
            org_id: org_id.into(),
            used: used as u64,
            limit: proof_limit(),
        })
    }
}

impl PgStore {
    pub async fn authenticate_key_async(&self, presented: &str) -> Option<AuthContext> {
        let hash = sha256_hex(presented.as_bytes());
        let mut tx = self.pool.begin().await.ok()?;
        sqlx::query("select set_config('app.api_key_auth', 'on', true)")
            .execute(&mut *tx)
            .await
            .ok()?;
        let row = sqlx::query(
            "select org_id, role from proof_api_keys where hash=$1 and revoked_at is null",
        )
        .bind(hash)
        .fetch_optional(&mut *tx)
        .await
        .ok()??;
        if let Err(error) = tx.commit().await {
            tracing::error!(%error, "proof api key commit");
        }
        Some(AuthContext {
            org_id: row.get("org_id"),
            role: row.get("role"),
            user_id: None,
            scopes: vec!["*".into()],
        })
    }
}
