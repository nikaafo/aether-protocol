use std::sync::Arc;

use axum::{
    body::Body,
    extract::{Path, State},
    http::{Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use serde::Deserialize;
use serde_json::json;
use tower_http::{cors::CorsLayer, trace::TraceLayer};

use crate::checkpoint::Checkpoint;
use crate::checkpoint_service::CheckpointService;
use crate::domain::*;
use crate::identity::{IdentityError, IdentityVerifier};
use crate::store::{profiles, ProofStore, Store, StoreError};
use crate::transparency::TransparencyReceipt;

pub struct App {
    pub store: Arc<dyn ProofStore>,
    pub identity: Option<Arc<IdentityVerifier>>,
    pub checkpoints: Option<Arc<CheckpointService>>,
}

pub fn router(store: Store) -> Router {
    router_with(Arc::new(store))
}

pub fn router_with(store: Arc<dyn ProofStore>) -> Router {
    router_with_identity(store, None)
}

pub fn router_with_identity(
    store: Arc<dyn ProofStore>,
    identity: Option<Arc<IdentityVerifier>>,
) -> Router {
    router_with_checkpoints(store, identity, None)
}

pub fn router_with_checkpoints(
    store: Arc<dyn ProofStore>,
    identity: Option<Arc<IdentityVerifier>>,
    checkpoints: Option<Arc<CheckpointService>>,
) -> Router {
    let state = Arc::new(App {
        store,
        identity,
        checkpoints,
    });
    Router::new()
        .route("/health", get(health))
        .route("/v1/profiles", get(list_profiles))
        .route("/v1/proofs", get(list_proofs).post(create_proof))
        .route("/v1/proofs/:id", get(get_proof))
        .route("/v1/proofs/:id/attest", post(attest))
        .route("/v1/proofs/:id/verify", get(verify_proof))
        .route("/v1/proofs/:id/timestamp", post(timestamp_proof))
        .route("/v1/usage", get(usage))
        .route("/v1/registry", get(registry))
        .route("/v1/registry/:id", get(registry_item))
        .route("/v1/verify", post(verify_by_id))
        .route("/v1/verify/:id", get(verify_public))
        .route("/v1/checkpoint", get(get_checkpoint))
        .route("/v1/checkpoint/inclusion/:id", get(get_inclusion))
        .with_state(state.clone())
        .layer(middleware::from_fn_with_state(state, auth))
        .layer(TraceLayer::new_for_http())
        .layer(CorsLayer::permissive())
}

fn bearer(headers: &axum::http::HeaderMap) -> Option<String> {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            value
                .trim()
                .strip_prefix("Bearer ")
                .unwrap_or(value)
                .trim()
                .to_string()
        })
        .filter(|value| !value.is_empty())
}

async fn auth(State(app): State<Arc<App>>, mut req: Request<Body>, next: Next) -> Response {
    let path = req.uri().path();
    let public = path == "/health"
        || path == "/v1/profiles"
        || path.starts_with("/v1/registry")
        || path.starts_with("/v1/verify")
        || path.starts_with("/v1/checkpoint");
    if public {
        return next.run(req).await;
    }
    let presented = bearer(req.headers()).unwrap_or_default();

    // Shared identity first. The offline key is only a fallback when the
    // operator asked for it; otherwise an unreachable identity fails closed.
    if let Some(identity) = app.identity.clone() {
        let verifier = identity.clone();
        let key = presented.clone();
        match tokio::task::spawn_blocking(move || verifier.verify(&key)).await {
            Ok(Ok(context)) => {
                req.extensions_mut().insert(context);
                return next.run(req).await;
            }
            Ok(Err(IdentityError::Rejected)) => {
                return ApiError::Unauthorized.into_response();
            }
            Ok(Err(IdentityError::Unreachable(error))) => {
                tracing::error!(%error, "identity introspection failed");
                if identity.fallback_local() {
                    if let Some(context) = app.store.authenticate_key(&presented).await {
                        req.extensions_mut().insert(context);
                        return next.run(req).await;
                    }
                    return ApiError::Unauthorized.into_response();
                }
                return ApiError::Unavailable("identity service is unreachable".into())
                    .into_response();
            }
            Err(error) => {
                tracing::error!(%error, "identity verifier task failed");
                return ApiError::Internal(error.to_string()).into_response();
            }
        }
    }

    match app.store.authenticate_key(&presented).await {
        Some(context) => {
            req.extensions_mut().insert(context);
            next.run(req).await
        }
        None => ApiError::Unauthorized.into_response(),
    }
}

async fn health() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok", "service": "proof-registry" }))
}

async fn list_profiles() -> Json<Vec<ProfileInfo>> {
    Json(profiles())
}

async fn create_proof(
    State(app): State<Arc<App>>,
    Extension(context): Extension<AuthContext>,
    Json(mut req): Json<CreateArtifact>,
) -> Result<(StatusCode, Json<Artifact>), ApiError> {
    req.org_id = context.org_id;
    let artifact = app.store.create(req).await.map_err(ApiError::from)?;
    let billing_org = artifact.org_id.clone();
    let billing =
        tokio::task::spawn_blocking(move || crate::billing::report_proof_usage(&billing_org)).await;
    if let Ok(Err(error)) = billing {
        tracing::warn!(%error, proof = %artifact.id, "Stripe usage report failed");
    }
    Ok((StatusCode::CREATED, Json(artifact)))
}

async fn list_proofs(
    State(app): State<Arc<App>>,
    Extension(context): Extension<AuthContext>,
) -> Json<Vec<Artifact>> {
    Json(app.store.list(&context.org_id, false).await)
}

async fn get_proof(
    State(app): State<Arc<App>>,
    Extension(context): Extension<AuthContext>,
    Path(id): Path<String>,
) -> Result<Json<Artifact>, ApiError> {
    let artifact = app
        .store
        .get(&id)
        .await
        .ok_or_else(|| ApiError::NotFound(id.clone()))?;
    if artifact.org_id != context.org_id {
        return Err(ApiError::NotFound(id));
    }
    Ok(Json(artifact))
}

async fn attest(
    State(app): State<Arc<App>>,
    Extension(context): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(req): Json<CreateAttestation>,
) -> Result<Json<Artifact>, ApiError> {
    let artifact = app
        .store
        .get(&id)
        .await
        .ok_or_else(|| ApiError::NotFound(id.clone()))?;
    if artifact.org_id != context.org_id {
        return Err(ApiError::NotFound(id));
    }
    Ok(Json(
        app.store.attest(&id, req).await.map_err(ApiError::from)?,
    ))
}

async fn verify_proof(
    State(app): State<Arc<App>>,
    Extension(context): Extension<AuthContext>,
    Path(id): Path<String>,
) -> Result<Json<VerificationReport>, ApiError> {
    let artifact = app
        .store
        .get(&id)
        .await
        .ok_or_else(|| ApiError::NotFound(id.clone()))?;
    if artifact.org_id != context.org_id {
        return Err(ApiError::NotFound(id));
    }
    Ok(Json(app.store.verify(&id).await.map_err(ApiError::from)?))
}

async fn usage(
    State(app): State<Arc<App>>,
    Extension(context): Extension<AuthContext>,
) -> Result<Json<Usage>, ApiError> {
    Ok(Json(
        app.store
            .usage(&context.org_id)
            .await
            .map_err(ApiError::from)?,
    ))
}

async fn timestamp_proof(
    State(app): State<Arc<App>>,
    Extension(context): Extension<AuthContext>,
    Path(id): Path<String>,
) -> Result<Json<Artifact>, ApiError> {
    let artifact = app
        .store
        .get(&id)
        .await
        .ok_or_else(|| ApiError::NotFound(id.clone()))?;
    if artifact.org_id != context.org_id {
        return Err(ApiError::NotFound(id));
    }
    let config = crate::timestamp::TimestampConfig::from_env()
        .ok_or_else(|| ApiError::Unavailable("TSA is not configured".into()))?;
    let digest = artifact.digest.clone();
    let timestamp =
        tokio::task::spawn_blocking(move || crate::timestamp::request(&digest, &config))
            .await
            .map_err(|error| ApiError::Internal(error.to_string()))?
            .map_err(ApiError::Upstream)?;
    Ok(Json(
        app.store
            .set_timestamp(&id, timestamp)
            .await
            .map_err(ApiError::from)?,
    ))
}

async fn registry(State(app): State<Arc<App>>) -> Json<Vec<Artifact>> {
    Json(app.store.public_registry().await)
}

async fn registry_item(
    State(app): State<Arc<App>>,
    Path(id): Path<String>,
) -> Result<Json<Artifact>, ApiError> {
    let artifact = app
        .store
        .get(&id)
        .await
        .ok_or_else(|| ApiError::NotFound(id.clone()))?;
    if !artifact.public || artifact.status == ArtifactStatus::Retracted {
        return Err(ApiError::NotFound("proof is not public".into()));
    }
    Ok(Json(artifact))
}

async fn verify_public(
    State(app): State<Arc<App>>,
    Path(id): Path<String>,
) -> Result<Json<VerificationReport>, ApiError> {
    let artifact = app
        .store
        .get(&id)
        .await
        .ok_or_else(|| ApiError::NotFound(id.clone()))?;
    if !artifact.public {
        return Err(ApiError::NotFound("proof is not public".into()));
    }
    Ok(Json(app.store.verify(&id).await.map_err(ApiError::from)?))
}

#[derive(Debug, Deserialize)]
pub struct VerifyRequest {
    pub proof_id: String,
}

async fn verify_by_id(
    State(app): State<Arc<App>>,
    Json(req): Json<VerifyRequest>,
) -> Result<Json<VerificationReport>, ApiError> {
    let artifact = app
        .store
        .get(&req.proof_id)
        .await
        .ok_or_else(|| ApiError::NotFound(req.proof_id.clone()))?;
    if !artifact.public {
        return Err(ApiError::NotFound("proof is not public".into()));
    }
    Ok(Json(
        app.store
            .verify(&artifact.id)
            .await
            .map_err(ApiError::from)?,
    ))
}

#[derive(Debug)]
pub enum ApiError {
    Invalid(String),
    NotFound(String),
    Conflict(String),
    QuotaExceeded(u64, u64),
    Internal(String),
    Unavailable(String),
    Upstream(String),
    Unauthorized,
}

impl From<StoreError> for ApiError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Invalid(message) => Self::Invalid(message),
            StoreError::NotFound(message) => Self::NotFound(message),
            StoreError::Conflict(message) => Self::Conflict(message),
            StoreError::QuotaExceeded(limit, used) => Self::QuotaExceeded(limit, used),
            StoreError::Internal(message) => Self::Internal(message),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Self::Invalid(message) => (StatusCode::BAD_REQUEST, "invalid_request", message),
            Self::NotFound(message) => (StatusCode::NOT_FOUND, "not_found", message),
            Self::Conflict(message) => (StatusCode::CONFLICT, "conflict", message),
            Self::QuotaExceeded(limit, used) => (
                StatusCode::PAYMENT_REQUIRED,
                "quota_exceeded",
                format!("proof quota exceeded: {used}/{limit}"),
            ),
            Self::Internal(message) => (StatusCode::INTERNAL_SERVER_ERROR, "internal", message),
            Self::Unavailable(message) => (StatusCode::SERVICE_UNAVAILABLE, "unavailable", message),
            Self::Upstream(message) => (StatusCode::BAD_GATEWAY, "upstream_error", message),
            Self::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "missing or invalid API key".into(),
            ),
        };
        (
            status,
            Json(json!({ "error": { "code": code, "message": message } })),
        )
            .into_response()
    }
}

async fn get_checkpoint(State(app): State<Arc<App>>) -> Result<Json<Checkpoint>, ApiError> {
    let service = app
        .checkpoints
        .clone()
        .ok_or_else(|| ApiError::Unavailable("checkpoint signing is not configured".into()))?;
    let artifacts = app.store.public_registry().await;
    Ok(Json(service.checkpoint(&artifacts)))
}

async fn get_inclusion(
    State(app): State<Arc<App>>,
    Path(id): Path<String>,
) -> Result<Json<TransparencyReceipt>, ApiError> {
    let service = app
        .checkpoints
        .clone()
        .ok_or_else(|| ApiError::Unavailable("checkpoint signing is not configured".into()))?;
    let artifacts = app.store.public_registry().await;
    service
        .inclusion(&artifacts, &id)
        .map(Json)
        .ok_or(ApiError::NotFound(id))
}
