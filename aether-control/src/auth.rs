//! # Аутентификация control API: API-ключи, tenant-scope, CORS.
//!
//! Control plane — середина продукта: он объявляет и **исполняет** действия,
//! выдаёт журнал и receipt. Без auth любой, кто дотянулся до порта, обходит
//! ровно ту гарантию, которую продукт продаёт.
//!
//! Два режима (`CONTROL_AUTH_MODE`):
//!
//! * `none` — только для loopback (демо, локальные тесты): `ensure_bindable`
//!   не даст стартовать с ним на публичном адресе.
//! * `apikey` — каждый запрос обязан нести `Authorization: Bearer <key>`;
//!   ключ отображается в `org_id`. **Организация берётся из ключа**, а не из
//!   тела запроса (`orgId` в теле — подделка тенанта).
//!
//! Ключи сверяются постоянным временем (XOR-аккумулятор без раннего выхода),
//! причём сравниваются все ключи — иначе тайминг выдаёт позицию совпадения.
//!
//! ## Переменные окружения
//!
//! | Переменная | Смысл |
//! | --- | --- |
//! | `CONTROL_AUTH_MODE` | `none` (default) \| `apikey` |
//! | `CONTROL_API_KEYS` | JSON-объект `{"<key>": "<org_id>"}` или `{"<key>": {"org": "...", "role": "..."}}` |
//! | `CONTROL_CORS_ORIGINS` | origin через запятую; пусто = CORS закрыт |
//! | `CONTROL_RATE_LIMIT` | запросов в минуту на tenant (0 = выключено) |
//! | `CONTROL_MAX_BODY_BYTES` | лимит тела запроса (default 64 KiB) |
//! | `CONTROL_EDGE_AUTH_SECRET` | HMAC-секрет сессионных токенов `aether-edge` (`EDGE_AUTH_SECRET`); задан → `Authorization: Bearer <token>` из `/edge/auth/login` пускает именованного пользователя |
//! | `CONTROL_EDGE_ORG_ID` | организация для пользователей edge-сессии (default: `CONTROL_BOOTSTRAP_ORG` → `default`) |
//! | `CONTROL_OIDC_ISSUER` | issuer OIDC IdP; задан → `id_token` (RS256/ES256) в `Authorization: Bearer` пускает именованного пользователя (JWKS через discovery) |
//! | `CONTROL_OIDC_CLIENT_ID` | audience (`aud`) id_token — обязателен вместе с `CONTROL_OIDC_ISSUER` |
//! | `CONTROL_OIDC_ORG_ID` | организация для OIDC-пользователей (default: `CONTROL_EDGE_ORG_ID` → `default`) |
//! | `CONTROL_OIDC_ROLE_CLAIM` | claim с ролью (строка или массив): `admin`/`owner` → `admin`, иначе `developer` (default `role`) |

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::ratelimit::RateLimiter;

type HmacSha256 = Hmac<Sha256>;

const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024;
const DEFAULT_RATE_LIMIT_PER_MIN: u64 = 600;
const MIN_KEY_LEN: usize = 16;
/// Сколько живёт state браузерного OIDC-входа (секунды).
const OIDC_STATE_TTL_SECS: u64 = 600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    None,
    ApiKey,
}

impl AuthMode {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthMode::None => "none",
            AuthMode::ApiKey => "apikey",
        }
    }
}

/// Принципал запроса (после аутентификации).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthContext {
    pub org_id: String,
    pub role: String,
    /// Database key id when the request was authenticated by a stored key.
    pub key_id: Option<String>,
}

impl AuthContext {
    pub fn owner(org_id: impl Into<String>) -> Self {
        Self {
            org_id: org_id.into(),
            role: "owner".into(),
            key_id: None,
        }
    }

    pub fn is_owner(&self) -> bool {
        self.role == "owner"
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKey {
    pub value: String,
    pub org_id: String,
    pub role: String,
}

/// Ключ JWKS IdP (RSA `n/e` или EC P-256 `x/y`).
#[derive(Clone, Debug, Deserialize)]
pub struct OidcKey {
    pub kty: String,
    pub kid: Option<String>,
    pub alg: Option<String>,
    pub n: Option<String>,
    pub e: Option<String>,
    pub crv: Option<String>,
    pub x: Option<String>,
    pub y: Option<String>,
    #[serde(rename = "use")]
    pub key_use: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct OidcJwks {
    #[serde(default)]
    pub keys: Vec<OidcKey>,
}

/// OIDC IdP для именованных пользователей кабинета.
///
/// `id_token` (RS256/ES256) проверяется по JWKS провайдера:
/// `{issuer}/.well-known/openid-configuration` → `jwks_uri`. `iss`/`aud`/`exp`
/// проверяет `jsonwebtoken`; роль берётся из claim `role_claim` (строка или
/// массив): `admin`/`owner` → `admin`, иначе `developer`.
/// OIDC discovery-документ IdP (нужные поля).
#[derive(Clone, Debug, Deserialize)]
pub struct OidcDiscovery {
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

/// Одноразовое состояние authorization-code потока (state → nonce + PKCE verifier).
#[derive(Clone, Debug)]
pub struct OidcState {
    pub nonce: String,
    pub code_verifier: String,
    pub expires_at: u64,
}

#[derive(Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub audience: String,
    pub org_id: String,
    pub role_claim: String,
    /// Client secret для обмена кода (confidential client). Нужен только для
    /// браузерного входа; без него работает только проверка Bearer id_token.
    client_secret: Option<String>,
    /// redirect_uri, зарегистрированный у IdP.
    redirect_url: String,
    scopes: String,
    /// База discovery, если она отличается от `issuer` (тесты с mock-IdP).
    discovery_base: Option<String>,
    jwks: Arc<RwLock<Option<OidcJwks>>>,
    discovery: Arc<RwLock<Option<OidcDiscovery>>>,
    states: Arc<Mutex<HashMap<String, OidcState>>>,
}

impl OidcConfig {
    pub fn new(issuer: &str, audience: &str, org_id: &str) -> Self {
        Self {
            issuer: issuer.trim().trim_end_matches('/').to_string(),
            audience: audience.trim().to_string(),
            org_id: org_id.to_string(),
            role_claim: "role".to_string(),
            client_secret: None,
            redirect_url: String::new(),
            scopes: "openid email profile".to_string(),
            discovery_base: None,
            jwks: Arc::new(RwLock::new(None)),
            discovery: Arc::new(RwLock::new(None)),
            states: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn with_role_claim(mut self, claim: &str) -> Self {
        self.role_claim = claim.trim().to_string();
        self
    }

    /// Включить браузерный authorization-code поток (PKCE).
    pub fn with_client(mut self, client_secret: &str, redirect_url: &str) -> Self {
        self.client_secret = Some(client_secret.to_string());
        self.redirect_url = redirect_url.trim().to_string();
        self
    }

    pub fn with_scopes(mut self, scopes: &str) -> Self {
        self.scopes = scopes.trim().to_string();
        self
    }

    /// Где брать discovery (по умолчанию — `issuer`). Тестовый шов для mock-IdP.
    pub fn with_discovery_base(mut self, base: &str) -> Self {
        self.discovery_base = Some(base.trim().trim_end_matches('/').to_string());
        self
    }

    /// Готов ли браузерный вход (заданы client secret и redirect_url).
    pub fn browser_ready(&self) -> bool {
        self.client_secret
            .as_deref()
            .is_some_and(|secret| !secret.trim().is_empty())
            && !self.redirect_url.trim().is_empty()
    }

    /// Готовый JWKS (тесты / офлайн-конфигурация): discovery не запрашивается.
    pub fn with_jwks(self, jwks: OidcJwks) -> Self {
        *self.jwks.write().expect("jwks lock") = Some(jwks);
        self
    }

    async fn discovery(&self) -> Option<OidcDiscovery> {
        if let Some(found) = self.discovery.read().expect("discovery lock").clone() {
            return Some(found);
        }
        let base = self
            .discovery_base
            .clone()
            .unwrap_or_else(|| self.issuer.clone());
        let found = tokio::task::spawn_blocking(move || fetch_discovery(&base))
            .await
            .ok()?
            .ok()?;
        *self.discovery.write().expect("discovery lock") = Some(found.clone());
        Some(found)
    }

    async fn jwks(&self) -> Option<OidcJwks> {
        if let Some(jwks) = self.jwks.read().expect("jwks lock").clone() {
            return Some(jwks);
        }
        let discovery = self.discovery().await?;
        let uri = discovery.jwks_uri;
        let fetched = tokio::task::spawn_blocking(move || fetch_jwks_uri(&uri))
            .await
            .ok()?
            .ok()?;
        *self.jwks.write().expect("jwks lock") = Some(fetched.clone());
        Some(fetched)
    }

    /// Начать браузерный вход: state + nonce + PKCE S256 → URL IdP.
    pub async fn begin_flow(&self) -> Result<String, String> {
        if !self.browser_ready() {
            return Err(
                "OIDC browser login is not configured: set CONTROL_OIDC_CLIENT_SECRET and \
                 CONTROL_OIDC_REDIRECT_URL"
                    .into(),
            );
        }
        let discovery = self
            .discovery()
            .await
            .ok_or("OIDC discovery is unavailable")?;
        let state = random_hex(16);
        let nonce = random_hex(16);
        let code_verifier = random_hex(32);
        let code_challenge = pkce_challenge(&code_verifier);
        let expires_at = unix_now() + OIDC_STATE_TTL_SECS;
        self.states.lock().expect("oidc states lock").insert(
            state.clone(),
            OidcState {
                nonce: nonce.clone(),
                code_verifier,
                expires_at,
            },
        );
        Ok(authorize_url(
            &discovery.authorization_endpoint,
            &self.audience,
            &self.redirect_url,
            &self.scopes,
            &state,
            &nonce,
            &code_challenge,
        ))
    }

    /// Завершить вход: обменять `code` на `id_token`, проверить подпись, claims и nonce.
    pub async fn finish_flow(&self, code: &str, state: &str) -> Result<String, String> {
        let secret = self
            .client_secret
            .clone()
            .filter(|value| !value.trim().is_empty())
            .ok_or("OIDC browser login is not configured")?;
        if self.redirect_url.trim().is_empty() {
            return Err("OIDC browser login is not configured".into());
        }
        let saved = self
            .states
            .lock()
            .expect("oidc states lock")
            .remove(state)
            .ok_or("unknown or expired OIDC state")?;
        if saved.expires_at <= unix_now() {
            return Err("OIDC state expired".into());
        }
        let discovery = self
            .discovery()
            .await
            .ok_or("OIDC discovery is unavailable")?;
        let endpoint = discovery.token_endpoint;
        let client_id = self.audience.clone();
        let redirect_url = self.redirect_url.clone();
        let verifier = saved.code_verifier;
        let code = code.to_string();
        let token = tokio::task::spawn_blocking(move || {
            exchange_code(&endpoint, &client_id, &secret, &redirect_url, &code, &verifier)
        })
        .await
        .map_err(|error| error.to_string())??;
        let claims = self
            .verified_claims(&token)
            .await
            .ok_or("id_token was rejected")?;
        if claims.get("nonce").and_then(|value| value.as_str()) != Some(saved.nonce.as_str()) {
            return Err("id_token nonce does not match".into());
        }
        Ok(token)
    }

    /// Проверить id_token (RS256/ES256 по JWKS, `iss`/`aud`/`exp`) и вернуть claims.
    async fn verified_claims(&self, presented: &str) -> Option<serde_json::Value> {
        let header = jsonwebtoken::decode_header(presented).ok()?;
        let alg = match header.alg {
            Algorithm::RS256 => Algorithm::RS256,
            Algorithm::ES256 => Algorithm::ES256,
            _ => return None,
        };
        let jwks = self.jwks().await?;
        for key in &jwks.keys {
            if let (Some(kid), Some(key_kid)) = (header.kid.as_deref(), key.kid.as_deref()) {
                if kid != key_kid {
                    continue;
                }
            }
            if !matches!(key.alg.as_deref(), None | Some("RS256") | Some("ES256")) {
                continue;
            }
            if !matches!(key.key_use.as_deref(), None | Some("sig")) {
                continue;
            }
            let Ok(decoding) = oidc_decoding_key(key) else {
                continue;
            };
            let mut validation = Validation::new(alg);
            validation.set_audience(&[self.audience.as_str()]);
            validation.set_issuer(&[self.issuer.as_str()]);
            if let Ok(data) =
                jsonwebtoken::decode::<serde_json::Value>(presented, &decoding, &validation)
            {
                return Some(data.claims);
            }
        }
        None
    }
}

#[derive(Clone)]
pub struct AuthConfig {
    mode: AuthMode,
    keys: Vec<ApiKey>,
    origins: Vec<HeaderValue>,
    limiter: Arc<RateLimiter>,
    max_body_bytes: usize,
    /// Database-backed keys (PgStore or in-memory store).
    store: Option<Arc<dyn crate::store::ActionStore>>,
    /// HMAC-секрет сессионных токенов `aether-edge` (`EDGE_AUTH_SECRET`).
    /// Задан → Bearer-токен из `/edge/auth/login` принимается как именованный
    /// пользователь (иначе — только API-ключи).
    edge_auth_secret: Option<String>,
    /// Организация, в которую попадают пользователи edge-сессии.
    edge_org_id: String,
    /// OIDC IdP: `id_token` (RS256/ES256) пускает именованного пользователя.
    oidc: Option<OidcConfig>,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self::disabled()
    }
}

impl AuthConfig {
    /// Auth выключен: разрешено только на loopback (см. `ensure_bindable`).
    pub fn disabled() -> Self {
        Self {
            mode: AuthMode::None,
            keys: Vec::new(),
            origins: Vec::new(),
            limiter: Arc::new(RateLimiter::new(0, Duration::from_secs(60))),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            store: None,
            edge_auth_secret: None,
            edge_org_id: "default".to_string(),
            oidc: None,
        }
    }

    /// Один ключ на организацию (пилот, тесты).
    pub fn api_key(org_id: &str, key: &str) -> Self {
        Self::from_keys(
            vec![ApiKey {
                value: key.to_string(),
                org_id: org_id.to_string(),
                role: "owner".into(),
            }],
            Vec::new(),
            DEFAULT_RATE_LIMIT_PER_MIN,
        )
    }

    fn from_keys(keys: Vec<ApiKey>, origins: Vec<HeaderValue>, rate_limit: u64) -> Self {
        Self {
            mode: AuthMode::ApiKey,
            keys,
            origins,
            limiter: Arc::new(RateLimiter::new(rate_limit, Duration::from_secs(60))),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            store: None,
            edge_auth_secret: None,
            edge_org_id: "default".to_string(),
            oidc: None,
        }
    }

    /// Переопределить лимит запросов (0 = выключить) — тесты и пилоты.
    pub fn with_rate_limit(mut self, per_min: u64) -> Self {
        self.limiter = Arc::new(RateLimiter::new(per_min, Duration::from_secs(60)));
        self
    }

    /// Добавить ещё один ключ (несколько тенантов в одном процессе).
    pub fn with_key(mut self, org_id: &str, key: &str) -> Self {
        self.mode = AuthMode::ApiKey;
        self.keys.push(ApiKey {
            value: key.to_string(),
            org_id: org_id.to_string(),
            role: "owner".into(),
        });
        self
    }

    pub fn with_max_body_bytes(mut self, bytes: usize) -> Self {
        self.max_body_bytes = bytes;
        self
    }

    /// Attach the store used for database-backed API keys.
    pub fn with_store(mut self, store: Arc<dyn crate::store::ActionStore>) -> Self {
        self.store = Some(store);
        self
    }

    /// Принимать сессионные токены `aether-edge` (HMAC-SHA256, `EDGE_AUTH_SECRET`).
    ///
    /// Токен из `/edge/auth/login` (`sub` = email, `role`, `plan`, `iat`, `exp`)
    /// даёт именованного пользователя в `org_id`: роль `admin`/`owner` → `admin`,
    /// остальные → `developer`. Отзыв токена на edge in-memory и здесь не виден —
    /// срок жизни ограничен `exp`.
    pub fn with_edge_sessions(mut self, secret: &str, org_id: &str) -> Self {
        self.edge_auth_secret = Some(secret.to_string());
        self.edge_org_id = org_id.to_string();
        self
    }

    /// Resolve a presented secret: env keys → stored API keys → edge session token.
    ///
    /// The store path is what makes `/v1/api-keys` real: a key created in the
    /// cabinet authenticates on the next request, and a revoked key stops
    /// working immediately (the lookup only reads active rows).
    pub async fn authenticate_presented(&self, presented: &str) -> Option<AuthContext> {
        if let Some(key) = self.authenticate(presented) {
            return Some(AuthContext {
                org_id: key.org_id.clone(),
                role: key.role.clone(),
                key_id: None,
            });
        }
        if let Some(store) = self.store.as_ref() {
            match store.authenticate_api_key(presented).await {
                Ok(Some(principal)) => {
                    return Some(AuthContext {
                        org_id: principal.org_id,
                        role: principal.role,
                        key_id: Some(principal.key_id),
                    })
                }
                Ok(None) => {}
                Err(error) => tracing::warn!(%error, "api key lookup failed"),
            }
        }
        if let Some(ctx) = self.authenticate_edge_session(presented) {
            return Some(ctx);
        }
        self.authenticate_oidc(presented).await
    }

    /// Принимать OIDC IdP (`id_token` RS256/ES256 по JWKS провайдера).
    pub fn with_oidc(mut self, oidc: OidcConfig) -> Self {
        self.oidc = Some(oidc);
        self
    }

    /// Настройки OIDC (для браузерного входа `/v1/auth/oidc/*`).
    pub fn oidc(&self) -> Option<&OidcConfig> {
        self.oidc.as_ref()
    }

    /// Claims проверенного OIDC `id_token` (для `/v1/auth/me`).
    pub async fn oidc_profile(&self, presented: &str) -> Option<serde_json::Value> {
        self.oidc.as_ref()?.verified_claims(presented).await
    }

    /// OIDC `id_token`: именованный пользователь в `oidc.org_id`, роль из
    /// claim `role` (`admin`/`owner` → `admin`, остальное → `developer`).
    /// `iss`/`aud`/`exp` проверяет `jsonwebtoken`.
    async fn authenticate_oidc(&self, presented: &str) -> Option<AuthContext> {
        let oidc = self.oidc.as_ref()?;
        let claims = oidc.verified_claims(presented).await?;
        let sub = claims
            .get("sub")
            .and_then(|value| value.as_str())
            .unwrap_or_default();
        if sub.trim().is_empty() {
            return None;
        }
        let role = oidc_role(&claims, &oidc.role_claim);
        tracing::debug!(sub, role, "oidc id_token accepted");
        Some(AuthContext {
            org_id: oidc.org_id.clone(),
            role: role.to_string(),
            key_id: None,
        })
    }

    /// Сессионный токен `aether-edge`: подпись HMAC-SHA256 тем же секретом,
    /// что и на edge; `exp` проверяется по часам процесса.
    fn authenticate_edge_session(&self, presented: &str) -> Option<AuthContext> {
        let secret = self.edge_auth_secret.as_deref()?;
        let claims = verify_edge_token(presented, secret, unix_now()).ok()?;
        let role = match claims.role.as_deref() {
            Some("admin") | Some("owner") => "admin",
            _ => "developer",
        };
        tracing::debug!(sub = %claims.sub, role, "edge session accepted");
        Some(AuthContext {
            org_id: self.edge_org_id.clone(),
            role: role.to_string(),
            key_id: None,
        })
    }

    pub fn mode(&self) -> AuthMode {
        self.mode
    }

    pub fn origins(&self) -> &[HeaderValue] {
        &self.origins
    }

    pub fn limiter(&self) -> &RateLimiter {
        &self.limiter
    }

    pub fn max_body_bytes(&self) -> usize {
        self.max_body_bytes
    }

    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// Сверяет предъявленный ключ со всеми известными (constant-time).
    pub fn authenticate(&self, presented: &str) -> Option<&ApiKey> {
        let mut found: Option<&ApiKey> = None;
        for key in &self.keys {
            // Без раннего выхода: сравниваем все ключи, чтобы тайминг не
            // выдавал, на какой позиции совпало.
            if ct_eq(presented.as_bytes(), key.value.as_bytes()) {
                found = Some(key);
            }
        }
        found
    }

    /// Fail-closed: с выключенным auth нельзя слушать ничего, кроме loopback.
    ///
    /// Именно этот инвариант закрывает «деплой в филиале на `0.0.0.0`»:
    /// сервис падает на старте, а не отдаёт исполнение действий анониму.
    pub fn ensure_bindable(&self, addr: &str) -> Result<(), String> {
        let parsed: SocketAddr = addr
            .parse()
            .map_err(|_| format!("CONTROL_ADDR={addr} должен быть <ip>:<port>"))?;
        if self.mode == AuthMode::None && !parsed.ip().is_loopback() {
            return Err(format!(
                "CONTROL_AUTH_MODE=none запрещён на {addr}: без auth любой в сети может \
                 объявить и исполнить действие. Задайте CONTROL_AUTH_MODE=apikey и \
                 CONTROL_API_KEYS, либо слушайте 127.0.0.1."
            ));
        }
        Ok(())
    }

    /// Конфигурация из окружения. Ошибки — фатальные, с указанием переменной.
    pub fn from_env() -> Result<Self, String> {
        let raw_mode = std::env::var("CONTROL_AUTH_MODE").unwrap_or_else(|_| "none".into());
        let mode = match raw_mode.trim().to_ascii_lowercase().as_str() {
            "none" | "off" | "dev" => AuthMode::None,
            "apikey" | "api_key" | "api-key" => AuthMode::ApiKey,
            other => {
                return Err(format!(
                    "CONTROL_AUTH_MODE={other} неизвестен (none | apikey)"
                ))
            }
        };
        let origins = parse_origins(std::env::var("CONTROL_CORS_ORIGINS").ok())?;
        let max_body_bytes = env_usize("CONTROL_MAX_BODY_BYTES", DEFAULT_MAX_BODY_BYTES)?;

        if mode == AuthMode::None {
            let mut cfg = Self::disabled();
            cfg.max_body_bytes = max_body_bytes;
            return Ok(cfg);
        }

        let raw_keys = std::env::var("CONTROL_API_KEYS")
            .map_err(|_| "CONTROL_AUTH_MODE=apikey требует CONTROL_API_KEYS".to_string())?;
        let keys = parse_keys(&raw_keys)?;
        let rate_limit = env_u64("CONTROL_RATE_LIMIT", DEFAULT_RATE_LIMIT_PER_MIN)?;
        let mut cfg = Self::from_keys(keys, origins, rate_limit);
        cfg.max_body_bytes = max_body_bytes;
        // Именованные пользователи кабинета: сессионные токены aether-edge.
        if let Ok(secret) = std::env::var("CONTROL_EDGE_AUTH_SECRET") {
            let secret = secret.trim().to_string();
            if !secret.is_empty() {
                let org = std::env::var("CONTROL_EDGE_ORG_ID")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
                    .or_else(|| {
                        std::env::var("CONTROL_BOOTSTRAP_ORG")
                            .ok()
                            .filter(|v| !v.trim().is_empty())
                    })
                    .unwrap_or_else(|| "default".to_string());
                cfg.edge_auth_secret = Some(secret);
                cfg.edge_org_id = org;
            }
        }
        // OIDC IdP для именованных пользователей: id_token по JWKS провайдера.
        if let Ok(issuer) = std::env::var("CONTROL_OIDC_ISSUER") {
            let issuer = issuer.trim().to_string();
            if !issuer.is_empty() {
                let audience = std::env::var("CONTROL_OIDC_CLIENT_ID").map_err(|_| {
                    "CONTROL_OIDC_ISSUER задан — нужен CONTROL_OIDC_CLIENT_ID (audience)".to_string()
                })?;
                let org = std::env::var("CONTROL_OIDC_ORG_ID")
                    .ok()
                    .filter(|value| !value.trim().is_empty())
                    .unwrap_or_else(|| cfg.edge_org_id.clone());
                let mut oidc = OidcConfig::new(&issuer, &audience, &org);
                if let Ok(claim) = std::env::var("CONTROL_OIDC_ROLE_CLAIM") {
                    if !claim.trim().is_empty() {
                        oidc = oidc.with_role_claim(claim.trim());
                    }
                }
                if let Ok(secret) = std::env::var("CONTROL_OIDC_CLIENT_SECRET") {
                    let secret = secret.trim().to_string();
                    if !secret.is_empty() {
                        let redirect =
                            std::env::var("CONTROL_OIDC_REDIRECT_URL").unwrap_or_default();
                        oidc = oidc.with_client(&secret, redirect.trim());
                    }
                }
                if let Ok(scopes) = std::env::var("CONTROL_OIDC_SCOPES") {
                    if !scopes.trim().is_empty() {
                        oidc = oidc.with_scopes(scopes.trim());
                    }
                }
                cfg.oidc = Some(oidc);
            }
        }
        Ok(cfg)
    }
}

fn env_usize(name: &str, default: usize) -> Result<usize, String> {
    match std::env::var(name) {
        Ok(raw) => raw
            .trim()
            .parse()
            .map_err(|_| format!("{name}={raw} должен быть целым числом")),
        Err(_) => Ok(default),
    }
}

fn env_u64(name: &str, default: u64) -> Result<u64, String> {
    match std::env::var(name) {
        Ok(raw) => raw
            .trim()
            .parse()
            .map_err(|_| format!("{name}={raw} должен быть целым числом")),
        Err(_) => Ok(default),
    }
}

fn parse_origins(raw: Option<String>) -> Result<Vec<HeaderValue>, String> {
    let mut origins = Vec::new();
    for candidate in raw.unwrap_or_default().split(',') {
        let candidate = candidate.trim();
        if candidate.is_empty() {
            continue;
        }
        if candidate == "*" {
            return Err(
                "CONTROL_CORS_ORIGINS=* запрещён в apikey-режиме: перечислите origin явно".into(),
            );
        }
        let value = HeaderValue::from_str(candidate)
            .map_err(|_| format!("CONTROL_CORS_ORIGINS: некорректный origin {candidate}"))?;
        origins.push(value);
    }
    Ok(origins)
}

/// `{"sk_...": "org_acme"}` или `{"sk_...": {"org": "org_acme", "role": "owner"}}`.
fn parse_keys(raw: &str) -> Result<Vec<ApiKey>, String> {
    let parsed: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("CONTROL_API_KEYS не JSON: {e}"))?;
    let object = parsed
        .as_object()
        .ok_or_else(|| "CONTROL_API_KEYS должен быть объектом {key: org}".to_string())?;
    if object.is_empty() {
        return Err("CONTROL_API_KEYS пуст: нужен хотя бы один ключ".into());
    }

    let mut keys = Vec::with_capacity(object.len());
    for (value, spec) in object {
        if value.len() < MIN_KEY_LEN {
            return Err(format!(
                "ключ короче {MIN_KEY_LEN} символов — сгенерируйте `openssl rand -hex 24`"
            ));
        }
        let (org_id, role) = match spec {
            serde_json::Value::String(org) => (org.clone(), "owner".to_string()),
            serde_json::Value::Object(map) => {
                let org = map
                    .get("org")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "CONTROL_API_KEYS: у ключа нет поля org".to_string())?;
                let role = map.get("role").and_then(|v| v.as_str()).unwrap_or("owner");
                (org.to_string(), role.to_string())
            }
            _ => return Err("CONTROL_API_KEYS: значение — org_id либо {org, role}".to_string()),
        };
        if org_id.trim().is_empty() {
            return Err("CONTROL_API_KEYS: пустой org_id".into());
        }
        keys.push(ApiKey {
            value: value.clone(),
            org_id,
            role,
        });
    }
    Ok(keys)
}

/// Constant-time равенство: XOR-аккумулятор по всем байтам, без раннего выхода.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    acc == 0
}

fn bearer(headers: &header::HeaderMap) -> Option<String> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

/// Клеймы сессионного токена `aether-edge` (см. `aether-edge/src/auth.rs`).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct EdgeSessionClaims {
    /// Email пользователя.
    pub sub: String,
    pub plan: Option<String>,
    pub role: Option<String>,
    pub iat: u64,
    pub exp: u64,
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Проверяет сессионный токен `aether-edge`.
///
/// Формат: `base64url(header).base64url(payload).base64url(sig)`, где
/// `sig = HMAC-SHA256(secret, "header.payload")`, а `payload` — JSON с
/// `sub`/`plan`/`role`/`iat`/`exp` (`aether-edge/src/auth.rs`). Принимает
/// только `alg=HS256` и непустой `sub`; истёкший токен отклоняется.
pub fn verify_edge_token(token: &str, secret: &str, now: u64) -> Result<EdgeSessionClaims, String> {
    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("malformed token".into());
    };
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let header: serde_json::Value = engine
        .decode(header_b64)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or_else(|| "bad header".to_string())?;
    if header.get("alg").and_then(|v| v.as_str()) != Some("HS256") {
        return Err("unsupported alg (only HS256)".into());
    }
    let signature = engine
        .decode(sig_b64)
        .map_err(|_| "bad signature encoding".to_string())?;
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|_| "bad secret".to_string())?;
    mac.update(format!("{header_b64}.{payload_b64}").as_bytes());
    let expected = mac.finalize().into_bytes();
    if !ct_eq(&signature, expected.as_slice()) {
        return Err("signature mismatch".into());
    }
    let payload = engine
        .decode(payload_b64)
        .map_err(|_| "bad payload encoding".to_string())?;
    let claims: EdgeSessionClaims =
        serde_json::from_slice(&payload).map_err(|_| "bad payload".to_string())?;
    if claims.sub.trim().is_empty() {
        return Err("empty sub".into());
    }
    if claims.exp <= now {
        return Err("token expired".into());
    }
    Ok(claims)
}

/// OIDC discovery (`{base}/.well-known/openid-configuration`). Блокирующий ureq.
fn fetch_discovery(base: &str) -> Result<OidcDiscovery, String> {
    let base = base.trim_end_matches('/');
    let discovery_url = format!("{base}/.well-known/openid-configuration");
    ureq::get(&discovery_url)
        .timeout(std::time::Duration::from_secs(10))
        .call()
        .map_err(|error| format!("OIDC discovery {discovery_url}: {error}"))?
        .into_json::<OidcDiscovery>()
        .map_err(|error| format!("OIDC discovery JSON: {error}"))
}

/// JWKS по `jwks_uri`. Блокирующий ureq.
fn fetch_jwks_uri(jwks_uri: &str) -> Result<OidcJwks, String> {
    ureq::get(jwks_uri)
        .timeout(std::time::Duration::from_secs(10))
        .call()
        .map_err(|error| format!("JWKS {jwks_uri}: {error}"))?
        .into_json::<OidcJwks>()
        .map_err(|error| format!("JWKS JSON: {error}"))
}

fn random_hex(bytes: usize) -> String {
    use rand::RngCore;
    let mut buffer = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buffer);
    hex::encode(buffer)
}

/// PKCE S256: `base64url(sha256(code_verifier))`.
fn pkce_challenge(code_verifier: &str) -> String {
    let digest = Sha256::digest(code_verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}

fn percent_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn authorize_url(
    endpoint: &str,
    client_id: &str,
    redirect_url: &str,
    scopes: &str,
    state: &str,
    nonce: &str,
    code_challenge: &str,
) -> String {
    let separator = if endpoint.contains('?') { '&' } else { '?' };
    format!(
        "{endpoint}{separator}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}\
         &nonce={}&code_challenge={}&code_challenge_method=S256",
        percent_encode(client_id),
        percent_encode(redirect_url),
        percent_encode(scopes),
        percent_encode(state),
        percent_encode(nonce),
        percent_encode(code_challenge),
    )
}

/// Обмен authorization code на id_token (confidential client + PKCE).
fn exchange_code(
    endpoint: &str,
    client_id: &str,
    client_secret: &str,
    redirect_url: &str,
    code: &str,
    code_verifier: &str,
) -> Result<String, String> {
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_url),
        ("client_id", client_id),
        ("client_secret", client_secret),
        ("code_verifier", code_verifier),
    ]
    .iter()
    .map(|(key, value)| format!("{key}={}", percent_encode(value)))
    .collect::<Vec<_>>()
    .join("&");
    let body: serde_json::Value = ureq::post(endpoint)
        .timeout(std::time::Duration::from_secs(10))
        .set("content-type", "application/x-www-form-urlencoded")
        .send_string(&form)
        .map_err(|error| format!("OIDC token endpoint: {error}"))?
        .into_json()
        .map_err(|error| format!("OIDC token response: {error}"))?;
    body.get("id_token")
        .and_then(|value| value.as_str())
        .map(str::to_string)
        .ok_or_else(|| "OIDC token response has no id_token".to_string())
}

fn oidc_decoding_key(key: &OidcKey) -> Result<DecodingKey, String> {
    match key.kty.as_str() {
        "RSA" => {
            let (Some(n), Some(e)) = (key.n.as_deref(), key.e.as_deref()) else {
                return Err("RSA JWK без n/e".into());
            };
            DecodingKey::from_rsa_components(n, e).map_err(|error| format!("RSA JWK: {error}"))
        }
        "EC" => {
            let (Some(x), Some(y)) = (key.x.as_deref(), key.y.as_deref()) else {
                return Err("EC JWK без x/y".into());
            };
            if key.crv.as_deref() != Some("P-256") {
                return Err("EC JWK: поддерживается только curve P-256".into());
            }
            DecodingKey::from_ec_components(x, y).map_err(|error| format!("EC JWK: {error}"))
        }
        other => Err(format!("unsupported JWK kty={other}")),
    }
}

/// Роль из claim IdP: строка `admin`/`owner` или массив с ними → `admin`,
/// иначе `developer`.
fn oidc_role(claims: &serde_json::Value, claim: &str) -> &'static str {
    let admin = match claims.get(claim) {
        Some(serde_json::Value::String(role)) => matches!(role.as_str(), "admin" | "owner"),
        Some(serde_json::Value::Array(roles)) => roles
            .iter()
            .any(|role| matches!(role.as_str(), Some("admin" | "owner"))),
        _ => false,
    };
    if admin {
        "admin"
    } else {
        "developer"
    }
}

fn error_response(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(json!({ "error": { "code": code, "message": message } })),
    )
        .into_response()
}

/// Проверка ключа + tenant-лимит. `/health` и AuthZEN-метаданные намеренно
/// публичны: liveness-проба и PDP discovery не должны требовать секрета.
pub async fn require_api_key(
    State(auth): State<AuthConfig>,
    mut req: Request,
    next: Next,
) -> Response {
    if auth.mode() == AuthMode::None {
        return next.run(req).await;
    }
    let path = req.uri().path();
    if path == "/health"
        || path == "/.well-known/authzen-configuration"
        || path.starts_with("/v1/auth/oidc/")
        || path.starts_with("/v1/receipts/verify")
        || path.starts_with("/verify/")
        || path == "/.well-known/jwks.json"
        || path == "/v1/spec"
        || path == "/v1/plans"
        || path == "/v1/billing/stripe/webhook"
        || path == "/metrics"
    {
        // Public, but an optional key still identifies the caller so a paid
        // plan can unlock larger batches.
        if let Some(presented) = bearer(req.headers()) {
            if let Some(ctx) = auth.authenticate_presented(&presented).await {
                req.extensions_mut().insert(ctx);
            }
        }
        return next.run(req).await;
    }

    let Some(presented) = bearer(req.headers()) else {
        return error_response(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Authorization: Bearer <key> обязателен",
        );
    };
    let Some(ctx) = auth.authenticate_presented(&presented).await else {
        return error_response(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "неверный API-ключ",
        );
    };

    // Лимит на tenant, а не на ключ: у организации может быть несколько
    // агентов, и деградацию должен видеть один счётчик.
    if !auth.limiter().check(&ctx.org_id) {
        let mut resp = error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "превышен лимит запросов (CONTROL_RATE_LIMIT)",
        );
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        return resp;
    }

    req.extensions_mut().insert(ctx);
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "sk-control-test-0123456789";

    #[test]
    fn disabled_mode_is_not_bindable_outside_loopback() {
        let cfg = AuthConfig::disabled();
        assert!(cfg.ensure_bindable("127.0.0.1:8081").is_ok());
        assert!(cfg.ensure_bindable("[::1]:8081").is_ok());
        let err = cfg.ensure_bindable("0.0.0.0:8081").unwrap_err();
        assert!(
            err.contains("apikey"),
            "ошибка должна подсказывать режим: {err}"
        );
        assert!(cfg.ensure_bindable("10.0.0.5:8081").is_err());
    }

    #[test]
    fn apikey_mode_binds_any_address() {
        let cfg = AuthConfig::api_key("org_acme", KEY);
        assert!(cfg.ensure_bindable("0.0.0.0:8081").is_ok());
    }

    #[test]
    fn bad_addr_is_reported() {
        let cfg = AuthConfig::api_key("org_acme", KEY);
        assert!(cfg.ensure_bindable("localhost:8081").is_err());
    }

    #[test]
    fn key_resolves_to_its_own_org_only() {
        let cfg = AuthConfig::api_key("org_acme", KEY);
        let hit = cfg.authenticate(KEY).expect("ключ должен найтись");
        assert_eq!(hit.org_id, "org_acme");
        assert!(cfg.authenticate("sk-control-wrong-0000000000").is_none());
        assert!(cfg.authenticate("").is_none());
    }

    #[test]
    fn keys_are_parsed_from_json_object() {
        let keys = parse_keys(
            r#"{"sk-control-aaaaaaaaaaaaaaaa":"org_acme","sk-control-bbbbbbbbbbbbbbbb":{"org":"org_northwind","role":"viewer"}}"#,
        )
        .unwrap();
        assert_eq!(keys.len(), 2);
        assert!(keys
            .iter()
            .any(|k| k.org_id == "org_northwind" && k.role == "viewer"));
    }

    #[test]
    fn short_and_empty_key_sets_are_rejected() {
        assert!(parse_keys(r#"{"short":"org_acme"}"#).is_err());
        assert!(parse_keys("{}").is_err());
        assert!(parse_keys(r#"{"sk-control-aaaaaaaaaaaaaaaa":""}"#).is_err());
        assert!(parse_keys("not json").is_err());
        assert!(parse_keys(r#"["sk-control-aaaaaaaaaaaaaaaa"]"#).is_err());
    }

    #[test]
    fn wildcard_cors_is_rejected() {
        assert!(parse_origins(Some("*".into())).is_err());
        let ok = parse_origins(Some(
            "https://app.example.com, https://cabinet.example.com".into(),
        ))
        .unwrap();
        assert_eq!(ok.len(), 2);
        assert!(parse_origins(Some(String::new())).unwrap().is_empty());
    }

    #[test]
    fn ct_eq_matches_exact_only() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }

    #[test]
    fn bearer_header_parsing() {
        let mut headers = header::HeaderMap::new();
        assert!(bearer(&headers).is_none());
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer abc"),
        );
        assert_eq!(bearer(&headers).as_deref(), Some("abc"));
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("bearer abc"),
        );
        assert_eq!(bearer(&headers).as_deref(), Some("abc"));
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Basic abc"));
        assert!(bearer(&headers).is_none());
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer   "));
        assert!(bearer(&headers).is_none());
    }

    /// Собирает токен ровно в формате `aether-edge/src/auth.rs`.
    fn edge_token(secret: &str, payload: serde_json::Value) -> String {
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header_b64 = engine.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
        let payload_b64 = engine.encode(payload.to_string());
        let signing_input = format!("{header_b64}.{payload_b64}");
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(signing_input.as_bytes());
        let sig = engine.encode(mac.finalize().into_bytes());
        format!("{signing_input}.{sig}")
    }

    #[test]
    fn edge_session_token_is_a_named_user_principal() {
        let now = unix_now();
        let cfg = AuthConfig::api_key("org_acme", KEY).with_edge_sessions("edge-secret", "org_acme");
        let admin = edge_token(
            "edge-secret",
            serde_json::json!({"sub":"ops@acme.test","plan":"pro","role":"admin","iat":now,"exp":now + 600}),
        );
        let claims = verify_edge_token(&admin, "edge-secret", now).expect("валидный токен");
        assert_eq!(claims.sub, "ops@acme.test");
        let ctx = cfg.authenticate_edge_session(&admin).expect("сессия принята");
        assert_eq!(ctx.org_id, "org_acme");
        assert_eq!(ctx.role, "admin");

        let user = edge_token(
            "edge-secret",
            serde_json::json!({"sub":"user@acme.test","plan":"free","role":"user","iat":now,"exp":now + 600}),
        );
        assert_eq!(cfg.authenticate_edge_session(&user).unwrap().role, "developer");
        // API-ключ продолжает работать при включённых edge-сессиях.
        assert!(cfg.authenticate(KEY).is_some());
    }

    #[test]
    fn edge_session_rejects_forgery_expiry_and_missing_secret() {
        let now = unix_now();
        let token = edge_token(
            "edge-secret",
            serde_json::json!({"sub":"ops@acme.test","role":"admin","iat":now,"exp":now + 600}),
        );
        // чужой секрет
        assert!(verify_edge_token(&token, "other-secret", now).is_err());
        // истёкший токен
        assert!(verify_edge_token(&token, "edge-secret", now + 601).is_err());
        // подмена payload ломает подпись
        let parts: Vec<&str> = token.split('.').collect();
        let forged_payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            serde_json::json!({"sub":"evil@acme.test","role":"owner","iat":now,"exp":now + 600})
                .to_string(),
        );
        let forged = format!("{}.{}.{}", parts[0], forged_payload, parts[2]);
        assert!(verify_edge_token(&forged, "edge-secret", now).is_err());
        // alg=none не принимается
        let none_header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(r#"{"alg":"none","typ":"JWT"}"#);
        let none_token = format!("{none_header}.{}.{}", parts[1], parts[2]);
        assert!(verify_edge_token(&none_token, "edge-secret", now).is_err());
        // без настроенного секрета edge-сессии не принимаются вовсе
        let cfg = AuthConfig::api_key("org_acme", KEY);
        assert!(cfg.authenticate_edge_session(&token).is_none());
    }

    fn oidc_jwks() -> OidcJwks {
        serde_json::from_str(include_str!("../tests/fixtures/oidc/jwks.json")).expect("jwks")
    }

    fn oidc_config() -> OidcConfig {
        OidcConfig::new("https://idp.example.com", "aether-control", "org_acme")
            .with_jwks(oidc_jwks())
    }

    #[tokio::test]
    async fn oidc_rs256_and_es256_tokens_map_to_named_users() {
        let cfg = AuthConfig::api_key("org_acme", KEY).with_oidc(oidc_config());
        let admin = include_str!("../tests/fixtures/oidc/rs256.jwt").trim();
        let user = include_str!("../tests/fixtures/oidc/es256.jwt").trim();

        let ctx = cfg
            .authenticate_oidc(admin)
            .await
            .expect("RS256 admin token accepted");
        assert_eq!(ctx.org_id, "org_acme");
        assert_eq!(ctx.role, "admin");

        let ctx = cfg
            .authenticate_oidc(user)
            .await
            .expect("ES256 user token accepted");
        assert_eq!(ctx.org_id, "org_acme");
        assert_eq!(ctx.role, "developer");
    }

    #[tokio::test]
    async fn oidc_rejects_forgery_expiry_and_audience_mismatch() {
        let cfg = AuthConfig::api_key("org_acme", KEY).with_oidc(oidc_config());
        let valid = include_str!("../tests/fixtures/oidc/rs256.jwt").trim();

        let forged = include_str!("../tests/fixtures/oidc/rs256_other_key.jwt").trim();
        assert!(cfg.authenticate_oidc(forged).await.is_none());
        let expired = include_str!("../tests/fixtures/oidc/expired.jwt").trim();
        assert!(cfg.authenticate_oidc(expired).await.is_none());

        let other_audience = AuthConfig::api_key("org_acme", KEY).with_oidc(
            OidcConfig::new("https://idp.example.com", "another-client", "org_acme")
                .with_jwks(oidc_jwks()),
        );
        assert!(other_audience.authenticate_oidc(valid).await.is_none());

        let no_oidc = AuthConfig::api_key("org_acme", KEY);
        assert!(no_oidc.authenticate_oidc(valid).await.is_none());
    }
}
