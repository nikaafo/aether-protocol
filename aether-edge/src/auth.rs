//! # Auth-модуль aether-edge
//!
//! Полноценная (но лёгкая, в духе проекта — `tokio + std`) авторизация:
//! in-memory пользователи, HMAC-SHA256-подписанные токены (JWT-подобные,
//! без внешних крейтов), роли/тарифы, проверка и отзыв.
//!
//! Особенности:
//! - `POST /auth/login` — email+password → токен + user (подпись HMAC-SHA256).
//! - `GET  /auth/me` — проверить токен, вернуть профиль.
//! - `POST /auth/logout` — отозвать токен (revocation).
//!
//! Пароли хранятся в виде SHA-256 хэшей (не plaintext). Поскольку проект
//! сознательно избегает внешних БД/тяжёлых auth-крейтов, пользователи живут
//! в `Mutex<HashMap>`; расширение до Postgres — замена одной структуры.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

/// Тип HMAC-SHA256.
type HmacSha256 = Hmac<Sha256>;

/// Имя пользователя в системе.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthUser {
    pub email: String,
    /// SHA-256 от пароля (никогда не храним plaintext).
    pub pass_hash: String,
    /// Тариф/план пользователя: "free" | "pro" | "enterprise".
    pub plan: String,
    /// Роль: "user" | "admin".
    pub role: String,
    /// Отображаемое имя.
    pub name: String,
}

/// Токен-сессия (клаймсы).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenClaims {
    pub sub: String,  // email
    pub plan: String, // тариф
    pub role: String, // роль
    pub iat: u64,     // issued-at (unix sec)
    pub exp: u64,     // expires-at (unix sec)
}

/// Ошибки auth-операций.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    InvalidCredentials,
    InvalidToken,
    ExpiredToken,
    RevokedToken,
    UserExists,
    Internal,
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthError::InvalidCredentials => write!(f, "invalid credentials"),
            AuthError::InvalidToken => write!(f, "invalid token"),
            AuthError::ExpiredToken => write!(f, "token expired"),
            AuthError::RevokedToken => write!(f, "token revoked"),
            AuthError::UserExists => write!(f, "user already exists"),
            AuthError::Internal => write!(f, "internal auth error"),
        }
    }
}

/// Разрешение секрета подписи токенов.
///
/// `EDGE_AUTH_SECRET` обязателен в проде; вне прода допускается
/// детерминированный dev-ключ (чтобы локальные токены переживали рестарт).
/// В проде отсутствие секрета → `None` (fail-closed, F0-4).
fn resolve_secret(env_secret: Option<String>, prod: bool) -> Option<String> {
    if let Some(v) = env_secret {
        let v = v.trim().to_string();
        if !v.is_empty() {
            return Some(v);
        }
    }
    if prod {
        return None;
    }
    // Dev-only путь: в проде недостижим (см. `prod` выше).
    Some(hex::encode(Sha256::digest(b"aether-edge:dev-only-secret")))
}

/// Секрет подписи токенов (кэшируется на процесс).
fn auth_secret() -> Result<&'static str, AuthError> {
    static SECRET: OnceLock<Option<String>> = OnceLock::new();
    SECRET
        .get_or_init(|| {
            resolve_secret(
                std::env::var("EDGE_AUTH_SECRET").ok(),
                crate::http::prod_mode(),
            )
        })
        .as_deref()
        .ok_or(AuthError::Internal)
}

/// Внутреннее хранилище пользователей.
#[derive(Clone)]
pub struct AuthStore {
    inner: Arc<Mutex<AuthInner>>,
}

struct AuthInner {
    users: HashMap<String, AuthUser>,
    revoked: HashMap<String, u64>, // token -> iat
}

impl AuthStore {
    /// Пустое хранилище (без встроенных демо-пользователей).
    pub fn empty() -> Self {
        Self {
            inner: Arc::new(Mutex::new(AuthInner {
                users: HashMap::new(),
                revoked: HashMap::new(),
            })),
        }
    }

    /// Демо-пользователи для локальной разработки/демо-доступа на фронтенде.
    pub fn demo() -> Self {
        let store = Self::empty();
        {
            let mut g = store.inner.lock().unwrap();
            g.users.insert(
                "free@aether.dev".into(),
                AuthUser {
                    email: "free@aether.dev".into(),
                    pass_hash: hash_password("free"),
                    plan: "free".into(),
                    role: "user".into(),
                    name: "Free User".into(),
                },
            );
            g.users.insert(
                "pro@aether.dev".into(),
                AuthUser {
                    email: "pro@aether.dev".into(),
                    pass_hash: hash_password("pro"),
                    plan: "pro".into(),
                    role: "user".into(),
                    name: "Pro User".into(),
                },
            );
            g.users.insert(
                "enterprise@aether.dev".into(),
                AuthUser {
                    email: "enterprise@aether.dev".into(),
                    pass_hash: hash_password("enterprise"),
                    plan: "enterprise".into(),
                    role: "user".into(),
                    name: "Enterprise User".into(),
                },
            );
        }

        store
    }

    pub fn register(
        &self,
        email: &str,
        password: &str,
        name: &str,
        plan: &str,
        role: &str,
    ) -> Result<AuthUser, AuthError> {
        if email.trim().is_empty() || password.len() < 3 {
            return Err(AuthError::InvalidCredentials);
        }
        let plan = if plan.trim().is_empty() { "free" } else { plan };
        let email = email.trim().to_lowercase();
        let user = AuthUser {
            email: email.clone(),
            pass_hash: hash_password(password),
            plan: plan.to_string(),
            role: if role.trim().is_empty() { "user" } else { role }.to_string(),
            name: if name.trim().is_empty() {
                "Client"
            } else {
                name
            }
            .to_string(),
        };
        let mut g = self.inner.lock().unwrap();
        if g.users.contains_key(&email) {
            return Err(AuthError::UserExists);
        }
        g.users.insert(email.clone(), user.clone());
        Ok(user)
    }

    /// Проверить логин, вернуть user.
    pub fn verify(&self, email: &str, password: &str) -> Result<AuthUser, AuthError> {
        let g = self.inner.lock().unwrap();
        let u = g
            .users
            .get(&email.trim().to_lowercase())
            .ok_or(AuthError::InvalidCredentials)?;
        if u.pass_hash != hash_password(password) {
            return Err(AuthError::InvalidCredentials);
        }
        Ok(u.clone())
    }

    /// Отозвать токен (для logout).
    pub fn revoke_token(&self, token: &str) {
        let mut g = self.inner.lock().unwrap();
        g.revoked
            .insert(token.to_string(), claims_iat(token).unwrap_or(0));
    }

    /// Проверить токен, вернуть claims (валидный, не истёкший, не отозванный).
    pub fn validate(&self, token: &str) -> Result<TokenClaims, AuthError> {
        let claims = decode_token(token)?;
        let now = unix_now();
        if claims.exp < now {
            return Err(AuthError::ExpiredToken);
        }
        let g = self.inner.lock().unwrap();
        if g.revoked.contains_key(token) {
            return Err(AuthError::RevokedToken);
        }
        Ok(claims)
    }

    /// Вернуть пользователя по email (по claims.sub).
    pub fn user_by_email(&self, email: &str) -> Option<AuthUser> {
        self.inner
            .lock()
            .unwrap()
            .users
            .get(&email.to_lowercase())
            .cloned()
    }
}
// ── Токены ────────────────────────────────────────────────────────────────
// Формат токена: `base64url(header).base64url(payload).base64url(sig)`,
// где header/payload — JSON, подпись — HMAC-SHA256(secret, `header.payload`).

const HEADER_JSON: &str = r#"{"alg":"HS256","typ":"JWT"}"#;

fn base64url_encode(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

fn base64url_decode(s: &str) -> Result<Vec<u8>, AuthError> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| AuthError::InvalidToken)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Свежий токен для пользователя (TTL в секундах).
pub fn issue_token(user: &AuthUser, ttl_secs: u64) -> Result<String, AuthError> {
    let iat = unix_now();
    let payload = serde_json::json!({
        "sub": user.email,
        "plan": user.plan,
        "role": user.role,
        "iat": iat,
        "exp": iat.saturating_add(ttl_secs.max(60)),
    });
    let header_b64 = base64url_encode(HEADER_JSON.as_bytes());
    let payload_b64 = base64url_encode(payload.to_string().as_bytes());
    let signing_input = format!("{header_b64}.{payload_b64}");
    let sig = sign_hmac(signing_input.as_bytes())?;
    Ok(format!("{signing_input}.{sig}"))
}

fn sign_hmac(input: &[u8]) -> Result<String, AuthError> {
    let mut mac =
        HmacSha256::new_from_slice(auth_secret()?.as_bytes()).expect("hmac key accepts any size");
    mac.update(input);
    Ok(base64url_encode(&mac.finalize().into_bytes()))
}

/// Расшифровать токен (без проверки подписи) — для revocation/iat.
fn decode_token_raw(token: &str) -> Result<Option<TokenClaims>, AuthError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(AuthError::InvalidToken);
    }
    let payload_b64 = parts[1];
    let bytes = base64url_decode(payload_b64)?;
    let payload: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| AuthError::InvalidToken)?;
    Ok(Some(TokenClaims {
        sub: payload
            .get("sub")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        plan: payload
            .get("plan")
            .and_then(|v| v.as_str())
            .unwrap_or("free")
            .to_string(),
        role: payload
            .get("role")
            .and_then(|v| v.as_str())
            .unwrap_or("user")
            .to_string(),
        iat: payload.get("iat").and_then(|v| v.as_u64()).unwrap_or(0),
        exp: payload.get("exp").and_then(|v| v.as_u64()).unwrap_or(0),
    }))
}

/// Проверка подписи HMAC + разбор claims.
fn decode_token(token: &str) -> Result<TokenClaims, AuthError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(AuthError::InvalidToken);
    }
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig_bytes = base64url_decode(parts[2])?;
    let mut mac =
        HmacSha256::new_from_slice(auth_secret()?.as_bytes()).expect("hmac key accepts any size");
    mac.update(signing_input.as_bytes());
    if mac.verify_slice(&sig_bytes).is_err() {
        return Err(AuthError::InvalidToken);
    }
    decode_token_raw(token)?.ok_or(AuthError::InvalidToken)
}

fn claims_iat(token: &str) -> Option<u64> {
    decode_token_raw(token).ok().flatten().map(|c| c.iat)
}

fn hash_password(pw: &str) -> String {
    hex::encode(Sha256::digest(pw.as_bytes()))
}

/// Извлечь Bearer-токен из заголовков HTTP-запроса.
pub fn bearer_token(headers: &[(String, String)]) -> Option<String> {
    headers.iter().find_map(|(k, v)| {
        k.eq_ignore_ascii_case("authorization")
            .then(|| {
                v.trim()
                    .strip_prefix("Bearer ")
                    .map(|t| t.trim().to_string())
            })
            .flatten()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_users_present() {
        let store = AuthStore::demo();
        assert!(store.verify("free@aether.dev", "free").is_ok());
        assert!(store.verify("pro@aether.dev", "pro").is_ok());
        assert!(store.verify("enterprise@aether.dev", "enterprise").is_ok());
        assert_eq!(
            store.verify("free@aether.dev", "wrong"),
            Err(AuthError::InvalidCredentials)
        );
    }

    #[test]
    fn issue_validate_ok() {
        let store = AuthStore::demo();
        let u = store.verify("pro@aether.dev", "pro").unwrap();
        let tok = issue_token(&u, 3600).unwrap();
        let claims = store.validate(&tok).unwrap();
        assert_eq!(claims.sub, "pro@aether.dev");
        assert_eq!(claims.plan, "pro");
    }

    #[test]
    fn tampered_token_rejected() {
        let store = AuthStore::demo();
        let u = store.verify("free@aether.dev", "free").unwrap();
        let tok = issue_token(&u, 3600).unwrap();
        let mut parts: Vec<String> = tok.split('.').map(str::to_string).collect();
        parts[1] = base64url_encode(b"{\"sub\":\"enterprise@aether.dev\"}").to_string();
        let bad = parts.join(".");
        assert_eq!(store.validate(&bad), Err(AuthError::InvalidToken));
    }

    #[test]
    fn revoked_token_rejected() {
        let store = AuthStore::demo();
        let u = store.verify("enterprise@aether.dev", "enterprise").unwrap();
        let tok = issue_token(&u, 3600).unwrap();
        store.revoke_token(&tok);
        assert_eq!(store.validate(&tok), Err(AuthError::RevokedToken));
    }

    #[test]
    fn register_new_user() {
        let store = AuthStore::empty();
        let u = store
            .register("new@example.com", "secret", "New", "pro", "user")
            .unwrap();
        assert_eq!(u.plan, "pro");
        assert!(store.verify("new@example.com", "secret").is_ok());
        assert_eq!(
            store.register("new@example.com", "other-secret", "Y", "free", "user"),
            Err(AuthError::UserExists)
        );
    }

    #[test]
    fn prod_without_secret_is_fail_closed() {
        // F0-4: в проде секрет обязателен — хардкод-fallback недостижим.
        assert_eq!(resolve_secret(None, true), None);
        assert_eq!(resolve_secret(Some("   ".into()), true), None);
    }

    #[test]
    fn env_secret_wins_in_both_modes() {
        assert_eq!(
            resolve_secret(Some("  s3cret  ".into()), true),
            Some("s3cret".into())
        );
        assert_eq!(
            resolve_secret(Some("s3cret".into()), false),
            Some("s3cret".into())
        );
    }

    #[test]
    fn dev_without_secret_is_deterministic() {
        let a = resolve_secret(None, false).expect("dev fallback");
        let b = resolve_secret(None, false).expect("dev fallback");
        assert_eq!(a, b, "dev-fallback детерминирован (токены живут рестарт)");
        assert!(!a.is_empty());
    }
}
