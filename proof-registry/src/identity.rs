//! Optional shared-identity authentication.
//!
//! The registry keeps its offline static key for dev and air-gapped installs.
//! When `PLATFORM_IDENTITY_URL` is set, every key is verified by
//! `platform-identity` with a short cache (default 60 s): revocation after the
//! TTL, not instantly. An unreachable identity fails closed unless
//! `PLATFORM_IDENTITY_FALLBACK=local` is explicitly set.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::json;

use crate::domain::AuthContext;

#[derive(Clone, Debug)]
pub struct IdentityConfig {
    pub url: String,
    /// Operator token presented to `/v1/auth/introspect` when identity has one.
    pub token: Option<String>,
    pub product: String,
    pub cache_ttl: Duration,
    pub fallback_local: bool,
}

impl IdentityConfig {
    pub fn from_env() -> Option<Self> {
        let url = std::env::var("PLATFORM_IDENTITY_URL")
            .ok()?
            .trim()
            .trim_end_matches('/')
            .to_string();
        if url.is_empty() {
            return None;
        }
        Some(Self {
            url,
            token: std::env::var("PLATFORM_IDENTITY_TOKEN")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()),
            product: std::env::var("PLATFORM_IDENTITY_PRODUCT")
                .unwrap_or_else(|_| "proof".into())
                .trim()
                .to_lowercase(),
            cache_ttl: Duration::from_secs(
                std::env::var("PLATFORM_IDENTITY_CACHE_SECS")
                    .ok()
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(60),
            ),
            fallback_local: std::env::var("PLATFORM_IDENTITY_FALLBACK")
                .map(|value| value.eq_ignore_ascii_case("local"))
                .unwrap_or(false),
        })
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct Introspection {
    pub org_id: String,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub products: Vec<String>,
}

#[derive(Debug)]
pub enum IdentityError {
    /// The key is wrong, revoked, or scoped to another product.
    Rejected,
    /// The identity service could not answer.
    Unreachable(String),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected => write!(formatter, "identity rejected the key"),
            Self::Unreachable(message) => write!(formatter, "identity unreachable: {message}"),
        }
    }
}

pub trait IntrospectionTransport: Send + Sync {
    fn introspect(
        &self,
        config: &IdentityConfig,
        key: &str,
    ) -> Result<Introspection, IdentityError>;
}

pub struct HttpTransport;

impl IntrospectionTransport for HttpTransport {
    fn introspect(
        &self,
        config: &IdentityConfig,
        key: &str,
    ) -> Result<Introspection, IdentityError> {
        let mut request = ureq::post(&format!("{}/v1/auth/introspect", config.url))
            .set("content-type", "application/json")
            .set("accept", "application/json");
        if let Some(token) = &config.token {
            request = request.set("authorization", &format!("Bearer {token}"));
        }
        match request.send_json(json!({ "key": key })) {
            Ok(response) => response
                .into_json::<Introspection>()
                .map_err(|error| IdentityError::Unreachable(error.to_string())),
            Err(ureq::Error::Status(401 | 403, _)) => Err(IdentityError::Rejected),
            Err(ureq::Error::Status(code, _)) => {
                Err(IdentityError::Unreachable(format!("status {code}")))
            }
            Err(error) => Err(IdentityError::Unreachable(error.to_string())),
        }
    }
}

struct Cached {
    context: AuthContext,
    at: Instant,
}

pub struct IdentityVerifier {
    config: IdentityConfig,
    transport: Arc<dyn IntrospectionTransport>,
    cache: Mutex<HashMap<String, Cached>>,
}

impl IdentityVerifier {
    pub fn from_env() -> Option<Arc<Self>> {
        IdentityConfig::from_env()
            .map(|config| Arc::new(Self::new(config, Arc::new(HttpTransport))))
    }

    pub fn new(config: IdentityConfig, transport: Arc<dyn IntrospectionTransport>) -> Self {
        Self {
            config,
            transport,
            cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn fallback_local(&self) -> bool {
        self.config.fallback_local
    }

    pub fn verify(&self, presented: &str) -> Result<AuthContext, IdentityError> {
        if presented.trim().is_empty() {
            return Err(IdentityError::Rejected);
        }
        let cache_key = evidence_core::sha256_hex(presented.as_bytes());
        if let Ok(cache) = self.cache.lock() {
            if let Some(entry) = cache.get(&cache_key) {
                if entry.at.elapsed() < self.config.cache_ttl {
                    return Ok(entry.context.clone());
                }
            }
        }
        let introspection = self.transport.introspect(&self.config, presented)?;
        let context = context_from(introspection, &self.config.product)?;
        if let Ok(mut cache) = self.cache.lock() {
            // Keep the cache bounded: an expired entry is useless, and a
            // registry can see many distinct keys.
            cache.retain(|_, entry| entry.at.elapsed() < self.config.cache_ttl);
            if cache.len() >= 4096 {
                cache.clear();
            }
            cache.insert(
                cache_key,
                Cached {
                    context: context.clone(),
                    at: Instant::now(),
                },
            );
        }
        Ok(context)
    }
}

fn context_from(introspection: Introspection, product: &str) -> Result<AuthContext, IdentityError> {
    let product_allowed = introspection.products.iter().any(|item| item == product);
    let scope_allowed = introspection.scopes.iter().any(|scope| {
        let prefix = scope.split(':').next().unwrap_or_default();
        prefix == "*" || prefix == product
    });
    if !product_allowed && !scope_allowed {
        return Err(IdentityError::Rejected);
    }
    Ok(AuthContext {
        org_id: introspection.org_id,
        role: if introspection.role.trim().is_empty() {
            "member".into()
        } else {
            introspection.role
        },
        user_id: introspection.user_id,
        scopes: introspection.scopes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(ttl: Duration) -> IdentityConfig {
        IdentityConfig {
            url: "http://identity.test".into(),
            token: None,
            product: "proof".into(),
            cache_ttl: ttl,
            fallback_local: false,
        }
    }

    struct Fake {
        calls: Mutex<usize>,
        result: Result<Introspection, IdentityError>,
    }

    impl IntrospectionTransport for Fake {
        fn introspect(
            &self,
            _config: &IdentityConfig,
            _key: &str,
        ) -> Result<Introspection, IdentityError> {
            *self.calls.lock().unwrap() += 1;
            match &self.result {
                Ok(value) => Ok(value.clone()),
                Err(IdentityError::Rejected) => Err(IdentityError::Rejected),
                Err(IdentityError::Unreachable(message)) => {
                    Err(IdentityError::Unreachable(message.clone()))
                }
            }
        }
    }

    fn introspection(products: &[&str], scopes: &[&str]) -> Introspection {
        Introspection {
            org_id: "org_1".into(),
            user_id: Some("usr_1".into()),
            role: "member".into(),
            scopes: scopes.iter().map(|item| (*item).to_string()).collect(),
            products: products.iter().map(|item| (*item).to_string()).collect(),
        }
    }

    #[test]
    fn a_scope_for_another_product_is_rejected() {
        let fake = Arc::new(Fake {
            calls: Mutex::new(0),
            result: Ok(introspection(&["aether"], &["aether:*"])),
        });
        let verifier = IdentityVerifier::new(config(Duration::from_secs(60)), fake);
        assert!(matches!(
            verifier.verify("pl_key"),
            Err(IdentityError::Rejected)
        ));
    }

    #[test]
    fn a_proof_scope_is_accepted_and_cached() {
        let fake = Arc::new(Fake {
            calls: Mutex::new(0),
            result: Ok(introspection(&["proof"], &["proof:*"])),
        });
        let verifier = IdentityVerifier::new(config(Duration::from_secs(60)), fake.clone());
        let first = verifier.verify("pl_key").unwrap();
        let second = verifier.verify("pl_key").unwrap();
        assert_eq!(first.org_id, "org_1");
        assert_eq!(second.org_id, "org_1");
        assert_eq!(
            *fake.calls.lock().unwrap(),
            1,
            "cache must absorb the second call"
        );
    }

    #[test]
    fn an_expired_entry_is_refetched() {
        let fake = Arc::new(Fake {
            calls: Mutex::new(0),
            result: Ok(introspection(&["proof"], &["proof:*"])),
        });
        let verifier = IdentityVerifier::new(config(Duration::ZERO), fake.clone());
        verifier.verify("pl_key").unwrap();
        verifier.verify("pl_key").unwrap();
        assert_eq!(*fake.calls.lock().unwrap(), 2);
    }
}
