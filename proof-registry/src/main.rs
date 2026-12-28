use std::sync::Arc;

use proof_registry::checkpoint_service::CheckpointService;
use proof_registry::http::router_with_checkpoints;
use proof_registry::identity::IdentityVerifier;
use proof_registry::store::ProofStore;
use proof_registry::worm::WormStore;
use proof_registry::Store;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let addr = std::env::var("PLATFORM_ADDR").unwrap_or_else(|_| "127.0.0.1:8082".into());
    let production = std::env::var("PLATFORM_ENV")
        .map(|value| matches!(value.trim(), "production" | "prod"))
        .unwrap_or(false);
    if production
        && std::env::var("PLATFORM_IDENTITY_URL")
            .map(|url| url.trim().starts_with("http://"))
            .unwrap_or(false)
    {
        eprintln!("proof-registry: PLATFORM_IDENTITY_URL must use HTTPS in production");
        std::process::exit(1);
    }

    let worm_bucket = std::env::var("PLATFORM_WORM_BUCKET")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    if production && worm_bucket.is_some() && !cfg!(feature = "s3") {
        eprintln!("proof-registry: PLATFORM_WORM_BUCKET requires --features s3");
        std::process::exit(1);
    }
    let worm = WormStore::from_env();
    if worm_bucket.is_some() && worm.is_none() {
        eprintln!("proof-registry: WORM bucket is configured but the store could not be built");
        std::process::exit(1);
    }
    let allow_local_worm = std::env::var("PLATFORM_ALLOW_LOCAL_WORM").as_deref() == Ok("1");
    if production && worm.is_none() && !allow_local_worm {
        eprintln!(
            "proof-registry: production requires PLATFORM_WORM_BUCKET (or PLATFORM_ALLOW_LOCAL_WORM=1)"
        );
        std::process::exit(1);
    }
    let store: Arc<dyn ProofStore> = match std::env::var("PLATFORM_DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => {
            #[cfg(feature = "postgres")]
            {
                match proof_registry::pg::PgStore::connect(&url).await {
                    Ok(store) => Arc::new(store),
                    Err(error) => {
                        eprintln!("proof-registry: PLATFORM_DATABASE_URL: {error}");
                        std::process::exit(1);
                    }
                }
            }
            #[cfg(not(feature = "postgres"))]
            {
                eprintln!("proof-registry: PLATFORM_DATABASE_URL is set, but the binary was built without feature `postgres`");
                std::process::exit(1);
            }
        }
        _ => {
            let org = std::env::var("PLATFORM_ORG_ID").unwrap_or_else(|_| "org_demo".into());
            let mut store = match std::env::var("PLATFORM_API_KEY")
                .ok()
                .filter(|value| !value.trim().is_empty())
            {
                Some(key) => Store::with_key(&key, &org),
                None if std::env::var("PLATFORM_ALLOW_ANONYMOUS").as_deref() == Ok("1") => {
                    Store::anonymous(&org)
                }
                None => Store::default(),
            };
            if let Some(worm) = worm.clone() {
                store = store.with_worm(worm);
            }
            Arc::new(store)
        }
    };
    let checkpoints = CheckpointService::from_env().map(Arc::new);
    let app = router_with_checkpoints(store, IdentityVerifier::from_env(), checkpoints);
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .unwrap_or_else(|error| panic!("bind {addr}: {error}"));
    tracing::info!(%addr, "proof-registry listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .expect("server error");
}
