//! Binary entry point for the Aether Control API.
//!
//! Run: `cargo run -p aether-control`
//!
//! Env:
//! * `CONTROL_ADDR` — адрес (default `127.0.0.1:8081`);
//! * `CONTROL_AUTH_MODE` — `none` (только loopback) или `apikey`;
//! * `CONTROL_API_KEYS`, `CONTROL_CORS_ORIGINS`, `CONTROL_RATE_LIMIT`,
//!   `CONTROL_MAX_BODY_BYTES` — см. `aether_control::auth`;
//! * `CONTROL_RETENTION_DAYS`, `CONTROL_AUDIT_RETENTION_DAYS`,
//!   `CONTROL_RETENTION_SWEEP_SECS` — retention sweep, см. `aether_control::retention`.
//!
//! Fail-closed: с выключенным auth сервис не стартует вне loopback, поэтому
//! «демо в сети» не может молча отключить гарантию, которую он продаёт.

use aether_control::auth::AuthConfig;
use aether_control::store::ActionStore;
use aether_control::{http, policy_bundle, receipt, store::ControlStore};
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let addr = std::env::var("CONTROL_ADDR").unwrap_or_else(|_| "127.0.0.1:8081".into());

    let auth = match AuthConfig::from_env() {
        Ok(auth) => auth,
        Err(error) => {
            eprintln!("aether-control: конфигурация auth некорректна: {error}");
            std::process::exit(1);
        }
    };
    if let Err(error) = auth.ensure_bindable(&addr) {
        eprintln!("aether-control: отказ старта — {error}");
        std::process::exit(1);
    }

    // ─── Ключи receipt (Ed25519) ─────────────────────────────────────────────
    // `CONTROL_RECEIPT_SIGNING_KEY` — 32 байта hex (`openssl rand -hex 32`).
    // Ключ читается из окружения, а не из файла в репозитории, и никогда не
    // логируется (см. `Debug` у `ReceiptSigner`).
    let mut store = ControlStore::demo();

    // ─── Policy bundle: только с валидной подписью (fail-closed) ─────────────
    // Политика — главный объект атаки (S1 в threat model). Файл без подписи,
    // с чужой подписью или с изменённым лимитом = отказ старта.
    if let Ok(path) = std::env::var("CONTROL_POLICY_BUNDLE") {
        let hex_key = match std::env::var("CONTROL_POLICY_PUBLIC_KEY") {
            Ok(value) => value,
            Err(_) => {
                eprintln!(
                    "aether-control: отказ старта — CONTROL_POLICY_BUNDLE задан без \
                     CONTROL_POLICY_PUBLIC_KEY: неподписанную политику не принимаем"
                );
                std::process::exit(1);
            }
        };
        let key = match receipt::parse_public_key(&hex_key) {
            Ok(key) => key,
            Err(error) => {
                eprintln!("aether-control: CONTROL_POLICY_PUBLIC_KEY: {error}");
                std::process::exit(1);
            }
        };
        let bundle = match policy_bundle::PolicyBundle::load(&path) {
            Ok(bundle) => bundle,
            Err(error) => {
                eprintln!("aether-control: policy bundle {path}: {error}");
                std::process::exit(1);
            }
        };
        if let Err(error) = bundle.verify(&key) {
            eprintln!("aether-control: policy bundle отклонён — {error}");
            std::process::exit(1);
        }
        tracing::info!(
            version = %bundle.version,
            org = %bundle.org_id,
            policies = bundle.policies.len(),
            key_id = bundle.key_id().unwrap_or("-"),
            "signed policy bundle loaded"
        );
        store = store.with_policies(bundle.policies);
    }

    let keyring = match aether_control::keyring::Keyring::from_env() {
        Ok(ring) => ring,
        Err(error) => {
            eprintln!("aether-control: signing keyring: {error}");
            std::process::exit(1);
        }
    };
    if let Some(ring) = &keyring {
        let active = ring.active();
        tracing::info!(
            key_id = %active.key_id,
            public_key = %active.public_hex(),
            keys = ring.keys().len(),
            "receipt signing enabled"
        );
        store = store.with_keyring(ring.clone());
    } else if std::env::var("CONTROL_RECEIPT_REQUIRE_SIGNATURE").as_deref() == Ok("1") {
        eprintln!(
            "aether-control: отказ старта — CONTROL_RECEIPT_REQUIRE_SIGNATURE=1, \
             но CONTROL_SIGNING_KEYS / CONTROL_RECEIPT_SIGNING_KEY не заданы: \
             receipts были бы неподписанными"
        );
        std::process::exit(1);
    } else {
        tracing::warn!("receipt signing disabled (CONTROL_SIGNING_KEYS не задан)");
    }
    if let Ok(hex_key) = std::env::var("CONTROL_RECEIPT_PUBLIC_KEY") {
        match receipt::parse_public_key(&hex_key) {
            Ok(key) => store = store.with_issuer_key(key),
            Err(error) => {
                eprintln!("aether-control: CONTROL_RECEIPT_PUBLIC_KEY: {error}");
                std::process::exit(1);
            }
        }
    }

    let sweep_store: Arc<dyn ActionStore>;
    let app = match std::env::var("DATABASE_URL") {
        Ok(url) => {
            #[cfg(feature = "postgres")]
            {
                let mut pg = match aether_control::pg::PgStore::connect(&url).await {
                    Ok(store) => store,
                    Err(error) => {
                        eprintln!("aether-control: DATABASE_URL: {error}");
                        std::process::exit(1);
                    }
                };
                if let Some(ring) = &keyring {
                    pg = pg.with_keyring(ring.clone());
                } else if let Some(signer) = store.signer() {
                    pg = pg.with_signer(signer);
                }
                if let Some(key) = store.verifier() {
                    pg = pg.with_issuer_key(key);
                }
                if let Err(error) = pg.register_public_keys().await {
                    eprintln!("aether-control: signing key registry: {error}");
                    std::process::exit(1);
                }
                if let Ok(org_id) = std::env::var("CONTROL_BOOTSTRAP_ORG") {
                    let name = std::env::var("CONTROL_BOOTSTRAP_ORG_NAME")
                        .unwrap_or_else(|_| org_id.clone());
                    let slug = std::env::var("CONTROL_BOOTSTRAP_ORG_SLUG")
                        .unwrap_or_else(|_| org_id.to_ascii_lowercase());
                    let plan =
                        std::env::var("CONTROL_BOOTSTRAP_PLAN").unwrap_or_else(|_| "free".into());
                    if let Err(error) = pg.ensure_org(&org_id, &name, &slug, &plan).await {
                        eprintln!("aether-control: CONTROL_BOOTSTRAP_ORG: {error}");
                        std::process::exit(1);
                    }
                    for policy in [
                        aether_control::model::Policy::refunds(),
                        aether_control::model::Policy::dispatch(),
                        aether_control::model::Policy::ap(),
                        aether_control::model::Policy::irreversible_shadow(),
                    ] {
                        if let Err(error) = pg.ensure_policy(&org_id, policy).await {
                            eprintln!("aether-control: bootstrap policy: {error}");
                            std::process::exit(1);
                        }
                    }
                    tracing::info!(org = %org_id, "bootstrap organisation and policies ensured");
                }
                tracing::info!("aether-control: durable Postgres store (RLS by org_id)");
                let pg = Arc::new(pg);
                sweep_store = pg.clone();
                http::router_shared(pg, auth.clone())
            }
            #[cfg(not(feature = "postgres"))]
            {
                eprintln!(
                    "aether-control: DATABASE_URL задан, но бинарь собран без feature `postgres`. \
                     Пересоберите: cargo build -p aether-control --features postgres"
                );
                let _ = url;
                std::process::exit(1);
            }
        }
        Err(_) => {
            let store = Arc::new(store);
            sweep_store = store.clone();
            http::router_shared(store, auth.clone())
        }
    };

    let sweep = sweep_store.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(60 * 60));
        loop {
            ticker.tick().await;
            if let Err(error) = sweep_trials(sweep.clone()).await {
                tracing::warn!(%error, "trial sweep failed");
            }
        }
    });

    // Retention sweep (`docs/RETENTION.md`): раз в сутки удаляет данные старше
    // срока хранения. Срок берётся из тарифа организации; `CONTROL_RETENTION_DAYS`
    // перекрывает его для всех, `CONTROL_AUDIT_RETENTION_DAYS` — срок audit-логов.
    // Первый запуск — через интервал (не на старте), чтобы не задерживать подъём.
    let retention_store = sweep_store.clone();
    tokio::spawn(async move {
        let interval_secs = aether_control::retention::env_sweep_interval_secs();
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(interval_secs)).await;
            let now = chrono::Utc::now();
            let override_days = aether_control::retention::env_override();
            let audit_days = aether_control::retention::audit_retention_days(
                aether_control::retention::env_audit_override(),
            );
            match retention_store
                .purge_expired(now, override_days, audit_days, None)
                .await
            {
                Ok(report) => tracing::info!(
                    total_deleted = report.total_deleted,
                    organizations = report.organizations.len(),
                    "retention sweep finished"
                ),
                Err(error) => tracing::warn!(%error, "retention sweep failed"),
            }
        }
    });

    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .unwrap_or_else(|e| panic!("bind {addr}: {e}"));
    tracing::info!(
        %addr,
        auth_mode = auth.mode().as_str(),
        api_keys = auth.key_count(),
        rate_limit_per_min = auth.limiter().capacity(),
        "aether-control listening"
    );
    println!(
        "aether-control listening on http://{addr} (auth: {})",
        auth.mode().as_str()
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .expect("server error");
}

async fn sweep_trials(store: Arc<dyn ActionStore>) -> Result<(), String> {
    use saas_core::{notifications, Product};
    let now = chrono::Utc::now();
    for subscription in store
        .list_subscriptions()
        .await
        .map_err(|error| error.to_string())?
    {
        if !subscription.trial_expired(now) {
            continue;
        }
        let plan = saas_core::plan_for(Product::Aether, &subscription.plan_code);
        let org = subscription.org_id.clone();
        store
            .set_subscription(&org, subscription.to_free())
            .await
            .map_err(|error| error.to_string())?;
        if let Some(to) = store
            .owner_email(&org)
            .await
            .map_err(|error| error.to_string())?
        {
            let message = notifications::trial_ended(&to, &plan);
            aether_control::email::send(&to, &message.subject, &message.body);
        }
        tracing::info!(%org, "trial expired; moved to free");
    }
    Ok(())
}
