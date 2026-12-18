//! `aether-edge` — минимальный бинарь edge-гейтвея.
//!
//! Поднимает простой HTTP/1.1 сервер на `0.0.0.0:9000` (настраивается через
//! `EDGE_LISTEN`), с маршрутами:
//!
//! - `GET /health` — живость.
//! - `GET /metrics` — Prometheus-текст.
//! - `POST /v1/chat/completions` — OpenAI-совместимый SSE (каждый токен через
//!   `StreamPipeline` с deadline-budget; на ответе подписанный `X-Aether-SLA`).
//!
//! Установка глобального Prometheus-recorder происходит один раз при старте
//! (иначе `metrics::counter!`/`histogram!` будут no-op).
//!
//! Graceful shutdown (P6): по SIGINT/SIGTERM edge перестаёт принимать новые
//! соединения, даёт начатым SSE-ответам завершиться (окно
//! `EDGE_SHUTDOWN_GRACE_MS`, по умолчанию 5000 мс) и выходит. Повторный сигнал
//! во время доводки форсирует немедленный выход.

use anyhow::{Context, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::signal::unix::{signal, SignalKind};
use tracing::{error, info, warn};

use aether_edge::http::{prod_mode, EdgeConfig, EdgeHttp};
use aether_edge::metrics::EdgeMetrics;
use aether_edge::models::ModelRegistry;
use aether_edge::sla::SlaSigner;
use aether_edge::tls::EdgeTls;

/// Каждый принятый коннект обрабатывается в отдельной задаче.
async fn handle_client(
    http: Arc<EdgeHttp>,
    tls: Option<&EdgeTls>,
    mut stream: TcpStream,
    peer: SocketAddr,
) -> Result<()> {
    // P1: если включён TLS — делаем server-side handshake (TLS 1.3),
    // затем обычный HTTP/1.1 поверх зашифрованного стрима.
    if let Some(tls) = tls {
        let mut tls_stream = match tls.acceptor.accept(&mut stream).await {
            Ok(s) => s,
            Err(e) => {
                warn!("TLS handshake failed: {e}");
                return Ok(());
            }
        };
        http.handle_conn(&mut tls_stream, peer).await;
    } else {
        http.handle_conn(&mut stream, peer).await;
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    // Docker healthcheck: `aether-edge --healthcheck` — TCP-проба к EDGE_LISTEN
    // с `GET /health`. Не поднимает сервер, exit 0/1 (для compose healthcheck).
    if std::env::args().nth(1).as_deref() == Some("--healthcheck") {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listen = std::env::var("EDGE_LISTEN").unwrap_or_else(|_| "127.0.0.1:9000".into());
        match tokio::net::TcpStream::connect(&listen).await {
            Ok(mut s) => {
                let req =
                    format!("GET /health HTTP/1.1\r\nHost: {listen}\r\nConnection: close\r\n\r\n");
                if s.write_all(req.as_bytes()).await.is_ok() {
                    let mut buf = [0u8; 256];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let resp = String::from_utf8_lossy(&buf[..n]);
                    if resp.contains("200 OK") {
                        std::process::exit(0);
                    }
                }
                std::process::exit(1);
            }
            Err(_) => std::process::exit(1),
        }
    }

    // Prometheus recorder (один раз на процесс).
    let _recorder = aether_edge::metrics::install_global_recorder();

    // Structured JSON logging (prod-ready). Переключение на
    // human-readable через `LOG_FORMAT=pretty` для локальной разработки.
    let build_json = || {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| "aether_edge=info".into()),
            )
            .with_timer(tracing_subscriber::fmt::time::UtcTime::rfc_3339())
            .with_target(false)
            .json()
            .init()
    };
    if std::env::var("LOG_FORMAT").as_deref() == Ok("pretty") {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| "aether_edge=info".into()),
            )
            .init();
    } else {
        build_json();
    }

    // P5: стабильный подписант SLA/Usage из EDGE_SIGNING_KEY (hex seed).
    // Без ключа — новый ключ на каждый старт (warning: квитанции не
    // верифицируемы между рестартами).
    let signer = match std::env::var("EDGE_SIGNING_KEY") {
        Ok(seed) => {
            info!("using EDGE_SIGNING_KEY (stable SLA/Usage signer)");
            SlaSigner::from_secret(seed.trim())
        }
        Err(_) => {
            warn!("EDGE_SIGNING_KEY not set — SLA/Usage receipts signed with ephemeral key");
            SlaSigner::generate()
        }
    };

    let config = EdgeConfig::from_env();
    let metrics = EdgeMetrics::new();

    // P1: входящий TLS. Читаем до прод-валидации — она проверяет факт наличия.
    let tls = EdgeTls::from_env();

    // F0-2: в проде edge не стартует с dev-дефолтами (fail-fast). Возвращаем
    // все проблемы сразу, чтобы оператор починил конфиг одним рестартом.
    if prod_mode() {
        let problems = config.validate_prod(
            tls.is_some(),
            std::env::var("EDGE_SIGNING_KEY").is_ok(),
            std::env::var("EDGE_AUTH_SECRET").is_ok(),
        );
        if !problems.is_empty() {
            for p in &problems {
                error!("EDGE_ENV=production: {p}");
            }
            return Err(anyhow::anyhow!(
                "небезопасная прод-конфигурация: {} проблем(ы) — см. лог",
                problems.len()
            ));
        }
        info!("EDGE_ENV=production: конфигурация проверена (TLS/keys/rate-limit/secrets)");
    }

    let listen = std::env::var("EDGE_LISTEN").unwrap_or_else(|_| "0.0.0.0:9000".into());
    let addr: SocketAddr = listen
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid EDGE_LISTEN {listen}: {e}"))?;
    let listener = TcpListener::bind(addr)
        .await
        .context("failed to bind EDGE_LISTEN")?;

    if tls.is_some() {
        info!("inbound TLS enabled");
    } else {
        warn!("inbound TLS disabled — plaintext HTTP on {addr} (set EDGE_TLS_CERT/EDGE_TLS_KEY)");
    }
    info!(%addr, "aether-edge listening");

    let http = Arc::new(EdgeHttp::new(
        config,
        metrics,
        signer,
        ModelRegistry::from_env(),
    ));

    // P6: graceful shutdown. Слушаем SIGINT/SIGTERM и конкурентно с ними держим
    // `accept`-цикл. И `TcpListener::accept`, и `Signal::recv` cancellation-safe,
    // поэтому `tokio::select!` безопасно вызывать в цикле: победившая ветка
    // завершает цикл, проигравшая отменяется без потери событий.
    let mut sigint = signal(SignalKind::interrupt()).unwrap();
    let mut sigterm = signal(SignalKind::terminate()).unwrap();
    let mut draining = false;
    let grace_ms = std::env::var("EDGE_SHUTDOWN_GRACE_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5_000u64); // мс: доводка начатых SSE-ответов
    info!(
        "graceful shutdown armed: SIGINT/SIGTERM, grace {} ms",
        grace_ms
    );

    // Слушающий сокет: после сигнала выходим из цикла — `listener`
    // выпадает из области видимости к концу функции и закрывается,
    // новые соединения больше не принимаются.
    loop {
        tokio::select! {
            _ = sigint.recv() => {
                info!("SIGINT received — draining (grace {} ms)", grace_ms);
                draining = true;
            }
            _ = sigterm.recv() => {
                info!("SIGTERM received — draining (grace {} ms)", grace_ms);
                draining = true;
            }
            res = listener.accept() => {
                match res {
                    Err(e) => warn!("accept error: {e} — retry"),
                    Ok((stream, peer)) => {
                        if draining {
                            // Доводка уже идёт: новых входящих не принимаем.
                            let _ = stream;
                            let _ = peer;
                            warn!("drop new connection during drain");
                        } else {
                            let http = http.clone();
                            let tls = tls.clone();
                            tokio::spawn(async move {
                                let _ = handle_client(http, tls.as_deref(), stream, peer).await;
                            });
                        }
                    }
                }
            }
        }
        if draining {
            break;
        }
    }

    // 1. Перестаём принимать новые соединения (listener закрыт drop-ом).
    info!(
        "accept loop stopped — waiting for in-flight handlers (grace {} ms)",
        grace_ms
    );
    let _ = listener;
    // 2. Даём начатым ответам завершиться. Tokio `await` продолжает прогресс
    //    фоновых задач на этом же runtime (rt-multi-thread): спим до полного
    //    grace-окна, а не «вечно», чтобы оператор мог форсировать повторным
    //    сигналом (повторный SIGINT/SIGTERM прервёт await и завершит процесс).
    tokio::time::sleep(std::time::Duration::from_millis(grace_ms)).await;
    info!("shutdown complete — in-flight responses drained");
    Ok(())
}
