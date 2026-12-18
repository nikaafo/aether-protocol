//! CI-safe e2e-тест `aether-edge` (Б5): локальный mock-upstream (raw TCP),
//! полный путь `POST /v1/chat/completions` через `EdgeHttp::handle_conn`.
//!
//! Проверяет per-request model routing end-to-end:
//! - по-токенный SSE наружу (Б3): несколько `data:`-чанков в порядке,
//!   затем `data: [DONE]`;
//! - завершающее `event: sla` с подписанной квитанцией `SlaEdgeV0.3`:
//!   `model == "m1"` (модель из запроса дошла до SLA), подпись верифицируется
//!   публичным ключом edge, которым мы владеем (тест держит `SlaSigner`);
//! - `GET /v1/models` отдаёт список моделей из `ModelRegistry` (EDGE_MODELS).
//!
//! Стиль — как `aether-stream/tests/provider_mock.rs`: только tokio + std,
//! без reqwest: mock-upstream и клиент общаются raw TCP/HTTP/1.1.
//! Env-переменные EDGE_* шарятся процессом между тестами, поэтому задаём их
//! непересекающимися и одинаковыми для всех тестов. Upstream-изоляция —
//! через роут-таблицу `EDGE_PROVIDERS` + непустой `provider` в spec модели:
//! тогда `run_sse` идёт по ветке `(false, Some(route))` и НЕ читает глобальные
//! `LLM_*` (в этих тестах они не задаются вовсе).

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use aether_edge::http::{EdgeConfig, EdgeHttp};
use aether_edge::metrics::EdgeMetrics;
use aether_edge::models::ModelRegistry;
use aether_edge::sla::{SignedSlaCheck, SlaSigner};
use aether_edge::tls::EdgeTls;

/// Реестр моделей (EDGE_*) задаётся перед каждым `EdgeHttp::new` (конструктор
/// читает env один раз). Тесты, работающие с env, сериализуем через один
/// async-mutex: Cargo гоняет их параллельно в одном процессе, и без блокировки
/// env-гонка ломала прогон (чужой upstream, чужой реестр моделей).
/// `tokio::sync::MutexGuard` — `Send`, так что guard можно держать через await.
static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Задать реестр моделей (EDGE_*). `LLM_*` в этих тестах не используются
/// вообще — upstream изолирован роут-таблицей `EDGE_PROVIDERS`
/// (см. `edge_harness_routed`).
fn set_registry_env(models_json: &str, default_model: &str) {
    std::env::set_var("EDGE_MODELS", models_json);
    std::env::set_var("EDGE_MODEL_DEFAULT", default_model);
}

/// Минимальный мок OpenAI-совместимого `/chat/completions` (stream) на raw TCP.
/// Принимает одно соединение, шлёт SSE с задержкой между токенами и EOF.
async fn spawn_mock(tokens: &[&str], delay_ms: u64) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let token_list: Vec<String> = tokens.iter().map(|s| s.to_string()).collect();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        // Читаем заголовки запроса (нам нечего с ними делать).
        // ВАЖНО: терминатор `\r\n\r\n` может разорваться между чтениями
        // (под нагрузкой TCP-сегментация дробит запрос произвольно), поэтому
        // копим прочитанное и ищем терминатор в накопленном буфере.
        let mut buf = [0u8; 1024];
        let mut head: Vec<u8> = Vec::new();
        let header_end = loop {
            let n = sock.read(&mut buf).await.unwrap();
            if n == 0 {
                break 0;
            }
            head.extend_from_slice(&buf[..n]);
            if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        // ВАЖНО: дочитываем тело запроса по `Content-Length`. Иначе `close()`
        // с непрочитанными байтами в receive-буфере отправляет клиенту RST
        // (ECONNRESET) вместо чистого FIN — клиент падает на чтении ответа
        // («тихий обрыв», 0 токенов) с вероятностью, зависящей от планировщика.
        let want_body = content_length(&head[..header_end]).unwrap_or(0);
        while head.len() < header_end + want_body {
            let n = sock.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            head.extend_from_slice(&buf[..n]);
        }
        // Небольшая задержка до первого байта (латентность провайдера).
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        let sse = build_sse(&token_list);
        let body = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
             Cache-Control: no-cache\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            sse.len()
        );
        sock.write_all(body.as_bytes()).await.unwrap();
        sock.write_all(sse.as_bytes()).await.unwrap();
        sock.flush().await.unwrap();
        drop(sock); // EOF для клиента
    });
    addr
}

/// `Content-Length` из заголовков запроса (регистронезависимо). `None`, если
/// заголовка нет.
fn content_length(head: &[u8]) -> Option<usize> {
    let text = String::from_utf8_lossy(head);
    text.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key.trim().eq_ignore_ascii_case("content-length") {
            value.trim().parse::<usize>().ok()
        } else {
            None
        }
    })
}

fn build_sse(tokens: &[String]) -> String {
    let mut out = String::new();
    for t in tokens {
        out.push_str(&format!(
            "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{}\"}}}}]}}\n\n",
            t
        ));
    }
    out.push_str("data: [DONE]\n\n");
    out
}

/// Как в проде, но вернём и наш `SlaSigner` для сверки подписи ниже.
fn edge_harness() -> (Arc<EdgeHttp>, SlaSigner) {
    let config = EdgeConfig::from_env();
    let metrics = EdgeMetrics::new();
    let signer = SlaSigner::generate();
    let registry = ModelRegistry::from_env();
    (
        Arc::new(EdgeHttp::new(config, metrics, signer.clone(), registry)),
        signer,
    )
}

/// JSON роут-таблицы `EDGE_PROVIDERS` для провайдера `mock` на локальный мок.
fn mock_provider_route(addr: &std::net::SocketAddr) -> String {
    format!(r#"{{"mock":{{"base_url":"http://{addr}"}}}}"#)
}

/// Построить edge с изолированным upstream: роут-таблица `EDGE_PROVIDERS`
/// задаётся ДО `EdgeHttp::new` (конструктор читает env один раз), а все модели
/// реестра получают непустой `provider` — тогда `run_sse` идёт по ветке
/// `(false, Some(route))` и НЕ читает глобальный `LLM_BASE_URL` параллельных
/// тестов (env-гонка на `--test-threads 3+`).
fn edge_harness_routed(
    models_json: &str,
    default_model: &str,
    addr: &std::net::SocketAddr,
) -> (Arc<EdgeHttp>, SlaSigner) {
    std::env::set_var("EDGE_PROVIDERS", mock_provider_route(addr));
    std::env::set_var("EDGE_MODEL_API_KEYS", r#"{}"#);
    set_registry_env(models_json, default_model);
    let config = EdgeConfig::from_env();
    let metrics = EdgeMetrics::new();
    let signer = SlaSigner::generate();
    let registry = ModelRegistry::from_env();
    (
        Arc::new(EdgeHttp::new(config, metrics, signer.clone(), registry)),
        signer,
    )
}

/// Прочитать все данные с сокета до EOF. Generic — работает и с TcpStream,
/// и с TlsStream (P1).
async fn drain<IO>(sock: &mut IO) -> String
where
    IO: tokio::io::AsyncRead + Unpin,
{
    let mut out = String::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = sock.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        out.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    out
}

/// HTTP-статус из первой строки ответа, например "429" для
/// "HTTP/1.1 429 Too Many Requests". Пустая строка если ответ не HTTP.
fn status_of(resp: &str) -> String {
    let first_line = resp.split('\n').next().unwrap_or("");
    let stripped = strip_cr(first_line);
    // Куски строки статуса: ["HTTP/1.1", "429", "Too", ...]
    let mut parts = stripped.split(" ");
    let code = parts.nth(1);
    code.map(|c| c.to_string()).unwrap_or_default()
}

/// Вспомогательная (sync) запись в файл — для генерации TLS-фикстур.
fn write(path: &std::path::Path, contents: &str) {
    use std::io::Write;
    let mut f = std::fs::File::create(path).expect("create tmp");
    f.write_all(contents.as_bytes()).expect("write tmp");
}

/// Достать hex-поля из SLA-JSON и собрать `SignedSlaCheck` для `verify`.
fn sla_from_json(json: &str) -> SignedSlaCheck {
    let value = serde_json::from_str::<serde_json::Value>(json).expect("sla json");
    let mut pubkey = [0u8; 32];
    hex::decode_to_slice(value["pubkey"].as_str().unwrap(), &mut pubkey).expect("pubkey hex");
    let mut signature = [0u8; 64];
    hex::decode_to_slice(value["signature"].as_str().unwrap(), &mut signature)
        .expect("signature hex");
    SignedSlaCheck {
        pubkey,
        model: value["model"].as_str().unwrap().to_string(),
        p99_ms: value["p99_ms"].as_u64().unwrap(),
        ttft_ms: value["ttft_ms"].as_u64().unwrap(),
        budget_ms: value["budget_ms"].as_u64().unwrap(),
        segments: value["segments"].as_u64().unwrap(),
        evicted: value["evicted"].as_u64().unwrap(),
        created_at: value["created_at"].as_u64().unwrap(),
        signature,
    }
}

/// Выделить SSE-события из полного HTTP-ответа: (event, data) для всех
/// `event:`/`data:` пар после заголовков (тело SSE начинается с `\r\n\r\n`).
fn sse_events(resp: &str) -> Vec<(Option<String>, String)> {
    let body = resp.split("\r\n\r\n").nth(1).unwrap_or(resp);
    let mut events = Vec::new();
    let mut cur_event: Option<String> = None;
    for line in body.split("\n") {
        let line = strip_cr(line);
        if let Some(v) = line.strip_prefix("event: ") {
            cur_event = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("data: ") {
            events.push((cur_event.take(), v.to_string()));
        }
    }
    events
}

fn strip_cr(s: &str) -> &str {
    if !s.is_empty() && s.ends_with('\r') {
        &s[..s.len() - 1]
    } else {
        s
    }
}

/// B5: полный e2e-путь per-request model routing. POST с `"model":"m1"`,
/// mock-upstream шлёт 4 токена. Ожидаем по-токенный SSE наружу, [DONE],
/// завершающее `event: sla` с `model=="m1"` и валидной подписью.
#[tokio::test]
async fn post_chat_completions_streams_tokens_and_signed_sla() {
    let _guard = ENV_LOCK.lock().await;
    let upstream = spawn_mock(&["Hello", ", ", "world", "!"], 5).await;
    // Изолированный upstream: `EDGE_PROVIDERS` + `provider:"mock"` в spec —
    // `run_sse` идёт по роут-таблице и не читает глобальный `LLM_BASE_URL`
    // параллельных тестов (env-гонка на --test-threads 3+).
    let (http, signer) = edge_harness_routed(
        r#"[
            {"id":"m1","price_per_1m_tokens_usd":1.0,"cos":"interactive","budget_ms":200,"provider":"mock"},
            {"id":"m2","price_per_1m_tokens_usd":0.5,"cos":"bulk","budget_ms":null,"provider":"mock"}
        ]"#,
        "m1",
        &upstream,
    );

    // Edge «слушает» на собственном адресе; handle_conn вызывается в задаче,
    // как в accept-цикле прода.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = listener.local_addr().unwrap();
    let handle = http.clone();
    let accept_task = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        handle
            .handle_conn(&mut conn, std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
            .await;
    });

    let body = r#"{"model":"m1","messages":[{"role":"user","content":"hi"}]}"#;
    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: {edge_addr}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    let mut sock = TcpStream::connect(&format!("{edge_addr}")).await.unwrap();
    sock.write_all(req.as_bytes()).await.unwrap();
    sock.flush().await.unwrap();
    let resp = drain(&mut sock).await;
    accept_task.await.unwrap();

    // B3: по-токенный SSE — 4 data-события (токены) в порядке, затем [DONE],
    // затем завершающее event: sla.
    let events = sse_events(&resp);
    let data_events: Vec<String> = events
        .iter()
        .filter(|(e, _)| e.is_none())
        .map(|(_, d)| d.clone())
        .collect();
    assert_eq!(
        data_events.len(),
        5,
        "4 токена + [DONE] = 5 data-событий; resp={resp}"
    );
    let tokens: Vec<String> = data_events[..4]
        .iter()
        .map(|d| {
            serde_json::from_str::<serde_json::Value>(d).unwrap()["choices"][0]["delta"]["content"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(tokens, vec!["Hello", ", ", "world", "!"]);
    // [DONE] — пятое data-событие.
    assert_eq!(data_events[4], "[DONE]");

    // Завершающее event: sla с подписанной квитанцией, model=="m1".
    let sla_event = events
        .iter()
        .find(|(e, _)| e.as_deref() == Some("sla"))
        .expect("event: sla присутствует");
    let sla = sla_from_json(&sla_event.1);
    assert_eq!(sla.model, "m1", "SLA несёт запрошенную модель");
    assert!(sla.verify(&signer.public_key()), "подпись SLA валидна");
    assert_eq!(sla.segments, 4);
}

/// B5: `GET /v1/models` возвращает список моделей из реестра (EDGE_MODELS).
#[tokio::test]
async fn get_models_lists_registry() {
    let _guard = ENV_LOCK.lock().await;
    set_registry_env(
        r#"[
            {"id":"m1","price_per_1m_tokens_usd":1.0,"cos":"interactive","budget_ms":200},
            {"id":"m2","price_per_1m_tokens_usd":0.5,"cos":"bulk","budget_ms":null}
        ]"#,
        "m1",
    );
    let (http, _signer) = edge_harness();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = listener.local_addr().unwrap();
    let handle = http.clone();
    let accept_task = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        handle
            .handle_conn(&mut conn, std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
            .await;
    });

    let req = format!("GET /v1/models HTTP/1.1\r\nHost: {edge_addr}\r\nConnection: close\r\n\r\n");
    let mut sock = TcpStream::connect(&format!("{edge_addr}")).await.unwrap();
    sock.write_all(req.as_bytes()).await.unwrap();
    sock.flush().await.unwrap();
    let resp = drain(&mut sock).await;
    accept_task.await.unwrap();

    assert!(resp.contains("m1"), "список содержит m1");
    assert!(resp.contains("m2"), "список содержит m2");
}

/// P1: полный e2e-путь per-request model routing поверх **TLS 1.3**.
///
/// Продакшен-клиент не шлёт открытый HTTP — он приходит по HTTPS.
/// Здесь проверяем весь путь: self-signed сертификат → TLS handshake
/// (клиент верифицирует сертификат сервера) → HTTP/1.1 + SSE + `event: sla`
/// + `event: usage`. Без TLS edge бы не принял продакшен-трафик.
#[tokio::test]
async fn tls_chat_completions_over_https() {
    let _guard = ENV_LOCK.lock().await;
    use rcgen::CertifiedKey;
    use tokio::net::TcpStream;
    use tokio_rustls::client::TlsConnector;

    // 1. Самоподписанный сертификат для edge (rcgen, детерминирован).
    let CertifiedKey {
        cert, signing_key, ..
    } = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let dir = std::env::temp_dir().join(format!("edge-tls-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&dir).ok();
    let cert_pem = cert.pem();
    let key_pem = signing_key.serialize_pem();
    let cert_path = dir.join("server.crt");
    let key_path = dir.join("server.key");
    write(&cert_path, &cert_pem);
    write(&key_path, &key_pem);

    // 2. Поднимаем mock-upstream и edge с TLS.
    let upstream = spawn_mock(&["One", " ", "Two", "!"], 1).await;
    // Изолированный upstream: роут-таблица EDGE_PROVIDERS на локальный мок,
    // `provider:"mock"` в spec — run_sse не читает глобальный LLM_BASE_URL.
    let (http, _signer) = edge_harness_routed(
        r#"[{"id":"m1","price_per_1m_tokens_usd":1.0,"cos":"interactive","budget_ms":200,"provider":"mock"}]"#,
        "m1",
        &upstream,
    );
    std::env::set_var("EDGE_TLS_CERT", cert_path.to_str().unwrap());
    std::env::set_var("EDGE_TLS_KEY", key_path.to_str().unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = listener.local_addr().unwrap();
    let handle = http.clone();
    // Серверная сторона — как в продакшене (main.rs): после accept включаем
    // `TlsAcceptor` (EDGE_TLS_CERT/EDGE_TLS_KEY заданы выше), TLS-handshake,
    // и только потом HTTP/1.1 поверх зашифрованного стрима.
    let tls = EdgeTls::from_env().expect("EDGE_TLS_CERT/EDGE_TLS_KEY должны быть заданы");
    let accept_task = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut tls_stream = tls.acceptor.accept(&mut conn).await.expect("TLS handshake");
        handle
            .handle_conn(
                &mut tls_stream,
                std::net::SocketAddr::from((([127, 0, 0, 1]), 0)),
            )
            .await;
    });

    // 3. Клиент по TLS 1.3 — верифицирует сертификат edge.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.der().clone()).expect("add root");
    let tls_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tls_connector = TlsConnector::from(Arc::new(tls_config));
    let server_name = "localhost".try_into().unwrap();

    let tcp = TcpStream::connect(&format!("{edge_addr}")).await.unwrap();
    let mut tls_stream = tls_connector.connect(server_name, tcp).await.unwrap();

    let body = r#"{"model":"m1","messages":[{"role":"user","content":"hi"}]}"#;
    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: {edge_addr}\r\n\
         Content-Type: application/json\r\nContent-Length: {len}\r\n\
         Connection: close\r\n\r\n{body}",
        len = body.len()
    );
    tls_stream.write_all(req.as_bytes()).await.unwrap();
    tls_stream.flush().await.unwrap();
    let resp = drain(&mut tls_stream).await;
    accept_task.await.unwrap();

    std::env::remove_var("EDGE_TLS_CERT");
    std::env::remove_var("EDGE_TLS_KEY");
    std::env::remove_var("EDGE_SIGNING_KEY");
    std::fs::remove_dir_all(&dir).ok();

    // 4. Проверяем ответ поверх TLS — SSE + SLA + Usage.
    assert!(
        resp.contains("data: [DONE]"),
        "ответ содержит [DONE] по TLS: {resp}"
    );
    let events = sse_events(&resp);
    let tokens: Vec<String> = events
        .iter()
        .filter(|(_, d)| d.starts_with("{\"choices\""))
        .map(|(_, d)| {
            serde_json::from_str::<serde_json::Value>(d).unwrap()["choices"][0]["delta"]["content"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(tokens, vec!["One", " ", "Two", "!"]);
    let sla_event = events
        .iter()
        .find(|(e, _)| e.as_deref() == Some("sla"))
        .expect("event: sla присутствует по TLS");
    let sla = sla_from_json(&sla_event.1);
    assert_eq!(sla.model, "m1");
    // event: usage — новый факт потребления, подписанный тем же ключом.
    let usage_event = events
        .iter()
        .find(|(e, _)| e.as_deref() == Some("usage"))
        .expect("event: usage присутствует по TLS");
    let usage_value = serde_json::from_str::<serde_json::Value>(&usage_event.1).unwrap();
    assert_eq!(usage_value["schema"], "UsageV0.1");
    assert_eq!(usage_value["usage"]["model"], "m1");
    assert_eq!(usage_value["usage"]["output_tokens"].as_u64().unwrap(), 4);
}

/// P4-rate: при заданном rate-limit второй запрос без паузы получает `429`,
/// а не бесплатный прогон в upstream.
///
/// ВАЖНО (env-гонка): эти тесты в прогоне идут параллельно с
/// `post_chat_completions*`/`tls_chat_completions_*`, которые пишут глобальные
/// `LLM_*`. `run_sse` для модели без явного провайдера коннектится к `LLM_BASE_URL`
/// из env — то есть к чужому upstream. Чтобы не «воровать» живой accept-слот
/// параллельного мока (его владелец получал RST/ECONNRESET, flake ~25% на
/// `--test-threads 3+`), задаём модели явный провайдер через `EDGE_PROVIDERS`,
/// указывающий на ЛОКАЛЬНЫЙ upstream, созданный внутри этого же теста.
/// Параллельный POST-тест наушенным роут-таблицей мок не трогает (он читает
/// только свои `LLM_BASE_URL`), а наш роут переживает наложение env-значений.
#[tokio::test]
async fn rate_limit_returns_429_on_second_fast_request() {
    let _guard = ENV_LOCK.lock().await;
    // Локальный upstream: мок имеет свой listener. Ответа нам не важно —
    // rate_limit проверяется ДО обращения в upstream (первый может дойти).
    let upstream = spawn_mock(&["One", " "], 1).await;
    let config = EdgeConfig {
        rate_limit_per_sec: 1, // токен-бакет = 1 токен (burst 1/сек)
        ..EdgeConfig::default()
    };

    // ВАЖНО: `EDGE_PROVIDERS` должен быть задан ДО `EdgeHttp::new` —
    // конструктор читает env один раз (`ProviderRoutes::from_env`). Иначе
    // роут-таблица пуста, и `run_sse` уходит в `_`-ветку → глобальный
    // `LLM_BASE_URL` параллельного POST-теста (env-гонка, flake).
    std::env::set_var("EDGE_PROVIDERS", mock_provider_route(&upstream));
    std::env::set_var("EDGE_MODEL_API_KEYS", r#"{}"#);
    let signer = SlaSigner::generate();
    let http = Arc::new(EdgeHttp::new(
        config,
        EdgeMetrics::new(),
        signer,
        ModelRegistry::from_specs(
            vec![aether_edge::models::ModelSpec {
                id: "m1".to_string(),
                price_per_1m_tokens_usd: 1.0,
                cos: aether_edge::models::ModelCos::Interactive,
                budget_ms: Some(200),
                provider: "mock".to_string(),
                api_key_ref: String::new(),
            }],
            "m1".to_string(),
        ),
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = listener.local_addr().unwrap();
    let handle = http.clone();
    // Принимаем оба запроса: первый (в лимите) и второй (поверх лимита → 429).
    let accept_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut conn, _) = listener.accept().await.unwrap();
            handle
                .handle_conn(&mut conn, std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
                .await;
        }
    });

    let body = r#"{"model":"m1","messages":[{"role":"user","content":"hi"}]}"#;
    let req = |body: &str| {
        format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: {edge_addr}\r\n\
             Content-Type: application/json\r\nContent-Length: {len}\r\n\
             Connection: close\r\n\r\n{body}",
            len = body.len()
        )
    };

    // Первый запрос — проходит (токен-бакет стартует полным). 429 может и не
    // быть: rate=1, но тело зависит от моделей/upstream — нас интересует,
    // что первый НЕ получил 429.
    let mut s1 = TcpStream::connect(&format!("{edge_addr}")).await.unwrap();
    s1.write_all(req(body).as_bytes()).await.unwrap();
    s1.flush().await.unwrap();
    let r1 = drain(&mut s1).await;
    assert!(
        status_of(&r1) != "429",
        "первый в рамках лимита не должен получать 429: {r1}"
    );

    // Второй запрос без паузы — 429 (лимит исчерпан).
    let mut s2 = TcpStream::connect(&format!("{edge_addr}")).await.unwrap();
    s2.write_all(req(body).as_bytes()).await.unwrap();
    s2.flush().await.unwrap();
    let r2 = drain(&mut s2).await;
    assert!(status_of(&r2) == "429", "второй поверх лимита: {r2}");

    accept_task.await.unwrap();
}

/// P4: per-IP DoS-guard — второй запрос с того же IP выше burst получает 429.
///
/// Тот же env-фикс, что и в `rate_limit_returns_429_on_second_fast_request`:
/// модель получает явный провайдер на локальный мок (`EDGE_PROVIDERS`), чтобы
/// не коннектиться к `LLM_BASE_URL` параллельного POST-теста (иначе воровали
/// его accept-слот → RST у владельца, flake на `--test-threads 3+`).
#[tokio::test]
async fn per_ip_rate_limit_blocks_same_ip_over_burst() {
    let _guard = ENV_LOCK.lock().await;
    use aether_edge::http::{EdgeConfig, EdgeHttp};
    use aether_edge::metrics::EdgeMetrics;
    use aether_edge::models::{ModelCos, ModelRegistry, ModelSpec};
    use aether_edge::sla::SlaSigner;

    let upstream = spawn_mock(&["One", " "], 1).await;
    let config = EdgeConfig {
        // burst 1 → второй запрос с того же IP заблокирован.
        rate_limit_per_ip: 1,
        ..EdgeConfig::default()
    };

    // ВАЖНО: роут-таблица задаётся ДО `EdgeHttp::new` (конструктор читает
    // `EDGE_PROVIDERS` один раз); иначе `run_sse` уходит в `_`-ветку → читает
    // глобальный `LLM_BASE_URL` параллельного POST-теста (env-гонка, flake).
    std::env::set_var("EDGE_PROVIDERS", mock_provider_route(&upstream));
    std::env::set_var("EDGE_MODEL_API_KEYS", r#"{}"#);
    let signer = SlaSigner::generate();
    let http = Arc::new(EdgeHttp::new(
        config,
        EdgeMetrics::new(),
        signer,
        ModelRegistry::from_specs(
            vec![ModelSpec {
                id: "m1".to_string(),
                price_per_1m_tokens_usd: 1.0,
                cos: ModelCos::Interactive,
                budget_ms: Some(200),
                provider: "mock".to_string(),
                api_key_ref: String::new(),
            }],
            "m1".to_string(),
        ),
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = listener.local_addr().unwrap();
    let handle = http.clone();
    let accept_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut conn, _) = listener.accept().await.unwrap();
            handle
                .handle_conn(&mut conn, std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
                .await;
        }
    });

    let body = r#"{"model":"m1","messages":[{"role":"user","content":"hi"}]}"#;
    let req = || {
        format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: {edge_addr}\r\nContent-Type: application/json\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n{body}",
            len = body.len(),
            edge_addr = edge_addr,
        )
    };

    let mut s1 = TcpStream::connect(&format!("{edge_addr}")).await.unwrap();
    s1.write_all(req().as_bytes()).await.unwrap();
    s1.flush().await.unwrap();
    let r1 = drain(&mut s1).await;

    let mut s2 = TcpStream::connect(&format!("{edge_addr}")).await.unwrap();
    s2.write_all(req().as_bytes()).await.unwrap();
    s2.flush().await.unwrap();
    let r2 = drain(&mut s2).await;

    // Оба идут с одного IP — второй должен быть 429 (burst 1 превышен).
    assert!(
        status_of(&r2) == "429",
        "второй запрос с того же IP должен быть 429 (per-IP limit): {r2}"
    );
    let _ = r1; // первый может пойти в upstream, не нас интересует

    accept_task.await.unwrap();
}
