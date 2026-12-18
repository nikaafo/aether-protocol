//! Generic-webhook connector for the control plane (docs/CONNECTOR.md).
//!
//! Promise under test: only a **real execution** POSTs to `policy.connector_url`;
//! a denied action, a duplicate and a shadow policy never do; the result is
//! recorded in the action journal (`status = "connector"`).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use axum::Router;
use http_body_util::BodyExt;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

use aether_control::auth::AuthConfig;
use aether_control::http::router_shared;
use aether_control::model::*;
use aether_control::store::{ActionStore, ControlStore};

fn post(uri: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn get(uri: &str) -> Request<Body> {
    Request::builder().uri(uri).body(Body::empty()).unwrap()
}

async fn read<T: DeserializeOwned>(response: Response) -> T {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).expect("json response")
}

async fn create(app: &Router, body: Value) -> (StatusCode, GovernedAction) {
    let response = app.clone().oneshot(post("/v1/actions", body)).await.unwrap();
    let status = response.status();
    (status, read(response).await)
}

fn credit(key: &str, target: &str, policy_id: Option<&str>) -> Value {
    let mut body = json!({
        "agent": "refund-agent",
        "workflow": "Refunds & credits",
        "action": "issue_credit",
        "target": target,
        "amountCents": 42000,
        "effect": "irreversible",
        "basis": ["ticket:TCK-1"],
        "idempotencyKey": key
    });
    if let Some(policy_id) = policy_id {
        body["policyId"] = json!(policy_id);
    }
    body
}

/// Reads one HTTP request: headers up to `content-length` bytes of body.
async fn read_request(socket: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let read = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            socket.read(&mut chunk),
        )
        .await;
        match read {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                buffer.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&buffer).to_string();
                if let Some(head_end) = text.find("\r\n\r\n") {
                    let content_length = text[..head_end]
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            if name.eq_ignore_ascii_case("content-length") {
                                value.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    if buffer.len() >= head_end + 4 + content_length {
                        break;
                    }
                }
            }
            Ok(Err(_)) => break,
        }
    }
    buffer
}

/// A throwaway webhook endpoint: counts requests and answers `200 {"ok":true}`.
async fn spawn_webhook() -> (Arc<AtomicUsize>, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let counter = counter.clone();
            tokio::spawn(async move {
                let _ = read_request(&mut socket).await;
                counter.fetch_add(1, Ordering::SeqCst);
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 11\r\nconnection: close\r\n\r\n{\"ok\":true}",
                    )
                    .await;
                let _ = socket.shutdown().await;
                // Дать ядру дочитать ответ перед закрытием сокета.
                let mut drain = [0u8; 64];
                let _ = tokio::time::timeout(
                    std::time::Duration::from_millis(200),
                    socket.read(&mut drain),
                )
                .await;
            });
        }
    });
    (hits, format!("http://{addr}/hook"))
}

/// Like [`spawn_webhook`], but also captures every raw request (headers + body).
async fn spawn_webhook_capturing() -> (Arc<AtomicUsize>, Arc<Mutex<Vec<String>>>, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let captured = Arc::new(Mutex::new(Vec::new()));
    let counter = hits.clone();
    let sink = captured.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let counter = counter.clone();
            let sink = sink.clone();
            tokio::spawn(async move {
                let request = read_request(&mut socket).await;
                sink.lock().unwrap().push(String::from_utf8_lossy(&request).to_string());
                counter.fetch_add(1, Ordering::SeqCst);
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 11\r\nconnection: close\r\n\r\n{\"ok\":true}",
                    )
                    .await;
                let _ = socket.shutdown().await;
                let mut drain = [0u8; 64];
                let _ = tokio::time::timeout(
                    std::time::Duration::from_millis(200),
                    socket.read(&mut drain),
                )
                .await;
            });
        }
    });
    (hits, captured, format!("http://{addr}/hook"))
}

async fn store_with(policies: Vec<Policy>) -> (Arc<dyn ActionStore>, Router) {
    let store: Arc<dyn ActionStore> = Arc::new(ControlStore::demo());
    for policy in policies {
        store.upsert_policy("org_acme", policy).await.unwrap();
    }
    let app = router_shared(store.clone(), AuthConfig::disabled());
    (store, app)
}

#[tokio::test]
async fn real_execution_calls_the_connector_once_and_journals_it() {
    let (hits, url) = spawn_webhook().await;
    let mut refunds = Policy::refunds();
    refunds.connector_url = url.clone();
    let (_, app) = store_with(vec![refunds]).await;

    let (status, action) = create(&app, credit("key-connector-1", "order-connector-1", None)).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(action.status, ActionStatus::Approved);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "the connector must not fire on create — only on a real execution"
    );

    let first = app
        .clone()
        .oneshot(post(&format!("/v1/actions/{}/execute", action.id), json!({})))
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(hits.load(Ordering::SeqCst), 1, "exactly one connector call");

    // Повторный execute — 409, коннектор второй раз не вызывается.
    let second = app
        .clone()
        .oneshot(post(&format!("/v1/actions/{}/execute", action.id), json!({})))
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::CONFLICT);
    assert_eq!(hits.load(Ordering::SeqCst), 1, "a duplicate never calls the connector");

    // Результат коннектора записан в журнал действия.
    let fetched: GovernedAction = read(
        app.clone()
            .oneshot(get(&format!("/v1/actions/{}", action.id)))
            .await
            .unwrap(),
    )
    .await;
    let entry = fetched
        .journal
        .iter()
        .find(|entry| entry.status == JournalStatus::Connector)
        .expect("connector journal entry");
    assert_eq!(entry.agent, "connector");
    assert!(entry.reason.contains("POST"), "{}", entry.reason);
    assert!(entry.reason.contains("-> 200"), "{}", entry.reason);
}

#[tokio::test]
async fn denied_and_shadow_actions_never_call_the_connector() {
    let (hits, url) = spawn_webhook().await;

    // Политика-запрет: ни одного разрешённого действия, enforce, коннектор задан.
    let mut deny = Policy::refunds();
    deny.id = "deny-all".into();
    deny.version = "v1".into();
    deny.allowed_actions = Vec::new();
    deny.connector_url = url.clone();

    // Shadow-политика с коннектором: действие разрешается, но сторонний эффект
    // не выполняется — коннектор тоже не вызывается.
    let mut shadow = Policy::irreversible_shadow();
    shadow.connector_url = url.clone();

    let (_, app) = store_with(vec![deny, shadow]).await;

    let (status, denied) = create(
        &app,
        credit("key-connector-denied", "order-denied-1", Some("deny-all")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(denied.verdict, Verdict::Deny);
    let execute_denied = app
        .clone()
        .oneshot(post(&format!("/v1/actions/{}/execute", denied.id), json!({})))
        .await
        .unwrap();
    assert!(!execute_denied.status().is_success());
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "a denied action never calls the connector"
    );

    let response = app
        .clone()
        .oneshot(post(
            "/v1/actions",
            json!({
                "agent": "identity-agent",
                "workflow": "Account deletion",
                "action": "delete_account",
                "target": "account-connector-1",
                "amountCents": 0,
                "effect": "irreversible",
                "basis": [],
                "idempotencyKey": "key-connector-shadow",
                "policyId": "irreversible-deny-v1"
            }),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let shadowed: GovernedAction = read(response).await;
    assert_eq!(shadowed.verdict, Verdict::Allow);
    let _ = app
        .clone()
        .oneshot(post(&format!("/v1/actions/{}/execute", shadowed.id), json!({})))
        .await
        .unwrap()
        .status();
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "a shadow policy never calls the connector"
    );
}

fn header_value(head: &str, name: &str) -> String {
    head.lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.trim().eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim().to_string())
        .unwrap_or_default()
}

#[tokio::test]
async fn webhook_is_signed_with_control_secret_and_carries_the_action() {
    let (hits, captured, url) = spawn_webhook_capturing().await;
    let mut refunds = Policy::refunds();
    refunds.connector_url = url.clone();
    let (_, app) = store_with(vec![refunds]).await;

    std::env::set_var("CONTROL_WEBHOOK_SECRET", "whsec_test");
    let (_, action) = create(&app, credit("key-connector-sig", "order-sig-1", None)).await;
    let executed = app
        .clone()
        .oneshot(post(&format!("/v1/actions/{}/execute", action.id), json!({})))
        .await
        .unwrap();
    std::env::remove_var("CONTROL_WEBHOOK_SECRET");
    assert_eq!(executed.status(), StatusCode::OK);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let raw = captured
        .lock()
        .unwrap()
        .first()
        .cloned()
        .expect("captured request");
    let (head, body) = raw.split_once("\r\n\r\n").expect("http request");
    let timestamp = header_value(head, "x-aether-timestamp");
    let signature = header_value(head, "x-aether-signature");
    assert!(!timestamp.is_empty(), "x-aether-timestamp must be sent");
    assert!(!signature.is_empty(), "x-aether-signature must be sent");

    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = Hmac::<Sha256>::new_from_slice(b"whsec_test").unwrap();
    mac.update(format!("{timestamp}.{body}").as_bytes());
    assert_eq!(signature, hex::encode(mac.finalize().into_bytes()));

    let payload: serde_json::Value = serde_json::from_str(body).expect("json body");
    assert_eq!(payload["actionId"], action.id);
    assert_eq!(payload["action"], "issue_credit");
    assert_eq!(payload["target"], "order-sig-1");
    assert_eq!(payload["amountCents"], 42000);
    assert_eq!(payload["orgId"], "org_acme");
}
