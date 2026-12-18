//! E2E auth-тесты `aether-edge` (Б4/Б5): реальный HTTP через `EdgeHttp::handle_conn`
//! с raw TCP — без внешних зависимостей (tokio + std), в стиле `tests/e2e.rs`.
//!
//! Покрываем полный путь:
//!   POST /auth/login  → токен + user
//!   GET  /auth/me     → 401 без токена, 200 с токеном (email/plan/role)
//!   POST /auth/logout → отзыв токена, /auth/me после → 401
//! Демо-пользователи: free@aether.dev / free, pro@aether.dev / pro,
//! enterprise@aether.dev / enterprise (включены по умолчанию в `EdgeHttp::new`).

use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use aether_edge::http::{EdgeConfig, EdgeHttp};
use aether_edge::metrics::EdgeMetrics;
use aether_edge::models::ModelRegistry;
use aether_edge::sla::SlaSigner;

fn strip_cr(s: &str) -> &str {
    if !s.is_empty() && s.ends_with('\r') {
        &s[..s.len() - 1]
    } else {
        s
    }
}

/// HTTP-статус из первой строки ответа: "200" / "401" / ...
fn status_of(resp: &str) -> String {
    let first_line = resp.split('\n').next().unwrap_or("");
    let stripped = strip_cr(first_line);
    let code = stripped.split(" ").nth(1).unwrap_or("");
    code.to_string()
}

/// Прочитать все данные с сокета до EOF.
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

/// Edge с включёнными демо-пользователями (default) — без LLM_*/EDGE_* env.
fn edge_harness() -> Arc<EdgeHttp> {
    let config = EdgeConfig {
        rate_limit_per_sec: 0, // отключаем общий rate-limit, чтобы не мешал auth
        rate_limit_per_ip: 0,
        ..EdgeConfig::default()
    };
    let signer = SlaSigner::generate();
    let registry = ModelRegistry::from_env(); // EDGE_MODELS может отсутствовать — ok
    Arc::new(EdgeHttp::new(config, EdgeMetrics::new(), signer, registry))
}

/// Отправить сырой HTTP-запрос (POST), вернуть полный ответ.
async fn http_post(addr: &str, path: &str, body: Option<&str>, token: Option<&str>) -> String {
    let mut sock = TcpStream::connect(addr).await.unwrap();
    let body = body.unwrap_or("");
    let auth = match token {
        Some(t) => format!("Authorization: Bearer {t}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n\
         Content-Length: {len}\r\n{auth}Connection: close\r\n\r\n{body}",
        len = body.len(),
    );
    sock.write_all(req.as_bytes()).await.unwrap();
    sock.flush().await.unwrap();
    drain(&mut sock).await
}

/// Отправить сырой HTTP-запрос (GET), вернуть полный ответ.
async fn http_get(addr: &str, path: &str, token: Option<&str>) -> String {
    let mut sock = TcpStream::connect(addr).await.unwrap();
    let auth = match token {
        Some(t) => format!("Authorization: Bearer {t}\r\n"),
        None => String::new(),
    };
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Connection: close\r\n\r\n",);
    sock.write_all(req.as_bytes()).await.unwrap();
    sock.flush().await.unwrap();
    drain(&mut sock).await
}

async fn spawn_edge(http: Arc<EdgeHttp>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let handle = http.clone();
    let listener = Arc::new(listener);
    tokio::spawn(async move {
        loop {
            let (mut conn, _) = listener.accept().await.unwrap();
            let handle = handle.clone();
            tokio::spawn(async move {
                handle
                    .handle_conn(&mut conn, std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
                    .await;
            });
        }
    });
    addr
}

/// Полный auth-путь: login → me → logout → me (401 после отзыва).
#[tokio::test]
async fn auth_login_me_logout_flow() {
    let http = edge_harness();
    let addr = spawn_edge(http).await;

    // 1. /auth/me без токена → 401.
    let r = http_get(&addr, "/auth/me", None).await;
    assert_eq!(
        status_of(&r),
        "401",
        "me без токена должен вернуть 401: {r}"
    );

    // 2. login с демо-аккаунтом → 200 + token + user.
    let login_body = r#"{"email":"free@aether.dev","password":"free"}"#;
    let r = http_post(&addr, "/auth/login", Some(login_body), None).await;
    assert_eq!(status_of(&r), "200", "login demo должен вернуть 200: {r}");
    let json = serde_json::from_str::<serde_json::Value>(r.split("\r\n\r\n").nth(1).unwrap_or(""))
        .expect("login json");
    let token = json["token"].as_str().unwrap().to_string();
    assert_eq!(json["user"]["plan"].as_str().unwrap(), "free");
    assert!(!token.is_empty(), "токен не должен быть пустым");

    // 3. /auth/me с токеном → 200, правильный email.
    let r = http_get(&addr, "/auth/me", Some(&token)).await;
    assert_eq!(status_of(&r), "200", "me с токеном должен вернуть 200: {r}");
    let me = serde_json::from_str::<serde_json::Value>(r.split("\r\n\r\n").nth(1).unwrap_or(""))
        .expect("me json");
    assert_eq!(me["email"].as_str().unwrap(), "free@aether.dev");
    assert_eq!(me["plan"].as_str().unwrap(), "free");

    // 4. logout → 200; затем me с тем же токеном → 401 (токен отозван).
    let r = http_post(&addr, "/auth/logout", Some("{}"), Some(&token)).await;
    assert_eq!(status_of(&r), "200", "logout должен вернуть 200: {r}");
    let r = http_get(&addr, "/auth/me", Some(&token)).await;
    assert_eq!(
        status_of(&r),
        "401",
        "me после logout должен вернуть 401: {r}"
    );
}

/// Неверный пароль → 401; регистрация нового пользователя → 200; повтор → 409.
#[tokio::test]
async fn auth_bad_login_and_register() {
    let http = edge_harness();
    let addr = spawn_edge(http).await;

    // Неверный пароль.
    let bad = r#"{"email":"free@aether.dev","password":"wrong"}"#;
    let r = http_post(&addr, "/auth/login", Some(bad), None).await;
    assert_eq!(
        status_of(&r),
        "401",
        "неверный пароль должен вернуть 401: {r}"
    );

    // Регистрация нового пользователя.
    let reg_body = r#"{"email":"new@example.com","password":"secret","name":"Al","plan":"pro"}"#;
    let r = http_post(&addr, "/auth/register", Some(reg_body), None).await;
    assert_eq!(status_of(&r), "200", "регистрация должна вернуть 200: {r}");
    let json = serde_json::from_str::<serde_json::Value>(r.split("\r\n\r\n").nth(1).unwrap_or(""))
        .expect("register json");
    let token = json["token"].as_str().unwrap().to_string();
    assert_eq!(json["user"]["plan"].as_str().unwrap(), "pro");
    assert!(!token.is_empty());

    // Зарегистрированный пользователь может войти.
    let ok_login = r#"{"email":"new@example.com","password":"secret"}"#;
    let r = http_post(&addr, "/auth/login", Some(ok_login), None).await;
    assert_eq!(status_of(&r), "200", "новый пользователь может войти: {r}");

    // Повторная регистрация → 409.
    let r = http_post(&addr, "/auth/register", Some(reg_body), None).await;
    assert_eq!(
        status_of(&r),
        "409",
        "повторная регистрация должна вернуть 409: {r}"
    );
}
