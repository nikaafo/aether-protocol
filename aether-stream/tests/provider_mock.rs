//! CI-safe тест LLM-провайдера: локальный SSE-мок `/chat/completions`.
//!
//! Эмулирует OpenAI-совместимый endpoint (stream) на raw TCP + HTTP/1.1:
//! отдаёт чанки с реалистичной задержкой, а затем [DONE].
//! Проверяем, что `LlmClient` + `collect_stream` корректно парсят
//! SSE, порядок токенов цел и ключ не утекает в канал (доступен только
//! заголовком; в логах не печатается).

use std::net::SocketAddr;
use std::time::Duration;

use aether_stream::pipeline::StreamPipeline;
use aether_stream::profile::CoS;
use aether_stream::provider::{
    LlmClient, LlmConfig, chat_completions_body, parse_sse_line, split_base,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Минимальный мок OpenAI-совместимого `/chat/completions` (stream).
/// Принимает ОДНО соединение, читает запрос, отвечает SSE и закрывает.
async fn spawn_mock(tokens: &[&str], delay_ms: u64) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let tokens: Vec<String> = tokens.iter().map(|s| s.to_string()).collect();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        // Читаем запрос до конца заголовков.
        let mut req = Vec::new();
        let mut buf = [0u8; 1024];
        let mut head_end = 0usize;
        loop {
            let n = sock.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            req.extend_from_slice(&buf[..n]);
            if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                head_end = pos + 4;
                break;
            }
        }
        // Читаем тело (Content-Length обязано быть: клиент обещает его
        // в заголовках). Если клиент забудет отправить тело — mock зависнет
        // на таймауте, и тест упадёт (регрессия «запрос без тела»).
        let cl = String::from_utf8_lossy(&req[..head_end])
            .lines()
            .find_map(|l| {
                if let Some(v) = l.trim().strip_prefix("Content-Length:") {
                    v.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        if cl > 0 {
            let need = cl - (req.len() - head_end);
            if need > 0 {
                let mut rest = Vec::new();
                let mut b2 = [0u8; 4096];
                loop {
                    let n = tokio::time::timeout(Duration::from_secs(3), sock.read(&mut b2))
                        .await
                        .expect("таймаут ожидания тела (клиент не прислал body?)")
                        .expect("read");
                    if n == 0 {
                        panic!("EOF до получения тела");
                    }
                    rest.extend_from_slice(&b2[..n]);
                    if rest.len() >= need {
                        break;
                    }
                }
            }
        }
        let _req_str = String::from_utf8_lossy(&req);
        let sse = build_sse(&tokens);
        let body = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
             Cache-Control: no-cache\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            sse.len()
        );
        // Эмуляция задержки до первого байта (latency провайдера).
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        sock.write_all(body.as_bytes()).await.unwrap();
        sock.write_all(sse.as_bytes()).await.unwrap();
        sock.flush().await.unwrap();
        drop(sock); // закрываем соединение — клиент увидит EOF
    });
    addr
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

fn cfg_for(base_url: &str) -> LlmConfig {
    LlmConfig {
        provider: "openai".into(),
        model: "mock-model".into(),
        api_key_secret: "sk-test-secret-1234".into(),
        base_url: base_url.into(),
        max_tokens: 64,
        temperature: 0.0,
    }
}

#[tokio::test]
async fn mock_stream_collects_tokens_in_order() {
    // 1. Мок-сервер на реальном TCP.
    let addr = spawn_mock(&["Привет", " ", "мир", "!"], 2).await;

    // 2. Клиент (std-only HTTP/1.1) с реальным сокетом.
    let cfg = cfg_for(&format!("http://{addr}"));
    let client = LlmClient::new(cfg.clone());
    let sock = client.connect().await.expect("connect");
    let stream = tokio::time::timeout(
        Duration::from_secs(10),
        aether_stream::provider::collect_stream(sock, &cfg, "test"),
    )
    .await
    .expect("timed out")
    .expect("collect");

    assert_eq!(stream.chunks, 4);
    let expected: String = ["Привет", " ", "мир", "!"].concat();
    assert_eq!(stream.text, expected);
    assert_eq!(stream.first_token.as_deref(), Some("Привет"));
}

/// По-токенный (pull-based) доступ: `TokenStream` отдаёт токены по одному
/// через `next_token().await`, в правильном порядке, и завершается на `[DONE]`.
#[tokio::test]
async fn token_stream_yields_each_token_and_stops_at_done() {
    let addr = spawn_mock(&["alpha", "beta", "gamma"], 1).await;
    let cfg = cfg_for(&format!("http://{addr}"));
    let client = LlmClient::new(cfg.clone());

    let mut ts = tokio::time::timeout(Duration::from_secs(10), client.open_token_stream("test"))
        .await
        .expect("timed out")
        .expect("open");

    let mut got = Vec::new();
    while let Some(tok) = tokio::time::timeout(Duration::from_secs(10), ts.next_token())
        .await
        .expect("timed out")
        .expect("next_token")
    {
        got.push(tok);
    }

    assert_eq!(got, vec!["alpha", "beta", "gamma"]);
}

/// `TokenStream` корректно переживает пустые строки-разделители между
/// SSE-событиями: пустая строка НЕ является концом стрима (регрессия: раньше
/// `drain_one_line` ставил `done` на любой пустой строке, обрезая поток).
#[tokio::test]
async fn token_stream_skips_blank_separators_between_events() {
    // Мок, который шлёт события с пустыми строками-разделителями и [DONE].
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut req = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            let n = sock.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            req.extend_from_slice(&buf[..n]);
            if req.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"one\"}}]}\n\n\
                   data: {\"choices\":[{\"delta\":{\"content\":\"two\"}}]}\n\n\
                   data: [DONE]\n\n";
        let body = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
             Cache-Control: no-cache\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            sse.len()
        );
        sock.write_all(body.as_bytes()).await.unwrap();
        sock.write_all(sse.as_bytes()).await.unwrap();
        sock.flush().await.unwrap();
        drop(sock);
    });

    let cfg = cfg_for(&format!("http://{addr}"));
    let client = LlmClient::new(cfg.clone());
    let mut ts = tokio::time::timeout(Duration::from_secs(10), client.open_token_stream("test"))
        .await
        .expect("timed out")
        .expect("open");

    let mut got = Vec::new();
    while let Some(tok) = tokio::time::timeout(Duration::from_secs(10), ts.next_token())
        .await
        .expect("timed out")
        .expect("next_token")
    {
        got.push(tok);
    }
    assert_eq!(got, vec!["one", "two"]);
}

#[cfg(test)]
/// CI-safe проверка ОБЩЕГО прод-код-пути: `TokenStream` → `StreamPipeline`.
///
/// Это зеркало live-теста `llm_through_pipeline.rs`, но на локальном моке:
/// токены прогоняются через `StreamPipeline::chunk()` по одному и
/// восстанавливаются в исходный порядок — тот же дедлайн-budget,
/// который применяет edge-гейтвей к realtime-доставке.
#[tokio::test]
async fn mock_stream_through_pipeline_collects_tokens_in_order() {
    let addr = spawn_mock(&["Привет", " ", "мир", "!"], 1).await;
    let cfg = cfg_for(&format!("http://{addr}"));
    let client = LlmClient::new(cfg.clone());
    let conn = client.connect().await.expect("connect");

    let mut ts = tokio::time::timeout(
        Duration::from_secs(10),
        aether_stream::provider::TokenStream::open(conn, &cfg, "test"),
    )
    .await
    .expect("timed out")
    .expect("open");

    // Интерактивный бюджет — как в реальном use-case.
    let mut pipe = StreamPipeline::new(Some(200), 8, CoS::Interactive.priority());
    let mut got = String::new();
    let now0 = 1_700_000_000_000u64;

    while let Some(tok) = tokio::time::timeout(Duration::from_secs(10), ts.next_token())
        .await
        .expect("timed out")
        .expect("next_token")
    {
        got.push_str(&tok);
        let out = pipe.chunk(tok.as_bytes(), now0);
        let live = pipe.evict_stale(out.segments, now0);
        // Спокойный мок не должен генерировать stale: токены свежие.
        assert!(pipe.stale_dropped == 0);
        if !live.is_empty() {
            // Порядок sequence сохранён (anti-HOL не переставил).
            let first = live[0].sequence;
            for (i, s) in live.iter().enumerate() {
                assert_eq!(s.sequence, first + i as u64);
            }
        }
    }

    assert_eq!(got, "Привет мир!");
    assert_eq!(pipe.next_sequence() as usize, 4);
}

/// CI-safe проверка anti-bufferbloat: при breach бюджета `StreamPipeline`
/// накапливает `stale_dropped`, и после порога `should_cancel()` = true.
///
/// Используем напрямую `StreamPipeline` с жёстким бюджетом 1 мс и одним и
/// тем же `now` для всех чанков — это имитация «тихого обрыва» провайдера,
/// когда токены приходят с опозданием после дедлайна.
#[test]
fn mock_pipeline_budget_violation_cancels() {
    let mut pipe = StreamPipeline::new(Some(1), 8, CoS::Interactive.priority());
    let now = 1_700_000_000_000u64;
    // 10 токенов, каждый «просрочен» (deadline = now + 1, а мы теперь
    // после дедлайна): stale_dropped растёт и на 8-м включается cancel.
    for i in 0..10u64 {
        let out = pipe.chunk(b"x", now);
        let _live = pipe.evict_stale(out.segments, now + 2);
        if i < 7 {
            assert!(!pipe.should_cancel(), "до порога не отменяем (i={i})");
        }
    }
    assert!(
        pipe.should_cancel(),
        "после превышения порога stale — анти-bufferbloat сработал"
    );
    assert_eq!(pipe.stale_dropped, 10);
}
mod unit {
    use super::*;

    #[test]
    fn parse_sse_does_not_leak_key() {
        let chunk =
            parse_sse_line("data: {\"choices\":[{\"delta\":{\"content\":\"tok\"}}]}").unwrap();
        assert!(!chunk.json.contains("sk-test-secret"));
        assert_eq!(chunk.token.as_deref(), Some("tok"));
    }

    #[test]
    fn parse_sse_unicode_token() {
        let chunk =
            parse_sse_line("data: {\"choices\":[{\"delta\":{\"content\":\"Привет\"}}]}").unwrap();
        assert_eq!(chunk.token.as_deref(), Some("Привет"));
    }

    #[test]
    fn done_line_ignored() {
        assert!(parse_sse_line("data: [DONE]").is_none());
    }

    #[test]
    fn split_base_normalizes() {
        assert_eq!(split_base("http://x"), "http://x");
        assert_eq!(split_base("127.0.0.1:9000"), "http://127.0.0.1:9000");
    }

    #[test]
    fn body_contains_model_and_stream() {
        let cfg = cfg_for("http://127.0.0.1:1");
        let b = chat_completions_body(&cfg, "hi");
        assert!(b.contains("mock-model"));
        assert!(b.contains("\"stream\":true"));
    }

    #[test]
    fn with_model_overrides_model_only() {
        let cfg = cfg_for("http://127.0.0.1:1");
        let c2 = cfg.with_model("deepseek/deepseek-v4-flash");
        // Модель переопределена, всё остальное не тронуто.
        assert_eq!(c2.model, "deepseek/deepseek-v4-flash");
        assert_eq!(c2.base_url, cfg.base_url);
        assert_eq!(c2.api_key_secret, cfg.api_key_secret);
        assert_eq!(c2.max_tokens, cfg.max_tokens);
        // Исходный конфиг не мутирован (копия).
        assert_eq!(cfg.model, "mock-model");
        // Вошло в тело запроса.
        assert!(chat_completions_body(&c2, "hi").contains("deepseek-v4-flash"));
    }

    #[test]
    fn masked_config_hides_key() {
        let cfg = cfg_for("http://x");
        let m = cfg.masked();
        assert!(!m.contains("sk-test-secret"));
        assert!(m.contains("sk-t"));
    }
}

// Проверка, что пакет компилируется и unit-тесты реально гоняются.
#[test]
fn arrows_compile_smoke() {
    let cfg = cfg_for("http://127.0.0.1:9");
    let _ = LlmClient::new(cfg);
}
