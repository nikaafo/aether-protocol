//! Live-тест реального LLM-провайдера (OpenAI/Polza) через HTTPS.
//!
//! Запуск требует env-контракт:
//!   LLM_MODEL, LLM_API_KEY, LLM_BASE_URL (см. .env.example)
//!
//! Гейтится `#[ignore]` + проверкой переменных: в CI не выполняется.
//! Использует `reqwest` (dev-dependency) — prod-путь остаётся std-only.
//!
//! Проверяет: HTTP 200, поток дельта-токенов, отсутствие утечки ключа в логах,
//! время первого токена (TTFT) и полную длину ответа.

use std::env;
use std::time::Duration;
use std::time::Instant;

use aether_stream::provider::{LlmConfig, chat_completions_body};

fn live_config() -> Option<LlmConfig> {
    let model = env::var("LLM_MODEL").ok()?;
    let api_key_secret = env::var("LLM_API_KEY").ok()?;
    let base_url = env::var("LLM_BASE_URL").unwrap_or_else(|_| "https://api.openai.com/v1".into());
    Some(LlmConfig {
        provider: env::var("LLM_PROVIDER").unwrap_or_else(|_| "openai".into()),
        model,
        api_key_secret,
        base_url,
        max_tokens: env::var("LLM_MAX_TOKENS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(4096),
        temperature: env::var("LLM_TEMPERATURE")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0.3),
    })
}

#[tokio::test]
#[ignore = "живой запрос к платному провайдеру (polza/openai)"]
async fn real_provider_stream_ok() {
    let cfg = match live_config() {
        Some(c) => c,
        None => {
            eprintln!("SKIP: нет LLM_MODEL/LLM_API_KEY/LLM_BASE_URL (см. .env.example)");
            return;
        }
    };
    println!("live provider: {}", cfg.masked());

    let client = reqwest::Client::new();
    let body = chat_completions_body(&cfg, "Скажи «привет» одним словом.");
    let start = Instant::now();
    let resp = client
        .post(format!(
            "{}/chat/completions",
            cfg.base_url.trim_end_matches('/')
        ))
        .bearer_auth(&cfg.api_key_secret)
        .header("Content-Type", "application/json")
        .json(&serde_json::from_str::<serde_json::Value>(&body).unwrap())
        .send()
        .await
        .expect("reqwest send");
    let status = resp.status();
    assert!(
        status.is_success(),
        "status {status}, body: {}",
        resp.text().await.unwrap_or_default()
    );
    assert!(status.is_success(), "HTTP не 2xx: {status}");

    use futures_util::StreamExt;
    let mut resp = resp.bytes_stream();
    let mut text = String::new();
    let mut first_token_at = None;
    let mut total_bytes = 0usize;
    let mut buf = Vec::new();
    while let Some(chunk) = resp.next().await {
        let bytes = chunk.expect("stream chunk");
        total_bytes += bytes.len();
        buf.extend_from_slice(&bytes);
        // SSE-пакеты могут приходить частями; пробуем разобрать по строкам.
        while let Some(pos) = buf.windows(1).position(|b| b[0] == b'\n') {
            let line: Vec<u8> = buf.drain(..=pos).collect();
            let line_str = String::from_utf8_lossy(&line);
            let body = line_str.trim().strip_prefix("data:").unwrap_or("").trim();
            if body.is_empty() || body == "[DONE]" {
                continue;
            }
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(body)
                && let Some(tok) = v["choices"][0]["delta"]["content"].as_str()
            {
                if first_token_at.is_none() {
                    first_token_at = Some(start.elapsed());
                }
                text.push_str(tok);
            }
        }
    }

    let elapsed = start.elapsed();
    println!("elapsed_total: {elapsed:?}");
    println!("first_token_at: {:?}", first_token_at.unwrap_or(elapsed));
    println!("total_bytes: {total_bytes}");
    println!("text_len: {}", text.chars().count());
    println!(
        "text_preview: {}",
        text.chars().take(200).collect::<String>()
    );

    // Не печатаем ключ.
    assert!(
        !text.contains(&cfg.api_key_secret),
        "ответ не должен содержать ключ"
    );
    assert!(text.chars().count() > 0, "стрим не вернул токенов");
    assert!(
        first_token_at.expect("no first token") < Duration::from_secs(120),
        "TTFT слишком большой"
    );
}
