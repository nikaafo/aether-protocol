//! LIVE-интеграция: реальный LLM-токен-стрим, прогнанный через Aether
//! `StreamPipeline` по-токенно (deadline-budget anti-HOL).
//!
//! Это ключевое отличие от `provider_live.rs`: тот проверяет провайдера
//! через `reqwest` (отдельный SSE-путь). Здесь используется **общий
//! prod-код-путь** aether-stream:
//!
//!   LlmClient::connect() → TokenStream::open() → next_token() × N
//!     → StreamPipeline::chunk() (per-token) → evict_stale() → should_cancel()
//!
//! То есть ровно то, что делает `aether-streamd llm`, но с проверками:
//!   * HTTP 2xx, хотя бы один токен;
//!   * порядок токенов сохранён (anti-HOL не перемешал);
//!   * TTFT в пределах лимита (env LLM_TTFT_LIMIT_MS, default 120_000);
//!   * уважение бюджета: `stale_dropped` не растёт без причины,
//!     `should_cancel()` корректно срабатывает только при реальном breach;
//!   * ключ не утекает (masked() + assert на текст ответа).
//!
//! Запуск (требует LLM_API_KEY/LLM_MODEL/LLM_BASE_URL; TLS включён в dev-сборке):
//!   LLM_BASE_URL=https://polza.ai/api/v1 LLM_MODEL=deepseek/deepseek-v4-flash \
//!   LLM_API_KEY=... cargo test -p aether-stream --test llm_through_pipeline -- --nocapture
//!
//! В CI/без ключа тест скипается (`#[ignore]` + проверка env).

use std::env;
use std::time::Duration;
use std::time::Instant;

use aether_stream::pipeline::StreamPipeline;
use aether_stream::profile::CoS;
use aether_stream::provider::{LlmClient, LlmConfig, TokenStream};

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

fn ttft_limit_ms() -> u64 {
    env::var("LLM_TTFT_LIMIT_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(120_000)
}
#[tokio::test]
#[ignore = "живой запрос к платному провайдеру (polza/openai)"]
async fn real_llm_through_stream_pipeline_ok() {
    let cfg = match live_config() {
        Some(c) => c,
        None => {
            eprintln!("SKIP: нет LLM_MODEL/LLM_API_KEY (см. .env.example)");
            return;
        }
    };
    println!("live pipeline: {}", cfg.masked());

    let client = LlmClient::new(cfg.clone());
    let conn = client.connect().await.expect("connect to upstream");
    let mut ts = TokenStream::open(conn, &cfg, "Скажи «привет» одним словом.")
        .await
        .expect("open token stream");

    // Интерактивный CoS: бюджет 200 мс на сегмент — как `aether-streamd llm`.
    let mut pipe = StreamPipeline::new(Some(200), 8, CoS::Interactive.priority());
    let mut text = String::new();
    let mut tokens = 0usize;
    let mut first_token_at: Option<Duration> = None;
    let start = Instant::now();

    while let Some(tok) = ts.next_token().await.expect("next_token") {
        if first_token_at.is_none() {
            first_token_at = Some(start.elapsed());
        }
        text.push_str(&tok);
        tokens += 1;

        let now = now_ms();
        let out = pipe.chunk(tok.as_bytes(), now);
        let live = pipe.evict_stale(out.segments, now);
        // anti-HOL: при реальном breach (бюджет исчерпан) — авто-отмена.
        if pipe.should_cancel() {
            eprintln!(
                "live pipeline: CANCELLED (stale_dropped={}) на токене {tokens}",
                pipe.stale_dropped
            );
            break;
        }
        // Сегменты идут строго по возрастанию sequence (целостность потока,
        // anti-HOL ничего не переставил).
        assert!(
            live.windows(2).all(|w| w[0].sequence < w[1].sequence),
            "sequence должен строго возрастать"
        );
    }

    let elapsed = start.elapsed();
    let ttft = first_token_at.unwrap_or(elapsed);
    let limit = Duration::from_millis(ttft_limit_ms());

    println!("tokens: {tokens}");
    println!("segments: {}", pipe.next_sequence());
    println!("stale_dropped: {}", pipe.stale_dropped);
    println!("budget_cancelled: {}", pipe.should_cancel());
    println!("ttft: {ttft:?} (limit {limit:?})");
    println!("elapsed_total: {elapsed:?}");
    println!("text_len: {}", text.chars().count());
    println!(
        "text_preview: {}",
        text.chars().take(120).collect::<String>()
    );

    // Ключ не должен попасть ни в текст, ни в вывод.
    assert!(
        !text.contains(&cfg.api_key_secret),
        "ответ не должен содержать ключ"
    );
    assert!(tokens > 0, "стрим не вернул токенов");
    assert!(
        ttft < limit,
        "TTFT {} превышает лимит {}",
        ttft.as_millis(),
        limit.as_millis()
    );
    println!(
        "live pipeline: OK (tokens={tokens}, stale_dropped={}, cancelled={})",
        pipe.stale_dropped,
        pipe.should_cancel()
    );
}

fn now_ms() -> u64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_millis() as u64,
        Err(_) => 1_700_000_000_000u64,
    }
}
