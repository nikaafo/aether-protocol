//! Сравнительный live-бенчмарк: один и тот же промпт, три способа доставки.
//!
//! Метрики (единая таблица):
//!   TTFT (время до первого токена), total, tokens, chars, bytes,
//!   tokens/s (скорость генерации), TPOT (время на токен), stale_dropped.
//!
//! Способы:
//!   A) НОВЫЙ prod-путь aether:  TokenStream::open → next_token → StreamPipeline
//!   B) СУЩЕСТВУЮЩИЙ aether-путь: LlmClient::chat (collect_stream, mini-HTTP)
//!   C) РЫНОЧНЫЙ стандарт:      reqwest + SSE (как provider_live.rs)
//!
//! Запуск (нужен валидный ключ):
//!   cargo test -p aether-stream --features tls \
//!     --test bench_compare_paths -- --ignored --nocapture
//! Отключает #[ignore] флагом --ignored.

use std::env;
use std::time::Duration;
use std::time::Instant;

use aether_stream::pipeline::StreamPipeline;
use aether_stream::profile::CoS;
use aether_stream::provider::{LlmClient, LlmConfig, TokenStream, chat_completions_body};

const PROMPT: &str = "Расскажи про протокол realtime-стриминга в трёх предложениях.";

#[derive(Default)]
struct BenchRow {
    name: String,
    ttft_ms: u64,
    total_ms: u64,
    tokens: usize,
    chars: usize,
    bytes: usize,
    stale_dropped: usize,
}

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

fn now_ms() -> u64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_millis() as u64,
        Err(_) => 1_700_000_000_000u64,
    }
}

// Способ A: новый prod-путь — по-токенно через StreamPipeline.
async fn bench_a(cfg: &LlmConfig) -> BenchRow {
    let start = Instant::now(); // ДО connect — TTFT включает handshake+отправку+первый токен
    let client = LlmClient::new(cfg.clone());
    let conn = client.connect().await.expect("connect");
    let mut ts = TokenStream::open(conn, cfg, PROMPT)
        .await
        .expect("open token stream");

    let mut pipe = StreamPipeline::new(Some(200), 8, CoS::Interactive.priority());
    let mut text = String::new();
    let mut first: Option<Duration> = None;
    let mut tokens = 0usize;
    let mut bytes = 0usize;

    while let Some(tok) = ts.next_token().await.expect("next_token") {
        if first.is_none() {
            first = Some(start.elapsed());
        }
        text.push_str(&tok);
        bytes += tok.len();
        tokens += 1;
        let now = now_ms();
        let out = pipe.chunk(tok.as_bytes(), now);
        let _live = pipe.evict_stale(out.segments, now);
        if pipe.should_cancel() {
            break;
        }
    }

    let total = start.elapsed();
    BenchRow {
        name: "A aether TokenStream+StreamPipeline".to_string(),
        ttft_ms: first.unwrap_or(total).as_millis() as u64,
        total_ms: total.as_millis() as u64,
        tokens,
        chars: text.chars().count(),
        bytes,
        stale_dropped: pipe.stale_dropped,
    }
}

// Способ B: существующий aether-путь — LlmClient::chat (collect_stream).
async fn bench_b(cfg: &LlmConfig) -> BenchRow {
    let start = Instant::now(); // ДО connect
    let client = LlmClient::new(cfg.clone());
    let stream = client.chat(PROMPT).await.expect("chat");
    let total = start.elapsed();
    BenchRow {
        name: "B aether LlmClient::chat (collect_stream)".to_string(),
        ttft_ms: total.as_millis() as u64, // TTFT не замеряется: полный сбор, = total
        total_ms: total.as_millis() as u64,
        tokens: stream.chunks,
        chars: stream.text.chars().count(),
        bytes: stream.text.len(),
        stale_dropped: 0,
    }
}

// Способ C: рыночный стандарт — reqwest + ручной SSE-парсер.
async fn bench_c(cfg: &LlmConfig) -> BenchRow {
    let client = reqwest::Client::new();
    let body = chat_completions_body(cfg, PROMPT);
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
    assert!(status.is_success(), "status {status}");

    use futures_util::StreamExt;
    let mut resp = resp.bytes_stream();
    let mut text = String::new();
    let mut first: Option<Duration> = None;
    let mut total_bytes = 0usize;
    let mut buf = Vec::new();
    while let Some(chunk) = resp.next().await {
        let bytes = chunk.expect("stream chunk");
        total_bytes += bytes.len();
        buf.extend_from_slice(&bytes);
        while let Some(pos) = buf.windows(1).position(|b| b[0] == b'\n') {
            let line: Vec<u8> = buf.drain(..=pos).collect();
            let line_str = String::from_utf8_lossy(&line);
            let el = line_str.trim().strip_prefix("data:").unwrap_or("").trim();
            if el.is_empty() || el == "[DONE]" {
                continue;
            }
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(el)
                && let Some(tok) = v["choices"][0]["delta"]["content"].as_str()
            {
                if first.is_none() {
                    first = Some(start.elapsed());
                }
                text.push_str(tok);
            }
        }
    }
    let total = start.elapsed();
    BenchRow {
        name: "C reqwest (рыночный стандарт)".to_string(),
        ttft_ms: first.unwrap_or(total).as_millis() as u64,
        total_ms: total.as_millis() as u64,
        tokens: text.split(' ').count(),
        chars: text.chars().count(),
        bytes: total_bytes,
        stale_dropped: 0,
    }
}

fn print_table(rows: &[BenchRow], tag: &str, cfg: &LlmConfig) {
    println!("\n=== BENCHMARK: {tag} ===");
    println!("cfg: {}\n", cfg.masked());
    println!("| способ | TTFT ms | total ms | tokens | chars | bytes | tok/s | TPOT ms | stale |");
    println!("|--------|--------:|--------:|--------:|------:|------:|---------:|-----:|-------:|");
    for r in rows {
        let gen_ms = r.total_ms.saturating_sub(r.ttft_ms);
        let tps = if gen_ms > 0 && r.tokens > 0 {
            r.tokens as f64 * 1000.0 / gen_ms as f64
        } else {
            0.0
        };
        let tpot = if r.tokens > 0 {
            gen_ms as f64 / r.tokens as f64
        } else {
            0.0
        };
        println!(
            "| {:<38} | {:>6} | {:>6} | {:>5} | {:>5} | {:>5} | {:>6.0} | {:>5.0} | {:>5} |",
            r.name, r.ttft_ms, r.total_ms, r.tokens, r.chars, r.bytes, tps, tpot, r.stale_dropped
        );
    }
    println!("|--------|--------:|--------:|--------:|------:|------:|---------:|-----:|-------:|");

    // Рыночные референсы (vLLM/DeepSeek/OpenAI типичные, single-stream):
    println!(
        "\nmarket ref (типичные): TTFT 400–1500 ms | tokens/s 30–80 (deepseek-class) | TPOT 15–35 ms"
    );
    println!("Сравнение: TTFT и tokens/s каждого способа vs рыночный референс.\n");
}

#[tokio::test]
#[ignore = "живой запрос к платному провайдеру (polza/openai)"]
async fn compare_paths_live() {
    let cfg = match live_config() {
        Some(c) => c,
        None => {
            eprintln!("SKIP: нет LLM_MODEL/LLM_API_KEY/LLM_BASE_URL (см. .env.example)");
            return;
        }
    };

    let rows: Vec<BenchRow> = vec![
        bench_a(&cfg).await,
        bench_b(&cfg).await,
        bench_c(&cfg).await,
    ];
    print_table(&rows, "один промпт, три способа", &cfg);

    assert!(
        rows[0].tokens > 0 && rows[1].tokens > 0 && rows[2].tokens > 0,
        "все способы должны вернуть токены"
    );
}
