//! # aether-streamd — демон realtime-стриминга (v0.2)
//!
//! Команды:
//! - `send <file>` — фрагментировать файл в realtime-сегменты и отправить.
//! - `recv` — приём (коллекция/стабы).
//! - `status` — конфигурация демона.
//! - `llm` — подключиться к OpenAI-совместимому `/chat/completions`
//!   (LLM_* env, см. `.env.example`), получить реальный токен-стрим и
//!   прогнать через `StreamPipeline` (CoS=Interactive, бюджет default);
//!   печатает отчёт о бюджете.
//!
//! Пример:
//! ```text
//! aether-streamd send tokens.bin cos=interactive budget_ms=200
//! LLM_BASE_URL=http://127.0.0.1:PORT aether-streamd llm "привет"
//! ```

use std::process::exit;

use aether_stream::daemon::StreamdConfig;
use aether_stream::pipeline::StreamPipeline;
use aether_stream::profile::CoS;
use aether_stream::provider::{LlmClient, LlmConfig, LlmError, TokenStream};
use aether_stream::transport::StreamTransport;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();

    // --help / --version перехватываются до всех остальных команд.
    if args
        .iter()
        .any(|a| a == "--help" || a == "-h" || a == "help")
    {
        print_help();
        return;
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("aether-streamd v{}", env!("CARGO_PKG_VERSION"));
        return;
    }

    if args.is_empty() {
        print_help();
        exit(0);
    }

    // Выделяем --network=<addr> из аргументов.
    let network: Option<String> = args
        .iter()
        .find_map(|a| a.strip_prefix("--network=").map(|v| v.to_string()));
    let kv: Vec<String> = args
        .iter()
        .filter(|a| !a.starts_with("--network="))
        .cloned()
        .collect();

    match args[0].as_str() {
        "send" => {
            let file = kv.get(1).cloned().unwrap_or_else(|| {
                eprintln!("usage: aether-streamd send <file> [key=value ...]");
                exit(2);
            });
            let cfg = StreamdConfig::from_kv(&kv[2..]);
            if let Some(addr) = network {
                run_send_network(&file, &addr, &cfg);
            } else {
                let size = run_send(&file, &cfg);
                println!(
                    "streamd: sent {size} bytes as realtime segments (cos={}, budget={:?}ms, prio={})",
                    cfg.cos,
                    cfg.budget_ms,
                    cfg.resolved_priority()
                );
            }
        }
        "recv" => {
            let cfg = StreamdConfig::from_kv(&kv[1..]);
            if let Some(addr) = network {
                run_recv_network(&addr, &cfg);
            } else {
                println!(
                    "streamd: receiver role ready (cos={}, budget={:?}ms)",
                    cfg.cos, cfg.budget_ms
                );
            }
        }
        "status" => {
            let cfg = StreamdConfig::from_kv(&kv[1..]);
            println!("streamd config: {cfg:?}");
            let cos = match cfg.cos.as_str() {
                "interactive" => CoS::Interactive,
                "agent" => CoS::Agentic,
                _ => CoS::Bulk,
            };
            println!("streamd CoS priority: {}", cos.priority());
        }
        "llm" => {
            let prompt = kv.get(1).cloned().unwrap_or_else(|| "ping".into());
            run_llm(&prompt);
        }
        other => {
            eprintln!("streamd: unknown command `{other}`");
            exit(2);
        }
    }
}

/// Прочитать файл, фрагментировать, вернуть размер.
fn run_send(file: &str, cfg: &StreamdConfig) -> usize {
    let data = match std::fs::read(file) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("streamd: cannot read {file}: {e}");
            exit(1);
        }
    };
    let _cos = cfg.budget_ms.map(|_| CoS::Interactive).unwrap_or(CoS::Bulk);
    let mut pipe = StreamPipeline::new(cfg.budget_ms, cfg.max_ooo, cfg.resolved_priority());
    let now = 1_700_000_000_000u64;
    let out = pipe.chunk(&data, now);
    // Просроченные сразу выброшены.
    pipe.evict_stale(out.segments, now);
    data.len()
}

/// Реальный LLM-стрим через `/chat/completions` (stream) и pipeline.
///
/// Открывает токен-стрим напрямую (`TokenStream`) и прогоняет каждый токен
/// через `StreamPipeline::chunk()` с бюджетом interactive (200 мс) —
/// это тот же код-путь, по которому идёт realtime-доставка сегментов
/// (deadline-budget + anti-HOL + anti-bufferbloat).
fn run_llm(prompt: &str) {
    let cfg = match LlmConfig::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("streamd llm: {e}");
            eprintln!("  Задайте LLM_MODEL, LLM_API_KEY, LLM_BASE_URL (см. .env.example).");
            exit(1);
        }
    };
    println!("streamd llm config: {}", cfg.masked());
    let client = LlmClient::new(cfg.clone());

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("streamd llm: cannot start tokio runtime: {e}");
            exit(1);
        }
    };
    let result = rt.block_on(async {
        let conn = client.connect().await?;
        let mut ts = TokenStream::open(conn, &cfg, prompt).await?;
        let mut pipe = StreamPipeline::new(Some(200), 8, CoS::Interactive.priority());
        let mut text = String::new();
        let mut tokens = 0usize;
        let now0 = now_ms_u64();
        let mut ttft_ms = 0u64;
        while let Some(tok) = ts.next_token().await? {
            text.push_str(&tok);
            tokens += 1;
            if ttft_ms == 0 {
                ttft_ms = now_ms_u64() - now0;
            }
            let now = now_ms_u64();
            let out = pipe.chunk(tok.as_bytes(), now);
            pipe.evict_stale(out.segments, now);
            if pipe.should_cancel() {
                break;
            }
        }
        Ok::<(String, usize, u64, u64, u64, usize, usize, bool), LlmError>((
            text,
            tokens,
            now0,
            now_ms_u64(),
            ttft_ms,
            pipe.next_sequence() as usize,
            pipe.stale_dropped,
            pipe.should_cancel(),
        ))
    });

    match result {
        Ok(out) => {
            let (text, tokens, start_ms, end_ms, ttft_ms, segments, stale, cancelled) = out;
            println!(
                "streamd llm: tokens={tokens}, segments={segments}, stale_dropped={stale}, cancelled={cancelled}"
            );
            println!(
                "streamd llm: duration_ms={} ttft_ms={}",
                end_ms - start_ms,
                ttft_ms
            );
            println!("streamd llm: full text ({} chars):", text.chars().count());
            println!("  {text}");
        }
        Err(e) => {
            eprintln!("streamd llm: {e}");
            exit(1);
        }
    }
}

/// Unix-time в миллисекундах (u64) для pipeline.
fn now_ms_u64() -> u64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_millis() as u64,
        Err(_) => 1_700_000_000_000u64,
    }
}

/// Реальная отправка файла через `StreamTransport` (network=ADDR).
///
/// Клиент: подключается, открывает realtime-поток, нарезает файл на
/// сегменты (с бюджетом из профиля) и отправляет один за другим.
fn run_send_network(file: &str, addr: &str, cfg: &StreamdConfig) {
    let data = match std::fs::read(file) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("streamd send: cannot read {file}: {e}");
            exit(1);
        }
    };
    let prio = cfg.resolved_priority();
    println!(
        "streamd send: connecting to {addr} (cos={}, budget={:?}ms, prio={prio})",
        cfg.cos, cfg.budget_ms
    );

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("streamd send: cannot start tokio runtime: {e}");
            exit(1);
        }
    };
    let sent = rt.block_on(async {
        let t = StreamTransport::connect(addr, Default::default())
            .await
            .map_err(|e| format!("connect {addr}: {e}"))?;
        let spec = aether_core::RealtimeStreamSpec {
            max_ooo: cfg.max_ooo,
            max_latency_ms: cfg.budget_ms.unwrap_or(0),
            cancel_token: 0x5EED,
            erasure: None,
        };
        let sid = t
            .open_realtime(spec, prio)
            .await
            .map_err(|e| format!("open stream: {e}"))?;
        let mut pipe = StreamPipeline::new(cfg.budget_ms, cfg.max_ooo, prio);
        let now = now_ms();
        let out = pipe.chunk(&data, now);
        // Сегменты уже имеют deadline = now + budget_ms; просроченные отсеяны.
        let segs = pipe.evict_stale(out.segments, now);
        let mut sent = 0usize;
        for (i, seg) in segs.into_iter().enumerate() {
            t.send_segment(sid, seg)
                .await
                .map_err(|e| format!("send #{i}: {e}"))?;
            sent += 1;
        }
        let stats = t.stats().await;
        let _ = stats; // линковка/ack не проверяем в CLI
        Ok::<usize, String>(sent)
    });

    match sent {
        Ok(n) => println!("streamd send: {n} segments sent to {addr}"),
        Err(e) => {
            eprintln!("streamd send: {e}");
            exit(1);
        }
    }
}

/// Реальная роль получателя через `StreamTransport` (network=ADDR).
///
/// Сервер: bind на ADDR, принять одно соединение, качать pump, печатать
/// полученные сегменты (для loopback e2e; без collect — это демо).
fn run_recv_network(addr: &str, cfg: &StreamdConfig) {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("streamd recv: cannot start tokio runtime: {e}");
            exit(1);
        }
    };
    let recv = rt.block_on(async {
        let listener = StreamTransport::bind(addr, aether_core::Identity::generate(), Default::default())
            .await
            .map_err(|e| format!("bind {addr}: {e}"))?;
        println!(
            "streamd recv: listening on {addr} (cos={}, budget={:?}ms, prio={}), waiting for sender...",
            cfg.cos,
            cfg.budget_ms,
            cfg.resolved_priority()
        );
        let t = listener.accept().await.map_err(|e| format!("accept: {e}"))?;
        // Крутим pump до получения сегментов (таймаут 10 с).
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut count = 0usize;
        while tokio::time::Instant::now() < deadline {
            let _ = t.pump_once().await;
            // Ищем realtime-потоки: пробуем sid 2,4,... (клиентские чётные).
            for sid in [2u32, 4, 6, 8] {
                if t.has_realtime(sid).await {
                    let segs = t.recv_segments(sid).await.unwrap_or_default();
                    if !segs.is_empty() {
                        for seg in &segs {
                            println!(
                                "streamd recv: seg {} (prio {}, {} B)",
                                seg.sequence,
                                seg.priority,
                                seg.data.len()
                            );
                        }
                        count += segs.len();
                    }
                }
            }
            if count >= 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        if count == 0 {
            return Err("no segments received within 10s".to_string());
        }
        Ok::<usize, String>(count)
    });

    match recv {
        Ok(n) => println!("streamd recv: {n} segments received on {addr}"),
        Err(e) => {
            eprintln!("streamd recv: {e}");
            exit(1);
        }
    }
}

/// Текущее время в мс (UNIX epoch) для бюджета.
fn now_ms() -> u64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_millis() as u64,
        Err(e) => {
            eprintln!("streamd: clock went backwards: {e}");
            exit(1);
        }
    }
}

/// Печать справки CLI.
fn print_help() {
    println!(
        "aether-streamd v{} — realtime LLM-стриминг поверх Aether.

USAGE:
  aether-streamd <send|recv|status|llm|help|--version> [key=value ...]

COMMANDS:
  send <file> [cos=interactive|agent|bulk] [budget_ms=N] [max_ooo=N] [priority=N]
        Фрагментировать файл в realtime-сегменты с бюджетом и отправить
        (локально или через --network=ADDR).
  recv [cos=...] [budget_ms=...]
        Роль получателя (локально-стаб или через --network=ADDR).
  status [cos=...] [budget_ms=...]
        Показать CoS/бюджет/приоритет конфигурации.
  llm [prompt]
        Подключиться к OpenAI-совместимому /chat/completions (LLM_* env),
        получить токен-стрим и прогнать через StreamPipeline (bUDGET).
  --network=ADDR
        Реальный транспорт по Aether поверх UDP (loopback e2e), напр.
        127.0.0.1:9100.
  --help, -h          Показать справку.
  --version, -V       Версия.

ENV (для llm):
  LLM_MODEL, LLM_API_KEY (обязательны), LLM_BASE_URL (по умолчанию
  https://api.openai.com/v1), LLM_MAX_TOKENS (4096), LLM_TEMPERATURE (0.3),
  LLM_PROVIDER (openai).

TLS: для base_url https:// нужно собрать с --features tls
  (cargo build --features tls). Иначе вернётся ошибка LlmError::TlsDisabled.

Пример:
  aether-streamd send tokens.bin cos=interactive budget_ms=200
  LLM_BASE_URL=http://127.0.0.1:9000 LLM_MODEL=mock LLM_API_KEY=x \\
        aether-streamd llm \"привет\"
",
        env!("CARGO_PKG_VERSION")
    );
}
