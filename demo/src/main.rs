#![forbid(unsafe_code)]
//! Aether Protocol — Demo Application
//!
//! Echo-сервер и клиент, демонстрирующие работу протокола Aether:
//! - Handshake с X25519 + AES-256-GCM
//! - Мультиплексированные потоки
//! - Self-sovereign Ed25519 identity
//! - Keep-alive (Ping)
//! - Graceful shutdown (Close)
//!
//! ## Запуск сервера
//!
//! ```bash
//! cargo run --bin aether-demo -- server
//! ```
//!
//! ## Запуск клиента
//!
//! ```bash
//! cargo run --bin aether-demo -- client
//! ```

use aether_core::connection::{Config, Connection};
use aether_core::error::{CloseCode, Error, Result};
use aether_core::identity::Identity;

/// Демо: живой error-path канала — loss → timeout → retry → fallback → heal.
///
/// Соединяет модули: `aether_relay::reputation_engine` (живой control loop)
/// поверх `aether_relay::duct` (LossyUdpDuct) как модель канала. Показывает,
/// как система ведёт себя при серии отказов (не только happy path).
fn run_network_story() {
    use aether_relay::duct::{LossyUdpDuct, LossyUdpDuctConfig};
    use aether_relay::reputation_engine::{
        PathDecision, ProbeOutcome, ReputationEngine, ReputationEngineConfig,
    };
    use std::collections::VecDeque;
    use std::io::Write;

    println!("🌐 Aether Network Story — живой error-path канала\n");
    println!("  probe → score → decide → rebuild → fallback → heal\n");

    let mut engine = ReputationEngine::new(ReputationEngineConfig {
        healthy_threshold: 0.80,
        rebuild_threshold: 0.50,
        bad_streak_before_fallback: 4,
        window: 12,
    });

    // Сценарий канала: (A) здоров → (B) деградация → (C) обрыв → (D) heal.
    let phases: VecDeque<(&str, f64)> = [
        ("A: стабильный канал (0% потерь)", 0.0),
        ("B: деградация (40% потерь)", 0.40),
        ("C: обрыв (80% потерь)", 0.80),
        ("D: восстановление (10% потерь)", 0.10),
    ]
    .into_iter()
    .collect();

    let mut out = std::io::stdout();
    for (phase_name, loss) in phases {
        println!("\n── {phase_name} ──");
        let mut lossy = LossyUdpDuct::new(LossyUdpDuctConfig {
            loss,
            reorder: 0.0,
            delay_ms: 1,
            seed: 7,
        });
        for i in 0..12 {
            let passed = lossy.passes();
            let decision = if passed {
                engine.observe(ProbeOutcome::Ok)
            } else {
                // Loss/timeout: retry внутри движка (Lost).
                engine.observe(ProbeOutcome::Lost)
            };
            let snap = engine.snapshot(decision);
            println!(
                "   probe {:02}: loss={:.0}% → {:?} (score={:.2} streak={})",
                i + 1,
                loss * 100.0,
                snap.decision.unwrap_or(PathDecision::Keep),
                snap.score,
                snap.bad_streak
            );
        }
        let _ = out.flush();
    }

    println!("\n=== Итог: серия отказов пережита, движок вернулся в stable ===\n");
}

/// Демо: запуск echo-сервера
///
/// Сервер принимает соединения, читает данные из потоков,
/// отправляет обратно с префиксом "echo: ".
async fn run_server() -> Result<()> {
    // Генерируем identity сервера
    let identity = Identity::from_seed([0x42; 32]);
    println!("🚀 Aether Echo Server");
    println!("   Identity: {}", identity.hash_hex());
    println!("   Listening on 0.0.0.0:9000");

    let config = Config::default();
    let listener = Connection::bind("0.0.0.0:9000", identity, config).await?;

    println!("✅ Server is ready. Waiting for connections...\n");

    loop {
        match listener.accept().await {
            Ok(mut conn) => {
                println!(
                    "📡 New connection accepted! CID: 0x{:08x}",
                    conn.our_connection_id
                );

                tokio::spawn(async move {
                    // Принимаем фреймы от клиента
                    let _buf = vec![0u8; 65536];
                    loop {
                        match conn.recv_frame().await {
                            Ok(frame) => {
                                match frame.header.frame_type {
                                    aether_core::framing::FrameType::Data => {
                                        if !conn.streams.has_stream(frame.header.stream_id) {
                                            let _ =
                                                conn.streams.accept_stream(frame.header.stream_id);
                                        }
                                        let data = frame.payload;
                                        let response =
                                            format!("echo: {}", String::from_utf8_lossy(&data));
                                        println!("   Received: {}", String::from_utf8_lossy(&data));
                                        println!("   Sending:  {}", response);

                                        // Отправляем ответ
                                        if let Err(e) = conn
                                            .send_stream_data(
                                                frame.header.stream_id,
                                                response.as_bytes(),
                                            )
                                            .await
                                        {
                                            eprintln!("   Failed to send response: {}", e);
                                            break;
                                        }
                                    }
                                    aether_core::framing::FrameType::Ping => {
                                        println!("   🏓 Ping received");
                                    }
                                    aether_core::framing::FrameType::Close => {
                                        println!("   👋 Client disconnected");
                                        break;
                                    }
                                    _ => {
                                        println!(
                                            "   📦 Received frame: {:?}",
                                            frame.header.frame_type
                                        );
                                    }
                                }
                            }
                            Err(Error::ConnectionClosed(_, _)) => {
                                println!("   Connection closed by peer");
                                break;
                            }
                            Err(e) => {
                                eprintln!("   Error receiving frame: {}", e);
                                break;
                            }
                        }
                    }
                });
            }
            Err(e) => {
                eprintln!("Failed to accept connection: {}", e);
            }
        }
    }
}

/// Демо: запуск клиента
///
/// Клиент подключается к серверу, отправляет тестовые сообщения,
/// получает echo-ответы и отключается.
async fn run_client() -> Result<()> {
    // Адрес берётся из окружения — так демо работает и локально,
    // и в docker-compose (клиент в отдельном контейнере).
    let addr = std::env::var("AETHER_SERVER").unwrap_or_else(|_| "127.0.0.1:9000".to_string());
    println!("🔌 Aether Echo Client");
    println!("   Connecting to {addr}...");

    let config = Config::default();
    let mut conn = Connection::connect(&addr, config).await?;

    // Открываем один надежный поток для всего обмена.
    let stream_id = conn.open_stream()?;

    println!("✅ Connected! Our CID: 0x{:08x}", conn.our_connection_id);
    println!(
        "   Peer CID: 0x{:08x}",
        conn.peer_connection_id.unwrap_or(0)
    );

    // Отправляем несколько сообщений
    let messages = vec![
        "Hello, Aether! 👋",
        "This is message #2 📨",
        "Multi-stream multiplexing 🚀",
        "Encrypted with AES-256-GCM 🔐",
        "Self-sovereign identity 🪪",
        "Goodbye! 👋",
    ];

    for msg in &messages {
        println!("\n   Sending: {}", msg);
        conn.send_stream_data(stream_id, msg.as_bytes()).await?;

        // Ждём ответ
        match conn.recv_frame().await {
            Ok(frame) => {
                if frame.header.frame_type == aether_core::framing::FrameType::Data {
                    println!("   Received: {}", String::from_utf8_lossy(&frame.payload));
                }
            }
            Err(e) => {
                eprintln!("   Failed to receive: {}", e);
            }
        }

        tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;
    }

    // Отправляем Ping
    println!("\n   🏓 Sending Ping...");
    conn.ping().await?;

    // Закрываем соединение
    println!("\n   👋 Closing connection...");
    conn.close(CloseCode::NoError).await?;
    println!("✅ Connection closed gracefully.");

    Ok(())
}

/// Точка входа
#[tokio::main]
async fn main() -> Result<()> {
    // Инициализируем логирование
    tracing_subscriber::fmt::init();

    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(|s| s.as_str()).unwrap_or("client");

    match mode {
        "server" | "s" => run_server().await?,
        "client" | "c" => run_client().await?,
        "network" => run_network_story(),
        _ => {
            println!("Usage: aether-demo [server|client|network]");
            println!("  server   — Start echo server on port 9000");
            println!("  client   — Connect to server and run test exchange");
            println!("  network  — Error-path story: loss → retry → fallback → heal");
        }
    }

    Ok(())
}
