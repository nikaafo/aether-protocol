//! Поведенческие E2E-тесты DoS-guard (Rate limiting, P0).
//!
//! Проверяют защиту на «честном» маршруте данных: после установки защищённого
//! Aether-соединения серверный `recv_frame` применяет token-bucket ДО AES-GCM
//! decrypt + Frame::decode. Тест шлёт реальный поток сырых датаграмм (не
//! валидные шифротексты — они должны быть отброшены ещё до decrypt) **с сокета
//! самого клиента**: PacketRouter маршрутизирует по адресу источника, поэтому
//! мусор с постороннего порта ушёл бы в очередь `accept` и не проверил бы
//! guard установленного соединения. Проверяется:
//!   1. `ConnectionStats.rx_rate_limited` увеличивается при превышении burst;
//!   2. после исчерпания ведра (и пополнения) легитимный фрейм доставляется —
//!      DoS-guard не ломает обычный трафик.

use std::sync::Arc;
use std::time::Duration;

use aether_core::{Config, Connection, DoSConfig, Identity};
use tokio::sync::Mutex;
use tokio::time::timeout;

/// Общий таймаут для интеграционных тестов.
const TIMEOUT: Duration = Duration::from_secs(10);

/// Установить защищённое соединение client↔server.
/// Возвращает (клиент, сервер).
async fn establish_pair(
    client_dos: DoSConfig,
    server_dos: DoSConfig,
) -> Result<(Connection, Connection), aether_core::Error> {
    let listener = Connection::bind(
        "127.0.0.1:0",
        Identity::generate(),
        Config {
            dos: server_dos,
            ..Config::default()
        },
    )
    .await?;
    let addr = listener.local_addr()?.to_string();

    // Принимаем на фоне, чтобы `connect` не висел в ожидании accept.
    let listener = Arc::new(listener);
    let l2 = listener.clone();
    let server_task = tokio::spawn(async move { l2.accept().await });

    let client = Connection::connect(
        &addr,
        Config {
            dos: client_dos,
            ..Config::default()
        },
    )
    .await?;

    let server = server_task.await.expect("accept task panic")?;
    Ok((client, server))
}

#[tokio::test]
async fn dos_guard_drops_flood_before_decrypt_and_delivers_valid_traffic() {
    let result = timeout(TIMEOUT, run()).await;
    assert!(result.is_ok(), "тест не уложился в {TIMEOUT:?}");
    result.unwrap().expect("dos guard behavioral test");
}

/// Сколько мусорных датаграмм шлём (burst + запас) — больше нельзя, чтобы
/// rate-limiter гарантированно исчерпал ведро ещё до decrypt мусора.
const FLOOD_COUNT: usize = 5 + 30;

async fn run() -> Result<(), aether_core::Error> {
    // Маленькое ведро для детерминированного быстрого теста:
    // burst=5, refill=1000/с → после исчерпания ~1 токен/мс.
    let dos = DoSConfig {
        rx_rate_per_sec: 1000,
        rx_burst: 5,
        handshake_rate_per_sec: 100,
    };
    let (client, server) = establish_pair(dos, dos).await?;
    let server = Arc::new(Mutex::new(server));
    let client = Arc::new(Mutex::new(client));

    // (a) Флуд и (б) серверный pump — ПАРАЛЛЕЛЬНО, чтобы pump не «завис» на
    //     пустом сокете: флуд шлёт датаграммы, pump их дропает.
    //
    //     Мусор уходит через сокет самого клиента, а не с отдельного UDP-порта.
    //     Причина: PacketRouter маршрутизирует по адресу источника, и датаграммы
    //     с незнакомого адреса попадают в очередь `accept` (handshake path), а не
    //     в канал установленного соединения. Тогда серверный `recv_frame` — а
    //     значит и его token-bucket — их вообще не увидит, и тест проверял бы не
    //     то, что заявлено: «guard дропает до decrypt на честном маршруте данных».
    let flood_task = {
        let client = client.clone();
        tokio::spawn(async move {
            let conn = client.lock().await;
            for _ in 0..FLOOD_COUNT {
                conn.send_raw_datagram(b"flood-noise")
                    .await
                    .expect("send flood");
                // Никакой паузы: все 35 датаграмм уходят в очередь мгновенно
                // (быстрее refill 1000/с → ведро burst=5 обязано исчерпаться).
            }
        })
    };

    // Сервер: крутим pump, пока не насчитаем ≥5 дропов (весь burst исчерпан).
    // Каждое pump_once обёрнуто в короткий таймаут, чтобы блокирующий recv()
    // на пустом сокете не зависал бесконечно (пока флуд продолжается, он
    // возвращается быстро — дроп-путь в recv_frame делает continue).
    // Часть «прошедших guard» мусорных датаграмм (первые ≤burst) дойдёт до
    // decrypt и упадёт с Crypto-ошибкой — это ОЖИДАЕМО (guard пропускает burst),
    // такие ошибки не должны ронять тест (guard дропает поток, а не 100%).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut drops = 0u64;
    while drops < 5 && tokio::time::Instant::now() < deadline {
        {
            let mut s = server.lock().await;
            // 50 мс на один pump — достаточно, чтобы забрать датаграмму из
            // очереди; Elapsed (пустая очередь) — не ошибка, просто ждём.
            match tokio::time::timeout(Duration::from_millis(50), s.pump_once()).await {
                Ok(res) => {
                    match res {
                        // Мусор, прошедший guard (первые ≤ burst): невалидный
                        // шифротекст — ожидаемо падает на decrypt.
                        Err(aether_core::Error::Crypto(_))
                        | Err(aether_core::Error::ProtocolViolation(_)) => {}
                        Err(e) => return Err(e),
                        Ok(_n) => {}
                    }
                }
                Err(_elapsed) => {}
            }
            drops = s.stats.rx_rate_limited;
        }
    }
    flood_task.await.expect("flood task panic");

    // (1) DoS-guard сбросил ≥5 мусорных датаграмм (весь burst исчерпан).
    assert!(
        drops >= 5,
        "DoS-guard должен сбросить ≥5 мусорных датаграмм (burst), получено {drops}"
    );

    // (2) Легитимный трафик доставляется: после *реального* исчерпания ведра
    // даём токенам пополниться и через 10 мс шлём ping по шифрованному каналу.
    // ping() использует тот же recv-цикл; значит rate-limiter больше не
    // дропает его (токен пополнен), и он доходит как валидный Data-фрейм.
    let ping_packets: u64 = {
        let mut client = client.lock().await;
        let mut server = server.lock().await;
        let _ = client.open_stream()?;
        tokio::time::sleep(Duration::from_millis(10)).await;
        client.ping().await?;
        // После пополнения (10 мс → ~10 токенов) ping проходит через server.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let mut packets = 0u64;
        while packets == 0 && tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(50), server.pump_once()).await {
                Ok(res) => {
                    res?;
                }
                Err(_elapsed) => {}
            }
            packets = server.stats.packets_received;
        }
        packets
    };
    assert!(
        ping_packets > 0,
        "легитимный трафик не доставлен после исчерпания DoS-ведра"
    );

    Ok(())
}
