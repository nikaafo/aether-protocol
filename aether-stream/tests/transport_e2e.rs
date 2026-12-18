//! E2E-тест `StreamTransport` поверх реального `aether_core::Connection` (UDP, localhost).
//!
//! Сценарий: клиент открывает realtime-поток, шлёт сегменты (вперемешку
//! с out-of-order), сервер принимает и собирает partial-order. Проверяем,
//! что `StreamTransport` — это полноценный транспорт с безопасным Aether.

use std::time::Duration;

use aether_core::{Identity, RealtimeSegment, RealtimeStreamSpec};
use aether_stream::transport::StreamTransport;
use tokio::time::timeout;

const TIMEOUT: Duration = Duration::from_secs(10);

#[tokio::test]
async fn transport_realtime_roundtrip() {
    // ── Листенер (127.0.0.1:0) ──
    let listener = StreamTransport::bind("127.0.0.1:0", Identity::generate(), Default::default())
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local_addr").to_string();

    // ── Сервер: принять, дождаться realtime-потока от клиента (sid=2,
    //   т.к. клиентские id идут с 2) ──
    let server = tokio::spawn(async move {
        let srv = listener.accept().await.expect("server: accept");

        // Крутим pump, пока не увидим realtime-поток.
        let deadline = tokio::time::Instant::now() + TIMEOUT;
        loop {
            assert!(
                tokio::time::Instant::now() < deadline,
                "server: no realtime stream"
            );
            srv.pump_once().await.expect("server: pump");
            if srv.has_realtime(2).await {
                break;
            }
        }

        // Читаем входящие сегменты partial-order (0,1,2,3,4,5,6).
        let deadline = tokio::time::Instant::now() + TIMEOUT;
        let mut received: Vec<u64> = Vec::new();
        while received.len() < 7 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "server: short read {:?}",
                received
            );
            srv.pump_once().await.expect("server: pump2");
            let segs = srv.recv_segments(2).await.expect("server: recv");
            received.extend(segs.iter().map(|s| s.sequence));
        }
        received.sort_unstable();
        assert_eq!(
            received,
            vec![0, 1, 2, 3, 4, 5, 6],
            "server: partial-order broken"
        );
        received
    });

    // ── Клиент: connect, открыть realtime-поток, слать сегменты ──
    let client = StreamTransport::connect(&addr, Default::default())
        .await
        .expect("client: connect");

    // Даём серверу поднять pump и дождаться входящего потока.
    let spec = RealtimeStreamSpec {
        max_ooo: 8,
        max_latency_ms: 500,
        cancel_token: 0xC0FFEE,
        erasure: None,
    };
    let sid = client
        .open_realtime(spec.clone(), 200)
        .await
        .expect("client: open_realtime");
    assert_eq!(sid, 2, "клиентское направление — чётные потоки от 2");

    // Ждём, пока сервер обработает StreamRealtimeOpen.
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Отправляем out-of-order, сервер должен собрать in-order.
    for seq in [4u64, 5, 6, 1, 2, 3, 0] {
        let seg = RealtimeSegment::new(seq, u64::MAX, 200, format!("seg-{seq}").into_bytes());
        client.send_segment(sid, seg).await.expect("client: send");
    }

    // ── Убедиться, что вернулось корректно ──
    let received = timeout(TIMEOUT, server)
        .await
        .expect("server timeout")
        .expect("server panic");
    assert_eq!(received, vec![0, 1, 2, 3, 4, 5, 6]);
}

#[tokio::test]
async fn transport_ping_updates_stats() {
    // Ping несёт PathTelemetry и сбрасывает окно bandwidth: после отправки
    // сегментов и ping() stats().window_bytes_received на сервере > 0 —
    // сервер увидел входящий трафик.
    let listener = StreamTransport::bind("127.0.0.1:0", Identity::generate(), Default::default())
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local_addr").to_string();

    let server = tokio::spawn(async move {
        let srv = listener.accept().await.expect("server: accept");
        // Крутим pump, пока не получим сегмент от клиента.
        let deadline = tokio::time::Instant::now() + TIMEOUT;
        loop {
            assert!(
                tokio::time::Instant::now() < deadline,
                "server: not received bytes"
            );
            let _ = srv.pump_once().await;
            if srv.stats().await.window_bytes_received > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });

    let client = StreamTransport::connect(&addr, Default::default())
        .await
        .expect("client: connect");
    let spec = RealtimeStreamSpec::default();
    let sid = client.open_realtime(spec.clone(), 100).await.expect("open");
    tokio::time::sleep(Duration::from_millis(150)).await;
    client
        .send_segment(
            sid,
            RealtimeSegment::new(0, u64::MAX, 100, b"ping-data".to_vec()),
        )
        .await
        .expect("send");

    timeout(TIMEOUT, server)
        .await
        .expect("server timed out")
        .expect("server panic");
}
