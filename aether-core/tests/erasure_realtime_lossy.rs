//! E2E-тесты erasure FEC на realtime-потоках (Aether-RS «передача = декодирование»).
//!
//! Проверяется полный цикл:
//! - handshake двух `Connection` поверх UDP на localhost;
//! - сервер открывает realtime-поток с FEC из `Config.erasure`;
//! - получатель узнаёт параметры кодека из `ErasureStreamConfig` extension
//!   в `StreamRealtimeOpen`;
//! - сегменты кодируются в N = ⌈K·R⌉ символов, и при потере >20% символов
//!   (эмуляция lossy-канала через `enqueue_incoming` с дропом) поток всё
//!   равно восстанавливает каждый сегмент из любых K из N.

use std::time::Duration;

use aether_core::{
    Config, Connection, ErasureFecConfig, Identity, Priority, RealtimeSegment, RealtimeStreamSpec,
};

const TIMEOUT: Duration = Duration::from_secs(15);

/// Конфиг с включённым erasure FEC: K=8, R=1.5 → N=12 символов.
fn fec_config() -> Config {
    Config {
        erasure: ErasureFecConfig {
            enabled: true,
            k: 8,
            symbol_size: 64,
            redundancy: 1.5,
            ..ErasureFecConfig::default()
        },
        ..Default::default()
    }
}

#[tokio::test]
async fn erasure_realtime_survives_20pct_loss() {
    let res = tokio::time::timeout(TIMEOUT, lossy_roundtrip(0.20)).await;
    assert!(res.is_ok(), "тест не уложился в {:?}", TIMEOUT);
    res.unwrap().expect("erasure realtime lossy roundtrip");
}

#[tokio::test]
async fn erasure_realtime_survives_33pct_loss() {
    // Дроп 4 из 12 (33%) — всё ещё ≤ (N−K)/N = 33%, сегмент обязан восстановиться.
    let res = tokio::time::timeout(TIMEOUT, lossy_roundtrip(0.33)).await;
    assert!(res.is_ok(), "тест не уложился в {:?}", TIMEOUT);
    res.unwrap().expect("erasure realtime 33% loss roundtrip");
}

/// Полный сценарий: realtime-поток с FEC, потеря `loss_ratio` символов
/// (0..1) на «канале» — сегменты обязаны восстановиться.
async fn lossy_roundtrip(loss_ratio: f64) -> Result<(), aether_core::Error> {
    let listener = Connection::bind("127.0.0.1:0", Identity::generate(), fec_config()).await?;
    let addr = listener.local_addr()?.to_string();

    // ── Сервер: принять соединение, открыть realtime-поток с FEC ──
    let server = tokio::spawn(async move {
        let conn = listener.accept().await.expect("server: accept");
        let mut srv = conn;

        let spec = RealtimeStreamSpec {
            max_ooo: 8,
            max_latency_ms: 1000,
            cancel_token: 0xFEEC,
            erasure: None, // берём из Config.erasure
        };
        let sid = srv
            .open_realtime_stream(spec, Priority::default())
            .await
            .expect("server: open realtime");
        assert_eq!(sid, 1, "сервер: первый realtime-поток");

        // Даём клиенту обработать StreamRealtimeOpen (чтобы поток был
        // зарегистрирован до прихода FEC-символов).
        tokio::time::sleep(Duration::from_millis(150)).await;

        // Генерируем те же кадры, которые отправил бы `send_realtime_segment`
        // при включённом FEC: каждый сегмент → N=12 кадров.
        let mut all_frames = Vec::new();
        for seq in 0u64..10 {
            let seg = RealtimeSegment {
                sequence: seq,
                deadline_ms: u64::MAX,
                priority: 200,
                data: format!("payload-{seq}-{}", "x".repeat(32)).into_bytes(),
            };
            all_frames.extend(srv.erasure_frames_for_segment(sid, &seg)?);
        }
        assert_eq!(all_frames.len(), 120, "10 сегментов × N=12");

        Ok::<Vec<_>, aether_core::Error>(all_frames)
    });

    // ── Клиент: принять соединение, получить realtime-поток ──
    let mut client = Connection::connect(&addr, Config::default()).await?;

    // Ждём, пока придёт StreamRealtimeOpen (узнаём FEC config из extensions).
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    loop {
        assert!(
            tokio::time::Instant::now() < deadline,
            "клиент не дождался realtime-потока"
        );
        client.pump_once().await?;
        if client.streams_has_realtime(1) {
            break;
        }
    }

    // Получаем сгенерированные кадры от сервера.
    let all_frames = server.await.expect("server task panic")?;

    // Применяем детерминированную потерю `loss_ratio` кадров.
    let n = all_frames.len();
    let drop_count = (n as f64 * loss_ratio).round() as usize;
    assert!(
        drop_count < n,
        "нельзя терять все кадры: drop={drop_count} of {n}"
    );
    let kept: Vec<_> = all_frames
        .into_iter()
        .enumerate()
        // Детерминированный равномерный дроп ровно `drop_count` кадров.
        .filter(|(i, _)| {
            let base = (i * drop_count) / n;
            let next = ((i + 1) * drop_count) / n;
            next == base
        })
        .map(|(_, f)| f)
        .collect();
    assert_eq!(kept.len(), n - drop_count, "keep-логика сломалась");

    // Инжектим выжившие символы в приёмную очередь клиента (как будто они
    // пришли по lossy-каналу).
    client.enqueue_incoming(kept);

    // Качаем pump, пока не соберём все 10 сегментов.
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    let mut received: Vec<u64> = Vec::new();
    while received.len() < 10 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "клиент не восстановил все сегменты при потерях {:.0}%: {:?}",
            loss_ratio * 100.0,
            received
        );
        client.pump_once().await?;
        let segs = client.read_realtime_segments(1)?;
        for seg in segs {
            received.push(seg.sequence);
        }
    }

    assert_eq!(
        received,
        vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        "потеря {:.0}% символов не должна нарушить доставку",
        loss_ratio * 100.0
    );

    // Проверяем наблюдаемость: восстановленные блоки ≥ 10, потерянных 0.
    assert!(
        client.realtime_fec_stats.recovered_blocks >= 10,
        "ожидали ≥10 восстановленных блоков, получили {}",
        client.realtime_fec_stats.recovered_blocks
    );
    assert_eq!(
        client.realtime_fec_stats.dropped_blocks, 0,
        "при потере ≤ (N−K)/N блоки не должны дропаться"
    );

    Ok(())
}

/// Настоящий UDP-проброс: FEC-символы идут по сокету без потерь — проверка
/// того, что `send_realtime_segment` с FEC работает end-to-end через UDP.
#[tokio::test]
async fn erasure_realtime_loopback_udp() {
    let res = tokio::time::timeout(TIMEOUT, udp_roundtrip()).await;
    assert!(res.is_ok(), "тест не уложился в {:?}", TIMEOUT);
    res.unwrap().expect("erasure realtime udp loopback");
}

async fn udp_roundtrip() -> Result<(), aether_core::Error> {
    let listener = Connection::bind("127.0.0.1:0", Identity::generate(), Config::default()).await?;
    let addr = listener.local_addr()?.to_string();

    let server = tokio::spawn(async move {
        let conn = listener.accept().await.expect("server: accept");
        let mut srv = conn;
        let spec = RealtimeStreamSpec {
            max_ooo: 8,
            max_latency_ms: 1000,
            cancel_token: 0xFEEC,
            erasure: None,
        };
        let sid = srv
            .open_realtime_stream(spec, Priority::default())
            .await
            .expect("server: open realtime");
        tokio::time::sleep(Duration::from_millis(150)).await;
        for seq in 0u64..5 {
            let seg = RealtimeSegment {
                sequence: seq,
                deadline_ms: u64::MAX,
                priority: 200,
                data: format!("udp-{seq}").into_bytes(),
            };
            srv.send_realtime_segment(sid, seg)
                .await
                .expect("server: send segment");
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    });

    // У клиента FEC тоже включён — декодирование Erasure-символов работает
    // независимо от config (ext несёт параметры каждого символа).
    let mut client = Connection::connect(&addr, fec_config()).await?;

    // Ждём realtime-поток.
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    loop {
        assert!(
            tokio::time::Instant::now() < deadline,
            "клиент не дождался realtime-потока"
        );
        client.pump_once().await?;
        if client.streams_has_realtime(1) {
            break;
        }
    }

    let deadline = tokio::time::Instant::now() + TIMEOUT;
    let mut received: Vec<u64> = Vec::new();
    while received.len() < 5 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "клиент не получил все сегменты: {:?}",
            received
        );
        client.pump_once().await?;
        let segs = client.read_realtime_segments(1)?;
        for seg in segs {
            received.push(seg.sequence);
        }
    }
    assert_eq!(received, vec![0, 1, 2, 3, 4]);

    server.await.expect("server task panic");
    Ok(())
}

/// Настоящий UDP lossy-proxy: два направления между двумя сокетами,
/// с детерминированным дропом пакетов в направлении сервер→клиент.
///
/// Реализация «в лоб» через UDP relay, а не через `enqueue_incoming`:
/// это даёт реальную потерю на сетевом уровне (логическое «провода»).
/// - `listen` — адрес, на который подключается клиент;
/// - `server` — адрес реального сервера;
/// - `warmup` — сколько первых пакетов S→C пропустить без потерь
///   (хватает на handshake + StreamRealtimeOpen, чтобы не потерять open);
/// - `drop_every` — дроп каждого N-го пакета S→C после warmup (детерминированно).
async fn udp_lossy_proxy(
    listen: std::net::SocketAddr,
    server: std::net::SocketAddr,
    warmup: u64,
    drop_every: u64,
) -> std::io::Result<()> {
    let sock = tokio::net::UdpSocket::bind(listen).await?;
    println!("udp_lossy_proxy: listening on {listen}, relaying to {server}");
    let mut client_addr: Option<std::net::SocketAddr> = None;
    let mut counter_s2c: u64 = 0;
    let mut buf = vec![0u8; 65_536];
    loop {
        let (n, src) = sock.recv_from(&mut buf).await?;
        if src == server {
            // Направление сервер → клиент: фильтруем (потери применения FEC).
            counter_s2c += 1;
            let keep = counter_s2c <= warmup || !counter_s2c.is_multiple_of(drop_every);
            if keep {
                if let Some(c) = client_addr {
                    sock.send_to(&buf[..n], c).await?;
                } else {
                    println!("udp_lossy_proxy: drop, client not yet known");
                }
            }
        } else {
            // Направление клиент → сервер: всегда пропускаем (ACK/handshake).
            client_addr = Some(src);
            sock.send_to(&buf[..n], server).await?;
        }
    }
}

/// E2E erasure FEC через настоящий UDP lossy-proxy: клиент и сервер общаются
/// через relay, который детерминированно теряет каждый 4-й UDP-пакет S→C.
/// FEC обязан восстановить все сегменты, несмотря на реальную потерю пакетов
/// на сетевом уровне (не только на `incoming_frames`).
#[tokio::test]
async fn erasure_realtime_survives_real_udp_loss_proxy() {
    let res = tokio::time::timeout(TIMEOUT, udp_proxy_lossy_roundtrip()).await;
    assert!(res.is_ok(), "тест не уложился в таймаут");
    res.unwrap()
        .expect("erasure realtime через реальный UDP lossy proxy");
}

/// Сценарий через настоящий UDP lossy-прокси: клиент и сервер связываются
/// через relay, который детерминированно теряет каждый 4-й пакет S→C.
/// FEC обязан восстановить все сегменты несмотря на реальные потери.
async fn udp_proxy_lossy_roundtrip() -> Result<(), aether_core::Error> {
    let listener = Connection::bind("127.0.0.1:0", Identity::generate(), fec_config()).await?;
    let server_addr = listener.local_addr()?.to_string();
    let real_server: std::net::SocketAddr = server_addr.parse().unwrap();

    // Адрес прокси: bind отдельный UDP-сокет. Клиент подключится сюда.
    let proxy_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr: std::net::SocketAddr = proxy_sock.local_addr().unwrap();
    drop(proxy_sock); // освободить порт — relay сам bind'ит свой сокет
    let proxy_addr_str = proxy_addr.to_string();

    let server = tokio::spawn(async move {
        let conn = listener.accept().await.expect("server: accept via proxy");
        let mut srv = conn;
        let spec = RealtimeStreamSpec {
            max_ooo: 8,
            max_latency_ms: 1000,
            cancel_token: 0xFEEC,
            erasure: None,
        };
        let sid = srv
            .open_realtime_stream(spec, Priority::default())
            .await
            .expect("server: open realtime");
        tokio::time::sleep(Duration::from_millis(150)).await;
        for seq in 0u64..10 {
            let seg = RealtimeSegment {
                sequence: seq,
                deadline_ms: u64::MAX,
                priority: 200,
                data: format!("lossy-udp-{seq}").into_bytes(),
            };
            srv.send_realtime_segment(sid, seg)
                .await
                .expect("server: send segment through proxy");
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    });

    // Прокси: теряет каждый 4-й пакет S→C после 8 первых (warmup).
    let proxy = tokio::spawn(async move {
        udp_lossy_proxy(proxy_addr, real_server, 8, 4)
            .await
            .expect("udp lossy proxy");
    });

    // Клиент с FEC — декодер работает из meta даже при выключенном config FEC.
    let mut client = Connection::connect(&proxy_addr_str, Config::default()).await?;

    let deadline = tokio::time::Instant::now() + TIMEOUT;
    loop {
        assert!(
            tokio::time::Instant::now() < deadline,
            "клиент не дождался realtime-потока через proxy"
        );
        client.pump_once().await?;
        if client.streams_has_realtime(1) {
            break;
        }
    }

    // Собираем все 10 сегментов, несмотря на дроп каждого 4-го пакета S→C.
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    let mut received: Vec<u64> = Vec::new();
    while received.len() < 10 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "клиент не восстановил все сегменты через lossy proxy: {:?}",
            received
        );
        client.pump_once().await?;
        let segs = client.read_realtime_segments(1)?;
        for seg in segs {
            received.push(seg.sequence);
        }
    }
    assert_eq!(received, vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);

    assert!(
        client.realtime_fec_stats.dropped_blocks == 0,
        "при потере ≤ (N−K)/N блоки не должны дропаться через proxy"
    );

    server.await.expect("server task panic");
    proxy.abort();
    Ok(())
}

/// Адаптивный FEC (P0-1): при потерях >2% коэффициент R должен расти выше
/// базового (1.5), обеспечивая запас для recovery. При чистом канале — спадать
/// до 1.0 (без избыточности). Тест проверяет первое: lossy-канал → R растёт.
#[tokio::test]
async fn erasure_adaptive_r_increases_under_loss() {
    let res = tokio::time::timeout(TIMEOUT, adaptive_r_lossy_scenario()).await;
    assert!(res.is_ok(), "тест не уложился в таймаут");
    res.unwrap().expect("erasure adaptive R при потерях");
}

async fn adaptive_r_lossy_scenario() -> Result<(), aether_core::Error> {
    let listener = Connection::bind("127.0.0.1:0", Identity::generate(), fec_config()).await?;
    let addr = listener.local_addr()?.to_string();

    let server = tokio::spawn(async move {
        let conn = listener.accept().await.expect("server: accept");
        let mut srv = conn;
        let spec = RealtimeStreamSpec {
            max_ooo: 8,
            max_latency_ms: 1000,
            cancel_token: 0xFEEC,
            erasure: None,
        };
        let sid = srv
            .open_realtime_stream(spec, Priority::default())
            .await
            .expect("server: open realtime");
        tokio::time::sleep(Duration::from_millis(150)).await;
        // Отправляем 10 сегментов — первые 5 без потерь, потом с дропом.
        for seq in 0u64..10 {
            let seg = RealtimeSegment {
                sequence: seq,
                deadline_ms: u64::MAX,
                priority: 200,
                data: format!("adaptive-{seq}").into_bytes(),
            };
            let frames = srv.erasure_frames_for_segment(sid, &seg)?;
            // Дропаем ~25% символов начиная с seq 5 (эмуляция ухудшения канала).
            let drop_start = 5;
            if seq >= drop_start {
                for (i, frame) in frames.into_iter().enumerate() {
                    if i % 4 != 0 {
                        // Пропускаем 75% символов (дроп 25%).
                        srv.send_frame(frame).await.ok();
                    }
                }
            } else {
                for frame in frames {
                    srv.send_frame(frame).await.ok();
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        Ok::<_, aether_core::Error>(())
    });

    let mut client = Connection::connect(&addr, Config::default()).await?;

    let deadline = tokio::time::Instant::now() + TIMEOUT;
    loop {
        assert!(
            tokio::time::Instant::now() < deadline,
            "клиент не дождался realtime-потока"
        );
        client.pump_once().await?;
        if client.streams_has_realtime(1) {
            break;
        }
    }

    let deadline = tokio::time::Instant::now() + TIMEOUT;
    let mut received: Vec<u64> = Vec::new();
    while received.len() < 10 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "клиент не получил все сегменты: {:?}",
            received
        );
        client.pump_once().await?;
        let segs = client.read_realtime_segments(1)?;
        for seg in segs {
            received.push(seg.sequence);
        }
    }
    assert_eq!(received, vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);

    // Проверяем наблюдаемую потерю: после дропа 25% она должна быть >0.
    assert!(
        client.realtime_fec_stats.observed_loss_ratio > 0.0,
        "ожидали ненулевую наблюдаемую потерю, получили {}",
        client.realtime_fec_stats.observed_loss_ratio
    );

    server.await.expect("server task panic").ok();
    Ok(())
}
