//! E2E-тесты data-plane: два реальных `Connection` поверх UDP на localhost.
//!
//! Проверяется полный цикл: handshake → открытие потока → шифрованная
//! передача (с нарезкой на фреймы и ACK-подтверждениями) → эхо → FIN.

use std::{sync::Arc, time::Duration};

use aether_core::{Connection, Identity, StreamHandle};
use tokio::sync::Mutex;

const TIMEOUT: Duration = Duration::from_secs(10);

#[tokio::test]
async fn loopback_echo_roundtrip() {
    let res = tokio::time::timeout(TIMEOUT, echo_roundtrip(64)).await;
    assert!(res.is_ok(), "тест не уложился в {:?}", TIMEOUT);
    res.unwrap().expect("echo roundtrip");
}

#[tokio::test]
async fn loopback_large_payload_chunks_into_frames() {
    // 64 КиБ >> MAX_PAYLOAD_SIZE (1376 Б): ~48 чанков, каждый должен быть
    // принят, закэширован по offset и подтверждён ACK'ом.
    let res = tokio::time::timeout(TIMEOUT, echo_roundtrip(64 * 1024)).await;
    assert!(res.is_ok(), "тест не уложился в {:?}", TIMEOUT);
    res.unwrap().expect("large payload roundtrip");
}

/// Полный сценарий: сервер-эхо + клиент, полезная нагрузка `size` байт.
///
/// Протокол: клиент шлёт [u32 BE длина][данные], сервер читает ровно длину,
/// отправляет обратно, клиент сверяет побайтово.
async fn echo_roundtrip(size: usize) -> Result<(), aether_core::Error> {
    let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();

    let listener = Connection::bind(
        "127.0.0.1:0",
        Identity::generate(),
        aether_core::Config::default(),
    )
    .await?;
    let addr = listener.local_addr()?.to_string();

    // ── Сервер: принять соединение, дождаться входящего потока, эхо ──
    let server = tokio::spawn(async move {
        let conn = listener.accept().await.expect("server: accept");
        let conn = Arc::new(Mutex::new(conn));

        // Качаем pump, пока не появится входящий поток.
        let sid = loop {
            let found = {
                let mut c = conn.lock().await;
                let _ = c.pump_once().await;
                c.accept_stream().ok()
            };
            if let Some(s) = found {
                break s;
            }
        };

        let mut h = StreamHandle::attach(&conn, sid, 0);

        // Читаем длину (4 байта BE).
        let mut len_buf = [0u8; 4];
        read_full(&mut h, &mut len_buf)
            .await
            .expect("server: read len");
        let len = u32::from_be_bytes(len_buf) as usize;

        // Читаем тело.
        let mut body = vec![0u8; len];
        read_full(&mut h, &mut body)
            .await
            .expect("server: read body");

        // Эхо.
        h.write(&(len as u32).to_be_bytes())
            .await
            .expect("server: write len");
        h.write(&body).await.expect("server: write body");
    });

    // ── Клиент ──
    let client = Connection::connect(&addr, aether_core::Config::default()).await?;
    let client = Arc::new(Mutex::new(client));
    let sid = { client.lock().await.open_stream()? };
    let mut h = StreamHandle::attach(&client, sid, 0);

    h.write(&(payload.len() as u32).to_be_bytes()).await?;
    h.write(&payload).await?;

    // Читаем ответный заголовок и тело (может приходить кусками).
    let mut len_buf = [0u8; 4];
    read_full(&mut h, &mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    assert_eq!(len, payload.len(), "сервер подтвердил другую длину");

    let mut echoed = vec![0u8; len];
    read_full(&mut h, &mut echoed).await?;
    assert_eq!(echoed, payload, "эхо не совпало побайтово");

    server.await.expect("server task panic");
    Ok(())
}

/// Читать из хендла, пока буфер не заполнится целиком.
async fn read_full(h: &mut StreamHandle, buf: &mut [u8]) -> Result<(), aether_core::Error> {
    let mut off = 0;
    while off < buf.len() {
        let chunk = h.read(buf.len() - off).await?;
        if chunk.is_empty() {
            return Err(aether_core::Error::StreamClosed(
                0,
                format!("EOF: получено {} из {} байт", off, buf.len()),
            ));
        }
        let n = chunk.len().min(buf.len() - off);
        buf[off..off + n].copy_from_slice(&chunk[..n]);
        off += n;
    }
    Ok(())
}

#[tokio::test]
async fn loopback_realtime_stream_roundtrip() {
    let res = tokio::time::timeout(TIMEOUT, realtime_roundtrip()).await;
    assert!(res.is_ok(), "тест не уложился в {:?}", TIMEOUT);
    res.unwrap().expect("realtime roundtrip");
}

/// Realtime (v0.2): сервер открывает realtime-поток, отправляет сегменты
/// (в т.ч. в произвольном порядке sequence), клиент собирает их
/// в partial-order (anti-HOL по дедлайну) и читает через Connection API.
async fn realtime_roundtrip() -> Result<(), aether_core::Error> {
    use aether_core::{Priority, RealtimeSegment, RealtimeStreamSpec};

    let listener = Connection::bind(
        "127.0.0.1:0",
        Identity::generate(),
        aether_core::Config::default(),
    )
    .await?;
    let addr = listener.local_addr()?.to_string();

    // ── Сервер: принять соединение, открыть realtime-поток и слать сегменты ──
    let server = tokio::spawn(async move {
        let conn = listener.accept().await.expect("server: accept");

        // Ждём, пока клиент подтянет поток (клиент сам отправляет StreamRealtimeOpen).
        // Сервер в этой модели также может быть отправителем: open_realtime_stream
        // сам шлёт StreamRealtimeOpen пиру.
        let mut srv = conn;
        let spec = RealtimeStreamSpec {
            max_ooo: 8,
            max_latency_ms: 500,
            cancel_token: 777,
            erasure: None,
        };
        let sid = srv
            .open_realtime_stream(spec, Priority::default())
            .await
            .expect("server: open realtime");
        assert_eq!(sid, 1); // сервер: нечётные потоки

        // Даём клиенту обработать StreamRealtimeOpen, чтобы сегменты
        // гарантированно пришли ПОСЛЕ регистрации realtime-потока.
        tokio::time::sleep(Duration::from_millis(150)).await;

        // Сегменты пересылаем в «перевёрнутом» порядке, чтобы получатель
        // проверил partial-order сборку.
        for seq in [4u64, 5, 6, 1, 2, 3, 0] {
            let seg = RealtimeSegment {
                sequence: seq,
                // u64::MAX — никогда не просрочен (Unix-мс сейчас ~1.79e12).
                deadline_ms: u64::MAX,
                priority: 200,
                data: format!("seg-{seq}").into_bytes(),
            };
            srv.send_realtime_segment(sid, seg)
                .await
                .expect("server: send segment");
        }
        // Даём время пройти через UDP и pump клиента.
        tokio::time::sleep(Duration::from_millis(500)).await;
        srv.cancel_realtime_stream(sid)
            .await
            .expect("server: cancel realtime");
    });

    // ── Клиент: принять соединение, читать realtime через pump ──
    let mut client = Connection::connect(&addr, aether_core::Config::default()).await?;

    // Качаем pump, пока не увидим realtime-поток от сервера (stream_id 1).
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

    // Читаем собранные сегменты (после pump ин-ордер).
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    let mut received: Vec<u64> = Vec::new();
    while received.len() < 7 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "клиент не получил все сегменты: {:?}",
            received
        );
        client.pump_once().await?;
        // Поток жив? (может уже прийти StreamCancel от сервера).
        if !client.streams_has_realtime(1) {
            break;
        }
        let segs = client.read_realtime_segments(1)?;
        for seg in segs {
            received.push(seg.sequence);
        }
    }

    // Сегменты должны прийти в in-order (0,1,2,3,4,5,6) — partial-order сборка.
    assert_eq!(received, vec![0, 1, 2, 3, 4, 5, 6], "порядок нарушен");

    server.await.expect("server task panic");
    Ok(())
}
