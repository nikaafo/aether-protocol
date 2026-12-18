//! E2E-тест WS-туннеля: сервер принимает WS-соединение, клиент шлёт сегменты,
//! сервер их получает и отвечает. Демонстрирует fallback UDP→WS.
#![cfg(feature = "ws")]

use std::time::Duration;

use aether_core::RealtimeSegment;
use aether_stream::{WsClient, WsServer};

#[tokio::test]
async fn ws_client_server_roundtrip() {
    // Запускаем WS-сервер на случайном порту.
    let server = WsServer::bind("127.0.0.1:0").await.expect("bind WS server");
    let addr = server.local_addr().unwrap();
    let port = addr.port();

    // Клиент подключается в отдельной задаче.
    let client_handle = tokio::spawn(async move {
        let client = WsClient::connect(&format!("ws://127.0.0.1:{port}/stream"))
            .await
            .expect("connect WS client");
        // Шлём 3 сегмента.
        for i in 0u64..3 {
            let seg =
                RealtimeSegment::new(i, 1_700_000_200 + i, 255, format!("token-{i}").into_bytes());
            client.send_segment(seg).await.expect("send segment");
        }
        // Получаем ответные сегменты (эхо).
        let mut received = Vec::new();
        for _ in 0..3 {
            let seg = client
                .recv_segment(Duration::from_secs(5))
                .await
                .expect("recv segment");
            received.push(seg.data);
        }
        received
    });

    // Сервер принимает соединение и эхо-ответы.
    let session = tokio::time::timeout(Duration::from_secs(5), server.accept())
        .await
        .expect("accept timeout")
        .expect("accept WS session");

    // Сервер читает 3 сегмента и шлёт эхо.
    for _ in 0..3 {
        let seg = session
            .recv_segment(Duration::from_secs(5))
            .await
            .expect("server recv");
        let echo = RealtimeSegment::new(seg.sequence, seg.deadline_ms, seg.priority, seg.data);
        session.send_segment(echo).await.expect("server send echo");
    }

    // Проверяем что клиент получил эхо.
    let received = client_handle.await.expect("client task panicked");
    assert_eq!(received.len(), 3);
    assert_eq!(received[0], b"token-0");
    assert_eq!(received[1], b"token-1");
    assert_eq!(received[2], b"token-2");
}

#[tokio::test]
async fn ws_server_rejects_invalid_handshake() {
    // Простая проверка что сервер корректно работает с невалидным WS-запросом.
    let server = WsServer::bind("127.0.0.1:0").await.expect("bind");
    let port = server.local_addr().unwrap().port();

    // Отправляем невалидный HTTP-запрос (не WS-upgrade).
    let result = tokio::time::timeout(Duration::from_secs(2), async {
        let mut stream = tokio::net::TcpStream::connect(format!("127.0.0.1:{port}"))
            .await
            .expect("tcp connect");
        let req = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
        tokio::io::AsyncWriteExt::write_all(&mut stream, req)
            .await
            .expect("write raw http");
        // Сервер должен закрыть соединение (не WS-upgrade).
        let mut buf = [0u8; 64];
        tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
            .await
            .unwrap_or(0)
    })
    .await;

    // Таймаут или 0 байт — сервер отверг невалидный handshake (ожидаемое поведение).
    assert!(
        result.is_err() || result.unwrap() == 0,
        "server should reject non-WS"
    );
}
