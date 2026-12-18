//! E2E: мультипуть в настоящем data plane, два `Connection` поверх UDP.
//!
//! Проверяется не «аллокация как число», а весь путь:
//! 1. отправитель объявляет новый путь (`PathChallenge` + `PathAddress`);
//! 2. получатель регистрирует адрес и подтверждает (`PathResponse`);
//! 3. отправитель распределяет трафик по OT-плану, помечая кадры `PathId`;
//! 4. получатель атрибутирует приём по этому `PathId` (телеметрия пути);
//! 5. полезная нагрузка доходит целиком и побайтово.

use std::sync::Arc;
use std::time::Duration;

use aether_core::{Config, Connection, Identity, PathEgressConfig, StreamHandle};
use tokio::sync::Mutex;
use tokio::time::timeout;

const TIMEOUT: Duration = Duration::from_secs(15);
/// Маленькое окно, чтобы план успел пересчитаться и трафик реально пошёл по
/// двум путям (дефолтные 256 КиБ не заполнить одним тестовым сообщением).
const WINDOW: u64 = 4096;

async fn establish() -> (Connection, Connection) {
    let listener = Connection::bind("127.0.0.1:0", Identity::generate(), Config::default())
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();
    let listener = Arc::new(listener);
    let l2 = listener.clone();
    let accept = tokio::spawn(async move { l2.accept().await });

    let client = Connection::connect(&addr, Config::default())
        .await
        .expect("connect");
    let server = accept.await.expect("accept task").expect("accept");
    (client, server)
}

fn egress_config() -> PathEgressConfig {
    PathEgressConfig {
        window_bytes: WINDOW,
        ..PathEgressConfig::default()
    }
}

/// Прокрутить pump обеих сторон, пока не выполнится условие.
async fn pump_until<F>(
    client: &Arc<Mutex<Connection>>,
    server: &Arc<Mutex<Connection>>,
    mut done: F,
) where
    F: FnMut(&Connection, &Connection) -> bool,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        {
            let mut c = client.lock().await;
            let _ = timeout(Duration::from_millis(50), c.pump_once()).await;
        }
        {
            let mut s = server.lock().await;
            let _ = timeout(Duration::from_millis(50), s.pump_once()).await;
        }
        {
            let s = server.lock().await;
            let c = client.lock().await;
            if done(&s, &c) {
                return;
            }
        }
    }
    panic!("пути не согласовались за 5 s");
}

#[tokio::test]
async fn server_added_path_carries_traffic_and_is_attributed_by_the_client() {
    let res = timeout(TIMEOUT, async {
        let (client, server) = establish().await;
        let client = Arc::new(Mutex::new(client));
        let server = Arc::new(Mutex::new(server));

        client
            .lock()
            .await
            .enable_multipath(egress_config())
            .await
            .expect("client multipath");

        server
            .lock()
            .await
            .enable_multipath(egress_config())
            .await
            .expect("server multipath");

        let path_id = server
            .lock()
            .await
            .add_multipath_path("0.0.0.0:0")
            .await
            .expect("server: add path");

        // PathChallenge → PathResponse (иначе путь не активен и в план не войдёт).
        pump_until(&client, &server, |srv, _cli| {
            srv.multipath_paths()
                .iter()
                .any(|(id, state)| *id == path_id && state.active)
        })
        .await;

        // Телеметрия: основной путь быстрый (20 ms), новый — медленнее (80 ms).
        // `record_rtt` сглаживает (0.875/0.125), поэтому «прогреваем» значение:
        // иначе реальные 0.2 ms loopback'а оставят медленному пути 1% бюджета.
        {
            let mut s = server.lock().await;
            // Основной путь всегда PathId 0 (см. `PathManager::register_primary`).
            const PRIMARY: u8 = 0;
            for _ in 0..40 {
                s.record_path_rtt(PRIMARY, 20_000);
                s.record_path_rtt(path_id, 80_000);
            }
        }

        // Полезная нагрузка больше окна: план пересчитается, трафик пойдёт по
        // обоим путям. Отправитель — сервер: именно он добавил путь.
        let payload: Vec<u8> = (0..(WINDOW as usize * 3)).map(|i| (i % 251) as u8).collect();
        let sid = { server.lock().await.open_stream().expect("open stream") };
        {
            let mut h = StreamHandle::attach(&server, sid, 0);
            h.write(&(payload.len() as u32).to_be_bytes())
                .await
                .expect("write len");
            h.write(&payload).await.expect("write payload");
        }

        // Клиент принимает поток и читает данные (хендл один: он помнит offset).
        let mut reader = StreamHandle::attach(&client, sid, 0);
        let want = 4 + payload.len();
        let mut got = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while got.len() < want && tokio::time::Instant::now() < deadline {
            {
                let mut c = client.lock().await;
                let _ = timeout(Duration::from_millis(50), c.pump_once()).await;
            }
            if let Ok(Ok(chunk)) =
                timeout(Duration::from_millis(50), reader.read(want - got.len())).await
            {
                got.extend_from_slice(&chunk);
            }
        }
        assert!(
            got.len() >= want,
            "пришло {} из {} байт по мультипути",
            got.len(),
            want
        );

        // Первые 4 байта — длина тела (u32 BE), которую писал отправитель.
        let declared = u32::from_be_bytes([got[0], got[1], got[2], got[3]]) as usize;
        assert_eq!(declared, payload.len(), "клиент прочитал другую длину");
        let body = &got[4..4 + payload.len()];
        if body != payload.as_slice() {
            let at = body
                .iter()
                .zip(&payload)
                .position(|(a, b)| a != b)
                .unwrap_or(body.len());
            panic!("данные разошлись на байте {at}");
        }


        // (1) Оба пути реально отправляли — план не «на бумаге».
        let paths = server.lock().await;
        let sent: Vec<(u8, u64)> = paths
            .multipath_paths()
            .into_iter()
            .map(|(id, state)| (id, state.packets_sent))
            .collect();
        let used: Vec<u8> = sent
            .iter()
            .filter(|(_, count)| *count > 0)
            .map(|(id, _)| *id)
            .collect();
        let plan = paths.multipath_plan();
        let detail: Vec<(u8, bool, u64, u64)> = paths
            .multipath_paths()
            .iter()
            .map(|(id, st)| (*id, st.active, st.rtt_us, st.packets_sent))
            .collect();
        assert!(
            used.len() >= 2,
            "ожидали трафик минимум по двум путям, получили {sent:?}, план={plan:?}, пути={detail:?}"
        );

        // Быстрый путь (20 ms) получил больше медленного (80 ms): планировщик
        // действительно влияет на распределение, а не просто «шлёт по кругу».
        let fast = sent
            .iter()
            .find(|(id, _)| *id == 0)
            .map(|(_, n)| *n)
            .unwrap_or(0);
        let slow = sent.iter().map(|(_, n)| *n).sum::<u64>() - fast;
        assert!(
            fast > slow,
            "быстрый путь должен получить больше: {sent:?}"
        );

        // (2) Получатель атрибутировал приём по PathId: путь, по которому клиент
        //     сам не отправлял, всё равно имеет принятые кадры.
        let client_paths = client.lock().await.multipath_paths();
        let attributed: Vec<(u8, u64)> = client_paths
            .iter()
            .map(|(id, state)| (*id, state.packets_received))
            .collect();
        assert!(
            attributed.iter().any(|(_, received)| *received > 0),
            "клиент не атрибутировал ни одного кадра по PathId: {attributed:?}"
        );
        assert!(
            attributed.len() >= 2,
            "клиент должен знать оба пути: {attributed:?}"
        );
    })
    .await;

    assert!(res.is_ok(), "тест не уложился в {TIMEOUT:?}");
}

/// Обратное направление: путь объявляет клиент, а сервер обязан принять и
/// **зарегистрировать адрес в PacketRouter** — иначе датаграммы с нового
/// источника уходили бы в очередь `accept` и терялись.
#[tokio::test]
async fn client_initiated_path_is_registered_in_the_server_router() {
    let res = timeout(TIMEOUT, async {
        let (client, server) = establish().await;
        let client = Arc::new(Mutex::new(client));
        let server = Arc::new(Mutex::new(server));

        client
            .lock()
            .await
            .enable_multipath(egress_config())
            .await
            .expect("client multipath");
        server
            .lock()
            .await
            .enable_multipath(egress_config())
            .await
            .expect("server multipath");

        let path_id = client
            .lock()
            .await
            .add_multipath_path("0.0.0.0:0")
            .await
            .expect("client: add path");

        // Путь активен с обеих сторон: сервер зарегистрировал адрес и ответил,
        // клиент получил PathResponse.
        pump_until(&client, &server, |srv, cli| {
            let accepted = srv
                .multipath_paths()
                .iter()
                .any(|(id, st)| *id == path_id && st.active);
            let confirmed = cli
                .multipath_paths()
                .iter()
                .any(|(id, st)| *id == path_id && st.active);
            accepted && confirmed
        })
        .await;

        {
            let mut c = client.lock().await;
            for _ in 0..40 {
                c.record_path_rtt(0, 20_000);
                c.record_path_rtt(path_id, 80_000);
            }
        }

        let payload: Vec<u8> = (0..(WINDOW as usize * 3)).map(|i| (i % 241) as u8).collect();
        let sid = { client.lock().await.open_stream().expect("open stream") };
        {
            let mut h = StreamHandle::attach(&client, sid, 0);
            h.write(&(payload.len() as u32).to_be_bytes())
                .await
                .expect("write len");
            h.write(&payload).await.expect("write payload");
        }

        let mut reader = StreamHandle::attach(&server, sid, 0);
        let want = 4 + payload.len();
        let mut got = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while got.len() < want && tokio::time::Instant::now() < deadline {
            {
                let mut s = server.lock().await;
                let _ = timeout(Duration::from_millis(50), s.pump_once()).await;
            }
            if let Ok(Ok(chunk)) =
                timeout(Duration::from_millis(50), reader.read(want - got.len())).await
            {
                got.extend_from_slice(&chunk);
            }
        }
        assert!(
            got.len() >= want,
            "пришло {} из {} байт по пути, объявленному клиентом; отправитель={:?}, получатель={:?}",
            got.len(),
            want,
            client
                .lock()
                .await
                .multipath_paths()
                .iter()
                .map(|(id, st)| (*id, st.active, st.rtt_us, st.packets_sent, st.packets_lost))
                .collect::<Vec<_>>(),
            server
                .lock()
                .await
                .multipath_paths()
                .iter()
                .map(|(id, st)| (*id, st.active, st.rtt_us, st.packets_received))
                .collect::<Vec<_>>()
        );
        assert_eq!(&got[4..want], payload.as_slice(), "данные не совпали");

        // Клиент отправил по обоим путям (быстрый путь — больше).
        let sender_paths = client.lock().await.multipath_paths();
        let sent: Vec<(u8, u64)> = sender_paths
            .iter()
            .map(|(id, st)| (*id, st.packets_sent))
            .collect();
        assert!(
            sent.iter().filter(|(_, n)| *n > 0).count() >= 2,
            "клиент должен был использовать оба пути: {sent:?}"
        );

        // Сервер получил кадры на путь, который сам не открывал: значит адрес
        // действительно зарегистрирован в роутере, а кадры атрибутированы PathId.
        let receiver_paths = server.lock().await.multipath_paths();
        let accepted = receiver_paths
            .iter()
            .find(|(id, _)| *id == path_id)
            .map(|(_, st)| st.packets_received)
            .unwrap_or(0);
        assert!(
            accepted > 0,
            "сервер не принял кадры по зарегистрированному пути {path_id}: {:?}",
            receiver_paths
                .iter()
                .map(|(id, st)| (*id, st.packets_received))
                .collect::<Vec<_>>()
        );
    })
    .await;

    assert!(res.is_ok(), "тест не уложился в {TIMEOUT:?}");
}
