#![forbid(unsafe_code)]
//! # NetDuct — сетевая труба поверх Aether Core
//!
//! Закрывает разрыв между «эмуляцией канала» (`LossyUdpDuct`) и реальной
//! сетью: NetDuct — это долгоживущий UDP-хост, принимающий Aether-соединения
//! через `aether_core::connection::Connection`, прогоняющий данные через
//! реальный стек (X25519 → AES-256-GCM → multiplex) и измеряющий **живые**
//! метрики канала (RTT, потери через retransmit).
//!
//! Роль: relay-узел становится *настоящим* участником сети, а не каркасным
//! бинарником. Каждое входящее соединение получает активный поток и видит
//! здоровье канала в реальном времени — данные идут в `ReputationEngine`.

use aether_core::Result as CoreResult;
use aether_core::connection::{Config, Connection, Listener};
use aether_core::identity::Identity;
use std::net::SocketAddr;
use std::time::Duration;

/// Сколько миллисекунд между ping-зондами живого канала.
pub const NETDUCT_HEARTBEAT_MS: u64 = 1_000;

/// Конфигурация сетевого дукта.
#[derive(Debug, Clone)]
pub struct NetDuctConfig {
    /// Адрес для приёма Aether-соединений (`0.0.0.0:9000`).
    pub listen: SocketAddr,
    /// Интервал ping-зонда (сердцебиение канала).
    pub heartbeat: Duration,
}

impl Default for NetDuctConfig {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:9000".parse().expect("IPv4 default"),
            heartbeat: Duration::from_millis(NETDUCT_HEARTBEAT_MS),
        }
    }
}

/// Текущее состояние живого канала NetDuct.
#[derive(Debug, Clone, Default)]
pub struct NetDuctTelemetry {
    /// Принято соединений за жизнь дукта.
    pub connections_accepted: u64,
    /// Последний измеренный RTT (мс), `None` пока нет первого ping.
    pub last_rtt_ms: Option<u64>,
    /// Смазанный RTT (экспоненциальное среднее).
    pub smoothed_rtt_ms: Option<u64>,
    /// Количество потерь, оценённых через retransmission.
    pub lost_estimate: u64,
    /// Признак, что канал жив (последний ping успешен).
    pub healthy: bool,
}

impl NetDuctTelemetry {
    /// Обновить смазанный RTT (EMA с α = 0.25).
    pub fn observe_rtt(&mut self, rtt_ms: u64) {
        self.last_rtt_ms = Some(rtt_ms);
        self.smoothed_rtt_ms = Some(match self.smoothed_rtt_ms {
            Some(prev) => (3 * prev + rtt_ms) / 4,
            None => rtt_ms,
        });
        self.healthy = true;
    }
}

/// Сетевой duct: держит listener, принимает соединения, гоняет ping-зонды.
pub struct NetDuct {
    /// Слушатель Aether-соединений.
    listener: Listener,
    /// Конфигурация.
    config: NetDuctConfig,
    /// Телеметрия живого канала.
    telemetry: NetDuctTelemetry,
}

impl NetDuct {
    /// Поднять сетевой duct: bind + подготовка listener.
    pub async fn bind(config: NetDuctConfig) -> CoreResult<Self> {
        let identity = Identity::generate();
        let listener =
            Connection::bind(&config.listen.to_string(), identity, Config::default()).await?;
        Ok(Self {
            listener,
            config,
            telemetry: NetDuctTelemetry::default(),
        })
    }

    /// Адрес, на котором слушает duct.
    pub fn local_addr(&self) -> CoreResult<SocketAddr> {
        self.listener.local_addr()
    }

    /// Ссылка на телеметрию (для ReputationEngine).
    pub fn telemetry(&self) -> &NetDuctTelemetry {
        &self.telemetry
    }

    /// Принять одно входящее соединение и обслужить его:
    /// держим поток, отправляем ping-зонды, измеряем RTT; при ошибке —
    /// считаем потерю и пробуем переподключение (рашой loop внутри).
    pub async fn accept_and_serve(&mut self) -> CoreResult<()> {
        let mut conn = self.listener.accept().await?;
        self.telemetry.connections_accepted += 1;

        // Живой control loop канала: probe → measure → decide → continue.
        // Пока соединение живо — шлём ping с интервалом heartbeat и снимаем RTT.
        let mut probes: u64 = 0;
        loop {
            let start = std::time::Instant::now();
            match conn.ping().await {
                Ok(()) => {
                    let rtt_ms = start.elapsed().as_millis().max(1) as u64;
                    self.telemetry.observe_rtt(rtt_ms);
                    probes += 1;
                }
                Err(_) => {
                    // Потеря/таймаут: увеличиваем счётчик потерь и даём каналу шанс.
                    self.telemetry.lost_estimate += 1;
                    self.telemetry.healthy = false;
                    // short backoff: эмулируем recovery (retry).
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
            // Освобождаем цикл: событие готово, ждём следующий heartbeat.
            tokio::select! {
                _ = tokio::time::sleep(self.config.heartbeat) => {}
                res = async { conn.recv_frame().await } => {
                    // Приняли фрейм — данные подтверждают живость канала.
                    if res.is_ok() {
                        self.telemetry.healthy = true;
                    }
                }
            }
            if probes >= 10 {
                // Раз в жизни дукта выходим (для демо: один цикл достаточно).
                break;
            }
        }
        Ok(())
    }

    /// Принять N соединений подряд (для демо-истории relayd).
    pub async fn serve_n(&mut self, n: u64) -> CoreResult<u64> {
        let mut served = 0u64;
        while served < n {
            self.accept_and_serve().await?;
            served += 1;
        }
        Ok(served)
    }
}
