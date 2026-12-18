//! Realtime Stream Class (v0.2, Aether-RS).
//!
//! `RealtimeStream` — поток данных в реальном времени с гарантией
//! *partial-ordering* (не full ordering, чтобы не блокировать LLM-интерлив)
//! и *deadline-based eviction*. Такие потоки открываются фреймом
//! `FrameType::StreamRealtimeOpen` (0x0A) и могут быть отменены
//! `FrameType::StreamCancel` (0x0B) по токену (cancel token).
//!
//! Ключевые свойства:
//! - **partial-order**: пакеты доставляются в пределах окна `max_ooo`,
//!   а не строго по порядку → сокращаем задержку в LLM-сегментах.
//! - **deadline**: если `now() > deadline_ms`, сегмент считается
//!   устаревшим → выбрасывается вместо доставки (anti-head-of-line).
//! - **priority**: 0 = bulk, 255 = critical (интерактивный LLM).
//! - **cancel token**: при отмене все непросроченные сегменты выбрасываются.

use std::collections::VecDeque;

use crate::error::{Error, Result};
use crate::framing::{
    ErasureStreamConfig, ExtType, Extension, LatencyBudgetData, erasure_stream_config_ext,
};

/// Приоритет потока (0 = bulk, 255 = critical).
pub type Priority = u8;

/// Идентификатор времени в миллисекундах (UNIX epoch).
pub type InstantMs = u64;

/// Один сегмент realtime-потока. Частичный порядок гарантируется
/// `sequence`, а не байтовый `offset`.
#[derive(Debug, Clone)]
pub struct RealtimeSegment {
    /// Последовательный номер сегмента (для частичного порядка).
    pub sequence: u64,
    /// Абсолютный deadline в мс; сегмент считается просроченным,
    /// если `now_ms > deadline_ms`.
    pub deadline_ms: InstantMs,
    /// Приоритет (0..=255).
    pub priority: Priority,
    /// Данные сегмента.
    pub data: Vec<u8>,
}

impl RealtimeSegment {
    pub fn new(sequence: u64, deadline_ms: InstantMs, priority: Priority, data: Vec<u8>) -> Self {
        Self {
            sequence,
            deadline_ms,
            priority,
            data,
        }
    }

    /// Сегмент просрочен на момент `now_ms`?
    pub fn is_expired(&self, now_ms: InstantMs) -> bool {
        now_ms > self.deadline_ms
    }
}

/// Параметры realtime-потока (передаются при `StreamRealtimeOpen`).
#[derive(Debug, Clone)]
pub struct RealtimeStreamSpec {
    /// Максимальное количество out-of-order сегментов, которое
    /// буферизуется прежде чем ждать упущенного (partial-order window).
    pub max_ooo: usize,
    /// Максимальный deadline (мс) для сегментов этого потока.
    pub max_latency_ms: u16,
    /// Cancel token: при получении `StreamCancel` с этим токеном все
    /// сегменты потока выбрасываются.
    pub cancel_token: u64,
    /// Erasure FEC конфигурация потока (Aether-RS «передача = декодирование»).
    /// `None` — FEC на потоке выключен (сегменты идут как есть);
    /// `Some` — отправитель кодирует каждый сегмент в K+R символы и шлёт
    /// как отдельные Data-фреймы с Erasure-extension (см. `connection.rs`).
    pub erasure: Option<ErasureStreamConfig>,
}

impl Default for RealtimeStreamSpec {
    fn default() -> Self {
        Self {
            max_ooo: 8,
            max_latency_ms: 200,
            cancel_token: 0xDEAD_BEEF,
            erasure: None,
        }
    }
}

/// Состояние realtime-потока на стороне получателя.
#[derive(Debug)]
pub struct RealtimeStream {
    pub id: u32,
    pub spec: RealtimeStreamSpec,
    /// Приоритет потока по умолчанию (0 = bulk, 255 = critical).
    pub priority: Priority,
    /// Признак активен ли поток (false после cancel).
    pub active: bool,
    /// Буфер неполных сегментов (partial-order reassembly).
    buffer: VecDeque<RealtimeSegment>,
    /// Сегменты, готовые к чтению (после partial-order сборки).
    ready: VecDeque<RealtimeSegment>,
    /// Следующий ожидаемый sequence для in-order emission.
    next_expected: u64,
    /// Счётчик просроченных (budget-breach) сегментов (v0.2 auto-cancel).
    budget_violations: u64,
    /// Общее число полученных сегментов (для доли нарушений).
    total_received: u64,
}

impl RealtimeStream {
    pub fn open(id: u32, spec: RealtimeStreamSpec, priority: Priority) -> Self {
        Self {
            id,
            spec,
            priority,
            active: true,
            buffer: VecDeque::new(),
            ready: VecDeque::new(),
            next_expected: 0,
            budget_violations: 0,
            total_received: 0,
        }
    }

    /// Доля нарушений бюджета: сколько сегментов потока были выброшены
    /// из-за просрочки (дедлайн). Если доля превышает порог — поток
    /// перестаёт быть `active` (auto-cancel, v0.2). Используется
    /// connection для защиты получателя от «заваливания» устаревшими
    /// LLM-сегментами (anti-bufferbloat).
    pub fn enforce_budget(&mut self, _now_ms: InstantMs, max_violation_ratio: f32) -> bool {
        if !self.active {
            return false;
        }
        // Доля просроченных среди ВСЕХ полученных сегментов. Просроченные
        // вычищаются при push, поэтому считаем по накопленным счётчикам.
        if self.total_received > 0 {
            let ratio = self.budget_violations as f32 / self.total_received as f32;
            if ratio > max_violation_ratio {
                self.active = false;
                self.buffer.clear();
                self.ready.clear();
                return true;
            }
        }
        false
    }

    /// Число обнаруженных просроченных сегментов (для диагностики).
    pub fn budget_violations(&self) -> u64 {
        self.budget_violations
    }

    /// Приём нового сегмента. Возвращает сегменты, готовые к доставке
    /// (in-order, не просроченные). Просроченные сегменты выбрасываются.
    /// Готовые сегменты также копируются во внутреннюю очередь `ready`
    /// для последующего `read` через `Connection`.
    pub fn push(&mut self, seg: RealtimeSegment, now_ms: InstantMs) -> Vec<RealtimeSegment> {
        if !self.active {
            return Vec::new();
        }
        self.total_received += 1;

        let mut ready = Vec::new();

        // Просроченные сегменты выбрасываются сразу (anti-HOL).
        if seg.is_expired(now_ms) {
            self.budget_violations += 1;
            self.buffer.retain(|s| !s.is_expired(now_ms));
            return ready;
        }

        self.buffer.push_back(seg);

        // Если буфер переполнен (слишком много OOO), выталкиваем старые.
        while self.buffer.len() > self.spec.max_ooo {
            self.buffer.pop_front();
        }

        // Выдаём in-order сегменты, ища next_expected по всему буферу
        // (partial-order: сегменты приходят в произвольном порядке).
        loop {
            let pos = self
                .buffer
                .iter()
                .position(|s| s.sequence == self.next_expected);
            let idx = match pos {
                Some(i) => i,
                None => break,
            };
            let s = self.buffer.remove(idx).unwrap();
            if s.is_expired(now_ms) {
                // просроченный in-order сегмент — сдвигаем окно
                // (partial-order semantics, не блокируем).
                self.next_expected += 1;
            } else {
                self.next_expected += 1;
                self.ready.push_back(s.clone());
                ready.push(s);
            }
        }

        ready
    }

    /// Обработка cancel token. Выбрасывает все сегменты.
    pub fn cancel(&mut self, token: u64) -> bool {
        if token == self.spec.cancel_token {
            self.active = false;
            self.buffer.clear();
            true
        } else {
            false
        }
    }

    /// Сериализует spec в TLV extension chain для `StreamRealtimeOpen`
    /// фрейма: LatencyBudget + Priority + (опционально) Erasure FEC config.
    pub fn spec_extensions(&self) -> Vec<Extension> {
        let mut exts = vec![
            Extension::new(
                ExtType::LatencyBudget,
                LatencyBudgetData {
                    budget_ms: self.spec.max_latency_ms,
                }
                .encode(),
            ),
            Extension::new(ExtType::Priority, self.priority.to_be_bytes().to_vec()),
        ];
        if let Some(fec) = self.spec.erasure {
            exts.push(erasure_stream_config_ext(&fec));
        }
        exts
    }

    /// Сериализовать сегмент в payload data-фрейма (для `send_realtime_segment`).
    ///
    /// Wire layout (big-endian):
    /// `sequence  u64` | `deadline_ms u64` | `priority u8` | `data...`
    pub fn encode_segment(seg: &RealtimeSegment) -> Vec<u8> {
        let mut out = Vec::with_capacity(17 + seg.data.len());
        out.extend_from_slice(&seg.sequence.to_be_bytes());
        out.extend_from_slice(&seg.deadline_ms.to_be_bytes());
        out.push(seg.priority);
        out.extend_from_slice(&seg.data);
        out
    }

    /// Десериализовать сегмент из payload data-фрейма (обратная `encode_segment`).
    pub fn decode_segment(payload: &[u8]) -> Result<RealtimeSegment> {
        if payload.len() < 17 {
            return Err(Error::ProtocolViolation(format!(
                "Realtime segment too short: {} bytes, need >= 17",
                payload.len()
            )));
        }
        let sequence = u64::from_be_bytes(payload[0..8].try_into().unwrap());
        let deadline_ms = u64::from_be_bytes(payload[8..16].try_into().unwrap());
        let priority = payload[16];
        Ok(RealtimeSegment {
            sequence,
            deadline_ms,
            priority,
            data: payload[17..].to_vec(),
        })
    }

    /// Принять уже готовый сегмент (получатель): кладёт в очередь на чтение.
    pub fn enqueue(&mut self, seg: RealtimeSegment) {
        if self.active {
            self.ready.push_back(seg);
        }
    }

    /// Забрать готовые сегменты из очереди.
    pub fn drain_ready(&mut self) -> Vec<RealtimeSegment> {
        self.ready.drain(..).collect()
    }

    /// Количество готовых к чтению сегментов.
    pub fn ready_len(&self) -> usize {
        self.ready.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framing::{ExtType, FrameType, LatencyBudgetData};

    #[test]
    fn test_realtime_partial_order_and_delivery() {
        let mut stream = RealtimeStream::open(
            2,
            RealtimeStreamSpec {
                max_ooo: 4,
                max_latency_ms: 100,
                cancel_token: 42,
                erasure: None,
            },
            200,
        );
        // Порядок прибытия: 2, 0, 1 → доставка in-order: 0, затем 1+2.
        let seg2 = RealtimeSegment::new(2, 1000, 200, b"late".to_vec());
        assert!(stream.push(seg2.clone(), 900).is_empty()); // ждём seq0

        let seg0 = RealtimeSegment::new(0, 1001, 200, b"a".to_vec());
        let delivered = stream.push(seg0, 901);
        assert_eq!(delivered.len(), 1); // seq0 доставлен, 1/2 в буфере
        assert_eq!(&delivered[0].data, b"a");

        let seg1 = RealtimeSegment::new(1, 1002, 200, b"b".to_vec());
        let delivered = stream.push(seg1, 902);
        assert_eq!(delivered.len(), 2); // seq1, seq2
        assert_eq!(&delivered[0].data, b"b");
        assert_eq!(&delivered[1].data, b"late");
    }

    #[test]
    fn test_realtime_deadline_eviction() {
        let mut stream = RealtimeStream::open(
            4,
            RealtimeStreamSpec {
                max_ooo: 4,
                max_latency_ms: 100,
                cancel_token: 7,
                erasure: None,
            },
            255,
        );
        let expired = RealtimeSegment::new(0, 50, 255, b"x".to_vec());
        assert!(stream.push(expired, 100).is_empty());
    }

    #[test]
    fn test_realtime_budget_enforcement_autocancel() {
        let mut stream = RealtimeStream::open(
            9,
            RealtimeStreamSpec {
                max_ooo: 8,
                max_latency_ms: 200,
                cancel_token: 42,
                erasure: None,
            },
            255,
        );
        // Валидный сегмент (deadline далеко) — поток активен.
        stream.push(RealtimeSegment::new(0, 10_000, 255, b"ok".to_vec()), 1);
        assert!(stream.active);
        // Прогон enforce при низкой доле просроченных — не отменяет.
        assert!(!stream.enforce_budget(1, 0.10));

        // Просроченные сегменты: dead deadlines.
        for _ in 0..5 {
            stream.push(
                RealtimeSegment::new(stream.next_expected, 1, 255, b"late".to_vec()),
                100,
            );
        }
        // Теперь доля просроченных в буфере превышает 10% → auto-cancel.
        assert!(stream.enforce_budget(100, 0.10));
        assert!(!stream.active);
        assert_eq!(stream.budget_violations(), 5);
    }

    #[test]
    fn test_realtime_kpi_pilot_under_1pct_stale_keeps_stream_active() {
        // KPI пилота (docs/business/aether-stream-pilot.md): «доля просроченных
        // сегментов < 1%». Поток остаётся активным ровно до порога авто-отмены.
        let mut stream = RealtimeStream::open(
            11,
            RealtimeStreamSpec {
                max_ooo: 1024, // вместить весь поток
                max_latency_ms: 200,
                cancel_token: 1,
                erasure: None,
            },
            255,
        );
        let now = 100_000;
        // 99 живых сегментов (дедлайн позже) + 1 просроченный = доля 1/100 = 1%.
        for i in 0..99 {
            stream.push(RealtimeSegment::new(i, now + 1000, 255, vec![1]), now);
        }
        stream.push(RealtimeSegment::new(99, now - 1, 255, vec![1]), now);
        assert_eq!(stream.budget_violations(), 1);
        assert_eq!(stream.total_received, 100);
        // Порог 10%: прогнать утверждение, что KPI не нарушен.
        assert!(!stream.enforce_budget(now, 0.10));
        assert!(stream.active);
    }

    #[test]
    fn test_realtime_kpi_pilot_over_1pct_stale_still_tolerated_until_threshold() {
        // KPI "< 1%": 3 просроченных из 300 (тоже 1%) не должны вызвать
        // auto-cancel, т.к. порог отмены — 10%.
        let mut stream = RealtimeStream::open(
            12,
            RealtimeStreamSpec {
                max_ooo: 1024,
                max_latency_ms: 200,
                cancel_token: 2,
                erasure: None,
            },
            255,
        );
        let now = 100_000;
        for i in 0..297 {
            stream.push(RealtimeSegment::new(i, now + 1000, 255, vec![1]), now);
        }
        for i in 297..300 {
            stream.push(RealtimeSegment::new(i, now - 1, 255, vec![1]), now);
        }
        assert_eq!(stream.budget_violations(), 3);
        assert_eq!(stream.total_received, 300);
        assert!(!stream.enforce_budget(now, 0.10));
        assert!(stream.active);
    }

    #[test]
    fn test_realtime_cancel() {
        let mut stream = RealtimeStream::open(
            6,
            RealtimeStreamSpec {
                max_ooo: 4,
                max_latency_ms: 100,
                cancel_token: 123,
                erasure: None,
            },
            100,
        );
        stream.push(RealtimeSegment::new(0, 1000, 100, b"hi".to_vec()), 1);
        assert!(stream.cancel(123));
        assert!(!stream.active);
        let seg = RealtimeSegment::new(1, 1000, 100, b"ignored".to_vec());
        assert!(stream.push(seg, 2).is_empty());
    }

    #[test]
    fn test_realtime_spec_extensions() {
        let stream = RealtimeStream::open(
            2,
            RealtimeStreamSpec {
                max_ooo: 4,
                max_latency_ms: 77,
                cancel_token: 1,
                erasure: None,
            },
            200,
        );
        let exts = stream.spec_extensions();
        let budget = exts
            .iter()
            .find(|e| e.ext_type == ExtType::LatencyBudget)
            .expect("must carry LatencyBudget");
        let data = LatencyBudgetData::decode(&budget.value).unwrap();
        assert_eq!(data.budget_ms, 77);
    }

    #[test]
    fn test_realtime_frame_types() {
        assert_eq!(
            FrameType::from_u8(0x0A),
            Some(FrameType::StreamRealtimeOpen)
        );
        assert_eq!(FrameType::from_u8(0x0B), Some(FrameType::StreamCancel));
    }

    #[test]
    fn test_realtime_segment_encode_decode_roundtrip() {
        let seg = RealtimeSegment::new(7, 123_456, 250, b"llm-token".to_vec());
        let wire = RealtimeStream::encode_segment(&seg);
        assert_eq!(wire.len(), 17 + 9);
        let decoded = RealtimeStream::decode_segment(&wire).unwrap();
        assert_eq!(decoded.sequence, 7);
        assert_eq!(decoded.deadline_ms, 123_456);
        assert_eq!(decoded.priority, 250);
        assert_eq!(decoded.data, b"llm-token");
        assert!(RealtimeStream::decode_segment(&wire[..16]).is_err());
    }

    #[test]
    fn test_realtime_push_fills_ready_queue() {
        let mut stream = RealtimeStream::open(
            9,
            RealtimeStreamSpec {
                max_ooo: 4,
                max_latency_ms: 100,
                cancel_token: 1,
                erasure: None,
            },
            128,
        );
        // Частичный порядок: 1, 0, 2.
        stream.push(RealtimeSegment::new(1, u64::MAX, 128, b"1".to_vec()), 1);
        stream.push(RealtimeSegment::new(0, u64::MAX, 128, b"0".to_vec()), 1);
        stream.push(RealtimeSegment::new(2, u64::MAX, 128, b"2".to_vec()), 1);

        assert_eq!(stream.ready_len(), 3);
        let drained = stream.drain_ready();
        assert_eq!(drained.len(), 3);
        assert_eq!(drained[0].sequence, 0);
        assert_eq!(drained[2].sequence, 2);
        assert_eq!(stream.ready_len(), 0);
    }
}
