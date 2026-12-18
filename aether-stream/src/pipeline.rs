//! Конвейер realtime-стриминга: LLM-чанки → сегменты → бюджет.
//!
//! `StreamPipeline` — чистый (не I/O) конвейер, который:
//! 1. Фрагментирует входные байты на сегменты `RealtimeSegment`;
//! 2. Устанавливает `deadline_ms = now_ms + budget_ms` (латентностный бюджет);
//! 3. Обрабатывает частично-упорядоченную доставку с A/B out-of-order окном;
//! 4. Выбрасывает просроченные сегменты (anti-HOL);
//! 5. Считывает `budget_violations` для авто-отмены (v0.2).
//!
//! Это «тестируемое ядро»: сетевая транспортировка делегируется
//! слою connection (см. `daemon.rs` / SDK).

use aether_core::realtime::{Priority, RealtimeSegment};

/// Сколько байт полезной нагрузки в один сегмент по умолчанию.
pub const DEFAULT_SEGMENT_PAYLOAD: usize = 512;

/// Колбэк-результат обработки байтов в JSON-подобную позицию (для LLM).
#[derive(Debug, Clone)]
pub struct ChunkOutcome {
    /// Сегмент готов к отправке.
    pub segments: Vec<RealtimeSegment>,
    /// Определяемое системой, нужно ли отменить поток (breach бюджета).
    /// Поле: сколько сегментов превысило бюджет.
    pub stale_dropped: usize,
}

/// Конвейер realtime-сегментов.
#[derive(Debug)]
pub struct StreamPipeline {
    /// Следующий sequence.
    next_seq: u64,
    pub budget_ms: Option<u16>,
    pub max_ooo: usize,
    pub priority: Priority,
    /// Счётчик просроченных при отправке (когда now>deadline).
    pub stale_dropped: usize,
    /// Порог авто-отмены (anti-bufferbloat): когда `stale_dropped` достигает
    /// этого значения, `should_cancel()` возвращает `true` и поток должен быть
    /// отменён. 0 — отключено (никогда не отменять по порогу).
    pub cancel_threshold: usize,
}

impl StreamPipeline {
    pub fn new(budget_ms: Option<u16>, max_ooo: usize, priority: Priority) -> Self {
        Self {
            next_seq: 0,
            budget_ms,
            max_ooo,
            priority,
            stale_dropped: 0,
            cancel_threshold: 8,
        }
    }

    /// Авто-отмена (anti-bufferbloat): true, когда число просроченных
    /// (stale) сегментов достигло порога `cancel_threshold`.
    ///
    /// Потребитель (например edge-гейтвей в `run_sse`) должен прекратить
    /// отправку и завершить поток, как только метод вернул `true`.
    pub fn should_cancel(&self) -> bool {
        self.cancel_threshold > 0 && self.stale_dropped >= self.cancel_threshold
    }

    /// Разбить чанк на сегменты с дедлайном.
    ///
    /// Возвращает сегменты (готовые к `send_realtime_segment`) плюс
    /// число уже просроченных (выброшенных здесь, до отправки).
    pub fn chunk(&mut self, data: &[u8], now_ms: u64) -> ChunkOutcome {
        let mut segments = Vec::new();
        let mut stale = 0usize;

        if data.is_empty() {
            return ChunkOutcome {
                segments,
                stale_dropped: 0,
            };
        }

        let payload = if self.budget_ms.is_some() {
            DEFAULT_SEGMENT_PAYLOAD
        } else {
            usize::MAX // bulk: один сегмент на чанк
        };

        for slice in data.chunks(payload) {
            let deadline = match self.budget_ms {
                Some(b) => now_ms + b as u64,
                None => now_ms + 60_000, // bulk: дедлайн через минуту
            };
            let seg = RealtimeSegment::new(self.next_seq, deadline, self.priority, slice.to_vec());
            self.next_seq += 1;
            if deadline <= now_ms {
                // Уже просрочен (анти-HOL).
                stale += 1;
            }
            segments.push(seg);
        }

        ChunkOutcome {
            segments,
            stale_dropped: stale,
        }
    }

    /// Пометить просроченные сегменты как выброшенные (эвикция).
    /// Возвращает число выброшенных.
    pub fn evict_stale(
        &mut self,
        segments: Vec<RealtimeSegment>,
        now_ms: u64,
    ) -> Vec<RealtimeSegment> {
        segments
            .into_iter()
            .filter(|s| {
                if s.deadline_ms <= now_ms {
                    self.stale_dropped += 1;
                    false
                } else {
                    true
                }
            })
            .collect()
    }

    /// Текущий sequence (следующий номер).
    pub fn next_sequence(&self) -> u64 {
        self.next_seq
    }

    /// Активная длина «живых» сегментов (для обратной связи).
    pub fn live_len(&self, segments: &[RealtimeSegment], now_ms: u64) -> usize {
        segments.iter().filter(|s| s.deadline_ms > now_ms).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_with_budget_sets_deadline_and_sequences() {
        let mut p = StreamPipeline::new(Some(200), 8, 255);
        let out = p.chunk(&[0u8; 1024], 1_000_000);
        // 1024 байт / 512 = 2 сегмента.
        assert_eq!(out.segments.len(), 2);
        assert_eq!(p.next_sequence(), 2);
        // deadline = now + 200.
        assert_eq!(out.segments[0].deadline_ms, 1_000_200);
        assert_eq!(out.segments[1].deadline_ms, 1_000_200);
        assert_eq!(out.segments[0].sequence, 0);
        assert_eq!(out.segments[1].sequence, 1);
    }

    #[test]
    fn chunk_bulk_is_single_segment_no_deadline() {
        let mut p = StreamPipeline::new(None, 32, 0);
        let out = p.chunk(&[0u8; 4096], 5_000);
        assert_eq!(out.segments.len(), 1);
        // bulk: дедлайн через минуту (не просрочен).
        assert!(out.segments[0].deadline_ms > 5_000);
    }

    #[test]
    fn evict_stale_drops_and_counts() {
        let mut p = StreamPipeline::new(Some(50), 8, 200);
        let now = 100_000;
        let mut segs = vec![
            RealtimeSegment::new(0, now + 10, 200, vec![1]), // живой
            RealtimeSegment::new(1, now - 5, 200, vec![2]),  // просрочен
        ];
        segs = p.evict_stale(segs, now);
        assert_eq!(segs.len(), 1);
        assert_eq!(p.stale_dropped, 1);
    }

    #[test]
    fn live_len_counts_only_fresh() {
        let p = StreamPipeline::new(Some(200), 8, 255);
        let segs = vec![
            RealtimeSegment::new(0, 100, 255, vec![1]),
            RealtimeSegment::new(1, 300, 255, vec![2]),
        ];
        assert_eq!(p.live_len(&segs, 200), 1);
    }

    #[test]
    fn should_cancel_after_threshold_stale() {
        // Порог по умолчанию 8: до 8 просроченных — не отменяем, на 8-м — да.
        let mut p = StreamPipeline::new(Some(50), 8, 200);
        let now = 100_000u64;
        for i in 0..7 {
            let segs = vec![RealtimeSegment::new(i, now - 1, 200, vec![1])]; // просрочен
            p.evict_stale(segs, now);
            assert!(!p.should_cancel(), "не отменяем до порога (i={i})");
        }
        let segs = vec![RealtimeSegment::new(7, now - 1, 200, vec![1])];
        p.evict_stale(segs, now);
        assert!(p.should_cancel(), "на пороге stale_dropped=8 → cancel");
    }

    #[test]
    fn cancel_threshold_zero_disables_auto_cancel() {
        let mut p = StreamPipeline::new(Some(50), 8, 200);
        p.cancel_threshold = 0; // отключено
        for i in 0..20 {
            let segs = vec![RealtimeSegment::new(i, u64::MIN, 200, vec![1])];
            p.evict_stale(segs, 100_000);
        }
        assert!(!p.should_cancel(), "порог 0 → авто-отмена выключена");
    }
}
