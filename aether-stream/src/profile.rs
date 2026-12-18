//! Профили стриминга: CoS → `RealtimeStreamSpec` + `StreamingProfile`.
//!
//! В v0.2 класс обслуживания (CoS) переносится в канон SLA `SlaV0.2`
//! (`delivery_class` 1 байт + `budget_ms` 2 байта). Профиль связывает
//! бизнес-класс с параметрами realtime-потока.

use aether_core::realtime::{Priority, RealtimeStreamSpec};

/// Класс обслуживания (CoS) для realtime-стриминга.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CoS {
    /// Интерактивный LLM-чат: минимальная задержка, максимальный приоритет.
    Interactive = 6,
    /// Агент/инструмент: критично к бюджету, но терпит OOO окно.
    Agentic = 4,
    /// Фоновая доставка (bulk) — без бюджета.
    Bulk = 0,
}

impl CoS {
    pub fn priority(self) -> Priority {
        match self {
            CoS::Interactive => 255,
            CoS::Agentic => 200,
            CoS::Bulk => 0,
        }
    }

    pub fn default_budget_ms(self) -> Option<u16> {
        match self {
            CoS::Interactive => Some(200),
            CoS::Agentic => Some(400),
            CoS::Bulk => None,
        }
    }
}

/// Профиль realtime-стрима: CoS + явный бюджет + OOO-окно.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamingProfile {
    pub cos: CoS,
    /// Жёсткий бюджет на сегмент (мс). `None` = bulk (без дедлайна).
    pub budget_ms: Option<u16>,
    /// Partial-order окно (сколько OOO сегментов буферизовать).
    pub max_ooo: usize,
    /// Cancel token (детерминированный дефолт из core).
    pub cancel_token: u64,
}

impl StreamingProfile {
    /// Интерактивный LLM-чат: CoS=Interactive, бюджет 200 мс, OOO=8.
    pub fn chat_default() -> Self {
        Self {
            cos: CoS::Interactive,
            budget_ms: CoS::Interactive.default_budget_ms(),
            max_ooo: 8,
            cancel_token: 0xDEAD_BEEF,
        }
    }

    /// Агентный стриминг: CoS=Agentic, бюджет 400 мс.
    pub fn agent() -> Self {
        Self {
            cos: CoS::Agentic,
            budget_ms: CoS::Agentic.default_budget_ms(),
            max_ooo: 16,
            cancel_token: 0xCAFE_BABE,
        }
    }

    /// Фоновая (bulk): без бюджета.
    pub fn bulk() -> Self {
        Self {
            cos: CoS::Bulk,
            budget_ms: None,
            max_ooo: 32,
            cancel_token: 0xB01D_00EE,
        }
    }

    /// Преобразовать в spec realtime-потока v0.2.
    pub fn to_spec(&self) -> RealtimeStreamSpec {
        RealtimeStreamSpec {
            max_ooo: self.max_ooo,
            max_latency_ms: self.budget_ms.unwrap_or(2_000),
            cancel_token: self.cancel_token,
            erasure: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chat_profile_maps_to_critical_priority_with_budget() {
        let p = StreamingProfile::chat_default();
        assert_eq!(p.cos.priority(), 255);
        assert_eq!(p.budget_ms, Some(200));
        let spec = p.to_spec();
        assert_eq!(spec.max_latency_ms, 200);
        assert_eq!(spec.max_ooo, 8);
    }

    #[test]
    fn bulk_has_no_deadline() {
        let p = StreamingProfile::bulk();
        assert_eq!(p.budget_ms, None);
        assert_eq!(p.cos.priority(), 0);
        // bulk: max_latency_ms=2000 (≥1 сек, дедлайн большой).
        assert_eq!(p.to_spec().max_latency_ms, 2_000);
    }

    #[test]
    fn agent_profile_budget_is_half_second() {
        let p = StreamingProfile::agent();
        assert_eq!(p.budget_ms, Some(400));
        assert_eq!(p.cos.priority(), 200);
    }
}
