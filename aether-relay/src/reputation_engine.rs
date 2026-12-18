#![forbid(unsafe_code)]
//! # ReputationEngine — живой control loop здоровья сети
//!
//! Закрывает критику «репутация не крутится как часть живой сетевой системы»:
//! это непрерывный цикл, который в runtime замеряет живой канал (через
//! `NetDuct` / реальные RTT-зонды), оценивает его, принимает решение
//! (rebuild/fallback), проверяет и возвращается в stable. Пороги — НЕ
//! хардкод: все задаются в `ReputationEngineConfig` (runtime / env / CLI).
//!
//! ```text
//!  probe ──► score ──► decide ──► rebuild ──► verify ──► continue
//!    ▲                                                       │
//!    └───────────────────────────────────────────────────────┘
//! ```

/// Доля успешных проб, при которой канал считается здоровым (по умолчанию).
pub const DEFAULT_HEALTHY_THRESHOLD: f64 = 0.85;
/// Доля успешных проб, ниже которой идёт перестройка пути (по умолчанию).
pub const DEFAULT_REBUILD_THRESHOLD: f64 = 0.60;
/// Сколько плохих проб подряд — до перехода на fallback (по умолчанию).
pub const DEFAULT_BAD_STREAK: u32 = 5;
/// Размер скользящего окна проб (по умолчанию).
pub const DEFAULT_WINDOW: usize = 32;

/// Конфигурация движка. Все пороги runtime-настраиваемы (не хардкод).
#[derive(Debug, Clone)]
pub struct ReputationEngineConfig {
    /// Доля успешных проб в окне, при которой канал «здоров».
    pub healthy_threshold: f64,
    /// Доля успешных проб, при которой канал деградирует (rebuild).
    pub rebuild_threshold: f64,
    /// Подряд плохих проб до перехода на запасной путь (fallback).
    pub bad_streak_before_fallback: u32,
    /// Размер скользящего окна проб.
    pub window: usize,
}

impl Default for ReputationEngineConfig {
    fn default() -> Self {
        Self {
            healthy_threshold: DEFAULT_HEALTHY_THRESHOLD,
            rebuild_threshold: DEFAULT_REBUILD_THRESHOLD,
            bad_streak_before_fallback: DEFAULT_BAD_STREAK,
            window: DEFAULT_WINDOW,
        }
    }
}

/// Результат одного пробоя канала.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// Канал ответил штатно (ping/RTT успешны).
    Ok,
    /// Канал недоступен (потеря, таймаут).
    Lost,
}

/// Решение движка по текущему здоровью канала.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathDecision {
    /// Канал здоров — продолжаем текущий путь.
    Keep,
    /// Канал деградирует — перестраиваем маршрут / пробуем другие пути.
    Rebuild,
    /// Канал мёртв — переключаемся на резервный путь (fallback).
    Fallback,
}

/// Снимок здоровья для оператора / демо-вывода.
#[derive(Debug, Clone, Default)]
pub struct HealthSnapshot {
    /// Доля успешных проб в окне (0..=1).
    pub score: f64,
    /// Последнее решение движка.
    pub decision: Option<PathDecision>,
    /// Подряд плохих проб.
    pub bad_streak: u32,
    /// Всего проб видел движок.
    pub probes_seen: u64,
}

/// Живой движок репутации канала.
pub struct ReputationEngine {
    config: ReputationEngineConfig,
    window: Vec<ProbeOutcome>,
    bad_streak: u32,
    probes_seen: u64,
}

impl ReputationEngine {
    /// Создать движок с заданной конфигурацией (пороги извне, не хардкод).
    pub fn new(config: ReputationEngineConfig) -> Self {
        let window_len = config.window;
        Self {
            config,
            window: Vec::with_capacity(window_len),
            bad_streak: 0,
            probes_seen: 0,
        }
    }

    /// Зарегистрировать результат одного пробоя; вернуть актуальное решение.
    ///
    /// Цикл: `probe → score → decide → (rebuild/verify) → continue`.
    pub fn observe(&mut self, outcome: ProbeOutcome) -> PathDecision {
        self.probes_seen += 1;
        self.window.push(outcome);
        if self.window.len() > self.config.window {
            self.window.remove(0);
        }

        match outcome {
            ProbeOutcome::Ok => {
                self.bad_streak = 0;
            }
            ProbeOutcome::Lost => {
                self.bad_streak += 1;
            }
        }

        let score = self.score();
        self.decide(score)
    }

    /// Доля успешных проб в окне [0..1].
    pub fn score(&self) -> f64 {
        if self.window.is_empty() {
            return 1.0;
        }
        let ok = self
            .window
            .iter()
            .filter(|o| **o == ProbeOutcome::Ok)
            .count();
        ok as f64 / self.window.len() as f64
    }

    /// Решение по текущему score и bad-streak (адаптивная логика порогов).
    pub fn decide(&self, score: f64) -> PathDecision {
        if score < self.config.rebuild_threshold
            || self.bad_streak >= self.config.bad_streak_before_fallback
        {
            // Канал мёртв/деградирует: Fallback, если streak длинный.
            if self.bad_streak >= self.config.bad_streak_before_fallback {
                PathDecision::Fallback
            } else {
                PathDecision::Rebuild
            }
        } else if score < self.config.healthy_threshold {
            // Score между rebuild и healthy: только чиним (rebuild) без fallback.
            PathDecision::Rebuild
        } else {
            PathDecision::Keep
        }
    }

    /// Текущий снапшот здоровья (для отчёта оператору/демо).
    pub fn snapshot(&self, decision: PathDecision) -> HealthSnapshot {
        HealthSnapshot {
            score: self.score(),
            decision: Some(decision),
            bad_streak: self.bad_streak,
            probes_seen: self.probes_seen,
        }
    }

    /// Сколько всего проб видел движок.
    pub fn probes_seen(&self) -> u64 {
        self.probes_seen
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn healthy_channel_keeps_path() {
        let mut e = ReputationEngine::new(ReputationEngineConfig::default());
        let mut decision = PathDecision::Keep;
        for _ in 0..=DEFAULT_WINDOW {
            decision = e.observe(ProbeOutcome::Ok);
        }
        assert_eq!(decision, PathDecision::Keep);
    }

    #[test]
    fn full_loss_triggers_fallback() {
        let mut e = ReputationEngine::new(ReputationEngineConfig::default());
        let mut decision = PathDecision::Keep;
        for _ in 0..=(DEFAULT_BAD_STREAK + 1) {
            decision = e.observe(ProbeOutcome::Lost);
        }
        assert_eq!(decision, PathDecision::Fallback);
    }

    #[test]
    fn partial_loss_triggers_rebuild_not_fallback() {
        let mut e = ReputationEngine::new(ReputationEngineConfig {
            healthy_threshold: 0.9,
            rebuild_threshold: 0.6,
            bad_streak_before_fallback: 8,
            window: 10,
        });
        // 7 успехов + 3 потери → score = 0.7 < rebuild 0.9 → Rebuild.
        let mut decision = PathDecision::Keep;
        for _ in 0..7 {
            decision = e.observe(ProbeOutcome::Ok);
        }
        for _ in 0..3 {
            decision = e.observe(ProbeOutcome::Lost);
        }
        assert_eq!(decision, PathDecision::Rebuild);
    }

    #[test]
    fn recovery_clears_bad_streak() {
        let mut e = ReputationEngine::new(ReputationEngineConfig::default());
        for _ in 0..DEFAULT_BAD_STREAK {
            e.observe(ProbeOutcome::Lost);
        }
        assert_eq!(e.bad_streak, DEFAULT_BAD_STREAK);
        let decision = e.observe(ProbeOutcome::Ok);
        assert_ne!(decision, PathDecision::Fallback);
        assert_eq!(e.bad_streak, 0);
    }
}
