//! Aether-RS Path Supervisor (v0.2, Деталь ™3).
//!
//! Реализует *make-before-break* переключение между путями на основе
//! живой телеметрии (`PathTelemetry`) и репутации. Принцип работы —
//! классический цикл **Probe → Score → Decide → Act**:
//!
//! - **Probe**: периодически запрашиваем телеметрию пира (через
//!   `PathTelemetry` extension в `Ping`-пакетах).
//! - **Score**: каждому пути сопоставляем скалярный балл качества,
//!   учитывающий RTT, пропускную способность, потери и `anticipation_score`.
//! - **Decide**: если лучший путь доминирует с учётом *hysteresis*,
//!   эмитим `PathAction::Switch` (make-before-break: старый путь
//!   не выключается, пока новый не подтвердится).
//! - **Act**: `Drop` только для давно необновлявшихся путей.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::bayesian::PathBelief;
use crate::bayesian::ucb_score;
use crate::framing::PathTelemetryData;

/// Коэффициент exploration UCB1 (`C` в `C·√(ln(T)/n)`).
///
/// Регулирует баланс исследование/эксплуатация при выборе пути:
/// больше — чаще пробуются неизведанные пути, меньше — быстрее
/// конвергенция на лучшем известном.
const UCB_EXPLORATION: f64 = 1.5;

/// Синтетическое окно пакетов на одно наблюдение телеметрии.
///
/// `loss_rate_hpct` — это мгновенный процент потерь (доли от 0.01),
/// а не счётчик. Для сопряжённого байесовского обновления Beta-распределения
/// переводим его в пару (доставлено, потеряно) в фиксированном окне.
const TELEMETRY_WINDOW: u64 = 1000;

/// Идентификатор пути.
pub type PathId = u32;

/// Возможные действия supervisor над путями.
#[derive(Debug, Clone, PartialEq)]
pub enum PathAction {
    /// Ничего не делать — текущий primary подходит.
    Keep,
    /// Переключить primary-путь (`make_before_break` — старый путь
    /// становится резервным вместо немедленной смены).
    Switch { from: PathId, to: PathId, gain: f32 },
    /// Активировать ранее не-primary путь.
    Activate { path_id: PathId },
    /// Удалить (выключить) путь — он стареет или неиспользуем.
    Drop { path_id: PathId },
}

/// Вид одного пути в supervisor.
#[derive(Debug, Clone)]
pub struct PathView {
    pub id: PathId,
    /// Последняя телеметрия.
    pub telemetry: Option<PathTelemetryData>,
    /// Метка времени последнего обновления (wallclock `Instant`).
    pub last_update: Instant,
    /// Активен ли путь в данный момент.
    pub active: bool,
    /// Является ли путь primary.
    pub is_primary: bool,
    /// Вычисленный скалярный балл (UCB1 — кешируется на каждое обновление).
    pub score: f32,
    /// Байесовское убеждение о RTT/потерях пути (Aether-Math, модуль 2).
    pub belief: PathBelief,
    /// Число телеметрических наблюдений этого пути (`n` в UCB1).
    pub updates: u64,
}

impl PathView {
    pub fn new(id: PathId) -> Self {
        Self {
            id,
            telemetry: None,
            last_update: Instant::now(),
            active: true,
            is_primary: false,
            score: 0.0,
            belief: PathBelief::new(),
            updates: 0,
        }
    }

    /// Оценить свежесть телеметрии.
    pub fn is_stale(&self, now: Instant, staleness: Duration) -> bool {
        now.duration_since(self.last_update) > staleness
    }
}

/// Пороги и веса supervisor (v0.2 spec, Деталь ™3).
#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    /// Гистерезис: переключение, только если `gain > hysteresis`.
    pub hysteresis: f32,
    /// Таймаут свежести телеметрии; путь считается мёртвым.
    pub staleness: Duration,
    /// Веса для скоринга (доля, сумма ≈ 1.0).
    pub w_rtt: f32,
    pub w_bw: f32,
    pub w_loss: f32,
    pub w_anticipation: f32,
    /// Максимальная RTT для нормализации (мс).
    pub max_rtt_ms: f32,
    /// Максимальная BW для нормализации (kbps).
    pub max_bw_kbps: f32,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            hysteresis: 0.15,
            staleness: Duration::from_secs(3),
            w_rtt: 0.35,
            w_bw: 0.25,
            w_loss: 0.20,
            w_anticipation: 0.20,
            max_rtt_ms: 200.0,
            max_bw_kbps: 100_000.0,
        }
    }
}
/// Агрегатор состояния всех путей и принятия решений.
#[derive(Debug)]
pub struct PathSupervisor {
    paths: HashMap<PathId, PathView>,
    /// Текущий primary (None — пока нет назначенного).
    pub primary: Option<PathId>,
    config: SupervisorConfig,
    /// Статистика: число переключений.
    pub switches: u64,
    /// Сумма наблюдений по всем путям (`T` в UCB1).
    total_updates: u64,
}

impl PathSupervisor {
    pub fn new(config: SupervisorConfig) -> Self {
        Self {
            paths: HashMap::new(),
            primary: None,
            config,
            switches: 0,
            total_updates: 0,
        }
    }

    pub fn config(&self) -> &SupervisorConfig {
        &self.config
    }

    /// Зарегистрировать/обновить путь телеметрией.
    pub fn update(&mut self, path_id: PathId, telemetry: PathTelemetryData) {
        let view = self
            .paths
            .entry(path_id)
            .or_insert_with(|| PathView::new(path_id));
        view.telemetry = Some(telemetry.clone());
        view.last_update = Instant::now();

        // Байесовское обновление: телеметрия → (RTT, доставлено, потеряно).
        let loss_pct = (f64::from(telemetry.loss_rate_hpct) / 100.0).clamp(0.0, 100.0);
        let lost = ((loss_pct / 100.0) * TELEMETRY_WINDOW as f64).round() as u64;
        let delivered = TELEMETRY_WINDOW.saturating_sub(lost);
        view.belief
            .observe(u64::from(telemetry.rtt_us), delivered, lost);

        // UCB1: exploration-счётчики (T — глобальное, n — per-path).
        view.updates += 1;
        self.total_updates += 1;
        view.score = Self::ucb_ranking_score(view, self.total_updates);
    }

    /// Байесовский UCB1-балл пути.
    fn ucb_ranking_score(view: &PathView, total_updates: u64) -> f32 {
        let quality = view.belief.quality_estimate();
        let raw = ucb_score(quality, view.updates, total_updates, UCB_EXPLORATION);
        // Неизведанный путь (∞) приравниваем к максимальному баллу —
        // это выглядит как стремление исследовать его.
        if raw.is_infinite() {
            return 1.0 + UCB_EXPLORATION as f32;
        }
        (raw as f32).clamp(0.0, 1.0 + UCB_EXPLORATION as f32)
    }

    /// Сбросить путь (выключить).
    pub fn remove(&mut self, path_id: PathId) {
        if self.primary == Some(path_id) {
            self.primary = None;
        }
        self.paths.remove(&path_id);
    }

    /// Принять решение о пути (самый высокий балл — кандидат).
    pub fn decide(&mut self, now: Instant) -> Option<PathAction> {
        // 1. Выбросим устаревшие пути.
        let stale: Vec<PathId> = self
            .paths
            .iter()
            .filter_map(|(id, v)| {
                if v.active && v.is_stale(now, self.config.staleness) {
                    Some(*id)
                } else {
                    None
                }
            })
            .collect();
        for id in &stale {
            if let Some(v) = self.paths.get_mut(id) {
                v.active = false;
            }
            if self.primary == Some(*id) {
                self.primary = self
                    .paths
                    .iter()
                    .filter(|(_, v)| v.active)
                    .max_by(|(_, a), (_, b)| a.score.partial_cmp(&b.score).unwrap())
                    .map(|(id, _)| *id);
            }
        }

        // 2. Актуализируем UCB1-баллы: T глобальное растёт с каждым новым
        //    наблюдением любого пути, поэтому кеш мог устареть.
        for v in self.paths.values_mut() {
            if v.active {
                v.score = Self::ucb_ranking_score(v, self.total_updates);
            }
        }

        // 3. Выбираем лучший активный путь.
        let best: Option<(&PathId, &PathView)> = self
            .paths
            .iter()
            .filter(|(_, v)| v.active)
            .max_by(|(_, a), (_, b)| a.score.partial_cmp(&b.score).unwrap());

        let (best_id, best_view) = best?;

        let current_score = self
            .primary
            .and_then(|p| self.paths.get(&p))
            .map(|v| v.score)
            .unwrap_or(-1.0);

        let gain = best_view.score - current_score;

        // 3a. Switch / Activate, если выигрыш превышает гистерезис.
        if self.primary.is_none() || (gain > self.config.hysteresis) {
            let new_primary = *best_id;
            let action = match self.primary {
                Some(old) if old != *best_id => PathAction::Switch {
                    from: old,
                    to: *best_id,
                    gain,
                },
                _ => PathAction::Activate { path_id: *best_id },
            };
            self.switches += 1;
            self.primary = Some(new_primary);
            return Some(action);
        }

        if !stale.is_empty() {
            return Some(PathAction::Drop { path_id: stale[0] });
        }

        Some(PathAction::Keep)
    }

    pub fn paths(&self) -> impl Iterator<Item = &PathView> {
        self.paths.values()
    }

    pub fn path(&self, id: PathId) -> Option<&PathView> {
        self.paths.get(&id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn telemetry(rtt_ms: u32, bw_kbps: u32, loss_hpct: u16, ant: u8) -> PathTelemetryData {
        PathTelemetryData {
            rtt_us: rtt_ms * 1000,
            bandwidth_kbps: bw_kbps,
            loss_rate_hpct: loss_hpct,
            anticipation_score: ant,
        }
    }

    #[test]
    fn test_score_ranking() {
        let cfg = SupervisorConfig::default();
        let mut sup = PathSupervisor::new(cfg);
        // Path A: low RTT, high BW, no loss, strong anticipation.
        let a = telemetry(10, 50_000, 0, 250);
        // Path B: high RTT, low BW, 5% loss, weak anticipation.
        let b = telemetry(150, 1_000, 500, 20);
        sup.update(1, a);
        sup.update(2, b);
        // Первый выбор — лучший путь (Activate), хотя exploration-бонус одинаков.
        let action = sup.decide(Instant::now()).unwrap();
        assert!(
            matches!(action, PathAction::Activate { path_id: 1 }),
            "лучший путь должен побеждать: {action:?}"
        );
        assert_eq!(sup.primary, Some(1));
        let v = sup.path(1).unwrap();
        assert!(v.score > 0.0, "score должен быть ненулевым: {}", v.score);
    }

    #[test]
    fn test_make_before_break_switch() {
        let cfg = SupervisorConfig {
            hysteresis: 0.15,
            staleness: Duration::from_secs(30),
            ..Default::default()
        };
        let mut sup = PathSupervisor::new(cfg);

        // Initial path 1 — poor quality.
        sup.update(1, telemetry(180, 5_000, 100, 10));
        let action = sup.decide(Instant::now()).unwrap();
        assert!(matches!(action, PathAction::Activate { path_id: 1 }));
        assert_eq!(sup.primary, Some(1));

        // Path 2 appears — much better.
        sup.update(2, telemetry(20, 50_000, 0, 250));
        let action = sup.decide(Instant::now()).unwrap();
        match action {
            PathAction::Switch { from, to, gain } => {
                assert_eq!(from, 1);
                assert_eq!(to, 2);
                assert!(gain > 0.15);
            }
            other => panic!("expected Switch, got {other:?}"),
        }
        assert_eq!(sup.primary, Some(2));
        assert_eq!(sup.switches, 2);
    }

    #[test]
    fn test_keep_within_hysteresis() {
        let cfg = SupervisorConfig {
            hysteresis: 0.50, // жёсткий порог
            staleness: Duration::from_secs(30),
            ..Default::default()
        };
        let mut sup = PathSupervisor::new(cfg);

        sup.update(1, telemetry(50, 20_000, 0, 100));
        sup.decide(Instant::now()).unwrap();
        assert_eq!(sup.primary, Some(1));

        // Marginally better, but below hysteresis → Keep.
        sup.update(1, telemetry(48, 21_000, 0, 110));
        let action = sup.decide(Instant::now()).unwrap();
        assert!(matches!(action, PathAction::Keep));
    }

    #[test]
    fn test_drop_stale_path() {
        let cfg = SupervisorConfig {
            hysteresis: 0.15,
            staleness: Duration::from_millis(1),
            ..Default::default()
        };
        let mut sup = PathSupervisor::new(cfg);
        sup.update(1, telemetry(50, 10_000, 0, 100));
        sup.decide(Instant::now()).unwrap();

        std::thread::sleep(Duration::from_millis(2));
        // Fresh path 2; path 1 becomes stale.
        sup.update(2, telemetry(40, 12_000, 0, 100));
        let mut saw_drop = false;
        for _ in 0..4 {
            let action = match sup.decide(Instant::now()) {
                Some(a) => a,
                None => break,
            };
            if matches!(action, PathAction::Drop { .. }) {
                saw_drop = true;
                break;
            }
        }
        assert!(saw_drop, "stale path must be dropped eventually");
    }
}
