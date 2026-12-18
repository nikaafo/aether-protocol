//! # Anticipator (Aether-RS, модуль 3)
//!
//! **Предсказание деградации пути вместо реактивного восстановления.**
//!
//! Классика: «стало плохо → измерили → перестроились» (~380 мс).
//! Anticipator: «стало плохо + видим причину ЗАРАНЕЕ → уже перестроились».
//!
//! Источники предсказания (см. `spec/aether-rsli-00.md`):
//! 1. **L1** — потеря пакетов в окне 50–200 мс, тренд < −300 мс;
//! 2. **L2** — UE-мониторинг (RSRP/RSRQ) ниже порога → скоро обрыв;
//! 3. **Геолокация** — вход в туннель / граница покрытия;
//! 4. **История пути** — деградации в прошлом в этом месте/времени;
//! 5. **Пик нагрузки** — праздник, матч, массовые перемещения;
//! 6. **ML** (опционально) — K-фактор + гео вместо эвристик.
//!
//! Проактивные действия: параллельный путь, избыточность 1.2→1.8,
//! пре-ротация PQC-ключей, замена маршрута заранее.

/// Размер окна наблюдения за потерями (мс) — L1.
pub const L1_OBSERVATION_WINDOW_MS: u64 = 200;
/// Порог тренда ухудшения (мс) для срабатывания.
pub const L1_TREND_THRESHOLD_MS: i64 = 300;
/// Гистерезис: минимум наблюдений L1 в окне для срабатывания.
pub const HYSTERESIS_OBSERVATIONS: usize = 2;

/// Тип источника сигнала для Anticipator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignalSource {
    /// L1: статистика потерь на канале (пакеты/мс).
    L1,
    /// L2: сигнал UE (RSRP/RSRQ для мобильных сетей).
    L2Radio,
    /// Геолокация (координаты, зона покрытия, туннель).
    Geo,
    /// Историческая модель (время/место с прошлыми деградациями).
    History,
    /// Прогноз нагрузки (пики: праздник, матч и т.п.).
    LoadForecast,
    /// Модель ML (обученная на K-факторе + гео).
    MlModel,
}

impl SignalSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::L1 => "l1",
            Self::L2Radio => "l2",
            Self::Geo => "geo",
            Self::History => "history",
            Self::LoadForecast => "load",
            Self::MlModel => "ml",
        }
    }
}

/// Показания одного источника предсказания.
#[derive(Debug, Clone)]
pub struct SignalReading {
    /// Источник.
    pub source: SignalSource,
    /// Оценка вероятности деградации (0.0–1.0).
    pub score: f64,
    /// Момент наблюдения (Unix ms).
    pub timestamp_ms: u64,
    /// Доверие к показанию (0.0–1.0).
    pub confidence: f64,
}

/// Проактивное действие, выполняемое стеком при срабатывании.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnticipatorAction {
    /// Подключить/усилить параллельный путь (Fabric).
    SpawnParallelPath,
    /// Поднять избыточность erasure (1.2 → 1.8).
    RaiseRedundancy,
    /// Пре-ротировать PQC-ключи (новый handshake).
    PreRotateKeys,
    /// Заменить маршрут сегмента заранее.
    Reroute,
}

/// Действия по умолчанию на каждый источник (из спецификации).
fn default_actions_for(source: SignalSource) -> &'static [AnticipatorAction] {
    match source {
        SignalSource::L1 => &[
            AnticipatorAction::RaiseRedundancy,
            AnticipatorAction::SpawnParallelPath,
        ],
        SignalSource::L2Radio => &[
            AnticipatorAction::SpawnParallelPath,
            AnticipatorAction::Reroute,
        ],
        SignalSource::Geo => &[
            AnticipatorAction::Reroute,
            AnticipatorAction::SpawnParallelPath,
        ],
        SignalSource::History => &[AnticipatorAction::RaiseRedundancy],
        SignalSource::LoadForecast => &[AnticipatorAction::SpawnParallelPath],
        SignalSource::MlModel => &[
            AnticipatorAction::RaiseRedundancy,
            AnticipatorAction::PreRotateKeys,
        ],
    }
}

/// Результат срабатывания Anticipator.
#[derive(Debug, Clone)]
pub struct AnticipationOutcome {
    /// Источник, вызвавший срабатывание.
    pub source: SignalSource,
    /// Взвешенный комбинированный score (0.0–1.0).
    pub score: f64,
    /// Действия, которые нужно выполнить.
    pub actions: Vec<AnticipatorAction>,
    /// Локальное время срабатывания (ms).
    pub at_ms: u64,
}

/// Накопитель сигналов и эмиттер проактивных действий.
#[derive(Debug, Clone)]
pub struct Anticipator {
    /// Порог срабатывания (0.0–1.0).
    threshold: f64,
    /// Веса источников.
    weights: std::collections::HashMap<SignalSource, f64>,
    /// История наблюдений (взвешивание в скользящем окне).
    observations: Vec<SignalReading>,
    /// Индикатор раннего предупреждения.
    warned: bool,
}

impl Default for Anticipator {
    fn default() -> Self {
        Self::new(0.55)
    }
}

impl Anticipator {
    /// Создать Anticipator с порогом срабатывания.
    ///
    /// # Panics
    /// Паникует, если `threshold` вне 0.0..=1.0.
    pub fn new(threshold: f64) -> Self {
        assert!(
            (0.0..=1.0).contains(&threshold),
            "Anticipator threshold должен быть в 0.0..=1.0, получил {threshold}"
        );
        let mut weights = std::collections::HashMap::new();
        weights.insert(SignalSource::L1, 0.35);
        weights.insert(SignalSource::L2Radio, 0.25);
        weights.insert(SignalSource::Geo, 0.20);
        weights.insert(SignalSource::History, 0.10);
        weights.insert(SignalSource::LoadForecast, 0.05);
        weights.insert(SignalSource::MlModel, 0.30);
        Self {
            threshold,
            weights,
            observations: Vec::new(),
            warned: false,
        }
    }

    /// Установить вес источника.
    pub fn set_weight(&mut self, source: SignalSource, weight: f64) {
        self.weights.insert(source, weight);
    }

    /// Зарегистрировать показание. Возвращает действия, если порог пройден
    /// с гистерезисом по L1.
    pub fn observe(&mut self, reading: SignalReading, now_ms: u64) -> Option<AnticipationOutcome> {
        let source = reading.source;
        self.observations.push(reading);
        self.observations
            .retain(|o| now_ms.saturating_sub(o.timestamp_ms) <= 60_000);

        let score = self.weighted_score();
        if score < self.threshold {
            return None;
        }

        // Гистерезис — только для шумного L1-канала: дискретные сигналы
        // (гео, L2, история, прогноз нагрузки, ML) срабатывают сразу.
        if source == SignalSource::L1 {
            let l1_count = self
                .observations
                .iter()
                .filter(|o| o.source == SignalSource::L1)
                .count();
            if l1_count < HYSTERESIS_OBSERVATIONS {
                return None;
            }
        }

        self.warned = true;
        Some(AnticipationOutcome {
            source,
            score,
            actions: default_actions_for(source).to_vec(),
            at_ms: now_ms,
        })
    }

    /// Взвешенная сумма показаний с учётом доверия.
    pub fn weighted_score(&self) -> f64 {
        if self.observations.is_empty() {
            return 0.0;
        }
        let mut total = 0.0;
        let mut weight_sum = 0.0;
        for o in &self.observations {
            let w = self.weights.get(&o.source).copied().unwrap_or(0.1);
            total += o.score * o.confidence * w;
            weight_sum += w * o.confidence;
        }
        if weight_sum == 0.0 {
            0.0
        } else {
            total / weight_sum
        }
    }

    /// Порог.
    pub fn threshold(&self) -> f64 {
        self.threshold
    }

    /// Был ли зафиксирован сигнал предупреждения.
    pub fn warned(&self) -> bool {
        self.warned
    }

    /// Сброс состояния предупреждения.
    pub fn reset_warning(&mut self) {
        self.warned = false;
        self.observations.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reading(source: SignalSource, score: f64, confidence: f64, ts: u64) -> SignalReading {
        SignalReading {
            source,
            score,
            timestamp_ms: ts,
            confidence,
        }
    }

    #[test]
    fn test_no_trigger_below_threshold() {
        let mut ant = Anticipator::new(0.7);
        let outcome = ant.observe(reading(SignalSource::Geo, 0.4, 1.0, 0), 0);
        assert!(outcome.is_none());
        assert!(!ant.warned());
    }

    #[test]
    fn test_trigger_on_strong_l1_with_hysteresis() {
        let mut ant = Anticipator::new(0.5);
        // Два L1-наблюдения высокого скора — гистерезис и порог пройдены.
        let o1 = ant.observe(reading(SignalSource::L1, 0.9, 1.0, 0), 0);
        assert!(
            o1.is_none(),
            "один L1-сигнал не должен срабатывать (гистерезис)"
        );
        let o2 = ant.observe(reading(SignalSource::L1, 0.9, 1.0, 100), 100);
        assert!(o2.is_some());
        let outcome = o2.unwrap();
        assert_eq!(outcome.source, SignalSource::L1);
        assert!(
            outcome
                .actions
                .contains(&AnticipatorAction::RaiseRedundancy)
        );
        assert!(ant.warned());
    }

    #[test]
    fn test_geo_trigger_reroute_and_spawn() {
        let mut ant = Anticipator::new(0.4);
        // Гео-сигнал о входе в туннель, плюс L1 достаточно для гистерезиса.
        ant.observe(reading(SignalSource::L1, 0.8, 1.0, 0), 0);
        let o = ant.observe(reading(SignalSource::Geo, 0.9, 1.0, 100), 100);
        let outcome = o.expect("geo-сигнал должен сработать");
        assert!(outcome.actions.contains(&AnticipatorAction::Reroute));
        assert!(
            outcome
                .actions
                .contains(&AnticipatorAction::SpawnParallelPath)
        );
    }

    #[test]
    fn test_weighted_score_averaging() {
        let mut ant = Anticipator::new(1.0); // не сработает
        ant.observe(reading(SignalSource::L1, 0.0, 1.0, 0), 0);
        ant.observe(reading(SignalSource::L1, 1.0, 1.0, 100), 100);
        // Средний score между 0 и 1 (взвешенный L1 (0.35)).
        let s = ant.weighted_score();
        assert!((0.0..1.0).contains(&s), "score = {s}");
    }

    #[test]
    fn test_low_confidence_reduces_trigger() {
        let mut ant = Anticipator::new(0.8);
        // Высокий балл, но нулевое доверие → не сработает.
        ant.observe(reading(SignalSource::L1, 1.0, 0.0, 0), 0);
        ant.observe(reading(SignalSource::L1, 1.0, 0.0, 100), 100);
        assert!(
            ant.observe(reading(SignalSource::L1, 1.0, 0.0, 200), 200)
                .is_none()
        );
        assert!(!ant.warned());
    }

    #[test]
    fn test_reset_warning() {
        let mut ant = Anticipator::new(0.0);
        ant.observe(reading(SignalSource::L1, 0.9, 1.0, 0), 0);
        ant.observe(reading(SignalSource::L1, 0.9, 1.0, 100), 100);
        assert!(ant.warned());
        ant.reset_warning();
        assert!(!ant.warned());
        assert_eq!(ant.weighted_score(), 0.0);
    }

    #[test]
    fn test_threshold_zero_always_warns_with_enough_l1() {
        let mut ant = Anticipator::new(0.0);
        // Первое L1-наблюдение держит гистерезис, второе проходит.
        assert!(
            ant.observe(reading(SignalSource::L1, 0.1, 1.0, 0), 0)
                .is_none(),
            "одно наблюдение не должно срабатывать (гистерезис)"
        );
        assert!(
            ant.observe(reading(SignalSource::L1, 0.1, 1.0, 10), 10)
                .is_some()
        );
    }

    #[test]
    #[should_panic]
    fn test_invalid_threshold_panics() {
        let _ = Anticipator::new(1.5);
    }
}
