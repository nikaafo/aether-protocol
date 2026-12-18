//! # П1 — Теория подписанных обязательств доставки
//!
//! Формальная модель: обязательство исполнимо вдоль пути тогда и только
//! тогда, когда дедлайн покрывает накопленную задержку, а допустимые потери —
//! итоговую вероятность потери блока с учётом избыточности.
//!
//! ## Модель
//!
//! Путь — последовательность `k` участков (хопов). Хоп `i` имеет задержку
//! `d_i` мс и вероятность потери символа `l_i`. Блок защищён избыточностью
//! `r ≥ 1`.
//!
//! ```text
//! задержка:          D(k) = Σ d_i                       (хопы складываются)
//! потеря на хопе:    λ_i  = l_i^r                        (гибнет лишь при r потерях)
//! сквозная потеря:   Λ    = 1 − Π (1 − λ_i)              (нужен каждый хоп)
//! ```
//!
//! ## Теоремы (проверяются в `tests/formals_theorems.rs`)
//!
//! - **T1 (порог исполнимости):** `executable(spec, path, r) ⟺`
//!   `deadline(spec) ≥ D(k) ∧ loss(spec) ≥ Λ`.
//! - **T2 (замкнутость и ассоциативность композиции):** [`compose`] сворачивает
//!   цепочку в `ObligationSpec`, ассоциативен и не завышает гарантию:
//!   `compose(a,b).deadline ≥ max`, `compose(a,b).loss ≥ max`, `class = min`
//!   (принцип слабейшего звена).
//! - **T3 (монотонность по избыточности):** `r₁ ≤ r₂ ⟹ Λ(r₁) ≥ Λ(r₂)`.
//! - **T4 (нижняя граница избыточности):** замкнутая формула [`min_redundancy`].
//! - **T5 (каноничность):** [`canonical_chain`] даёт байт-стабильный SHA-256
//!   под доменом `AETHER-SLA-CHAIN-v1` — пригоден для подписи Ed25519.
//!
//! ## Связь с каноном `SlaV0.2`
//!
//! Поля [`ObligationSpec`] взаимно однозначно соответствуют полям канона
//! `SlaObligation` (см. `aether-transfer::sla`): `deadline_ms` — производная от
//! `deadline_secs`, `loss_pct` — поле потерь, `class` — `delivery_class`.
//! Композиция цепочки даёт обязательство над всей цепочкой, не меняя канон.

use sha2::{Digest, Sha256};

/// Доменный префикс канона цепочки обязательств (T5).
pub const SLA_CHAIN_DOMAIN: &[u8] = b"AETHER-SLA-CHAIN-v1";

/// Класс обслуживания — зеркалит поле `delivery_class` канона `SlaV0.2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum CoSClass {
    /// Максимум усилий, без гарантий.
    BestEffort = 0,
    /// Договорная гарантия доставки.
    Guaranteed = 1,
    /// Частичный порядок, дедлайн, drop-stale.
    Realtime = 2,
}

impl CoSClass {
    /// Разбор класса из байта канона.
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::BestEffort),
            1 => Some(Self::Guaranteed),
            2 => Some(Self::Realtime),
            _ => None,
        }
    }

    /// Байт для канона `SlaV0.2`.
    pub fn to_u8(self) -> u8 {
        self as u8
    }
}

/// Параметры одного участка пути.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HopParams {
    /// Задержка участка (мс).
    pub delay_ms: u32,
    /// Вероятность потери символа на участке, `[0, 1]`.
    pub loss: f64,
}

impl HopParams {
    /// Участок пути: задержка `delay_ms`, потери `loss` (клампятся в `[0,1]`).
    pub fn new(delay_ms: u32, loss: f64) -> Self {
        Self {
            delay_ms,
            loss: loss.clamp(0.0, 1.0),
        }
    }
}

/// Параметры пути — последовательность участков.
#[derive(Debug, Clone, PartialEq)]
pub struct PathParams {
    /// Участки в порядке прохождения.
    pub hops: Vec<HopParams>,
}

impl PathParams {
    /// Путь из явного списка участков.
    pub fn new(hops: Vec<HopParams>) -> Self {
        Self { hops }
    }

    /// Однородный путь: `count` участков с одинаковыми задержкой и потерями.
    pub fn uniform(count: usize, delay_ms: u32, loss: f64) -> Self {
        Self {
            hops: vec![HopParams::new(delay_ms, loss); count],
        }
    }

    /// Число участков `k`.
    pub fn hop_count(&self) -> usize {
        self.hops.len()
    }

    /// Накопленная задержка `D(k)` (мс).
    pub fn total_delay_ms(&self) -> u64 {
        self.hops.iter().map(|h| u64::from(h.delay_ms)).sum()
    }

    /// Сквозная потеря `Λ` при избыточности `r`.
    pub fn end_to_end_loss(&self, redundancy: f64) -> f64 {
        end_to_end_loss(self, redundancy)
    }
}

/// Сквозная потеря `Λ = 1 − Π (1 − l_i^r)`.
///
/// `redundancy` клампится снизу в `1.0`: избыточность меньше единицы
/// физически означает «меньше одной копии» и моделью не допускается.
pub fn end_to_end_loss(path: &PathParams, redundancy: f64) -> f64 {
    let r = redundancy.max(1.0);
    let mut survive = 1.0f64;
    for hop in &path.hops {
        // λ_i = l_i^r — потеря всех r независимых копий на участке.
        let hop_loss = hop.loss.clamp(0.0, 1.0).powf(r);
        survive *= 1.0 - hop_loss;
    }
    (1.0 - survive).clamp(0.0, 1.0)
}

/// Обязательство доставки (спецификация без подписи).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ObligationSpec {
    /// Дедлайн доставки (мс от старта).
    pub deadline_ms: u64,
    /// Допустимая доля потерянных блоков, `[0, 1]`.
    pub loss_pct: f64,
    /// Класс обслуживания (слабейшее звено цепочки).
    pub class: CoSClass,
}

impl ObligationSpec {
    /// Обязательство класса [`CoSClass::Guaranteed`].
    pub fn new(deadline_ms: u64, loss_pct: f64) -> Self {
        Self {
            deadline_ms,
            loss_pct: loss_pct.clamp(0.0, 1.0),
            class: CoSClass::Guaranteed,
        }
    }

    /// Обязательство с явным классом обслуживания.
    pub fn with_class(deadline_ms: u64, loss_pct: f64, class: CoSClass) -> Self {
        Self {
            deadline_ms,
            loss_pct: loss_pct.clamp(0.0, 1.0),
            class,
        }
    }
}

/// Порог исполнимости: минимальные требования, которые обязательство обязано
/// покрыть, чтобы быть исполнимым на данном пути (T1).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Threshold {
    /// Требуемое время доставки `D(k)` (мс).
    pub required_time_ms: u64,
    /// Требуемый допуск по потерям `Λ`.
    pub required_loss: f64,
}

/// Порог исполнимости для пути и избыточности (T1).
pub fn threshold(path: &PathParams, redundancy: f64) -> Threshold {
    Threshold {
        required_time_ms: path.total_delay_ms(),
        required_loss: end_to_end_loss(path, redundancy),
    }
}

/// Исполнимо ли обязательство на данном пути при данной избыточности (T1).
///
/// `executable(spec, path, r) ⟺ deadline ≥ D(k) ∧ loss_pct ≥ Λ`.
pub fn executable(spec: &ObligationSpec, path: &PathParams, redundancy: f64) -> bool {
    let t = threshold(path, redundancy);
    spec.deadline_ms >= t.required_time_ms && spec.loss_pct + 1e-12 >= t.required_loss
}

/// Композиция цепочки обязательств в одно (T2).
///
/// Дедлайны складываются, потери агрегируются как `1 − Π(1 − p_i)`,
/// класс берётся как слабейшее звено (`min`). Композиция ассоциативна
/// (с точностью до представления `f64`) и **не завышает** гарантию:
/// результат не строже ни одного из участников.
///
/// Возвращает `None` для пустой цепочки.
pub fn compose(specs: &[ObligationSpec]) -> Option<ObligationSpec> {
    let (first, rest) = specs.split_first()?;
    let mut out = *first;
    for spec in rest {
        out.deadline_ms = out.deadline_ms.saturating_add(spec.deadline_ms);
        let survive = (1.0 - out.loss_pct) * (1.0 - spec.loss_pct);
        out.loss_pct = (1.0 - survive).clamp(0.0, 1.0);
        out.class = out.class.min(spec.class);
    }
    Some(out)
}

/// Нижняя граница избыточности `r_min` (T4).
///
/// Решает `1 − (1 − l^r)^k ≤ loss_pct` относительно `r`:
///
/// ```text
/// r ≥ ln(1 − (1 − loss_pct)^(1/k)) / ln(l)
/// ```
///
/// Возвращает `None`, если обязательство неисполнимо ни при какой
/// избыточности (например, `l = 1` или `loss_pct = 0` при `l > 0`).
pub fn min_redundancy(loss: f64, loss_pct: f64, hops: usize) -> Option<f64> {
    let l = loss.clamp(0.0, 1.0);
    let eps = loss_pct.clamp(0.0, 1.0);
    if hops == 0 || eps >= 1.0 || l <= 0.0 {
        return Some(1.0);
    }
    if l >= 1.0 || eps <= 0.0 {
        return None;
    }
    let k = hops as f64;
    let inner = 1.0 - (1.0 - eps).powf(1.0 / k);
    if inner <= 0.0 {
        return Some(1.0);
    }
    let r = inner.ln() / l.ln();
    Some(r.max(1.0))
}

/// Канон цепочки обязательств (T5).
///
/// Байт-стабильный SHA-256 над доменом `AETHER-SLA-CHAIN-v1`, числом элементов
/// и упорядоченными полями (`deadline_ms` BE, `loss_pct` как IEEE-754 биты BE,
/// класс). Пригоден для подписи Ed25519 и интероп-векторов.
pub fn canonical_chain(specs: &[ObligationSpec]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(SLA_CHAIN_DOMAIN);
    hasher.update((specs.len() as u64).to_be_bytes());
    for spec in specs {
        hasher.update(spec.deadline_ms.to_be_bytes());
        hasher.update(spec.loss_pct.clamp(0.0, 1.0).to_bits().to_be_bytes());
        hasher.update([spec.class.to_u8()]);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executable_respects_both_conditions() {
        let path = PathParams::uniform(2, 40, 0.01);
        let ok = ObligationSpec::new(100, 0.02);
        assert!(executable(&ok, &path, 2.0));
        // Дедлайн меньше накопленной задержки — неисполнимо.
        let tight = ObligationSpec::new(50, 0.5);
        assert!(!executable(&tight, &path, 2.0));
        // Потери выше допустимых — неисполнимо.
        let lossy = ObligationSpec::new(100, 0.001);
        assert!(!executable(&lossy, &path, 1.0));
    }

    #[test]
    fn compose_is_sound_and_associative_enough() {
        let a = ObligationSpec::new(10, 0.01);
        let b = ObligationSpec::new(20, 0.02);
        let c = ObligationSpec::new(30, 0.03);
        let ab_c = compose(&[compose(&[a, b]).unwrap(), c]).unwrap();
        let a_bc = compose(&[a, compose(&[b, c]).unwrap()]).unwrap();
        assert_eq!(ab_c.deadline_ms, a_bc.deadline_ms);
        assert!((ab_c.loss_pct - a_bc.loss_pct).abs() < 1e-12);
        assert!(compose(&[]).is_none());
    }

    #[test]
    fn min_redundancy_is_sufficient() {
        let r = min_redundancy(0.05, 0.01, 3).expect("bound exists");
        let path = PathParams::uniform(3, 10, 0.05);
        assert!(end_to_end_loss(&path, r) <= 0.01 + 1e-9);
    }

    #[test]
    fn canonical_chain_is_deterministic() {
        let specs = [ObligationSpec::new(100, 0.02)];
        assert_eq!(canonical_chain(&specs), canonical_chain(&specs));
        assert_ne!(
            canonical_chain(&specs),
            canonical_chain(&[ObligationSpec::new(101, 0.02)])
        );
    }
}
