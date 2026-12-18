//! # П2 — Нижняя граница избыточности для анти-HOL-доставки
//!
//! Модель. Блок из `k` исходных символов защищён `r` избыточными
//! (erasure-код RS: восстановление при ≤ `r` потерях среди `n = k + r`).
//! Потери — независимые события с вероятностью `p`.
//!
//! ## Вероятности
//!
//! ```text
//! успех блока:  P(потерь ≤ r) = Σᵢ₌₀..ᵣ C(k+r, i)·p^i·(1−p)^(k+r−i)
//! провал:       failure_probability = 1 − успех
//! ```
//!
//! ## Результаты
//!
//! - [`success_probability`] / [`failure_probability`] — точная биномиальная
//!   свёртка (без аппроксимаций).
//! - [`r_min_exact`] — минимальный `r`, при котором `P(провала) ≤ ε`.
//! - [`r_min_bound`] — **замкнутая верхняя оценка** из неравенства Хёффдинга:
//!   `P(потерь > r) ≤ exp(−2(np − r)²/n)` ⟹ достаточно
//!   `r ≥ np + √(n·ln(1/ε)/2)` (решается итеративно, т.к. `n = k + r`).
//! - [`ErasureDeadlineModel`] — влияние дедлайна: за время `D` можно принять
//!   не более `slots = ⌊D / symbol_ms⌋` символов, поэтому избыточность сверх
//!   `slots − k` **не может помочь** в срок (обоснование anti-HOL:
//!   ретрансмиссия за дедлайном бесполезна, нужна избыточность внутри раунда).

/// Число сочетаний C(n, k) в f64 (n умеренные — до ~170).
fn binomial_coeff(n: usize, k: usize) -> f64 {
    if k > n {
        return 0.0;
    }
    let k = k.min(n - k);
    let mut acc = 1.0f64;
    for i in 0..k {
        acc *= (n - i) as f64 / (i + 1) as f64;
    }
    acc
}

/// Вероятность успешного восстановления блока `k + r` символов при
/// независимых потерях `p`: `P(потерь ≤ r)`.
pub fn success_probability(source_symbols: usize, redundancy: usize, loss: f64) -> f64 {
    let p = loss.clamp(0.0, 1.0);
    let n = source_symbols + redundancy;
    if n == 0 || redundancy >= n {
        return 1.0;
    }
    let q = 1.0 - p;
    let mut acc = 0.0f64;
    for i in 0..=redundancy {
        acc += binomial_coeff(n, i) * p.powi(i as i32) * q.powi((n - i) as i32);
    }
    acc.clamp(0.0, 1.0)
}

/// Вероятность провала блока: `1 − P(потерь ≤ r)`.
pub fn failure_probability(source_symbols: usize, redundancy: usize, loss: f64) -> f64 {
    (1.0 - success_probability(source_symbols, redundancy, loss)).clamp(0.0, 1.0)
}

/// Коэффициент избыточности `(k + r) / k`.
pub fn redundancy_factor(source_symbols: usize, redundancy: usize) -> f64 {
    if source_symbols == 0 {
        return 1.0;
    }
    (source_symbols + redundancy) as f64 / source_symbols as f64
}

/// Сколько символов можно принять в дедлайн (анти-HOL-раунд).
pub fn min_symbol_slots(deadline_ms: u32, symbol_time_ms: u32) -> usize {
    if symbol_time_ms == 0 {
        return 0;
    }
    (deadline_ms / symbol_time_ms) as usize
}

/// Минимальный `r` с `P(провала) ≤ eps` (точный поиск по биномиальной свёртке).
///
/// Возвращает `None`, если даже `r = 4k + 64` символов не дают нужной
/// вероятности (например, `p = 1` или `eps = 0` при `p > 0`).
pub fn r_min_exact(source_symbols: usize, loss: f64, eps: f64) -> Option<usize> {
    let eps = eps.clamp(0.0, 1.0);
    if eps >= 1.0 {
        return Some(0);
    }
    let limit = source_symbols.saturating_mul(4).saturating_add(64);
    (0..=limit).find(|&r| failure_probability(source_symbols, r, loss) <= eps)
}

/// Замкнутая верхняя оценка `r_min` по неравенству Хёффдинга.
///
/// `P(потерь > r) ≤ exp(−2(np − r)²/n)`, отсюда
/// `r ≥ np + √(n·ln(1/ε)/2)`, где `n = k + r`. Так как `n` зависит от `r`,
/// оценка ищется итеративно (неподвижная точка, сходится за ~10 шагов).
/// Возвращает действительную границу — округляйте вверх при применении.
pub fn r_min_bound(source_symbols: usize, loss: f64, eps: f64) -> f64 {
    let p = loss.clamp(0.0, 1.0);
    let eps = eps.clamp(1e-12, 1.0);
    if p <= 0.0 {
        return 0.0;
    }
    let ln_inv = (1.0 / eps).ln();
    let mut n = source_symbols as f64;
    let mut r = 0.0f64;
    for _ in 0..64 {
        r = n * p + (n * ln_inv / 2.0).sqrt();
        let next_n = source_symbols as f64 + r;
        if (next_n - n).abs() < 1e-9 {
            break;
        }
        n = next_n;
    }
    r.max(0.0)
}

/// Модель «erasure vs deadline»: связывает `k`, потери, допуск нарушения,
/// дедлайн и время символа в один предикат исполнимости.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ErasureDeadlineModel {
    /// Число исходных символов блока `k`.
    pub source_symbols: usize,
    /// Вероятность потери символа `p`.
    pub per_symbol_loss: f64,
    /// Допустимая доля провалов `ε`.
    pub violation_ratio: f64,
    /// Дедлайн доставки `D` (мс).
    pub deadline_ms: u32,
    /// Время передачи одного символа (мс).
    pub symbol_time_ms: u32,
}

impl ErasureDeadlineModel {
    /// Модель с валидацией (нулевые `k` и `symbol_time` клампятся в 1).
    pub fn new(
        source_symbols: usize,
        per_symbol_loss: f64,
        violation_ratio: f64,
        deadline_ms: u32,
        symbol_time_ms: u32,
    ) -> Self {
        Self {
            source_symbols: source_symbols.max(1),
            per_symbol_loss: per_symbol_loss.clamp(0.0, 1.0),
            violation_ratio: violation_ratio.clamp(0.0, 1.0),
            deadline_ms,
            symbol_time_ms: symbol_time_ms.max(1),
        }
    }

    /// Символов, укладывающихся в дедлайн.
    pub fn slots(&self) -> usize {
        min_symbol_slots(self.deadline_ms, self.symbol_time_ms)
    }

    /// Избыточность, которую физически можно «потратить» в срок.
    pub fn max_usable_redundancy(&self) -> usize {
        self.slots().saturating_sub(self.source_symbols)
    }

    /// Требуемая избыточность по вероятностной границе.
    pub fn required_redundancy(&self) -> Option<usize> {
        r_min_exact(
            self.source_symbols,
            self.per_symbol_loss,
            self.violation_ratio,
        )
    }

    /// Исполнимо ли обязательство: хватает и слотов, и избыточности (П2).
    pub fn feasible(&self) -> bool {
        self.slots() >= self.source_symbols
            && self
                .required_redundancy()
                .is_some_and(|r| r <= self.max_usable_redundancy())
    }
}

/// Дефицит избыточности адаптивного FEC относительно `r_min`.
///
/// Адаптивная формула (`aether-core/src/adaptive_fec.rs`):
/// `overhead = max_overhead·(1 − e^(−p/sensitivity))`.
/// Возвращает `None`, если адаптивной избыточности достаточно, иначе —
/// сколько символов не хватает. Честный инженерный критерий: показывает,
/// где дефолтные параметры FEC недодают избыточности.
pub fn adaptive_shortfall(
    source_symbols: usize,
    loss: f64,
    eps: f64,
    max_overhead: f64,
    sensitivity: f64,
) -> Option<usize> {
    let needed = r_min_exact(source_symbols, loss, eps)?;
    let sensitivity = sensitivity.max(1e-9);
    let p = loss.clamp(0.0, 1.0);
    // Верхняя граница 10.0 — санитарная: избыточность > 100% физически
    // допустима (SLA-класс), но бесконечной быть не должна.
    let overhead = max_overhead.clamp(0.0, 10.0) * (1.0 - (-p / sensitivity).exp());
    let provided = (source_symbols as f64 * overhead).floor().max(0.0) as usize;
    if provided >= needed {
        None
    } else {
        Some(needed - provided)
    }
}

/// Рекомендуемый `max_overhead` адаптивного FEC для достижения `r_min` (П2).
///
/// Практический вывод П2: дефолт `max_overhead = 0.5` калиброван на защиту
/// от потерь, а не на SLA-класс отказа блока. Функция возвращает минимальный
/// `max_overhead ≤ ceiling`, при котором адаптивная избыточность покрывает
/// `r_min`, с запасом в один символ (компенсация `floor` в адаптивной формуле).
///
/// `None`, если `r_min` не существует или требуемый `max_overhead > ceiling`.
pub fn recommended_overhead(
    source_symbols: usize,
    loss: f64,
    eps: f64,
    sensitivity: f64,
    ceiling: f64,
) -> Option<f64> {
    let needed = r_min_exact(source_symbols, loss, eps)?;
    let sensitivity = sensitivity.max(1e-9);
    let p = loss.clamp(0.0, 1.0);
    let shape = 1.0 - (-p / sensitivity).exp();
    if shape <= 0.0 || source_symbols == 0 {
        return None;
    }
    // +1 символ — запас на floor() в adaptive_shortfall.
    let required = (needed + 1) as f64 / source_symbols as f64;
    let overhead = required / shape;
    if overhead > ceiling {
        None
    } else {
        Some(overhead.max(0.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn success_probability_is_monotone_in_redundancy() {
        let k = 8;
        let mut prev = success_probability(k, 0, 0.1);
        for r in 1..=8 {
            let cur = success_probability(k, r, 0.1);
            assert!(cur >= prev - 1e-12);
            prev = cur;
        }
    }

    #[test]
    fn r_min_bound_is_conservative() {
        for &(k, p, eps) in &[(8usize, 0.05f64, 0.01f64), (16, 0.1, 0.001), (4, 0.2, 0.05)] {
            let exact = r_min_exact(k, p, eps).expect("feasible");
            let bound = r_min_bound(k, p, eps).ceil() as usize;
            assert!(
                bound >= exact,
                "bound {bound} < exact {exact} for k={k} p={p}"
            );
        }
    }

    #[test]
    fn deadline_caps_usable_redundancy() {
        // 100 мс, символ 10 мс, k = 8 → слотов 10, избыточность ≤ 2.
        let model = ErasureDeadlineModel::new(8, 0.05, 0.01, 100, 10);
        assert_eq!(model.slots(), 10);
        assert_eq!(model.max_usable_redundancy(), 2);
    }
}
