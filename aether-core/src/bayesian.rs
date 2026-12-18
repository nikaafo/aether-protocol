//! # Bayesian Path Belief (Aether-Math, модуль 2)
//!
//! Байесовская оценка качества пути через сопряжённые распределения и
//! **Upper Confidence Bound (UCB)** для выбора пути.
//!
//! ```text
//! RTT  → NormalDistribution (алгоритм Уэлфорда — онлайн μ/σ², без хранения выборки)
//! Loss → BetaDistribution   (сопряжённое априорное для биномиального процесса)
//! Score→ UCB1:  mean_reward + C * sqrt(ln(total_samples) / n_path)
//! ```
//!
//! UCB даёт теоретически обоснованный баланс **exploration/exploitation**:
//! неизвестный (малоизученный) путь получает бонус за неопределённость и со
//! временем либо подтверждается, либо отсеивается. Это заменяет ручную
//! настройку весов `w_rtt/w_bw/w_loss` классического скоринга на
//! самонастраивающуюся модель.

/// Бета-распределение для вероятности потери пакетов.
///
/// Обновление в замкнутой форме:
/// ```text
/// Beta(α, β) + (k успехов, n-k неудач) → Beta(α + (n-k), β + k)
/// ```
#[derive(Debug, Clone, Copy)]
pub struct BetaDistribution {
    /// α: число «успехов» (доставленных пакетов) + 1 (априор).
    pub alpha: f64,
    /// β: число «неудач» (потерянных пакетов) + 1 (априор).
    pub beta: f64,
}

impl BetaDistribution {
    /// Равномерное априорное распределение Beta(1, 1).
    pub fn uniform() -> Self {
        Self {
            alpha: 1.0,
            beta: 1.0,
        }
    }

    /// Обновить байесовское наблюдение.
    pub fn update(&mut self, delivered: u64, lost: u64) {
        self.alpha += delivered as f64;
        self.beta += lost as f64;
    }

    /// Математическое ожидание E[X] = α / (α + β).
    pub fn mean(&self) -> f64 {
        self.alpha / (self.alpha + self.beta)
    }

    /// Дисперсия Var[X] = αβ / ((α+β)² (α+β+1)).
    pub fn variance(&self) -> f64 {
        let s = self.alpha + self.beta;
        (self.alpha * self.beta) / (s * s * (s + 1.0))
    }

    /// Нижняя граница доверительного интервала (нормальная аппроксимация).
    pub fn confidence_lower(&self, z: f64) -> f64 {
        self.mean() - z * self.variance().sqrt()
    }

    /// Верхняя граница доверительного интервала.
    pub fn confidence_upper(&self, z: f64) -> f64 {
        self.mean() + z * self.variance().sqrt()
    }
}

/// Нормальное распределение RTT, обновляемое онлайн (алгоритм Уэлфорда).
///
/// ```text
/// δ = x - μ;  μ = μ + δ/n;  M2 = M2 + δ·(x - μ)
/// ```
#[derive(Debug, Clone, Copy)]
pub struct NormalDistribution {
    /// Текущее среднее μ.
    pub mean: f64,
    /// Накопленная сумма квадратов отклонений M2 = Σ(x-μ)².
    pub m2: f64,
    /// Число наблюдений.
    pub n: u64,
}

impl Default for NormalDistribution {
    fn default() -> Self {
        Self::new()
    }
}

impl NormalDistribution {
    pub fn new() -> Self {
        Self {
            mean: 0.0,
            m2: 0.0,
            n: 0,
        }
    }

    /// Обновить μ и M2 за O(1).
    pub fn update(&mut self, x: f64) {
        self.n += 1;
        let delta = x - self.mean;
        self.mean += delta / self.n as f64;
        self.m2 += delta * (x - self.mean);
    }

    /// Несмещённое стандартное отклонение (при n ≥ 2).
    pub fn std(&self) -> f64 {
        if self.n < 2 {
            return f64::INFINITY;
        }
        (self.m2 / (self.n - 1) as f64).sqrt()
    }

    /// Верхняя граница доверительного интервала.
    pub fn upper_confidence(&self, z: f64) -> f64 {
        self.mean + z * self.std()
    }
}
/// Байесовское «убеждение» о качестве одного пути.
#[derive(Debug, Clone)]
pub struct PathBelief {
    /// Распределение RTT.
    pub rtt: NormalDistribution,
    /// Распределение вероятности потери.
    pub loss_rate: BetaDistribution,
    /// Число наблюдений (пакетов), накопленное для этого пути.
    pub total_samples: u64,
}

impl Default for PathBelief {
    fn default() -> Self {
        Self::new()
    }
}

impl PathBelief {
    pub fn new() -> Self {
        Self {
            rtt: NormalDistribution::new(),
            loss_rate: BetaDistribution::uniform(),
            total_samples: 0,
        }
    }

    /// Наблюдение за путём: RTT + биномиальный исход (доставлено/потеряно).
    pub fn observe(&mut self, rtt_us: u64, delivered: u64, lost: u64) {
        self.rtt.update(rtt_us as f64);
        self.loss_rate.update(delivered, lost);
        self.total_samples += delivered + lost;
    }

    /// Оценка качества в 0..1 (выше = лучше), без exploration-бонуса.
    pub fn quality_estimate(&self) -> f64 {
        let rtt_score = if self.rtt.mean > 0.0 {
            (100_000.0 / self.rtt.mean).min(1.0) // 100 мс = эталон
        } else {
            1.0
        };
        let loss_score = 1.0 - self.loss_rate.mean();
        // RTT важнее потери для realtime-классов.
        rtt_score * 0.6 + loss_score * 0.4
    }
}

/// UCB1-балл пути: `quality + C * sqrt(ln(total_samples) / n_path)`.
///
/// Неизведанный путь (0 наблюдений) получает бесконечный балл —
/// принудительное исследование. По мере накопления данных бонус убывает,
/// и на первый план выходит реальное качество.
pub fn ucb_score(
    quality: f64,
    path_samples: u64,
    total_samples: u64,
    exploration_factor: f64,
) -> f64 {
    if path_samples == 0 {
        return f64::INFINITY;
    }
    let bonus = (exploration_factor * (total_samples as f64).ln() / path_samples as f64).sqrt();
    quality + bonus
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_beta_mean_converges() {
        let mut b = BetaDistribution::uniform();
        for _ in 0..100 {
            b.update(9, 1);
        }
        let m = b.mean();
        assert!(
            m > 0.85 && m < 0.95,
            "ожидалось ~0.9 после 100x Beta(9,1), got {m}"
        );
    }

    #[test]
    fn test_beta_variance_decreases_with_data() {
        let prior_var = BetaDistribution::uniform().variance();
        let mut b = BetaDistribution::uniform();
        for _ in 0..1000 {
            b.update(9, 1);
        }
        assert!(
            b.variance() < prior_var,
            "с данными дисперсия обязана убывать"
        );
    }

    #[test]
    fn test_welford_mean() {
        let mut n = NormalDistribution::new();
        for x in [10.0, 20.0, 30.0] {
            n.update(x);
        }
        assert!((n.mean - 20.0).abs() < 1e-9);
        assert!(
            (n.std() - 10.0).abs() < 0.01,
            "std of 10_20_30 = 10, got {}",
            n.std()
        );
    }

    #[test]
    fn test_ucb_explores_unknown_path() {
        let mut known = PathBelief::new();
        for _ in 0..100 {
            known.observe(10_000, 100, 0);
        }
        let unknown = PathBelief::new();
        let known_score = ucb_score(known.quality_estimate(), known.total_samples, 100, 2.0);
        let unknown_score = ucb_score(unknown.quality_estimate(), unknown.total_samples, 100, 2.0);
        assert!(
            unknown_score > known_score,
            "неизведанный путь должен получить exploration-бонус"
        );
    }

    #[test]
    fn test_quality_ranks_better_path() {
        let mut good = PathBelief::new();
        for _ in 0..50 {
            good.observe(10_000, 100, 0);
        }
        let mut bad = PathBelief::new();
        for _ in 0..50 {
            bad.observe(200_000, 80, 20); // 200 мс, 20% потерь
        }
        assert!(good.quality_estimate() > bad.quality_estimate());
    }
}
