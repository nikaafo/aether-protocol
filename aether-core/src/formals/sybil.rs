//! # П3 — Self-sovereign identity без PKI: порог Sybil-резистентности
//!
//! Модель. Сеть маршрутизирует только к узлам, набравшим доверие `τ`
//! (`ReputationLedger`, `aether-core/src/reputation.rs`). Атакующий создаёт
//! новые личности дёшево (стоимость ключа `c`), но чтобы личность *приняли*,
//! ей нужно наработать доверие `τ` честными доставками. Каждая нечестная
//! доставка ловится с вероятностью `δ`.
//!
//! ```text
//! стоимость принятой личности:  c' = τ·c / (1 − δ)
//! выгода с одной личности:      V
//! атака невыгодна ⟺             V·(1 − δ) < τ·c
//! критический порог доверия:    τ* = V·(1 − δ) / c
//! ```
//!
//! Итоговый критерий сравнивает **отношение** `c'/c` с `V/c`:
//!
//! ```text
//! Sybil-резистентность ⟺ τ/(1 − δ) > V/c
//! ```
//!
//! Защита достигается не голосованием и не глобальным PKI, а **ценой
//! удостоверения**: достаточно высокий порог доверия делает массовое
//! создание личностей экономически бессмысленным.

/// Вердикт Sybil-модели.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SybilVerdict {
    /// Атака не окупается — сеть устойчива при данном пороге доверия.
    Resistant,
    /// Атака окупается — порог доверия ниже критического.
    Profitable,
    /// Экономические параметры некорректны (нулевая стоимость/выгода).
    Undefined,
}

/// Экономическая модель Sybil-атаки на self-sovereign identity.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SybilModel {
    /// Стоимость единицы доверия `c` (ресурс/время на честную доставку).
    pub unit_cost: f64,
    /// Выгода `V` за использование одной поддельной личности сетью.
    pub value_per_node: f64,
    /// Вероятность обнаружения нечестной доставки `δ`, `[0, 1)`.
    pub detection: f64,
    /// Вес усиления обнаружения при коллюзии: `δ_eff = δ + (1−δ)·f·weight`.
    pub collusion_detection_weight: f64,
}

impl Default for SybilModel {
    fn default() -> Self {
        Self {
            unit_cost: 1.0,
            value_per_node: 1.0,
            detection: 0.1,
            collusion_detection_weight: 0.5,
        }
    }
}

impl SybilModel {
    /// Модель с валидацией: `detection` клампится в `[0, 0.999]`,
    /// `collusion_detection_weight` — в `[0, 1]`, стоимости — в `≥ 0`.
    pub fn new(
        unit_cost: f64,
        value_per_node: f64,
        detection: f64,
        collusion_detection_weight: f64,
    ) -> Self {
        Self {
            unit_cost: unit_cost.max(0.0),
            value_per_node: value_per_node.max(0.0),
            detection: detection.clamp(0.0, 0.999),
            collusion_detection_weight: collusion_detection_weight.clamp(0.0, 1.0),
        }
    }

    /// Эффективное обнаружение для коллюзии с долей `colluding_fraction`.
    pub fn effective_detection(&self, colluding_fraction: f64) -> f64 {
        let f = colluding_fraction.clamp(0.0, 1.0);
        let delta = self.detection;
        (delta + (1.0 - delta) * f * self.collusion_detection_weight).clamp(0.0, 0.999)
    }

    /// Стоимость наработки доверия `τ` одной личностью: `τ·c / (1 − δ)`.
    pub fn cost_per_identity(&self, trust_required: f64) -> f64 {
        self.cost_per_identity_with(trust_required, self.detection)
    }

    /// То же, но с явным обнаружением (для коллюзии).
    pub fn cost_per_identity_with(&self, trust_required: f64, detection: f64) -> f64 {
        let tau = trust_required.max(0.0);
        let delta = detection.clamp(0.0, 0.999);
        tau * self.unit_cost / (1.0 - delta)
    }

    /// Стоимость атаки из `identities` личностей при пороге доверия `τ`.
    pub fn attack_cost(&self, identities: usize, trust_required: f64) -> f64 {
        self.cost_per_identity(trust_required) * identities as f64
    }

    /// Выгода атаки из `identities` личностей.
    pub fn attack_gain(&self, identities: usize) -> f64 {
        self.value_per_node * identities as f64
    }

    /// Отношение `c'/c` — во сколько раз удостоверение дороже нового ключа.
    pub fn cost_ratio(&self, trust_required: f64) -> f64 {
        self.cost_ratio_with(trust_required, self.detection)
    }

    /// Отношение `c'/c` при явном обнаружении (для коллюзии).
    pub fn cost_ratio_with(&self, trust_required: f64, detection: f64) -> f64 {
        if self.unit_cost <= 0.0 {
            return f64::INFINITY;
        }
        self.cost_per_identity_with(trust_required, detection) / self.unit_cost
    }

    /// Порог отношения `V / c` (нормализация выгоды по стоимости доверия).
    pub fn threshold_ratio(&self) -> f64 {
        if self.unit_cost <= 0.0 {
            return f64::INFINITY;
        }
        self.value_per_node / self.unit_cost
    }

    /// Критический порог доверия `τ* = V·(1 − δ)/c`.
    pub fn min_trust_threshold(&self) -> f64 {
        self.value_per_node * (1.0 - self.detection) / self.unit_cost.max(f64::MIN_POSITIVE)
    }

    /// Окупается ли атака при сетевом пороге доверия `τ`.
    pub fn attack_profitable(&self, trust_required: f64) -> bool {
        self.cost_ratio(trust_required) + 1e-12 < self.threshold_ratio()
    }

    /// Вердикт устойчивости при данном сетевом пороге доверия.
    pub fn verdict(&self, trust_required: f64) -> SybilVerdict {
        if self.unit_cost <= 0.0 || self.value_per_node <= 0.0 {
            return SybilVerdict::Undefined;
        }
        if self.attack_profitable(trust_required) {
            SybilVerdict::Profitable
        } else {
            SybilVerdict::Resistant
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn higher_trust_raises_attack_cost() {
        let model = SybilModel::default();
        assert!(model.attack_cost(10, 0.5) > model.attack_cost(10, 0.1));
    }

    #[test]
    fn threshold_separates_profitable_from_resistant() {
        let model = SybilModel::new(1.0, 1.0, 0.0, 0.5);
        let tau_star = model.min_trust_threshold();
        assert_eq!(model.verdict(tau_star * 2.0), SybilVerdict::Resistant);
        assert_eq!(model.verdict(tau_star * 0.5), SybilVerdict::Profitable);
    }

    #[test]
    fn collusion_increases_detection_and_cost() {
        let model = SybilModel::default();
        assert!(model.effective_detection(0.5) > model.effective_detection(0.0));
        let detected = model.effective_detection(0.5);
        // Коллюзия повышает обнаруживаемость, значит удостоверение дорожает:
        // c' = τ·c/(1 − δ) растёт с δ.
        assert!(model.cost_ratio_with(0.3, detected) > model.cost_ratio_with(0.3, model.detection));
    }
}
