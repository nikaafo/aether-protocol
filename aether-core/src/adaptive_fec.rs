//! # Adaptive FEC Rate (Aether-Math, модуль 4)
//!
//! Адаптивный коэффициент избыточности **forward error correction (FEC)**
//! по измеряемому уровню потерь.
//!
//! ```text
//! target_rate = C1 * (1 - exp(-loss / C2))
//!              ── приближение (C1=1): target_rate ≈ 1 - exp(-loss / C2)
//! избыточность  = сколько доп. пакетов добавить на каждый исходный
//! ```
//!
//! Логистическая зависимость даёт плавный, без ступенек, рост избыточности
//! при ухудшении сети и **не требует ручной настройки порогов**: мало
//! потерь → почти без FEC-оверхеда, высокая потери → агрессивный FEC.
//! Уровень потерь фильтруется скользящей средней (окно `loss_window`),
//! поэтому FEC не дёргается на одиночных потерях.

/// Возможные уровни избыточности FEC.
#[derive(Debug, Clone, Copy)]
pub enum FecLevel {
    /// Без избыточности.
    None,
    /// 1 избыточный пакет на группу (исправляет 1 потерю в группе).
    Medium,
    /// 2 избыточных пакета на группу.
    Strong,
}

/// Состояние адаптивного FEC.
#[derive(Debug, Clone)]
pub struct AdaptiveFec {
    /// Верхний предел избыточности (доля от базовой скорости).
    pub max_overhead: f64,
    /// Коэффициент чувствительности к потерям C2.
    pub loss_sensitivity: f64,
    /// Размер скользящего окна для сглаживания уровня потерь.
    pub loss_window: usize,
    /// Журнал последних `loss_window` наблюдений (true = доставлен, false = потеря).
    pub recent_losses: Vec<bool>,
    /// Текущий сглаженный уровень потерь в [0,1].
    pub smoothed_loss: f64,
}

impl Default for AdaptiveFec {
    fn default() -> Self {
        Self::new()
    }
}

impl AdaptiveFec {
    pub fn new() -> Self {
        Self {
            max_overhead: 0.5,
            loss_sensitivity: 0.3,
            loss_window: 32,
            recent_losses: Vec::new(),
            smoothed_loss: 0.0,
        }
    }

    /// Записать наблюдение за пакетом и пересчитать сглаженный уровень потерь.
    pub fn observe(&mut self, delivered: bool) {
        self.recent_losses.push(delivered);
        if self.recent_losses.len() > self.loss_window {
            self.recent_losses.remove(self.recent_losses.len() - 1); // удержание окна
        }
        self.recompute_smoothed();
    }

    /// Пакетное наблюдение: обновить уровень потерь заранее агрегированной
    /// вероятностью (например, из телеметрии пути). Заполняет скользящее
    /// окно бинаризованными событиями: `n_lost = round(loss·window)`.
    /// Позволяет прокидывать готовую статистику вместо потока пакетов.
    pub fn observe_ratio(&mut self, loss: f64) {
        let clamped = loss.clamp(0.0, 1.0);
        let w = self.loss_window.max(1);
        let n_lost = (clamped * w as f64).round() as usize;
        for i in 0..w {
            // true = доставлен, false = потеря (конвенция `observe`).
            let delivered = i >= n_lost;
            if self.recent_losses.len() < w {
                self.recent_losses.push(delivered);
            } else {
                self.recent_losses[i] = delivered;
            }
        }
        self.recompute_smoothed();
    }

    /// Пересчитать сглаженный уровень потерь по текущему окну.
    fn recompute_smoothed(&mut self) {
        if self.recent_losses.is_empty() {
            self.smoothed_loss = 0.0;
            return;
        }
        let lost = self.recent_losses.iter().filter(|d| !*d).count();
        self.smoothed_loss = lost as f64 / self.recent_losses.len() as f64;
    }

    /// Целевой коэффициент избыточности в [0, max_overhead]:
    /// ```text
    /// rate = max_overhead * (1 - exp(-smoothed_loss / loss_sensitivity))
    /// ```
    pub fn target_redundancy(&self) -> f64 {
        self.max_overhead * (1.0 - (-self.smoothed_loss / self.loss_sensitivity).exp())
    }

    /// Дискретный уровень FEC по целевому коэффициенту.
    pub fn level(&self) -> FecLevel {
        let r = self.target_redundancy();
        if r < 0.15 {
            FecLevel::None
        } else if r < 0.35 {
            FecLevel::Medium
        } else {
            FecLevel::Strong
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_smoothed_loss_averages() {
        let mut f = AdaptiveFec::new();
        f.observe(true);
        f.observe(false);
        f.observe(true);
        assert!((f.smoothed_loss - 1.0 / 3.0).abs() < 1e-9);
    }

    #[test]
    fn test_redundancy_grows_with_loss() {
        let mut low = AdaptiveFec::new();
        low.observe(true);
        let mut high = AdaptiveFec::new();
        high.observe(false);
        assert!(high.target_redundancy() > low.target_redundancy());
    }

    #[test]
    fn test_redundancy_within_bounds() {
        let mut f = AdaptiveFec::new();
        for _ in 0..64 {
            f.observe(false); // 100% потерь
        }
        let r = f.target_redundancy();
        assert!(r >= 0.0 && r <= f.max_overhead);
        assert!(f.smoothed_loss == 1.0);
    }

    #[test]
    fn test_window_bounds() {
        let mut f = AdaptiveFec::new();
        for _ in 0..200 {
            f.observe(true);
        }
        assert!(
            f.recent_losses.len() <= f.loss_window,
            "окно потерь не должно расти"
        );
        assert!(f.smoothed_loss == 0.0);
    }
}
