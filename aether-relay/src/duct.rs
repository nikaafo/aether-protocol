//! # Lossy UDP Duct
//!
//! A "duct" is the connector on a *bad* network: it simulates the failures a
//! real noisy/satellite/mobile path shows (packet loss, variable delay,
//! reordering, duplication). Uses a **deterministic** split-mix64 stream so
//! tests and benches reproduce byte-for-byte across runs and machines.
//!
//! ```text
//!                     loss %      delay jitter     reorder
//!   ┌──────┐   ──►   ──────────────────────────   ──►   ┌──────┐
//!   │sender│         duct emulates the middle            │receiver│
//!   └──────┘                                            └──────┘
//! ```

/// конфигурация lossy-канала; доли инклюзивные в [0.0..1.0)
pub struct LossyUdpDuctConfig {
    /// доля кадров, теряемых при прохождении канала
    pub loss: f64,
    /// доля кадров, которые «перепрыгивают» вперед (вызовут reorder на receiver)
    pub reorder: f64,
    /// фиксированная задержка канала (мс)
    pub delay_ms: u64,
    /// seed детерминированного splitmix64-потока
    pub seed: u64,
}

/// lossy-канал: детерминированно моделирует потери/reorder/дубликаты
pub struct LossyUdpDuct {
    config: LossyUdpDuctConfig,
    state: u64,
}

/// Решение канала для одного кадра
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum DuctDecision {
    /// кадр теряется и не достигает receiver
    Drop = 0x00,
    /// кадр проходит с перестановкой (reorder)
    Reorder = 0x01,
    /// кадр проходит штатно
    Pass = 0x02,
    /// кадр проходит и продублирован (канал сыграл повтором)
    Duplicate = 0x03,
}

/// splitmix64: финальная перемешка одного 64-битного состояния
fn mix64(z: u64) -> u64 {
    // Перенос переполнения сужается до 64 бит — неотъемлемая часть splitmix64.
    let z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9u64);
    let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11ebu64);
    z ^ (z >> 31)
}

impl LossyUdpDuct {
    /// создать lossy-канал; seed определяет всю последующую последовательность
    pub fn new(config: LossyUdpDuctConfig) -> Self {
        let seed = config.seed;
        Self {
            config,
            state: seed,
        }
    }

    /// сырая доля [0.0..1.0) из детерминированного потока (24 бита верхней части)
    fn next_ratio(&mut self) -> f64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15u64);
        let mixed = mix64(self.state);
        let top = (mixed >> 40) as f64;
        top / 16_777_216.0f64
    }

    /// проходит ли кадр лось-фильтр (без учета reorder/дубликата)
    pub fn passes(&mut self) -> bool {
        self.next_ratio() >= self.config.loss
    }

    /// решение duct для одного кадра канала
    pub fn decide(&mut self) -> DuctDecision {
        let r = self.next_ratio();
        if r < self.config.loss {
            DuctDecision::Drop
        } else if r < (self.config.loss + self.config.reorder) {
            DuctDecision::Reorder
        } else if r < (self.config.loss + self.config.reorder + self.config.reorder) {
            DuctDecision::Duplicate
        } else {
            DuctDecision::Pass
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_given_seed() {
        // Одинаковый seed → ровно та же последовательность решений.
        let mut a = LossyUdpDuct::new(LossyUdpDuctConfig {
            loss: 0.3,
            reorder: 0.05,
            delay_ms: 20,
            seed: 42,
        });
        let mut b = LossyUdpDuct::new(LossyUdpDuctConfig {
            loss: 0.3,
            reorder: 0.05,
            delay_ms: 20,
            seed: 42,
        });
        for _ in 0..64 {
            assert_eq!(a.decide(), b.decide());
        }
    }

    #[test]
    fn loss_approx_matches_config() {
        // на 2000 кадров эмпирическая доля потерь близка к loss конфига.
        let mut d = LossyUdpDuct::new(LossyUdpDuctConfig {
            loss: 0.25,
            reorder: 0.10,
            delay_ms: 5,
            seed: 7,
        });
        let mut drops = 0;
        let n = 2000;
        for _ in 0..n {
            if d.decide() == DuctDecision::Drop {
                drops += 1;
            }
        }
        let ratio = drops as f64 / n as f64;
        assert!((ratio - 0.25).abs() < 0.05, "loss ratio={:.3}", ratio);
    }
}
