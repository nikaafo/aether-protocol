//! # Fabric Multi-Path (Aether-RS, модуль 2)
//!
//! Планировщик одновременной передачи через **2–4 пути** (Wi-Fi, 5G, Starlink,
//! соседний repeater). Отличается от классики (SCTP/MPTCP «выбери один лучший и
//! переключайся») тем, что **fabric держит пути параллельно всегда**:
//!
//! ```text
//! SCTP / MPTCP              Fabric Multi-Path
//! выбирает 1 лучший путь    держит 2–4 одновременно
//! переключение пути         переключение не нужно (все пути уже идут)
//! потеря пути → retransmit  потеря пути → erasure через другие пути
//! ```
//!
//! Правило распределения (см. `spec/aether-rsli-00.md`):
//!
//! ```text
//! ключевые (critical)   → дублируются на ≥2 пути
//! остальные             → распределяются взвешенно по путям
//! приёмник              → собирает и отбрасывает дубли
//! ```

use crate::error::{Error, Result};

/// Максимум одновременных путей в fabric (спецификация Aether-RS).
pub const FABRIC_MAX_PATHS: usize = 4;
/// Минимум путей для активации fabric.
pub const FABRIC_MIN_PATHS: usize = 2;

/// Состояние одного пути для планировщика.
#[derive(Debug, Clone)]
pub struct FabricPath {
    /// Идентификатор пути.
    pub id: u8,
    /// Вес (пропускная способность / устойчивость). Больше — приоритетнее.
    pub weight: f64,
    /// Оценка потерь (0.0–1.0), фактор штрафа.
    pub loss_rate: f64,
}

impl FabricPath {
    /// Эффективный вес с учётом потерь.
    pub fn effective_weight(&self) -> f64 {
        let loss_penalty = (1.0 - self.loss_rate).max(0.01);
        self.weight * loss_penalty
    }
}

/// Назначение одного символа на путь.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolAllocation {
    /// Назначенный путь.
    pub path_id: u8,
    /// Индекс символа в erasure-блоке.
    pub symbol_index: u8,
    /// Критический символ (дублируется).
    pub critical: bool,
}

/// План распределения fabric.
#[derive(Debug, Clone, Default)]
pub struct FabricPlan {
    /// Все назначения.
    pub allocations: Vec<SymbolAllocation>,
}

impl FabricPlan {
    /// Сколько символов назначено на путь.
    pub fn count_on(&self, path_id: u8) -> usize {
        self.allocations
            .iter()
            .filter(|a| a.path_id == path_id)
            .count()
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Планировщик
// ────────────────────────────────────────────────────────────────────────────

/// Планировщик fabric: взвешенно распределяет символы между путями,
/// дублирует критические на второй лучший путь.
#[derive(Debug, Clone)]
pub struct FabricPlanner {
    /// Максимальное число одновременных путей (2–4).
    max_paths: usize,
}

impl Default for FabricPlanner {
    fn default() -> Self {
        Self {
            max_paths: FABRIC_MAX_PATHS,
        }
    }
}

impl FabricPlanner {
    /// Создать планировщик. `max_paths` ограничен диапазоном [FABRIC_MIN_PATHS, FABRIC_MAX_PATHS].
    pub fn new(max_paths: usize) -> Result<Self> {
        if !(FABRIC_MIN_PATHS..=FABRIC_MAX_PATHS).contains(&max_paths) {
            return Err(Error::InvalidState(format!(
                "FabricPlanner: max_paths должен быть {FABRIC_MIN_PATHS}..={FABRIC_MAX_PATHS}"
            )));
        }
        Ok(Self { max_paths })
    }

    /// Максимальное число путей.
    pub fn max_paths(&self) -> usize {
        self.max_paths
    }

    /// Распределить символы erasure-блока по путям.
    ///
    /// `symbols` — индексы всех символов блока (0..N);
    /// `paths` — известные пути (не более `max_paths`);
    /// `critical` — индексы ключевых символов (control-кадры), дублируются.
    pub fn plan(
        &self,
        symbols: &[u8],
        paths: &[FabricPath],
        critical: &[u8],
    ) -> Result<FabricPlan> {
        if paths.is_empty() {
            return Err(Error::InvalidState(
                "FabricPlanner::plan требует хотя бы один путь".into(),
            ));
        }
        if paths.len() > self.max_paths {
            return Err(Error::InvalidState(format!(
                "FabricPlanner: путей больше максимума ({} > {})",
                paths.len(),
                self.max_paths
            )));
        }

        // Устойчивые пути — первыми.
        let mut sorted = paths.to_vec();
        sorted.sort_by(|a, b| b.effective_weight().total_cmp(&a.effective_weight()));

        let mut allocations = Vec::with_capacity(symbols.len());
        let mut load = vec![0usize; sorted.len()];
        for &sym in symbols {
            let idx = Self::least_loaded_index(&sorted, &load);
            allocations.push(SymbolAllocation {
                path_id: sorted[idx].id,
                symbol_index: sym,
                critical: false,
            });
            load[idx] += 1;
        }

        // Критические символы — на второй лучший путь (дубль).
        if !critical.is_empty() && sorted.len() >= 2 && symbols.len() >= critical.len() {
            let dup_path = sorted[1].id;
            for &c in critical {
                allocations.push(SymbolAllocation {
                    path_id: dup_path,
                    symbol_index: c,
                    critical: true,
                });
            }
        }

        Ok(FabricPlan { allocations })
    }

    /// Индекс пути с минимальной нагрузкой на единицу эффективного веса
    /// (взвешенное справедливое распределение). При равном отношении
    /// нагрузка/вес приоритет у более устойчивого пути.
    fn least_loaded_index(paths: &[FabricPath], load: &[usize]) -> usize {
        (0..paths.len())
            .min_by(|&a, &b| {
                let ra = load[a] as f64 / paths[a].effective_weight();
                let rb = load[b] as f64 / paths[b].effective_weight();
                ra.total_cmp(&rb).then_with(|| {
                    paths[b]
                        .effective_weight()
                        .total_cmp(&paths[a].effective_weight())
                })
            })
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(id: u8, weight: f64, loss: f64) -> FabricPath {
        FabricPath {
            id,
            weight,
            loss_rate: loss,
        }
    }

    #[test]
    fn test_valid_path_count() {
        assert!(FabricPlanner::new(1).is_err());
        assert!(FabricPlanner::new(2).is_ok());
        assert!(FabricPlanner::new(4).is_ok());
        assert!(FabricPlanner::new(5).is_err());
    }

    #[test]
    fn test_every_symbol_allocated() {
        let planner = FabricPlanner::new(3).unwrap();
        let symbols: Vec<u8> = (0..24).collect();
        let paths = vec![path(1, 1.0, 0.01), path(2, 0.9, 0.02), path(3, 0.7, 0.05)];
        let plan = planner.plan(&symbols, &paths, &[]).unwrap();
        assert_eq!(plan.allocations.len(), symbols.len());
        for p in [1u8, 2, 3] {
            assert!(plan.count_on(p) > 0, "путь {p} не получил символов");
        }
    }

    #[test]
    fn test_critical_symbols_duplicated() {
        let planner = FabricPlanner::new(4).unwrap();
        let symbols: Vec<u8> = (0..20).collect();
        let paths = vec![path(1, 1.0, 0.01), path(2, 0.9, 0.02), path(3, 0.7, 0.05)];
        let plan = planner.plan(&symbols, &paths, &[0, 1, 2]).unwrap();
        for crit in [0u8, 1, 2] {
            let copies: Vec<_> = plan
                .allocations
                .iter()
                .filter(|a| a.symbol_index == crit)
                .collect();
            assert!(copies.len() >= 2, "критический {crit} должен дублироваться");
            assert!(copies.iter().any(|a| a.critical));
        }
    }

    #[test]
    fn test_loss_of_whole_path_still_recovers() {
        // K=16, N=26 (R≈1.6), 3 пути. Потеря целого пути не должна уронить
        // количество принятых символов ниже K.
        let planner = FabricPlanner::new(3).unwrap();
        let symbols: Vec<u8> = (0..26).collect();
        let paths = vec![path(1, 1.0, 0.01), path(2, 0.9, 0.02), path(3, 0.7, 0.3)];
        let plan = planner.plan(&symbols, &paths, &[0, 1, 2, 3]).unwrap();

        let lost_uniq: std::collections::HashSet<u8> =
            plan.allocations.iter().map(|a| a.symbol_index).collect();
        // Дубли критических не могут создать больше уникальных символов.
        assert!(!lost_uniq.is_empty());

        // Худший вариант: выкидываем самый загруженный путь.
        let mut paths_load: Vec<(u8, usize)> =
            [1u8, 2, 3].iter().map(|&p| (p, plan.count_on(p))).collect();
        paths_load.sort_by_key(|(_, c)| *c);
        let (lost_path, _) = paths_load.last().copied().unwrap();

        let survived: std::collections::HashSet<u8> = plan
            .allocations
            .iter()
            .filter(|a| a.path_id != lost_path)
            .map(|a| a.symbol_index)
            .collect();
        assert!(
            survived.len() >= 16,
            "после потери пути {lost_path} выжило только {}",
            survived.len()
        );
    }

    #[test]
    fn test_bad_path_gets_fewer_symbols() {
        let planner = FabricPlanner::new(2).unwrap();
        let symbols: Vec<u8> = (0..40).collect();
        let paths = vec![path(1, 1.0, 0.6), path(2, 1.0, 0.05)];
        let plan = planner.plan(&symbols, &paths, &[]).unwrap();
        assert!(
            plan.count_on(1) < plan.count_on(2),
            "плохой путь получил {} vs {}",
            plan.count_on(1),
            plan.count_on(2)
        );
    }

    #[test]
    fn test_plan_rejects_too_many_paths() {
        let planner = FabricPlanner::new(3).unwrap();
        let symbols: Vec<u8> = (0..10).collect();
        let paths = vec![
            path(1, 1.0, 0.01),
            path(2, 1.0, 0.01),
            path(3, 1.0, 0.01),
            path(4, 1.0, 0.01),
        ];
        assert!(planner.plan(&symbols, &paths, &[]).is_err());
    }

    #[test]
    fn test_effective_weight_penalizes_loss() {
        let good = path(1, 1.0, 0.05);
        let bad = path(2, 1.0, 0.5);
        assert!(good.effective_weight() > bad.effective_weight());
    }
}
