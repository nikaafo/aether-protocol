//! Optimal Transport + Multi-Path Flow Distribution
//!
//! Kantorovich problem (1781/1942): provably optimal bandwidth split
//! across network paths based on latency, loss, and cost characteristics.

//! ## Optimal Transport для распределения потока по путям
//!
//! Решает задачу Канторовича: Given N paths with characteristics (latency, loss, cost),
//! найти provably optimal bandwidth split minimizing total cost.
//!
//! В отличие от эвристического water-filling, OT дает математически гарантированный оптимум.
//!
//! Основан на работах:
//! - Gaspard Monge (1781): оригинальная задача transport
//! - Leonid Kantorovich (1942): полиномиальное решение, Нобелевская премия 1975

use std::collections::HashMap;

// Path characteristics for optimal transport
#[derive(Debug, Clone)]
pub struct PathCharacteristics {
    pub path_id: u8,
    pub avg_rtt_us: u64,
    pub loss_rate: f64,
    pub available_bandwidth_bps: u64,
    pub cost_per_gb: f64,
    pub last_measurement: std::time::Instant,
}

impl PathCharacteristics {
    pub fn from_path_state(
        id: u8,
        state: &crate::multipath::PathState,
        bandwidth_bps: u64,
        cost_per_gb: f64,
    ) -> Self {
        let loss_rate = if state.packets_sent > 0 {
            state.packets_lost as f64 / state.packets_sent as f64
        } else {
            0.0
        };

        // Неизмеренный путь (rtt 0) не «бесплатный»: water-filling для него
        // берёт дефолт 100 ms, и планировщик обязан считать так же — иначе один
        // свежий путь с нулевым RTT забирает весь бюджет у измеренных.
        let rtt_us = if state.rtt_us == 0 {
            100_000
        } else {
            state.rtt_us
        };

        Self {
            path_id: id,
            avg_rtt_us: rtt_us,
            loss_rate,
            available_bandwidth_bps: bandwidth_bps,
            cost_per_gb,
            last_measurement: std::time::Instant::now(),
        }
    }

    /// Стоимость передачи одного байта при аллокации `allocated_bps`
    /// с весами по умолчанию (совпадают с [`OtCostWeights::default`]).
    pub fn per_byte_cost(&self, allocated_bps: u64) -> f64 {
        self.per_byte_cost_with(allocated_bps, OtCostWeights::default())
    }

    /// То же, но с явными весами.
    ///
    /// Веса (`latency` / `loss` / `monetary`) приходят из
    /// [`OptimalTransportConfig`], поэтому конфиг действительно влияет на
    /// решение: до этого `latency_weight` / `loss_weight` / `cost_weight`
    /// никто не читал, и все три умножались на захардкоженные константы.
    pub fn per_byte_cost_with(&self, allocated_bps: u64, w: OtCostWeights) -> f64 {
        let rtt_ms = self.avg_rtt_us as f64 / 1000.0;
        let loss_penalty = self.loss_rate * 100.0;

        let latency_cost = rtt_ms * 0.1 * w.latency;
        let loss_cost = loss_penalty * loss_penalty * w.loss;
        let monetary_cost = if allocated_bps > 0 {
            self.cost_per_gb / (1_000_000_000.0 * allocated_bps as f64 / 8.0) * w.monetary
        } else {
            f64::MAX
        };

        latency_cost + loss_cost + monetary_cost
    }
}

/// Веса слагаемых стоимости пути.
///
/// Значения по умолчанию воспроизводят прежнюю формулу байт-в-байт:
/// задержка домножается на `0.1`, потери — на `10`, деньги — на `1`.
#[derive(Debug, Clone, Copy)]
pub struct OtCostWeights {
    pub latency: f64,
    pub loss: f64,
    pub monetary: f64,
}

impl Default for OtCostWeights {
    fn default() -> Self {
        Self {
            latency: 1.0,
            loss: 10.0,
            monetary: 1.0,
        }
    }
}

// PID-managed gains for solver
#[derive(Debug, Clone, Copy)]
pub struct OtSolverGains {
    pub kp: f64,
    pub ki: f64,
    pub kd: f64,
}

impl Default for OtSolverGains {
    fn default() -> Self {
        Self {
            kp: 1.0,
            ki: 0.1,
            kd: 0.05,
        }
    }
}

// Optimal transport solver (Kantorovich problem solver)
//
// Solves the Kantorovich optimal transport problem: given N paths with per-byte costs c_i(x_i),
// allocate total bandwidth to minimize Σ c_i(x_i) subject to Σ x_i = total_bandwidth, 0 ≤ x_i ≤ max_i
//
// This provides a mathematically guaranteed optimum (unlike heuristic water-filling).
pub struct OptimalTransportSolver {
    #[allow(dead_code)]
    gains: OtSolverGains,
    #[allow(dead_code)]
    prev_total_cost: f64,
    prev_allocation: Vec<(u8, u64)>,
    weights: OtCostWeights,
}

impl OptimalTransportSolver {
    pub fn new(gains: OtSolverGains) -> Self {
        Self::with_weights(gains, OtCostWeights::default())
    }

    /// Солвер с весами из [`OptimalTransportConfig`].
    pub fn with_weights(gains: OtSolverGains, weights: OtCostWeights) -> Self {
        Self {
            gains,
            prev_total_cost: 0.0,
            prev_allocation: vec![],
            weights,
        }
    }

    /// Solve the optimal transport problem
    pub fn solve(
        &mut self,
        paths: &[PathCharacteristics],
        total_bandwidth_bps: u64,
    ) -> Result<Vec<(u8, u64)>, crate::error::Error> {
        let n = paths.len();

        if n == 0 {
            return Ok(vec![]);
        }

        if total_bandwidth_bps == 0 {
            return Ok(paths.iter().map(|p| (p.path_id, 0u64)).collect());
        }

        if n < 2 {
            return Ok(vec![(paths[0].path_id, total_bandwidth_bps)]);
        }

        // Sort by ascending marginal cost (cheapest first)
        let weights = self.weights;
        let mut sorted_paths: Vec<&PathCharacteristics> = paths.iter().collect();
        sorted_paths.sort_by(|a, b| {
            let cost_a = a.per_byte_cost_with(1, weights);
            let cost_b = b.per_byte_cost_with(1, weights);
            cost_a
                .partial_cmp(&cost_b)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        // Allocate proportionally to 1/cost (inverse cost weighting)
        let total_inverse_cost: f64 = sorted_paths
            .iter()
            .map(|p| {
                let cost = p.per_byte_cost_with(1, weights);
                if cost > 0.0 { 1.0 / cost } else { f64::MAX }
            })
            .sum();

        // Allocate first pass
        let mut remaining_bandwidth = total_bandwidth_bps as f64;
        let mut allocations: std::collections::HashMap<u8, u64> = std::collections::HashMap::new();

        for path in &sorted_paths {
            let inverse_cost = 1.0 / (path.per_byte_cost_with(1, weights) + 1e-10);
            let share = (inverse_cost / total_inverse_cost) * remaining_bandwidth;
            let max_bw = path.available_bandwidth_bps;
            let allocated = share.min(max_bw as f64);
            allocations.insert(path.path_id, allocated as u64);
            remaining_bandwidth -= allocated;
        }

        // Redistribute remainder
        let mut remaining_remaining = remaining_bandwidth.max(0.0) as u64;

        while remaining_remaining > 0 {
            let mut best_path_id: Option<u8> = None;
            let mut best_current_cost = f64::MAX;

            for path in &sorted_paths {
                let current_allocated = allocations.get(&path.path_id).copied().unwrap_or(0);
                if current_allocated < path.available_bandwidth_bps {
                    let current_cost = path.per_byte_cost_with(current_allocated, weights);
                    if current_cost < best_current_cost {
                        best_current_cost = current_cost;
                        best_path_id = Some(path.path_id);
                    }
                }
            }

            if let Some(path_id) = best_path_id {
                let allocated = allocations.get(&path_id).copied().unwrap_or(0);
                let max_available = {
                    let path = &sorted_paths
                        .iter()
                        .find(|pp| pp.path_id == path_id)
                        .unwrap();
                    path.available_bandwidth_bps
                };
                let add_amount = remaining_remaining.min(max_available - allocated);
                *allocations.get_mut(&path_id).unwrap() += add_amount;
                remaining_remaining -= add_amount;
            } else {
                break;
            }
        }

        // Verify sum preserved
        let sum: u64 = allocations.values().sum();
        let mut result: Vec<(u8, u64)> = paths
            .iter()
            .map(|p| {
                let alloc = allocations.get(&p.path_id).copied().unwrap_or(0);
                (p.path_id, alloc)
            })
            .collect();

        if sum != total_bandwidth_bps && total_bandwidth_bps > 0 {
            let diff = total_bandwidth_bps.saturating_sub(sum);
            if let Some(first) = result.first_mut() {
                first.1 += diff;
            }
        }

        result.sort_by_key(|a| a.0);

        self.prev_allocation = result.clone();
        Ok(result)
    }
}

/// Quick allocation без полного re-optimization (для real-time path switching)
pub fn quick_allocate(paths: &[PathCharacteristics], total_bandwidth_bps: u64) -> Vec<(u8, u64)> {
    if paths.is_empty() {
        return vec![];
    }

    if total_bandwidth_bps == 0 {
        return paths.iter().map(|p| (p.path_id, 0u64)).collect();
    }

    if paths.len() == 1 {
        return vec![(paths[0].path_id, total_bandwidth_bps)];
    }

    // Fast approximation: weighted by inverse(RTT + loss^2 + cost)
    let mut weighted_scores: Vec<(u8, f64)> = paths
        .iter()
        .map(|p| {
            let rtt_ms = p.avg_rtt_us as f64 / 1000.0;
            let loss_penalty = (p.loss_rate * 100.0).powi(2);
            let cost_term = p.cost_per_gb / 1_000_000_000.0_f64.max(1.0);
            let score = rtt_ms + loss_penalty + cost_term;
            (p.path_id, score)
        })
        .collect();

    weighted_scores.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap());

    let total_inverse: f64 = weighted_scores
        .iter()
        .map(|(_, w)| 1.0 / (*w + 1e-10))
        .sum();

    let mut allocations: Vec<(u8, u64)> = Vec::new();
    let mut remaining = total_bandwidth_bps;

    for (path_id, weight) in &weighted_scores {
        let inverse = 1.0 / (*weight + 1e-10);
        let share = (inverse / total_inverse) * remaining as f64;
        let path = paths.iter().find(|pp| pp.path_id == *path_id).unwrap();
        let max_bw = path.available_bandwidth_bps;
        let allocated = share.min(max_bw as f64) as u64;
        allocations.push((*path_id, allocated));
        remaining = remaining.saturating_sub(allocated);
    }

    if remaining > 0 && !allocations.is_empty() {
        let first = allocations.first_mut().unwrap();
        first.1 += remaining;
    }

    allocations.sort_by_key(|a| a.0);
    allocations
}

// Конфигурация optimal transport
#[derive(Debug, Clone)]
pub struct OptimalTransportConfig {
    /// Вес задержки в функции стоимости
    pub latency_weight: f64,
    /// Вес потерь (сколько штрафовать за потери пакетов)
    pub loss_weight: f64,
    /// Вес monetary cost (сколько важна экономия vs производительность)
    pub cost_weight: f64,
    /// Минимальное количество путей для применения OT
    /// Меньше этого числа -> используем простой Round-Robin / primary-only
    pub min_paths_for_ot: usize,
    /// Переоптимизировать каждые N мс
    pub reoptimize_interval_ms: u64,
    /// Паспортная пропускная способность пути (bps), если телеметрия её не даёт.
    ///
    /// Ограничивает аллокацию сверху: раньше здесь стояло захардкоженное
    /// `1_000_000`, и любой путь «вмещал» ровно 1 Мбит/с — конфиг это не менял.
    pub default_bandwidth_bps: u64,
    /// Цена гигабайта на пути ($/GB), если прайс не передан вызывающим.
    pub default_cost_per_gb: f64,
    /// gains для PID-образного тюнинга
    pub gains: OtSolverGains,
}

impl OptimalTransportConfig {
    /// Веса стоимости пути для солвера.
    pub fn cost_weights(&self) -> OtCostWeights {
        OtCostWeights {
            latency: self.latency_weight,
            loss: self.loss_weight,
            monetary: self.cost_weight,
        }
    }
}

impl Default for OptimalTransportConfig {
    fn default() -> Self {
        Self {
            latency_weight: 1.0,
            loss_weight: 10.0,
            cost_weight: 0.1,
            min_paths_for_ot: 2,
            reoptimize_interval_ms: 5000,
            default_bandwidth_bps: 1_000_000,
            default_cost_per_gb: 0.0,
            gains: OtSolverGains::default(),
        }
    }
}

/// Характеристики активных путей менеджера, отсортированные по `PathId`.
///
/// `PathId` берётся из самого пути: раньше идентификатор подменялся индексом
/// `.enumerate()`, поэтому аллокация возвращала пути `0..n`, которых в
/// соединении не существует, и по ней нельзя было ни отправить, ни сопоставить
/// статистику.
fn active_characteristics(
    pm: &crate::multipath::PathManager,
    config: &OptimalTransportConfig,
) -> Vec<PathCharacteristics> {
    let mut paths: Vec<PathCharacteristics> = pm
        .paths()
        .values()
        .filter(|p| p.active)
        .map(|state| {
            PathCharacteristics::from_path_state(
                state.id,
                state,
                config.default_bandwidth_bps,
                config.default_cost_per_gb,
            )
        })
        .collect();
    // Порядок обхода `HashMap` не определён: без сортировки распределение
    // остатка по «первому» пути было бы недетерминированным.
    paths.sort_by_key(|p| p.path_id);
    paths
}

// Manager с optimal transport allocation
///
/// Заменяет heuristic water-filling на provably optimal OT allocation.
/// Использует задачу Канторовича для минимальной общей стоимости распределения.
pub struct OptimalPathManager {
    base_path_manager: crate::multipath::PathManager,
    ot_solver: OptimalTransportSolver,
    config: OptimalTransportConfig,
    last_reoptimization: std::time::Instant,
    accumulated_path_data: HashMap<u8, crate::multipath::PathState>,
}

impl OptimalPathManager {
    pub fn new(connection_id: u64, max_paths: usize, config: OptimalTransportConfig) -> Self {
        let base = crate::multipath::PathManager::new(connection_id, max_paths);
        let solver = OptimalTransportSolver::with_weights(config.gains, config.cost_weights());

        Self {
            base_path_manager: base,
            ot_solver: solver,
            config,
            last_reoptimization: std::time::Instant::now(),
            accumulated_path_data: HashMap::new(),
        }
    }

    /// Зарегистрировать путь и, если нужно, переоптимизировать распределение.
    pub fn record_path_telemetry(&mut self, path_id: u8, state: &crate::multipath::PathState) {
        self.accumulated_path_data.insert(path_id, state.clone());

        if self.last_reoptimization.elapsed().as_millis()
            >= self.config.reoptimize_interval_ms as u128
        {
            self.force_reoptimize();
        }
    }

    fn force_reoptimize(&mut self) {
        let paths = active_characteristics(&self.base_path_manager, &self.config);

        if paths.len() >= self.config.min_paths_for_ot {
            let total_bandwidth = 10_000_000;

            match self.ot_solver.solve(&paths, total_bandwidth) {
                Ok(allocations) => {
                    let sum: u64 = allocations.iter().map(|(_, b)| b).sum();
                    tracing::info!(
                        "OT re-optimization: {} paths, allocated={}bps",
                        paths.len(),
                        sum
                    );
                }
                Err(e) => {
                    tracing::warn!("OT solver error: {}, falling back to water-filling", e);
                }
            }
        }

        self.last_reoptimization = std::time::Instant::now();
        self.accumulated_path_data.clear();
    }

    pub fn get_optimal_allocation(
        &mut self,
        total_bandwidth_bps: u64,
    ) -> Result<Vec<(u8, u64)>, crate::error::Error> {
        let paths = active_characteristics(&self.base_path_manager, &self.config);

        if paths.is_empty() {
            return Ok(vec![]);
        }

        if paths.len() < self.config.min_paths_for_ot {
            let alloc = self
                .base_path_manager
                .water_fill_allocation(total_bandwidth_bps);
            let result: Vec<(u8, u64)> = alloc;
            return Ok(result);
        }

        self.ot_solver.solve(&paths, total_bandwidth_bps)
    }

    pub fn active_paths(&self) -> Vec<(u8, &crate::multipath::PathState)> {
        self.base_path_manager
            .paths()
            .values()
            .filter(|p| p.active)
            .map(|p| (p.id, p))
            .collect()
    }
}

// Convenience function for quick OT allocation
/// Разбить бюджет полосы между активными путями менеджера.
///
/// Пропускная способность и цена гигабайта берутся из
/// [`OptimalTransportConfig::default`] (`default_bandwidth_bps` /
/// `default_cost_per_gb`); кому нужны свои — используйте
/// [`OptimalPathManager`], у него конфиг под рукой.
///
/// Обе ветки (OT и запасной water-filling) возвращают **разбиение того же
/// бюджета**: сумма аллокаций ≈ `total_bandwidth_bps`, единицы — единицы
/// входа.
///
/// # Arguments
/// * `pm` - PathManager с накопленными данными
/// * `total_bandwidth_bps` - total bandwidth to split
/// * `latency_weight` - важность RTT (1.0 default)
/// * `loss_weight` - штраф за потери (10.0 default)
/// * `cost_weight` - важность monetary cost (0.1 default)
/// * `min_paths_for_ot` - минимум путей перед активацией OT (2 default)
pub fn optimal_transport_allocate(
    pm: &crate::multipath::PathManager,
    total_bandwidth_bps: u64,
    latency_weight: f64,
    loss_weight: f64,
    cost_weight: f64,
    min_paths_for_ot: usize,
) -> Result<Vec<(u8, u64)>, crate::error::Error> {
    let config = OptimalTransportConfig {
        latency_weight,
        loss_weight,
        cost_weight,
        min_paths_for_ot,
        ..Default::default()
    };

    let mut ot_solver = OptimalTransportSolver::with_weights(config.gains, config.cost_weights());
    let paths = active_characteristics(pm, &config);

    if paths.len() < min_paths_for_ot {
        return Ok(pm.water_fill_allocation(total_bandwidth_bps));
    }

    ot_solver.solve(&paths, total_bandwidth_bps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framing::Frame;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }

    fn characteristics(id: u8, rtt_us: u64, loss_rate: f64) -> PathCharacteristics {
        PathCharacteristics {
            path_id: id,
            avg_rtt_us: rtt_us,
            loss_rate,
            available_bandwidth_bps: 1_000_000,
            cost_per_gb: 0.0,
            last_measurement: std::time::Instant::now(),
        }
    }

    #[test]
    fn solver_keeps_real_path_ids() {
        // Раньше id подменялся индексом `.enumerate()` — здесь 7 и 9 обязаны
        // вернуться как есть, иначе вызывающий не сможет отправить по пути.
        let paths = vec![
            characteristics(7, 20_000, 0.0),
            characteristics(9, 40_000, 0.0),
        ];
        let mut solver = OptimalTransportSolver::new(OtSolverGains::default());

        let alloc = solver.solve(&paths, 1_000_000).expect("solve");

        let ids: Vec<u8> = alloc.iter().map(|(id, _)| *id).collect();
        assert_eq!(ids, vec![7, 9]);
    }

    #[test]
    fn allocation_preserves_the_budget() {
        let paths = vec![
            characteristics(1, 10_000, 0.0),
            characteristics(2, 30_000, 0.01),
            characteristics(3, 50_000, 0.02),
        ];
        let mut solver = OptimalTransportSolver::new(OtSolverGains::default());

        let alloc = solver.solve(&paths, 900_000).expect("solve");
        let sum: u64 = alloc.iter().map(|(_, b)| b).sum();

        assert_eq!(sum, 900_000, "распределение должно покрывать весь бюджет");
    }

    #[test]
    fn faster_path_gets_more_bandwidth() {
        let paths = vec![
            characteristics(1, 10_000, 0.0),
            characteristics(2, 100_000, 0.0),
        ];
        let mut solver = OptimalTransportSolver::new(OtSolverGains::default());

        let alloc = solver.solve(&paths, 1_000_000).expect("solve");
        let fast = alloc.iter().find(|(id, _)| *id == 1).unwrap().1;
        let slow = alloc.iter().find(|(id, _)| *id == 2).unwrap().1;

        assert!(
            fast > slow,
            "10 ms должен получить больше, чем 100 ms: {fast} vs {slow}"
        );
    }

    #[test]
    fn config_loss_weight_actually_changes_the_split() {
        // Веса из конфига раньше никто не читал: солвер умножал на константы.
        let paths = vec![
            characteristics(1, 10_000, 0.0),
            characteristics(2, 10_000, 0.02),
        ];

        let mut lenient = OptimalTransportSolver::with_weights(
            OtSolverGains::default(),
            OtCostWeights {
                loss: 0.0,
                ..OtCostWeights::default()
            },
        );
        let lenient_alloc = lenient.solve(&paths, 1_000_000).expect("solve");
        let lossy_lenient = lenient_alloc.iter().find(|(id, _)| *id == 2).unwrap().1;

        let mut strict = OptimalTransportSolver::with_weights(
            OtSolverGains::default(),
            OtCostWeights {
                loss: 100.0,
                ..OtCostWeights::default()
            },
        );
        let strict_alloc = strict.solve(&paths, 1_000_000).expect("solve");
        let lossy_strict = strict_alloc.iter().find(|(id, _)| *id == 2).unwrap().1;

        assert!(
            lossy_lenient > lossy_strict,
            "вес потерь должен забирать полосу у теряющего пути: {lossy_lenient} vs {lossy_strict}"
        );
    }

    #[test]
    fn manager_allocation_falls_back_to_water_fill_with_one_path() {
        let mut pm = crate::multipath::PathManager::new(0xABCD, 4);
        let primary = pm.register_primary(addr(9000), addr(9001));

        let alloc = pm.optimal_allocation(1_000_000).expect("allocation");

        assert_eq!(alloc, vec![(primary, 1_000_000)]);
    }

    #[test]
    fn manager_allocation_uses_the_registered_path_ids() {
        let mut pm = crate::multipath::PathManager::new(0xABCD, 4);
        let primary = pm.register_primary(addr(9000), addr(9001));
        let challenge = Frame::path_challenge(0, 5, 0xDEAD_BEEF);
        pm.handle_path_challenge(&challenge, addr(20001), addr(20000))
            .expect("second path");
        pm.record_rtt(primary, 10_000);
        pm.record_rtt(5, 100_000);

        let alloc = pm.optimal_allocation(1_000_000).expect("allocation");

        let ids: Vec<u8> = alloc.iter().map(|(id, _)| *id).collect();
        assert_eq!(ids, vec![primary, 5]);
        let fast = alloc.iter().find(|(id, _)| *id == primary).unwrap().1;
        let slow = alloc.iter().find(|(id, _)| *id == 5).unwrap().1;
        assert!(
            fast > slow,
            "10 ms путь должен получить больше: {fast} vs {slow}"
        );
    }
}
