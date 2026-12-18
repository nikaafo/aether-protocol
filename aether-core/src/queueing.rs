//! # Queueing-Theory Buffer Sizing (Aether-Math, модуль 3)
//!
//! Размер буферов и целевая задержка очереди на основе **теории массового
//! обслуживания** и формулы **Поллачека–Хинчина (Pollaczek–Khinchin, P–K)**.
//!
//! ```text
//! M/G/1:  W_q = (ρ / (1 - ρ)) · (E[S] + Var[S] / (2·E[S]))
//!   при экспоненциальном S:  W_q = (ρ / (1 - ρ)) · E[S]
//!   при детерминированном S: W_q = (ρ / (1 - ρ)) · E[S]/2
//!
//! backlog (ожидание числа заявок в очереди) = λ · W_q
//! размер буфера (пакетов)            = backlog + safety_margin
//! ```
//!
//! Вместо «буфер побольше» размер выводится из измеримых параметров
//! (интенсивность λ, средний размер пакета E[S], вариация Var[S]) и
//! целевого коэффициента загрузки ρ < 1. Формула P–K примечательна тем,
//! что в неё входит **дисперсия** времени обслуживания — то есть
//! вариабельность размеров пакетов напрямую влияет на требуемый буфер.

/// Параметры потока/очереди для модели M/G/1.
#[derive(Debug, Clone, Copy)]
pub struct QueueParams {
    /// Интенсивность поступления, заявок/с (пакетов/с).
    pub arrival_rate: f64,
    /// Среднее время обслуживания E[S], секунд (≈ размер_пакета / полоса).
    pub service_seconds: f64,
    /// Вариация времени обслуживания Var[S], секунд².
    pub service_variance: f64,
}

/// Загрузка системы ρ = λ·E[S] (доля времени занятости сервера).
pub fn utilization(p: &QueueParams) -> f64 {
    p.arrival_rate * p.service_seconds
}

/// Среднее время ожидания в очереди по формуле Поллачека–Хинчина (M/G/1).
///
/// ```text
/// E[S²] = Var[S] + E[S]²
/// W_q   = λ · E[S²] / (2 · (1 - ρ))
/// ```
/// При `ρ → 1` время ожидания расходится — это фундаментальное свойство
/// очередей: приближаясь к насыщению, задержка растёт нелинейно.
pub fn queue_wait(p: &QueueParams) -> f64 {
    let rho = utilization(p);
    if rho >= 1.0 {
        return f64::INFINITY;
    }
    let e_s2 = p.service_variance + p.service_seconds * p.service_seconds;
    (p.arrival_rate * e_s2) / (2.0 * (1.0 - rho))
}

/// Ожидаемое число пакетов в очереди (закон Литтла: L = λ·W_q).
pub fn expected_queue_length(p: &QueueParams) -> f64 {
    p.arrival_rate * queue_wait(p)
}

/// Требуемый размер буфера (в пакетах) под целевой коэффициент загрузки.
///
/// Параметр `safety_margin` — коэффициент запаса (по умолчанию 1.0, т.е. 100%):
/// буфер покрывает стационарную очередь плюс запас на всплески.
pub fn buffer_size_packets(p: &QueueParams, safety_margin: f64) -> f64 {
    if p.arrival_rate <= 0.0 || p.service_seconds <= 0.0 {
        return f64::NAN;
    }
    let rho = utilization(p);
    if rho >= 1.0 {
        return f64::INFINITY;
    }
    // Стационарная очередь (M/G/1 average backlog) + запас.
    let stationary = expected_queue_length(p);
    stationary * (1.0 + safety_margin.max(0.0))
}

/// Целевой коэффициент загрузки ρ, при котором задержка не превысит `budget_s`.
///
/// Полезно для адаптивного контроля: зная budget на задержку, вычисляем
/// предельную загрузку и соответствующий ей размер буфера.
/// Вывод из P–K (см. `queue_wait`):
/// ```text
/// budget = ρ · E[S²] / (2·E[S]·(1-ρ))    ⇒    ρ = 2·budget·E[S] / (E[S²] + 2·budget·E[S])
/// ```
pub fn target_utilization_for_budget(p: &QueueParams, budget_s: f64) -> f64 {
    if budget_s <= 0.0 {
        return 0.0;
    }
    let e_s2 = p.service_variance + p.service_seconds * p.service_seconds;
    let numerator = 2.0 * budget_s * p.service_seconds;
    let denominator = e_s2 + 2.0 * budget_s * p.service_seconds;
    let rho = numerator / denominator;
    rho.min(0.99) // не допускаем ρ → 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_queue_wait_formula_mm1() {
        // M/M/1: λ=1, E[S]=0.5 → ρ=0.5 → W_q = 0.5 с.
        let p = QueueParams {
            arrival_rate: 1.0,
            service_seconds: 0.5,
            service_variance: 0.25,
        };
        assert!((queue_wait(&p) - 0.5).abs() < 1e-9);
    }

    #[test]
    fn test_queue_wait_diverges_at_rho_1() {
        let p = QueueParams {
            arrival_rate: 2.0,
            service_seconds: 0.5,
            service_variance: 0.0,
        };
        assert!(queue_wait(&p) == f64::INFINITY);
    }

    #[test]
    fn test_little_law() {
        let p = QueueParams {
            arrival_rate: 10.0,
            service_seconds: 0.02,
            service_variance: 0.0001,
        };
        assert!((expected_queue_length(&p) - p.arrival_rate * queue_wait(&p)).abs() < 1e-12);
    }

    #[test]
    fn test_buffer_grows_with_variance() {
        let low_var = QueueParams {
            arrival_rate: 100.0,
            service_seconds: 0.005,
            service_variance: 0.0,
        };
        let high_var = QueueParams {
            arrival_rate: 100.0,
            service_seconds: 0.005,
            service_variance: 0.000025,
        };
        assert!(
            buffer_size_packets(&high_var, 1.0) > buffer_size_packets(&low_var, 1.0),
            "вариация обслуживания обязана увеличивать требуемый буфер"
        );
    }

    #[test]
    fn test_target_utilization_budget_limits_rho() {
        let p = QueueParams {
            arrival_rate: 5.0,
            service_seconds: 0.1,
            service_variance: 0.0,
        };
        let rho = target_utilization_for_budget(&p, 0.05);
        assert!(
            rho > 0.0 && rho <= 0.99,
            "ρ должен быть в (0, 0.99], got {rho}"
        );
    }
}
