//! # Fixed-window rate limiting for the control plane.
//!
//! Совпадает по семантике с `aether-cloud/src/ratelimit.rs`: ключ (обычно
//! tenant или IP) → окно в минуту. `0` означает «лимит выключен» — так
//! локальные тесты не зависят от окружения.
//!
//! `/health` лимитом не покрывается: иначе liveness-проба начнёт получать 429
//! и оркестратор объявит сервис нездоровым.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Порог, после которого чистим протухшие бакеты (защита от роста памяти при
/// сканировании с миллиона разных ключей).
const PURGE_THRESHOLD: usize = 8192;

#[derive(Debug)]
pub struct RateLimiter {
    capacity: u64,
    window: Duration,
    buckets: Mutex<HashMap<String, (Instant, u64)>>,
}

impl RateLimiter {
    /// `capacity == 0` → лимитер выключен (`check` всегда разрешает).
    pub fn new(capacity: u64, window: Duration) -> Self {
        Self {
            capacity,
            window,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn capacity(&self) -> u64 {
        self.capacity
    }

    pub fn enabled(&self) -> bool {
        self.capacity > 0
    }

    /// `true`, если запрос разрешён (и засчитан).
    pub fn check(&self, key: &str) -> bool {
        if self.capacity == 0 {
            return true;
        }
        let now = Instant::now();
        // Poison не должен ронять control plane: берём внутреннее значение.
        let mut buckets = match self.buckets.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if buckets.len() > PURGE_THRESHOLD {
            buckets.retain(|_, (start, _)| now.duration_since(*start) < self.window);
        }
        let entry = buckets.entry(key.to_string()).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 1);
            return true;
        }
        if entry.1 >= self.capacity {
            return false;
        }
        entry.1 += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_when_capacity_zero() {
        let limiter = RateLimiter::new(0, Duration::from_secs(60));
        for _ in 0..1_000 {
            assert!(limiter.check("tenant"));
        }
        assert!(!limiter.enabled());
    }

    #[test]
    fn blocks_after_capacity_and_isolates_keys() {
        let limiter = RateLimiter::new(2, Duration::from_secs(60));
        assert!(limiter.check("acme"));
        assert!(limiter.check("acme"));
        assert!(!limiter.check("acme"), "третий запрос должен быть отбит");
        assert!(
            limiter.check("northwind"),
            "другой tenant не должен страдать"
        );
    }

    #[test]
    fn window_resets() {
        let limiter = RateLimiter::new(1, Duration::from_millis(20));
        assert!(limiter.check("acme"));
        assert!(!limiter.check("acme"));
        std::thread::sleep(Duration::from_millis(30));
        assert!(limiter.check("acme"), "после окна лимит снова доступен");
    }
}
