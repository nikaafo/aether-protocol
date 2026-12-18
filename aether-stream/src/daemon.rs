//! Конфигурация и ядро `aether-streamd` демона.
//!
//! Демон принимает LLM-чанки по stdin/pipe (или из файла), фрагментирует
//! их в realtime-сегменты с бюджетом и отправляет через `Connection`
//! (путь v0.2). Отдельная роль — receiver, который собирает partial-order
//! и применяет `enforce_budget` (auto-cancel при breach).

use aether_core::realtime::Priority;
use serde::Deserialize;

/// Конфигурация демона `aether-streamd` (CLI-опции либо streamd.toml).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct StreamdConfig {
    /// CoS: interactive | agent | bulk (см. `StreamingProfile`).
    pub cos: String,
    /// Latency budget (мс); 0/None — bulk.
    pub budget_ms: Option<u16>,
    /// OOO-окно.
    pub max_ooo: usize,
    /// Приоритет (0..=255) — перекрывает coS, если задан.
    pub priority: Option<Priority>,
    /// Роль: "send" или "recv".
    pub role: String,
    /// Отладочный режим (печатает телеметрию).
    pub verbose: bool,
    /// Использовать реальный `StreamTransport` поверх aether-core
    /// (network=addr), а не локальный стаб-конвейер.
    pub network: Option<String>,
}

impl Default for StreamdConfig {
    fn default() -> Self {
        Self {
            cos: "interactive".into(),
            budget_ms: Some(200),
            max_ooo: 8,
            priority: None,
            role: "send".into(),
            verbose: false,
            network: None,
        }
    }
}

impl StreamdConfig {
    /// Разобрать конфиг из `key=value` пар (как в CLI).
    pub fn from_kv(pairs: &[String]) -> Self {
        let mut c = Self::default();
        for p in pairs {
            let (k, v) = match p.split_once('=') {
                Some((k, v)) => (k, v),
                None => continue,
            };
            match k {
                "cos" => c.cos = v.to_string(),
                "budget_ms" => {
                    c.budget_ms = match v {
                        "0" | "none" => None,
                        _ => v.parse().ok(),
                    }
                }
                "max_ooo" => {
                    if let Ok(n) = v.parse() {
                        c.max_ooo = n;
                    }
                }
                "priority" => {
                    if let Ok(n) = v.parse() {
                        c.priority = Some(n);
                    }
                }
                "role" => c.role = v.to_string(),
                "verbose" => c.verbose = v == "1" || v == "true",
                "network" | "addr" if !v.is_empty() && v != "none" => {
                    c.network = Some(v.to_string());
                }
                _ => {}
            }
        }
        c
    }

    /// Приоритет из CoS + приоритета (явный перевешивает).
    pub fn resolved_priority(&self) -> Priority {
        self.priority.unwrap_or(match self.cos.as_str() {
            "interactive" => 255,
            "agent" => 200,
            _ => 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_interactive_200ms() {
        let c = StreamdConfig::default();
        assert_eq!(c.cos, "interactive");
        assert_eq!(c.budget_ms, Some(200));
        assert_eq!(c.resolved_priority(), 255);
    }

    #[test]
    fn from_kv_overrides() {
        let c =
            StreamdConfig::from_kv(&["cos=bulk".into(), "budget_ms=0".into(), "max_ooo=64".into()]);
        assert_eq!(c.cos, "bulk");
        assert_eq!(c.budget_ms, None);
        assert_eq!(c.resolved_priority(), 0);
    }

    #[test]
    fn explicit_priority_wins() {
        let c = StreamdConfig::from_kv(&["cos=interactive".into(), "priority=100".into()]);
        assert_eq!(c.resolved_priority(), 100);
    }
}
