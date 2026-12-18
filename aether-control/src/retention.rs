//! Retention: сроки хранения данных Ledger и фоновая очистка.
//!
//! Единый источник цифр — `docs/RETENTION.md`:
//! * действия, журнал, чеки, метрики, согласования, сожжённые ключи —
//!   по тарифу: Free 30 дней, Starter/Pilot 90, Growth/Annual 365,
//!   Enterprise — по Order (по умолчанию без автоматического удаления);
//! * `audit_events` — 12 месяцев (365 дней) для всех тарифов;
//! * организация с `legal_hold = true` пропускается целиком.
//!
//! Эксплуатационные переопределения:
//! * `CONTROL_RETENTION_DAYS` — один срок для всех организаций (перекрывает тариф);
//! * `CONTROL_AUDIT_RETENTION_DAYS` — срок для audit-событий (default 365);
//! * `CONTROL_RETENTION_SWEEP_SECS` — период фоновой задачи (default 86400).

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;

/// Срок хранения `audit_events` по умолчанию — 12 месяцев.
pub const AUDIT_RETENTION_DAYS: u64 = 365;

/// Период фоновой очистки по умолчанию — раз в сутки.
pub const SWEEP_INTERVAL_SECS: u64 = 24 * 60 * 60;

/// Что удалено по одной организации.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OrgPurge {
    pub org_id: String,
    pub plan_code: String,
    /// 0 = автоматическое удаление выключено (тариф без срока, например Enterprise).
    pub retention_days: u64,
    pub deleted_actions: u64,
    pub deleted_journal: u64,
    pub deleted_receipts: u64,
    pub deleted_usage: u64,
    pub deleted_approvals: u64,
    pub deleted_idempotency_keys: u64,
    pub deleted_audit: u64,
    /// true = организация под legal hold, удаление пропущено.
    pub legal_hold: bool,
}

impl OrgPurge {
    pub fn deleted(&self) -> u64 {
        self.deleted_actions
            + self.deleted_journal
            + self.deleted_receipts
            + self.deleted_usage
            + self.deleted_approvals
            + self.deleted_idempotency_keys
            + self.deleted_audit
    }
}

/// Итог одного запуска очистки.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PurgeReport {
    pub ran_at: String,
    pub audit_retention_days: u64,
    pub organizations: Vec<OrgPurge>,
    pub total_deleted: u64,
}

/// Срок хранения данных действия по тарифу (`saas-core`). `None` = не удалять.
pub fn plan_retention_days(plan_code: &str) -> Option<u64> {
    saas_core::plan_for(saas_core::Product::Aether, plan_code).retention_days
}

/// Итоговый срок: явное переопределение (`CONTROL_RETENTION_DAYS`) перекрывает тариф.
pub fn effective_retention_days(plan_code: &str, override_days: Option<u64>) -> Option<u64> {
    override_days.or_else(|| plan_retention_days(plan_code))
}

/// Парсит `CONTROL_RETENTION_DAYS`. `0` и мусор игнорируются (0 не должен удалять всё).
pub fn env_override() -> Option<u64> {
    env_days("CONTROL_RETENTION_DAYS")
}

/// Парсит `CONTROL_AUDIT_RETENTION_DAYS`.
pub fn env_audit_override() -> Option<u64> {
    env_days("CONTROL_AUDIT_RETENTION_DAYS")
}

fn env_days(name: &str) -> Option<u64> {
    let raw = std::env::var(name).ok()?;
    let days = raw.trim().parse::<u64>().ok()?;
    if days == 0 {
        tracing::warn!(%name, "ignored: 0 would delete everything immediately");
        return None;
    }
    Some(days)
}

/// Срок хранения audit-событий с учётом переопределения.
pub fn audit_retention_days(override_days: Option<u64>) -> u64 {
    override_days.unwrap_or(AUDIT_RETENTION_DAYS)
}

/// Период фоновой очистки из `CONTROL_RETENTION_SWEEP_SECS` (default — сутки).
pub fn env_sweep_interval_secs() -> u64 {
    std::env::var("CONTROL_RETENTION_SWEEP_SECS")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|secs| *secs > 0)
        .unwrap_or(SWEEP_INTERVAL_SECS)
}

/// Граница «старше срока»: `now - days`.
pub fn cutoff(now: DateTime<Utc>, days: u64) -> DateTime<Utc> {
    now - Duration::days(days as i64)
}

/// Разбирает RFC3339-время; неразобранное значение считается «свежим» (не удаляем).
pub fn parse_at(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|parsed| parsed.with_timezone(&Utc))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_windows_follow_the_published_policy() {
        assert_eq!(plan_retention_days("free"), Some(30));
        assert_eq!(plan_retention_days("starter"), Some(90));
        assert_eq!(plan_retention_days("growth"), Some(365));
        assert_eq!(plan_retention_days("enterprise"), None);
    }

    #[test]
    fn override_wins_over_the_plan() {
        assert_eq!(effective_retention_days("free", Some(7)), Some(7));
        assert_eq!(effective_retention_days("enterprise", Some(30)), Some(30));
        assert_eq!(effective_retention_days("enterprise", None), None);
    }

    #[test]
    fn audit_window_defaults_to_twelve_months() {
        assert_eq!(audit_retention_days(None), 365);
        assert_eq!(audit_retention_days(Some(30)), 30);
        assert_eq!(AUDIT_RETENTION_DAYS, 365);
    }

    #[test]
    fn unparseable_timestamps_are_not_removed() {
        assert!(parse_at("not-a-date").is_none());
        assert!(parse_at("2026-12-15T00:00:00Z").is_some());
    }
}
