//! # П4 — Доказуемая миграция identity между операторами
//!
//! Миграция не должна ослаблять гарантии: пользователь, переехавший между
//! операторами/сетями, обязан сохранить не хуже качество и **ту же**
//! криптографическую личность.
//!
//! ## Инвариант
//!
//! Для перехода `origin → after` инвариант сохранён, если одновременно:
//!
//! ```text
//! after.deadline_ms ≤ origin.deadline_ms   (дедлайн не вырос)
//! after.loss_pct    ≤ origin.loss_pct      (потери не выросли)
//! after.class       ≥ origin.class         (класс не ослаб)
//! ```
//!
//! ## Теоремы (проверяются в `tests/formals_theorems.rs`)
//!
//! - **T-4.1 (транзитивность):** если инвариант сохранён на `o→a` и `a→b`,
//!   то он сохранён и на `o→b`.
//! - **T-4.2 (слабое звено):** итоговая гарантия цепочки миграций не сильнее
//!   самой слабой гарантии по каждому из трёх измерений.
//! - **T-4.3 (стабильность личности):** `identity_stable` требует совпадения
//!   32-байтового identity-хеша до и после переезда.

use super::sla::CoSClass;

/// Гарантия качества на участке (или в точке) пути.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Guarantee {
    /// Дедлайн доставки (мс).
    pub deadline_ms: u64,
    /// Допустимая доля потерь, `[0, 1]`.
    pub loss_pct: f64,
    /// Класс обслуживания.
    pub class: CoSClass,
}

impl Guarantee {
    /// Гарантия заданного класса.
    pub fn new(deadline_ms: u64, loss_pct: f64, class: CoSClass) -> Self {
        Self {
            deadline_ms,
            loss_pct: loss_pct.clamp(0.0, 1.0),
            class,
        }
    }

    /// Не слабее ли данная гарантия, чем `other` (по всем трём измерениям).
    pub fn at_least_as_strong_as(&self, other: &Guarantee) -> bool {
        self.deadline_ms <= other.deadline_ms
            && self.loss_pct <= other.loss_pct + 1e-12
            && self.class >= other.class
    }
}

/// Вердикт миграции — что именно нарушилось (для диагностики и метрик).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum MigrationVerdict {
    /// Инвариант сохранён: гарантия не ослабла.
    Preserved,
    /// Дедлайн ухудшился.
    DeadlineRegression { origin_ms: u64, after_ms: u64 },
    /// Допуск потерь ухудшился.
    LossRegression { origin: f64, after: f64 },
    /// Класс обслуживания ослаб.
    ClassRegression { origin: CoSClass, after: CoSClass },
}

impl MigrationVerdict {
    /// Сохранён ли инвариант (успешный вердикт).
    pub fn is_preserved(self) -> bool {
        matches!(self, MigrationVerdict::Preserved)
    }
}

/// Вердикт перехода `origin → after` (П4).
pub fn migration_preserves(origin: &Guarantee, after: &Guarantee) -> bool {
    classify(origin, after).is_preserved()
}

/// Классифицировать переход: сохранён инвариант или что нарушено.
pub fn classify(origin: &Guarantee, after: &Guarantee) -> MigrationVerdict {
    if after.deadline_ms > origin.deadline_ms {
        return MigrationVerdict::DeadlineRegression {
            origin_ms: origin.deadline_ms,
            after_ms: after.deadline_ms,
        };
    }
    if after.loss_pct > origin.loss_pct + 1e-12 {
        return MigrationVerdict::LossRegression {
            origin: origin.loss_pct,
            after: after.loss_pct,
        };
    }
    if after.class < origin.class {
        return MigrationVerdict::ClassRegression {
            origin: origin.class,
            after: after.class,
        };
    }
    MigrationVerdict::Preserved
}

/// Личность сохранилась при миграции (сравнение identity-хешей).
pub fn identity_stable(before: &[u8; 32], after: &[u8; 32]) -> bool {
    before == after
}

/// Цепочка миграций с проверкой инварианта на каждом шаге.
#[derive(Debug, Clone, PartialEq)]
pub struct MigrationChain {
    origin: Guarantee,
    steps: Vec<Guarantee>,
}

impl MigrationChain {
    /// Новая цепочка с точкой отсчёта `origin`.
    pub fn new(origin: Guarantee) -> Self {
        Self {
            origin,
            steps: Vec::new(),
        }
    }

    /// Точка отсчёта.
    pub fn origin(&self) -> Guarantee {
        self.origin
    }

    /// Шаги миграции в порядке добавления.
    pub fn steps(&self) -> &[Guarantee] {
        &self.steps
    }

    /// Добавить шаг; возвращает `true`, если инвариант относительно
    /// **исходной** гарантии сохранён (шаг всё равно сохраняется — для аудита).
    pub fn push(&mut self, step: Guarantee) -> bool {
        let ok = migration_preserves(&self.origin, &step);
        self.steps.push(step);
        ok
    }

    /// Вердикт для конкретного шага относительно origin.
    pub fn verdict(&self, step: &Guarantee) -> MigrationVerdict {
        classify(&self.origin, step)
    }

    /// Сохранён ли инвариант на **всех** шагах (T-4.1).
    pub fn preserves_all(&self) -> bool {
        self.steps
            .iter()
            .all(|step| migration_preserves(&self.origin, step))
    }

    /// Итоговая гарантия — покоординатно слабейшая из origin и всех шагов (T-4.2).
    pub fn final_guarantee(&self) -> Guarantee {
        let mut out = self.origin;
        for step in &self.steps {
            out.deadline_ms = out.deadline_ms.max(step.deadline_ms);
            out.loss_pct = out.loss_pct.max(step.loss_pct);
            out.class = out.class.min(step.class);
        }
        out
    }
}
