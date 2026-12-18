//! # Aether-Science: исполнимые формальные модели
//!
//! Модуль содержит **формальные модели** четырёх научных проблем протокола
//! (П1–П4). Модели исполнимые: каждая теорема сформулирована как функция,
//! а её утверждение проверяется property-тестами в
//! `aether-core/tests/formals_theorems.rs` на каждой сборке CI.
//!
//! Такой формат выбран осознанно: Coq/Isabelle не входит в CI-тулчейн
//! (см. `docs/formals/README.md §5`), а Rust-модель даёт
//! (1) машинно-проверяемые утверждения, (2) тот же код использует
//! рантайм протокола, (3) воспроизводимость у третьей стороны.
//!
//! ## Карта проблем
//!
//! | Проблема | Модуль | Результат |
//! |---|---|---|
//! | П1 Signed SLA | [`sla`] | порог исполнимости, замкнутость композиции |
//! | П2 Erasure vs deadline | [`antihol`] | нижняя граница избыточности `r_min` |
//! | П3 Sybil-resistant identity | [`sybil`] | порог стоимости удостоверения `c'/c` |
//! | П4 Миграция identity | [`migration`] | инвариант качества при миграции |
//!
//! ## Пример
//!
//! ```rust
//! use aether_core::formals::{ObligationSpec, PathParams, sla};
//!
//! // Путь: 2 хопа по 40 мс, потери 1% на хоп, избыточность 2.0.
//! let path = PathParams::uniform(2, 40, 0.01);
//! let spec = ObligationSpec::new(100, 0.02);
//! assert!(sla::executable(&spec, &path, 2.0));
//! // Без избыточности (r=1) сквозные потери 1−(1−0.01)² = 1.99%
//! // всё ещё укладываются в допуск 2% → исполнимо.
//! assert!(sla::executable(&spec, &path, 1.0));
//! // Сверхжёсткий допуск (0.1%) без избыточности неисполним: 1.99% > 0.1%.
//! let strict = ObligationSpec::new(100, 0.001);
//! assert!(!sla::executable(&strict, &path, 1.0));
//! ```

pub mod antihol;
pub mod migration;
pub mod sla;
pub mod sybil;

pub use antihol::{
    ErasureDeadlineModel, adaptive_shortfall, failure_probability, min_symbol_slots, r_min_bound,
    r_min_exact, recommended_overhead, redundancy_factor, success_probability,
};
pub use migration::{
    Guarantee, MigrationChain, MigrationVerdict, identity_stable, migration_preserves,
};
pub use sla::{
    CoSClass, HopParams, ObligationSpec, PathParams, Threshold, canonical_chain, compose,
    end_to_end_loss, executable, min_redundancy, threshold,
};
pub use sybil::{SybilModel, SybilVerdict};

/// Версия формальной модели (фиксируется в публикациях и реестре
/// open problems — `docs/formals/open-problems.md`).
pub const FORMALS_VERSION: &str = "0.1";
