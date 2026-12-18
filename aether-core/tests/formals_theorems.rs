//! Property-доказательства теорем Aether-Science (П1–П4).
//!
//! Каждая теорема из `aether-core/src/formals/*` проверяется на случайных
//! входах (proptest, 2048 кейсов — как в `proptest_properties.rs`).
//!
//! Запуск: `cargo test -p aether-core --test formals_theorems`
//! Полный прогон: `cargo test -p aether-core --test formals_theorems --release`

use aether_core::formals::{
    CoSClass, Guarantee, HopParams, MigrationChain, MigrationVerdict, ObligationSpec, PathParams,
    SybilModel, SybilVerdict, antihol, migration, sla, sybil,
};
use proptest::prelude::*;

/// Потери на участке: шаг 0.001 в диапазоне `[0, 0.4]` (квантование делает
/// сравнения с допуском `1e-12` устойчивыми — разница либо 0, либо ≥ 0.001).
fn loss() -> impl Strategy<Value = f64> {
    (0u32..400).prop_map(|q| f64::from(q) / 1000.0)
}

/// Задержка участка (мс).
fn delay() -> impl Strategy<Value = u32> {
    1u32..80
}

/// Случайный путь из 1–5 участков.
fn path() -> impl Strategy<Value = PathParams> {
    proptest::collection::vec((delay(), loss()), 1..6).prop_map(|hops| {
        PathParams::new(
            hops.into_iter()
                .map(|(d, l)| HopParams::new(d, l))
                .collect(),
        )
    })
}

/// Случайное обязательство.
fn obligation() -> impl Strategy<Value = ObligationSpec> {
    (1u64..500, loss(), 0u8..3).prop_map(|(deadline, loss_pct, class)| {
        ObligationSpec::with_class(
            deadline,
            loss_pct,
            CoSClass::from_u8(class).expect("class in range"),
        )
    })
}

/// Случайная гарантия качества.
fn guarantee() -> impl Strategy<Value = Guarantee> {
    (1u64..500, loss(), 0u8..3).prop_map(|(deadline_ms, loss_pct, class)| {
        Guarantee::new(
            deadline_ms,
            loss_pct,
            CoSClass::from_u8(class).expect("class in range"),
        )
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2048, ..ProptestConfig::default() })]

    // ---------------- П1: signed delivery obligations ----------------

    /// T1: `executable` эквивалентно выполнению обоих условий порога.
    #[test]
    fn t1_executable_is_exactly_the_threshold(p in path(), redundancy in 1.0f64..4.0) {
        let t = sla::threshold(&p, redundancy);
        let must_pass = ObligationSpec::new(t.required_time_ms, t.required_loss);
        prop_assert!(sla::executable(&must_pass, &p, redundancy));

        if t.required_loss > 0.0 {
            let too_strict = ObligationSpec::new(t.required_time_ms, t.required_loss * 0.5);
            prop_assert!(!sla::executable(&too_strict, &p, redundancy));
        }
        if t.required_time_ms > 0 {
            let too_late = ObligationSpec::new(t.required_time_ms - 1, 1.0);
            prop_assert!(!sla::executable(&too_late, &p, redundancy));
        }
    }

    /// T2: композиция детерминирована, ассоциативна и не завышает гарантию.
    #[test]
    fn t2_composition_is_closed_and_sound(
        a in obligation(), b in obligation(), c in obligation()
    ) {
        let ab = sla::compose(&[a, b]).expect("non-empty");
        prop_assert!(ab.deadline_ms >= a.deadline_ms.max(b.deadline_ms));
        prop_assert!(ab.loss_pct + 1e-12 >= a.loss_pct.max(b.loss_pct));
        prop_assert!(ab.class <= a.class.min(b.class));

        let left = sla::compose(&[sla::compose(&[a, b]).unwrap(), c]).unwrap();
        let right = sla::compose(&[a, sla::compose(&[b, c]).unwrap()]).unwrap();
        prop_assert_eq!(left.deadline_ms, right.deadline_ms);
        prop_assert!((left.loss_pct - right.loss_pct).abs() < 1e-12);
        prop_assert_eq!(left.class, right.class);
    }

    /// T3: сквозные потери монотонно не возрастают по избыточности.
    #[test]
    fn t3_loss_is_monotone_in_redundancy(p in path(), r1 in 1.0f64..3.0, extra in 0.0f64..3.0) {
        let r2 = r1 + extra;
        prop_assert!(p.end_to_end_loss(r1) + 1e-12 >= p.end_to_end_loss(r2));
    }

    /// T4: граница `min_redundancy` действительно достаточна.
    #[test]
    fn t4_min_redundancy_is_sufficient(
        loss_per_hop in 0.01f64..0.4,
        eps in 0.001f64..0.2,
        hops in 1usize..6
    ) {
        if let Some(r) = sla::min_redundancy(loss_per_hop, eps, hops) {
            let p = PathParams::uniform(hops, 10, loss_per_hop);
            prop_assert!(p.end_to_end_loss(r) <= eps + 1e-9);
        }
    }

    /// T5: канон цепочки детерминирован и чувствителен к каждому полю.
    #[test]
    fn t5_canonical_chain_is_deterministic(specs in proptest::collection::vec(obligation(), 1..4)) {
        prop_assert_eq!(sla::canonical_chain(&specs), sla::canonical_chain(&specs));
        let mut changed = specs.clone();
        changed[0].deadline_ms = changed[0].deadline_ms.saturating_add(1);
        prop_assert_ne!(sla::canonical_chain(&specs), sla::canonical_chain(&changed));
    }

    // ---------------- П2: erasure vs deadline ----------------

    /// П2.1: успех блока монотонно не убывает по избыточности
    /// (эквивалентно «добавление repair-символа не вредит»).
    #[test]
    fn p2_success_is_monotone_in_redundancy(
        k in 2usize..24, p in 0.01f64..0.3, r1 in 0usize..8, extra in 0usize..8
    ) {
        let r2 = r1 + extra;
        prop_assert!(
            antihol::success_probability(k, r2, p) + 1e-12
                >= antihol::success_probability(k, r1, p)
        );
    }

    /// П2.2: замкнутая оценка Хёффдинга не меньше точного `r_min` (консервативна).
    #[test]
    fn p2_hoeffding_bound_is_conservative(
        k in 2usize..32, p in 0.01f64..0.25, eps in 0.001f64..0.1
    ) {
        if let Some(exact) = antihol::r_min_exact(k, p, eps) {
            let bound = antihol::r_min_bound(k, p, eps).ceil() as usize;
            prop_assert!(
                bound >= exact,
                "bound {} < exact {} (k={}, p={}, eps={})", bound, exact, k, p, eps
            );
        }
    }

    /// П2.3: дедлайн ограничивает полезную избыточность (анти-HOL):
    /// `max_usable_redundancy = slots − k`; при `slots < k` доставка
    /// неисполнима ни при какой избыточности.
    #[test]
    fn p2_deadline_caps_usable_redundancy(
        k in 1usize..16, deadline in 1u32..200, symbol_ms in 1u32..50
    ) {
        let model = antihol::ErasureDeadlineModel::new(k, 0.05, 0.01, deadline, symbol_ms);
        prop_assert_eq!(model.max_usable_redundancy(), model.slots().saturating_sub(k));
        if model.slots() < k {
            prop_assert!(!model.feasible());
        }
    }

    // ---------------- П3: Sybil-resistant identity ----------------

    /// П3.1: стоимость атаки монотонна по порогу доверия.
    #[test]
    fn p3_cost_is_monotone_in_trust(
        c in 0.1f64..10.0, v in 0.1f64..10.0, delta in 0.0f64..0.9,
        t1 in 0.0f64..2.0, extra in 0.0f64..2.0
    ) {
        let model = SybilModel::new(c, v, delta, 0.5);
        let t2 = t1 + extra;
        prop_assert!(model.attack_cost(8, t2) + 1e-12 >= model.attack_cost(8, t1));
    }

    /// П3.2: вердикт согласован с критическим порогом `τ*`:
    /// `τ < τ* ⟹ Profitable`, `τ > τ* ⟹ Resistant`.
    #[test]
    fn p3_verdict_matches_threshold(
        c in 0.1f64..10.0, v in 0.1f64..10.0, delta in 0.0f64..0.9,
        factor in prop_oneof![0.05f64..0.9, 1.1f64..3.0]
    ) {
        let model = SybilModel::new(c, v, delta, 0.5);
        let tau = model.min_trust_threshold() * factor;
        if factor < 1.0 {
            prop_assert!(model.attack_profitable(tau));
            prop_assert_eq!(model.verdict(tau), SybilVerdict::Profitable);
        } else {
            prop_assert!(!model.attack_profitable(tau));
            prop_assert_eq!(model.verdict(tau), SybilVerdict::Resistant);
        }
    }

    // ---------------- П4: миграция identity ----------------

    /// П4.1 (транзитивность): если инвариант сохранён на `o→a` и `a→b`,
    /// то он сохранён и на `o→b`.
    #[test]
    fn p4_migration_invariant_is_transitive(
        o in guarantee(), a in guarantee(), b in guarantee()
    ) {
        if migration::migration_preserves(&o, &a) && migration::migration_preserves(&a, &b) {
            prop_assert!(migration::migration_preserves(&o, &b));
        }
    }

    /// П4.2: итоговая гарантия цепочки — покоординатно слабейшая.
    #[test]
    fn p4_chain_final_is_weakest(
        origin in guarantee(), steps in proptest::collection::vec(guarantee(), 1..5)
    ) {
        let mut chain = MigrationChain::new(origin);
        for step in &steps {
            chain.push(*step);
        }
        let final_guarantee = chain.final_guarantee();
        prop_assert!(final_guarantee.deadline_ms >= origin.deadline_ms);
        prop_assert!(final_guarantee.loss_pct + 1e-12 >= origin.loss_pct);
        prop_assert!(final_guarantee.class <= origin.class);
        for step in &steps {
            prop_assert!(final_guarantee.deadline_ms >= step.deadline_ms);
            prop_assert!(final_guarantee.loss_pct + 1e-12 >= step.loss_pct);
            prop_assert!(final_guarantee.class <= step.class);
        }
    }
}

// ---------------- Не-property проверки (детерминированные) ----------------

/// П1: порядок классов тотален, разбор байта канона однозначен.
#[test]
fn t1_class_ordering_is_total() {
    assert!(CoSClass::Realtime > CoSClass::Guaranteed);
    assert!(CoSClass::Guaranteed > CoSClass::BestEffort);
    assert_eq!(CoSClass::from_u8(2), Some(CoSClass::Realtime));
    assert_eq!(CoSClass::from_u8(9), None);
}

/// П2 (честный инженерный вывод). При SLA-допуске `ε = 1%`, `k = 32`, `p = 5%`
/// дефолтный адаптивный FEC (`max_overhead = 0.5`, `sensitivity = 0.3`)
/// **недодаёт** избыточности; `max_overhead = 1.0` тоже недостаточен
/// (форма насыщается). [`antihol::recommended_overhead`] возвращает
/// минимальный `max_overhead`, закрывающий дефицит. Вывод П2: дефолты
/// калиброваны на «защиту от потерь», а не на SLA-класс отказа блока.
#[test]
fn p2_adaptive_defaults_are_sla_insufficient() {
    let (k, p, eps, sensitivity) = (32usize, 0.05f64, 0.01f64, 0.3f64);
    let needed = antihol::r_min_exact(k, p, eps).expect("feasible");
    assert!(
        needed >= 4,
        "ожидалась существенная избыточность, got {needed}"
    );

    assert!(
        antihol::adaptive_shortfall(k, p, eps, 0.5, sensitivity).is_some(),
        "дефолтный max_overhead=0.5 обязан недодавать избыточности при ε=1%"
    );
    assert!(
        antihol::adaptive_shortfall(k, p, eps, 1.0, sensitivity).is_some(),
        "ожидалось, что и max_overhead=1.0 недостаточно (насыщение формы)"
    );

    let recommended = antihol::recommended_overhead(k, p, eps, sensitivity, 2.0)
        .expect("рекомендуемый max_overhead ≤ 2.0 должен существовать");
    assert!(
        recommended > 0.5,
        "рекомендация не может совпасть с дефолтом"
    );
    assert!(
        antihol::adaptive_shortfall(k, p, eps, recommended, sensitivity).is_none(),
        "рекомендация {recommended} должна закрывать дефицит"
    );
}

/// П3: нулевые экономические параметры дают `Undefined`, а не ложную
/// «устойчивость» — модель не выдаёт гарантию без данных.
#[test]
fn p3_undefined_without_economics() {
    let free_keys = SybilModel::new(0.0, 1.0, 0.1, 0.5);
    assert_eq!(free_keys.verdict(1.0), SybilVerdict::Undefined);
    let no_value = SybilModel::new(1.0, 0.0, 0.1, 0.5);
    assert_eq!(no_value.verdict(1.0), SybilVerdict::Undefined);
}

/// П4: ослабление хотя бы по одному измерению классифицируется точно.
#[test]
fn p4_regressions_are_classified() {
    let origin = Guarantee::new(100, 0.01, CoSClass::Realtime);
    assert!(migration::migration_preserves(
        &origin,
        &Guarantee::new(100, 0.01, CoSClass::Realtime)
    ));
    assert_eq!(
        migration::classify(&origin, &Guarantee::new(101, 0.01, CoSClass::Realtime)),
        MigrationVerdict::DeadlineRegression {
            origin_ms: 100,
            after_ms: 101
        }
    );
    assert_eq!(
        migration::classify(&origin, &Guarantee::new(100, 0.02, CoSClass::Realtime)),
        MigrationVerdict::LossRegression {
            origin: 0.01,
            after: 0.02
        }
    );
    assert_eq!(
        migration::classify(&origin, &Guarantee::new(100, 0.01, CoSClass::Guaranteed)),
        MigrationVerdict::ClassRegression {
            origin: CoSClass::Realtime,
            after: CoSClass::Guaranteed
        }
    );
    // Личность должна совпасть байт-в-байт.
    assert!(migration::identity_stable(&[7u8; 32], &[7u8; 32]));
    assert!(!migration::identity_stable(&[7u8; 32], &[8u8; 32]));
    // Модуль sybil доступен и по прямому пути (проверка реэкспорта).
    let direct = sybil::SybilModel::default();
    assert_eq!(direct.verdict(0.0), SybilVerdict::Profitable);
}
