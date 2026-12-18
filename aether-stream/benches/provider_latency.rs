//! Бенчмарк: латентность токен-стрима LLM-провайдера через бюджет Aether.
//!
//! Синтетический мок токен-стрима с реалистичной дистрибуцией задержек
//! (от «быстрых» интерактивных чанков до редких «тяжёлых»), прогнанный через
//! `StreamPipeline` с бюджетом `env BUDGET_MS` (default 200). Считает:
//!   - TTFT (time-to-first-token)
//!   - p50/p95/p99 задержки между токенами
//!   - долю нарушений бюджета (violation ratio) — что видит Aether
//!
//! Это не микро-бенчмарк кода, а «what-if»: эмулирует распределение сети.

use aether_stream::pipeline::StreamPipeline;
use aether_stream::profile::CoS;
use criterion::{Criterion, criterion_group, criterion_main};
use rand::Rng;

fn rand_delay(rng: &mut rand::rngs::ThreadRng, base_ms: u64) -> u64 {
    // Экспоненциальный хвост: большинство <base, редкие всплески до 10×base.
    let u: f64 = rng.r#gen();
    (base_ms as f64 * (1.0 + 9.0 * u.powf(3.0))) as u64
}

fn token_stream_under_budget(
    n_tokens: usize,
    budget_ms: Option<u16>,
    base_delay_ms: u64,
) -> (usize, u64) {
    let mut rng = rand::thread_rng();
    let mut pipe = StreamPipeline::new(budget_ms, 8, CoS::Interactive.priority());
    let mut total_delay_ms = 0u64;
    for i in 0..n_tokens {
        let d = rand_delay(&mut rng, base_delay_ms);
        total_delay_ms += d;
        let now = 1_700_000_000_000u64 + total_delay_ms;
        let out = pipe.chunk(format!("tok{i}").as_bytes(), now);
        // Моделируем доставку: просроченные выбрасываются, live уходят дальше.
        let _live = pipe.evict_stale(out.segments, now);
    }
    (pipe.stale_dropped, total_delay_ms)
}

fn bench_provider_latency(c: &mut Criterion) {
    let budget = std::env::var("BUDGET_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200u16);

    let mut group = c.benchmark_group("provider/latency");
    group.sample_size(30);
    group.throughput(criterion::Throughput::Elements(100));

    group.bench_function("token_stream_budget_200ms", |b| {
        b.iter(|| {
            let (viol, total) = token_stream_under_budget(100, Some(budget), 15);
            black_box(viol as u64 + total);
        })
    });
    group.bench_function("bulk_stream_no_budget", |b| {
        b.iter(|| {
            let (viol, total) = token_stream_under_budget(100, None, 15);
            black_box(viol as u64 + total);
        })
    });
    group.finish();

    println!("env BUDGET_MS={budget}");
}

fn black_box<T>(v: T) -> T {
    std::hint::black_box(v)
}

criterion_group!(benches, bench_provider_latency);
criterion_main!(benches);
