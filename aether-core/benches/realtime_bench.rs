//! Бенчмарки realtime-класса v0.2 (aether-core): горячий путь.
//!
//! Покрывает скорость, важную для пилота:
//! - encode/decode сегмента (wire layout: seq | deadline | prio | data);
//! - partial-order `push` (окно `max_ooo=8`, LLM-интерлив);
//! - deadline-eviction (`evict_stale` — anti-HOL);
//! - auto-cancel enforcement (`enforce_budget`).
//!
//! Запуск:
//! ```bash
//! cargo bench -p aether-core --bench realtime_bench
//! ```

use aether_core::realtime::{RealtimeSegment, RealtimeStream, RealtimeStreamSpec};
use criterion::{Criterion, black_box, criterion_group, criterion_main};

const NOW_MS: u64 = 1_000_000;
const TOKEN_PAYLOAD: &[u8] = b"GPT-4o-token-0xABCD";

fn make_segment(seq: u64) -> RealtimeSegment {
    RealtimeSegment::new(seq, NOW_MS + 200, 255, TOKEN_PAYLOAD.to_vec())
}

fn bench_realtime_segment_encode_decode(c: &mut Criterion) {
    let seg = make_segment(7);
    let encoded = RealtimeStream::encode_segment(&seg);
    let mut group = c.benchmark_group("realtime/segment_roundtrip");
    group.bench_function("encode_200B", |b| {
        b.iter(|| black_box(RealtimeStream::encode_segment(black_box(&seg))))
    });
    group.bench_function("decode_200B", |b| {
        b.iter(|| black_box(RealtimeStream::decode_segment(black_box(&encoded)).unwrap()))
    });
    group.finish();
}

fn bench_realtime_partial_order_push(c: &mut Criterion) {
    let mut stream = RealtimeStream::open(
        1,
        RealtimeStreamSpec {
            max_ooo: 8,
            max_latency_ms: 200,
            cancel_token: 42,
            erasure: None,
        },
        255,
    );
    // Имитация LLM-интерлива: сегменты приходят частично out-of-order.
    let mut order = (0..1024).collect::<Vec<_>>();
    order.reverse(); // вообще в обратном порядке: worst-case перестановка
    let mut idx = 0usize;
    c.bench_function("realtime/push_ooo_window8", |b| {
        b.iter(|| {
            let seq = order[idx % order.len()];
            idx += 1;
            black_box(stream.push(make_segment(seq), NOW_MS));
        })
    });
}

fn bench_realtime_evict_stale(c: &mut Criterion) {
    // 1024 сегмента, половина уже просрочена — worst-case anti-HOL.
    let segs = (0..1024u64)
        .map(|i| RealtimeSegment::new(i, NOW_MS + 100 - (i % 200), 255, TOKEN_PAYLOAD.to_vec()))
        .collect::<Vec<_>>();
    let mut stream = RealtimeStream::open(
        2,
        RealtimeStreamSpec {
            max_ooo: 1024,
            max_latency_ms: 200,
            cancel_token: 1,
            erasure: None,
        },
        255,
    );
    c.bench_function("realtime/evict_stale_1024", |b| {
        b.iter(|| {
            for s in &segs {
                black_box(stream.push(s.clone(), NOW_MS));
            }
            black_box(stream.enforce_budget(NOW_MS, 0.10));
        })
    });
}

criterion_group!(
    benches,
    bench_realtime_segment_encode_decode,
    bench_realtime_partial_order_push,
    bench_realtime_evict_stale
);
criterion_main!(benches);
