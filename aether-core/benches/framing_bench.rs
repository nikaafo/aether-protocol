//! Реальные бенчмарки горячего пути Aether Core (criterion).
//!
//! Заменяет прежнюю «заглушку» `black_box(42)` реальными измерениями:
//! framing encode/decode, AEAD seal/open, erasure encode/decode, congestion.
//!
//! Запуск:
//! ```bash
//! cargo bench -p aether-core
//! ```

use aether_core::congestion::CongestionController;
use aether_core::crypto::{AeadAlgorithm, AeadSession, DirectionalKeys};
use aether_core::erasure::{ErasureConfig, ErasureEncoder, decode};
use aether_core::framing::{Frame, FrameType};
use criterion::{Criterion, black_box, criterion_group, criterion_main};

fn bench_framing_encode_short(c: &mut Criterion) {
    let frame = Frame::new_short(FrameType::Data, 1, 0xCAFE, 4096, vec![0xAB; 1024]);
    c.bench_function("framing/encode_short_1KiB", |b| {
        b.iter(|| black_box(frame.encode()))
    });
}

fn bench_framing_decode_short(c: &mut Criterion) {
    let frame = Frame::new_short(FrameType::Data, 1, 0xCAFE, 4096, vec![0xAB; 1024]);
    let bytes = frame.encode();
    c.bench_function("framing/decode_short_1KiB", |b| {
        b.iter(|| black_box(Frame::decode(black_box(&bytes)).unwrap()))
    });
}

fn bench_framing_encode_long(c: &mut Criterion) {
    let frame = Frame::new_long(FrameType::Handshake, 0, 0xCAFE, 0x11223344, vec![0xCD; 512]);
    c.bench_function("framing/encode_long_handshake", |b| {
        b.iter(|| black_box(frame.encode()))
    });
}

fn bench_aead_seal_open_1kib(c: &mut Criterion) {
    let keys = DirectionalKeys::derive(b"bench-secret-32-bytes-long!", b"bench-tx").unwrap();
    let plaintext = vec![0x5A; 1024];
    let ciphertext = keys.seal(&plaintext, b"aad").unwrap();

    let mut group = c.benchmark_group("crypto/aead_aes256gcm_1KiB");
    group.bench_function("seal", |b| {
        b.iter(|| black_box(keys.seal(black_box(&plaintext), b"aad")))
    });
    group.bench_function("open", |b| {
        b.iter(|| black_box(keys.open(black_box(&ciphertext), b"aad")))
    });
    group.finish();
}

fn bench_aead_session_derive(c: &mut Criterion) {
    c.bench_function("crypto/aead_session_derive", |b| {
        b.iter(|| {
            black_box(AeadSession::new(black_box(&[7u8; 32]), AeadAlgorithm::Aes256Gcm).unwrap())
        })
    });
}

fn bench_erasure_encode_decode(c: &mut Criterion) {
    let config = ErasureConfig {
        source_symbols: 64,
        symbol_size: 1024,
        redundancy: 1.5,
    };
    let encoder = ErasureEncoder::new(config).unwrap();
    let block = vec![0x3C; encoder.block_size()];

    let mut group = c.benchmark_group("erasure/rs_k64_s1024_r1.5");
    group.bench_function("encode_64KiB", |b| {
        b.iter(|| black_box(encoder.encode(black_box(&block)).unwrap()))
    });

    // Декодирование по систематическим символам (K из N получены).
    let symbols = encoder.encode(&block).unwrap();
    let sys: Vec<_> = symbols.iter().take(encoder.k()).cloned().collect();
    group.bench_function("decode_64KiB_systematic", |b| {
        b.iter(|| black_box(decode(black_box(&sys), encoder.k(), encoder.symbol_size()).unwrap()))
    });
    group.finish();
}

fn bench_congestion_ack_loss(c: &mut Criterion) {
    let mut ctrl = CongestionController::new(10 * 1376);
    let mut group = c.benchmark_group("congestion/controller");
    group.bench_function("on_ack", |b| {
        b.iter(|| {
            ctrl.on_ack(
                black_box(1376),
                black_box(50_000),
                black_box(std::time::Instant::now()),
            );
            black_box(ctrl.state)
        })
    });
    group.bench_function("on_loss", |b| {
        b.iter(|| {
            ctrl.on_loss(black_box(50_000));
            black_box(ctrl.state)
        })
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_framing_encode_short,
    bench_framing_decode_short,
    bench_framing_encode_long,
    bench_aead_seal_open_1kib,
    bench_aead_session_derive,
    bench_erasure_encode_decode,
    bench_congestion_ack_loss
);
criterion_main!(benches);
