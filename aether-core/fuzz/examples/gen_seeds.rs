//! Генератор seed-корпусов для fuzz-таргетов.
//!
//! Запуск (stable, без nightly): `cargo run --example gen_seeds` из `aether-core/fuzz`.
//! Пишет валидные кодировки в `seeds/<target>/` — стартовая точка для libFuzzer,
//! чтобы сразу покрывать вю структуру wire-формата.

use std::fs;
use std::path::Path;

use aether_core::framing::{ExtType, Extension, Frame, FrameType};
use aether_core::handshake::{Capabilities, ClientHello, ServerHello};
use aether_core::identity::Identity;
use aether_core::realtime::{RealtimeSegment, RealtimeStream};
use aether_core::crypto::{
    MLKEM768_CIPHERTEXT_LEN, MLKEM768_PUBLIC_KEY_LEN,
};

fn write(dir: &str, name: &str, bytes: &[u8]) {
    let d = Path::new("seeds").join(dir);
    fs::create_dir_all(&d).expect("create seed dir");
    fs::write(d.join(name), bytes).expect("write seed");
}

fn main() {
    let identity = Identity::from_seed([0x42; 32]);
    let caps = Capabilities::default();

    // ── framing seeds ────────────────────────────────────────────────────
    // V1: short header + payload.
    let f = Frame::new_short(FrameType::Data, 1, 0xDEAD_BEEF, 0, b"hello".to_vec());
    write("framing", "short_data.bin", &f.encode());

    // V3: short header + TLV-цепочка (Timestamp + Priority) + payload.
    let mut f = Frame::new_short(FrameType::Data, 7, 0x1234_5678, 42, b"payload".to_vec());
    f.add_extension(Extension::new(
        ExtType::Timestamp,
        vec![0, 0, 0, 0, 0, 0x0F, 0x42, 0x40],
    ));
    f.add_extension(Extension::new(ExtType::Priority, vec![0xFF]));
    write("framing", "short_extensions.bin", &f.encode());

    // Long header: Initial.
    let f = Frame::new_long(
        FrameType::Initial,
        0,
        0x0000_0001,
        0x1122_3344_5566_7788,
        (0u8..8).collect(),
    );
    write("framing", "long_initial.bin", &f.encode());

    // ── handshake seeds ──────────────────────────────────────────────────
    let ch = ClientHello::new(0x1234, [0x11; 32], &identity, caps.clone());
    write("handshake", "client_hello.bin", &ch.encode());

    let ch_pqc = ClientHello::new_pqc(
        0x1234,
        [0x11; 32],
        [0x22; MLKEM768_PUBLIC_KEY_LEN],
        &identity,
        caps.clone(),
    );
    write("handshake", "client_hello_pqc.bin", &ch_pqc.encode());

    let sh = ServerHello::new(0x5555, 0x1234, [0x33; 32], &identity, b"transcript", caps.clone());
    write("handshake", "server_hello.bin", &sh.encode());

    let sh_pqc = ServerHello::new_pqc(
        0x5555,
        0x1234,
        [0x33; 32],
        [0x44; MLKEM768_CIPHERTEXT_LEN],
        &identity,
        b"transcript",
        caps.clone(),
    );
    write("handshake", "server_hello_pqc.bin", &sh_pqc.encode());

    // ── realtime seeds ───────────────────────────────────────────────────
    for (i, data) in [b"tok".to_vec(), b"token-stream-payload".to_vec()].iter().enumerate() {
        let seg = RealtimeSegment::new(i as u64, 1000, 200, data.clone());
        write("realtime", &format!("segment_{i}.bin"), &RealtimeStream::encode_segment(&seg));
    }

    println!(
        "seeds written: framing={} handshake={} realtime={}",
        fs::read_dir("seeds/framing").map(|d| d.count()).unwrap_or(0),
        fs::read_dir("seeds/handshake").map(|d| d.count()).unwrap_or(0),
        fs::read_dir("seeds/realtime").map(|d| d.count()).unwrap_or(0),
    );
}