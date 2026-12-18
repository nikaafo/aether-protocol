//! Интероп-векторы Aether-RS v0.1 (Приложение E спеки).
//!
//! Векторы детерминированы: любая независимая реализация обязана
//! воспроизводить байт-в-байт те же результаты.
//!
//! Регенерация: `cargo test -p aether-core --test interop_vectors print_vectors -- --ignored --nocapture`

use aether_core::erasure::{ErasureConfig, ErasureEncoder};
use aether_core::framing::{ExtType, Extension, Frame, FrameType};
use ml_kem::{Decapsulate, FromSeed, MlKem768};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

/// V1: Data-пакет, short header, без расширений.
fn v1_short_data() -> Vec<u8> {
    Frame::new_short(FrameType::Data, 1, 0xDEADBEEF, 0, b"hello".to_vec()).encode()
}

/// V2: Initial-пакет, long header.
fn v2_long_initial() -> Vec<u8> {
    Frame::new_long(
        FrameType::Initial,
        0,
        0x0000_0001,
        0x1122_3344_5566_7788,
        (0u8..8).collect(),
    )
    .encode()
}

/// V3: Data-пакет с цепочкой расширений Timestamp + Priority + Terminator.
fn v3_short_with_extensions() -> Vec<u8> {
    let mut f = Frame::new_short(FrameType::Data, 1, 0xDEADBEEF, 0, b"hello".to_vec());
    // Timestamp: 64-битные микросекунды = 1_000_000 (фиксированное значение).
    f.add_extension(Extension::new(
        ExtType::Timestamp,
        vec![0, 0, 0, 0, 0, 0x0F, 0x42, 0x40],
    ));
    // Priority: 0xFF (critical).
    f.add_extension(Extension::new(ExtType::Priority, vec![0xFF]));
    f.encode()
}

/// V4: Erasure-кодирование блока K=2, symbol_size=64 (минимум по спеке),
/// R=2.0 (N=4), блок = [0x00..=0x7F] (128 байт). Печатается конкатенация
/// всех N символов (по 1 байту индекса + 64 байта данных).
fn v4_erasure_block() -> Vec<u8> {
    let enc = ErasureEncoder::new(ErasureConfig {
        source_symbols: 2,
        symbol_size: 64,
        redundancy: 2.0,
    })
    .expect("valid config");
    let block: Vec<u8> = (0u8..128).collect();
    let symbols = enc.encode(&block).expect("encode ok");
    assert_eq!(symbols.len(), 4);
    let mut out = Vec::new();
    for s in &symbols {
        out.push(s.index);
        out.extend_from_slice(&s.data);
    }
    out
}

/// Строка: эталонный session_key для гибридного handshake (V8).
const V8_EXPECTED: &str = "d57a2e462c8836976074a97a5dfc91c2505777c168c1e97be8a0143a68d48af5";

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// V8: PQC hybrid handshake (ML-KEM-768 детерминированный + X25519).
///
/// Vектор фиксирует квантово-безопасный handshake с первого байта:
/// 1. ML-KEM-768 ключи из фиксированного seed (`MlKem768::from_seed`).
/// 2. Детерминированная капсуляция (`encapsulate_deterministic`).
/// 3. X25519 DH с фиксированными статичными ключами.
/// 4. `session_key = SHA256("AETHER-HYBRID-v1" || pqc_ss || x_ss)`.
///
/// Это независимо воспроизводимый вектор: любая реализация обязана дать
/// те же байты для этого набора констант.
fn v8_pqc_hybrid_handshake() -> Vec<u8> {
    // ---- 1. ML-KEM-768 keypair из детерминированного seed (64 байта).
    const SEED: [u8; 64] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c,
        0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b,
        0x3c, 0x3d, 0x3e, 0x3f,
    ];
    let seed_arr = ml_kem::array::Array::from(SEED);
    let (dk, ek) = MlKem768::from_seed(&seed_arr);

    // ---- 2. Детерминированная капсуляция (32 байта m).
    const M: [u8; 32] = [
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
        0x0e, 0x0f,
    ];
    let m_arr = ml_kem::array::Array::from(M);
    let (ct, ss_pqc) = ek.encapsulate_deterministic(&m_arr);

    // ---- 3. X25519 DH с фиксированными статичными ключами.
    const A_SK: [u8; 32] = [9u8; 32]; // классический тестовый скаляр
    const B_SK: [u8; 32] = [8u8; 32];
    let a = StaticSecret::from(A_SK);
    let b_pub = PublicKey::from(&StaticSecret::from(B_SK));
    let x_ss = a.diffie_hellman(&b_pub);

    // ---- 4. Объединение: session_key = SHA256("AETHER-HYBRID-v1" || pqc_ss || x_ss).
    let mut h = Sha256::new();
    h.update(b"AETHER-HYBRID-v1");
    h.update(ss_pqc.as_slice());
    h.update(x_ss.as_bytes());
    let session_key = h.finalize().to_vec();

    // Проверка согласования: dk.decapsulate(ct) == ss_pqc.
    let dk_decap = dk.decapsulate(&ct);
    assert_eq!(dk_decap.as_slice(), ss_pqc.as_slice(), "ML-KEM согласован");

    // Вектор: [ek_bytes | ct_bytes | x_ss_bytes?] Нет — важно лишь session_key.
    // Печатаем детерминированный session_key как вектор.
    session_key
}

/// Генератор эталонных строк (запускать вручную: --ignored --nocapture).
#[test]
#[ignore]
fn print_vectors() {
    println!("V1_SHORT_DATA           = \"{}\"", hex(&v1_short_data()));
    println!("V2_LONG_INITIAL         = \"{}\"", hex(&v2_long_initial()));
    println!(
        "V3_SHORT_WITH_EXT       = \"{}\"",
        hex(&v3_short_with_extensions())
    );
    println!(
        "V4_ERASURE_K2_SYM64_R20  = \"{}\"",
        hex(&v4_erasure_block())
    );
    println!(
        "V8_PQC_HYBRID_SESSION_KEY = \"{}\"",
        hex(&v8_pqc_hybrid_handshake())
    );
}

// ────────────────────────────────────────────────────────────────────
// Обязательные проверки (roundtrip + соответствие эталону)
// ────────────────────────────────────────────────────────────────────

#[test]
fn v1_short_data_roundtrip_and_vector() {
    let bytes = v1_short_data();
    assert_eq!(bytes.len(), 16 + 5);

    // Структурные инварианты (не зависят от эталона):
    assert_eq!(bytes[0] >> 4, 0, "version 0");
    assert_eq!(bytes[1], 0x80, "Data type_lo | no ext | stream_hi=0");
    assert_eq!(&bytes[4..8], &[0, 0, 0, 0], "offset");
    assert_eq!(&bytes[8..12], &[0, 0, 0, 5], "length=payload only");

    // Roundtrip декодирования.
    let decoded = Frame::decode(&bytes).expect("decode ok");
    assert_eq!(decoded.payload, b"hello");
    assert_eq!(decoded.header.stream_id, 1);
    assert_eq!(decoded.header.connection_id, 0xDEADBEEF);
}

#[test]
fn v2_long_initial_roundtrip_and_vector() {
    let bytes = v2_long_initial();
    assert_eq!(bytes.len(), 24 + 8);
    assert_eq!(bytes[1] & 0x20, 0x20, "H=1 для long header");

    let decoded = Frame::decode(&bytes).expect("decode ok");
    let long = decoded.long_header.expect("long header present");
    assert_eq!(long.source_connection_id, 0x1122_3344_5566_7788);
    assert_eq!(decoded.header.connection_id, 0x0000_0001);
}

#[test]
fn v3_extensions_chain_roundtrip_and_vector() {
    let bytes = v3_short_with_extensions();
    // header 16 + ts ext 12 + prio ext 5 + terminator 4 + payload 5 = 42
    assert_eq!(bytes.len(), 16 + 12 + 5 + 4 + 5);
    assert_ne!(bytes[1] & 0x10, 0, "E=1: расширения есть");

    let decoded = Frame::decode(&bytes).expect("decode ok");
    assert_eq!(decoded.extensions.len(), 2, "терминатор не входит в список");
    assert_eq!(decoded.extensions[0].ext_type, ExtType::Timestamp);
    assert_eq!(decoded.extensions[1].ext_type, ExtType::Priority);
    assert_eq!(decoded.payload, b"hello");
}

#[test]
fn v4_erasure_systematic_part_is_source() {
    let out = v4_erasure_block();
    assert_eq!(
        out.len(),
        4 * 65,
        "4 символа по (1 байт индекса + 64 байта данных)"
    );
    // Систематические символы 0,1 — это сам блок.
    assert_eq!(out[0], 0);
    assert_eq!(&out[1..65], &(0u8..64).collect::<Vec<u8>>()[..]);
    assert_eq!(out[65], 1);
    assert_eq!(&out[66..130], &(64u8..128).collect::<Vec<u8>>()[..]);
    // Repair-символы 2,3 — ненулевые линейные комбинации.
    assert!(out[130..195].iter().any(|&b| b != 0));
    assert!(out[195..260].iter().any(|&b| b != 0));
}

#[test]
fn v8_pqc_hybrid_handshake_vector() {
    let key = v8_pqc_hybrid_handshake();
    // Детерминированный вектор: session_key ровно 32 байта.
    assert_eq!(key.len(), 32);
    // Ключ не нулевой и не тривиальный.
    assert!(key.iter().any(|&b| b != 0), "session key non-zero");
    // Структурный инвариант: детерминированная привязка к домену.
    assert_ne!(key, [0u8; 32]);
    // Детерминированность: повторный вызов даёт те же байты.
    assert_eq!(key, v8_pqc_hybrid_handshake());

    // Эталонный вектор (независимо воспроизводимая константа):
    // session_key = SHA256("AETHER-HYBRID-v1" || ss_pqc || ss_x25519)
    // при фиксированных SEED/M и X25519 [9;32]*[8;32].
    assert_eq!(hex(&key), V8_EXPECTED);
}

// ────────────────────────────────────────────────────────────────────
// Golden vectors (conformance gate)
//
// Любое изменение wire-формата обязано изменить эти константы.
// `cargo test -p aether-core --test interop_vectors` прогоняется в CI
// как обязательный conformance gate.
//
// Регенерация: `cargo test -p aether-core --test interop_vectors print_vectors -- --ignored --nocapture`
// Эталонный файл: spec/vectors/v0_1.txt
// ────────────────────────────────────────────────────────────────────

#[test]
fn golden_vectors_must_not_drift() {
    assert_eq!(
        hex(&v1_short_data()),
        "008000010000000000000005deadbeef68656c6c6f"
    );
    assert_eq!(
        hex(&v2_long_initial()),
        "0020000000000000000000080000000111223344556677880001020304050607"
    );
    assert_eq!(
        hex(&v3_short_with_extensions()),
        "009000010000000000000005deadbeef0100000800000000000f424002000001ff0000000068656c6c6f"
    );
    assert_eq!(
        hex(&v4_erasure_block()),
        "00000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f01404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f02f675ed6ec043db589a198102ac2fb7342ead35b6189b038042c159da74f76fec5bd840c36dee76f537b42caf01821a998300981bb536ae2def6cf477d95ac24103b132aa2987049c1fdd5ec645eb68f07369ea72f15fdc44c705861e9d33b028ab1c9f07842aa931b270f36be846c55ddec447df5cf271e96aa82bb3309e1d8506"
    );
    assert_eq!(hex(&v8_pqc_hybrid_handshake()), V8_EXPECTED);
}
