#![no_main]
//! Fuzz-таргет: произвольные байты в `Frame::decode` / `Extension::decode`.
//!
//! Инвариант: парсинг сетевого входа никогда не паникует (только Ok/Err).
//! Закрывает пункт B5 из `docs/REVIEW_PRODUCTION_2026-03.md`.
//!
//! Запуск: `cargo +nightly fuzz run framing_decode`

use libfuzzer_sys::fuzz_target;

use aether_core::framing::Extension;
use aether_core::framing::Frame;
use aether_core::MAX_PACKET_SIZE;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_PACKET_SIZE {
        return;
    }
    // Полный фрейм: header (short/long) + цепочка TLV-расширений + payload.
    let _ = Frame::decode(data);
    // Отдельная TLV-запись расширения.
    let _ = Extension::decode(data);
});