#![no_main]
//! Fuzz-таргет: произвольные байты в realtime-сегмент.
//!
//! Инвариант: `RealtimeStream::decode_segment` никогда не паникует (v0.2 realtime).
//! Закрывает пункт B5 (сетевой вход realtime-класса).
//!
//! Запуск: `cargo +nightly fuzz run realtime_segments`

use libfuzzer_sys::fuzz_target;

use aether_core::realtime::RealtimeStream;
use aether_core::MAX_PACKET_SIZE;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_PACKET_SIZE {
        return;
    }
    let _ = RealtimeStream::decode_segment(data);
});