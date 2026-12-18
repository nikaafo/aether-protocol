#![no_main]
//! Fuzz-таргет: произвольные байты в handshake-декодеры.
//!
//! Инвариант: ClientHello/ServerHello никогда не паникуют на сетевом входе.
//! Закрывает пункт B5 (`SECURITY.md`: panics на framing/handshake — «Высокий»).
//!
//! Запуск: `cargo +nightly fuzz run handshake_extensions`

use libfuzzer_sys::fuzz_target;

use aether_core::handshake::ClientHello;
use aether_core::handshake::ServerHello;
use aether_core::MAX_PACKET_SIZE;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_PACKET_SIZE {
        return;
    }
    let _ = ClientHello::decode(data);
    let _ = ServerHello::decode(data);
});