//! Property-based тесты (stable fuzz-lite) — инварианты на ЛЮБЫХ входных данных.
//!
//! Закрывает пункт «нет property-based тестов на сетевом входе» из
//! `docs/REVIEW_PRODUCTION_2026-03.md` (B5). Nightly не требуется; полный
//! fuzz-контур — в `aether-core/fuzz/` (cargo-fuzz).
//!
//! Запуск: `cargo test -p aether-core --test proptest_properties --release`

use aether_core::framing::{Extension, Frame, FrameType};
use aether_core::realtime::RealtimeStream;
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 2048,
        .. ProptestConfig::default()
    })]

    /// Декодирование произвольных байт не паникует (только Ok/Err).
    #[test]
    fn frame_decode_never_panics(data in proptest::collection::vec(any::<u8>(), 0..1024)) {
        let _ = Frame::decode(&data);
        let _ = Extension::decode(&data);
    }

    /// Realtime-сегмент: декодирование произвольных байт не паникует.
    #[test]
    fn realtime_decode_never_panics(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = RealtimeStream::decode_segment(&data);
    }

    /// Roundtrip short header: encode → decode сохраняет заголовок и payload.
    #[test]
    fn frame_roundtrip_short(
        stream_id in 0u32..262_143u32,
        connection_id in any::<u32>(),
        offset in any::<u32>(),
        payload in proptest::collection::vec(any::<u8>(), 0..256),
    ) {
        let frame = Frame::new_short(
            FrameType::Data,
            stream_id,
            connection_id,
            offset,
            payload.clone(),
        );
        let bytes = frame.encode();
        let decoded = Frame::decode(&bytes).expect("valid frame must decode");
        assert_eq!(decoded.header.stream_id, stream_id);
        assert_eq!(decoded.header.connection_id, connection_id);
        assert_eq!(decoded.payload, payload);
    }

    /// Roundtrip long header (handshake/Initial).
    #[test]
    fn frame_roundtrip_long(
        connection_id in any::<u32>(),
        source_connection_id in any::<u64>(),
        payload in proptest::collection::vec(any::<u8>(), 0..256),
    ) {
        let frame = Frame::new_long(
            FrameType::Initial,
            0,
            connection_id,
            source_connection_id,
            payload.clone(),
        );
        let bytes = frame.encode();
        let decoded = Frame::decode(&bytes).expect("valid frame must decode");
        assert_eq!(decoded.header.connection_id, connection_id);
        assert_eq!(
            decoded.long_header.expect("long header present").source_connection_id,
            source_connection_id
        );
        assert_eq!(decoded.payload, payload);
    }
}
