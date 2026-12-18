# Aether-core fuzz (cargo-fuzz)

Fuzz-таргеты для парсеров сетевого входа. Требуют **nightly** toolchain
(репозиторий пингует stable 1.97.1 — fuzz-сборка использует отдельный rustup
toolchain и не влияет на `cargo test --workspace`; `aether-core-fuzz` **не**
является member-ом workspace).

## Таргеты

| Таргет | Что фаззит |
|---|---|
| `framing_decode` | `Frame::decode` + `Extension::decode` (header + TLV-цепочки) |
| `handshake_extensions` | `ClientHello::decode` / `ServerHello::decode` |
| `realtime_segments` | `RealtimeStream::decode_segment` (v0.2) |

## Запуск

```bash
# Инсталляция (один раз)
cargo install cargo-fuzz

# SOTA nightly (или зафиксированный fuzz-nightly каналом в rust-toolchain)
rustup toolchain install nightly --profile minimal

cd aether-core/fuzz

# Seed-корпусы (валидные кодировки из wire-формата) — перед первым прогоном
cargo +nightly run --example gen_seeds

# Мини-прогон (саншайн-тест: падает ли мгновенно)
cargo +nightly fuzz run framing_decode -- -runs=10000

# Основные прогоны (в CI — 60–120 сек на таргет; seeds поднимают стартовое покрытие)
cargo +nightly fuzz run framing_decode -- -seed_inputs=seeds/framing -max_total_time=120 -print_final_stats=1
cargo +nightly fuzz run handshake_extensions -- -seed_inputs=seeds/handshake -max_total_time=120
cargo +nightly fuzz run realtime_segments -- -seed_inputs=seeds/realtime -max_total_time=120
```

## Метрики последнего полного прогона (2026-03-09, Apple silicon)

Первый же прогон **нашёл реальный DoS-баг** (см. ниже) — после фикса повторный прогон чист:

| Таргет | Exec-юнитов | Скорость | Новых корпусов | Крэшей |
|---|---|---|---|---|
| `framing_decode` | 2 416 842 | ~39.6k/s | 1 797 | 0 |
| `handshake_extensions` | 2 639 254 | ~43.3k/s | 1 336 | 0 |
| `realtime_segments` | 5 775 121 | ~94.7k/s | 338 | 0 |

## Триаж крэшей

Найденный паникующий вход лежит в `artifacts/<target>/`; воспроизведение:

```bash
RUST_BACKTRACE=1 cargo +nightly fuzz run handshake_extensions artifacts/handshake_extensions/crash-XXXX
```

При панике: починить парсер → добавить вход в `corpus/<target>/` (и, если он
важен, в `seeds/<target>/` как регрессию) → перезапустить прогон. Итог триажа
2026-03-09:

1. **Найденный баг:** `ServerHello::decode` (и аналогичная опасность в
   `ClientHello::decode`) делал прямое индексирование `data[offset]` без проверки
   длины → пустой вход (SHA1 `da39a3ee…`) паниковал `index out of bounds` вместо
   `Err`. Это сетевой DoS-риск «Высокий» по `SECURITY.md`.
2. **Фикс:** безопасные примитивы `take_bytes/take_u8/take_u16/take_u32/take_u64`
   в `aether-core/src/handshake.rs` — каждый выход за границы превращается в
   `Error::ProtocolViolation`. Добавлены regression-тесты
   (`server_hello_decode_never_panics_on_short_input` и др.).
3. **Подтверждение:** повторный прогон всех таргетов — 0 крэшей на ~10.8M входов;
   `cargo test --workspace` зелёный.

## Интеграция с CI

- nightly-прокрутку держите в отдельном workflow (не ломает stable CI);
- стабильный дублёр на каждый PR — property-тесты proptest
  (`aether-core/tests/proptest_properties.rs`, без nightly);
- результаты прогона выкладывать как артефакт `fuzz-crashes`, а step «Check for
  crashes» падает при любом `crash-*` файле (см. `.github/workflows/hardening.yml`);
- nightly автообновляется — для воспроизводимости можно зафиксировать канал в
  `rust-toolchain.toml` (например `nightly-2026-09-02`) и менять осознанно.