# Aether Protocol — Developer Guide (transport and cryptography)

> **Status: legacy (transport era, v0.2).** This guide covers the frozen L4 transport and its
> cryptography, not the product. For the control plane start with [HANDOVER](HANDOVER.md) §2 and §8.
> The transport is not extended.

> Назначение: технический обзор для разработчика, который интегрирует Aether
> или вносит вклад в протокол. Материал ограничен **транспортным уровнем** и
> **связанной с транспортом криптографией**; экономика, токены и бизнес-модели
> здесь не рассматриваются (см. `docs/PRODUCT.md`, `docs/business/business-model.md`).
> Версия: v0.2, 2026-08-31.

## 1. Что такое Aether

Aether — это **транспортный протокол четвёртого уровня (L4)**, спроектированный
как альтернатива TCP/UDP для сценариев, которым нужны:

- **мультиплексирование** потоков в одном соединении;
- **шифрование по умолчанию** без настройки (X25519 + AEAD);
- **multi-path** — миграция между путями без разрыва;
- **self-sovereign identity** — пиры доказывают свою личность ключом Ed25519;
- **realtime-семантика** — частичный порядок, дедлайны, отсутствие
  HOL-блокировок;
- **подписанные обязательства доставки** (`SlaObligation`, CoS/SLA-канон v0.2)
  как транспортный механизм гарантии качества.

**Реализация:** Rust, `#![forbid(unsafe_code)]` во всех крейтах, Apache-2.0.
Workspace-крейты: `aether-core`, `aether-stream`, `aether-sdk`, `aether-gateway`,
`aether-relay`, `aether-transfer`, `demo/`.

## 2. Ключевые E2E-свойства

| Свойство | Значение |
|---|---|
| Wire format | short-заголовок 16 Б / long-заголовок 24 Б, TLV-расширения |
| PQC hybrid handshake | ML-KEM-768 + X25519 (квантово-устойчиво с первого байта) |
| Шифрование | AEAD: AES-256-GCM / ChaCha20-Poly1305 |
| KDF | HKDF (сессионные ключи), эпохальная ротация 3–5 сек |
| Identity | Ed25519, верификация пиров до обмена данными |
| Stream multiplexing | до 262143 потоков на соединение |
| Realtime streams | partial-order, deadline-based eviction (v0.2) |
| Congestion control | Aether-CC (гибрид BBRv3 + NewReno для шумных каналов) |
| Multi-path | миграция соединения, проверка путей |
| Discovery | mDNS/DHT обнаружение пиров |
| SLA | `SlaObligation` — подписанное Ed25519 обязательство доставки |
| Порт по умолчанию | 9000 (`AETHER_DEFAULT_PORT`) |

## 3. Архитектура пакетов (crates)

| Крейт | Роль |
|---|---|
| `aether-core` | Базовое ядро: framing, handshake, crypto, connection, stream, realtime |
| `aether-stream` | Realtime LLM-стриминг SDK + демон `aether-streamd` |
| `aether-sdk` | Интеграционный SDK + мониторинг (Prometheus-метрики, feature `monitoring`) |
| `aether-gateway` | L4-прокси TCP/HTTP поверх Aether (`--aether` режим) |
| `aether-relay` | Relay `NetDuct` + `ReputationEngine` (lossy-каналы) |
| `aether-transfer` | Доставка файлов под подписанными SLA-обязательствами |
| `demo/` | Демо-приложение (не продающее): echo-сервер, error-path |
| `spec/` | Спецификации (draft v1/v2) |
| `infra/` | Бенчмарк-стенд: bench.sh/report.sh, mock_sse.py |

## 4. Быстрый старт

```rust,no_run
use aether_core::{Connection, Config, Identity};

let identity = Identity::generate();
let config = Config::default();

// Сервер
let mut listener = Connection::bind("0.0.0.0:9000", identity, config.clone()).await?;
let mut conn = listener.accept().await?;

// Клиент
let mut conn = Connection::connect("127.0.0.1:9000", config).await?;
let sid = conn.open_stream()?;
```

### Realtime-поток (v0.2)

```rust,no_run
use aether_core::{Config, Connection, Identity, RealtimeSegment, RealtimeStreamSpec};

let mut conn = Connection::connect("127.0.0.1:9000", Config::default()).await?;
let spec = RealtimeStreamSpec { max_ooo: 8, max_latency_ms: 200, cancel_token: 0xDEAD_BEEF };
let sid = conn.open_realtime_stream(spec, 255).await?;
let now_ms: u64 = 1_700_000_000_000;
let seg = RealtimeSegment::new(0, now_ms + 200, 255, b"token".to_vec());
conn.send_realtime_segment(sid, seg).await?;
```

### Realtime LLM-стриминг (`aether-stream`)

```bash
# Сборка с TLS (для https:// к LLM-провайдерам) и KPI-мониторингом
cargo build -p aether-stream --features tls,monitoring

# Контракт LLM_* (см. .env.example)
export LLM_BASE_URL="https://api.openai.com/v1"
export LLM_MODEL="deepseek/deepseek-v4-flash"
export LLM_API_KEY="..."

# Реальный токен-стрим через /chat/completions (stream)
cargo run -q -p aether-stream --bin aether-streamd -- llm "что нового в v0.2?"
```

## 5. API-справка

| Метод | Описание |
|---|---|
| `Connection::bind(addr, identity, config)` | Листенер (async) |
| `Connection::connect(addr, config)` | Клиентская сессия (async) |
| `Listener::accept()` | Принять входящее соединение (async) |
| `Connection::open_stream()` | Открыть ordinary reliable ordered поток → `StreamId` |
| `Connection::accept_stream()` | Принять входящий поток (sync) |
| `Connection::open_realtime_stream(spec, priority)` | Открыть realtime-поток (partial-order + deadline) |
| `Connection::send_realtime_segment(sid, seg)` | Отправить realtime-сегмент |
| `Connection::read_realtime_segments(sid, now_ms)` | Прочитать готовые сегменты |
| `Connection::cancel_realtime_stream(sid)` | Отмена потока (cancel token) |
| `RealtimeStream::encode_segment` / `decode_segment` | Wire-кодирование сегмента |
| `RealtimeStream::push(seg, now_ms)` | partial-order сборка, deadline-eviction |
| `RealtimeStream::enforce_budget(now, ratio)` | auto-cancel при доле просроченных |
| `SlaObligation::sign` / `sign_v02` | Подписать обязательство доставки (канон v0.1/v0.2) |
| `SlaObligation::verify(vk)` | Проверить подпись по VerifyingKey |
| `SlaObligation::canonical()` | SHA-256 канона подписи |

## 6. Wire format

- **Short header** — 16 байт: версия/тип фрейма, connection id, sequence.
- **Long header** — 24 байта: handshake и управление; расширенный набор полей.
- **TLV-цепочка** — `(type, length, value)`. В v0.2: `PathTelemetry` (ext 0x06)
  в `ping`, `LatencyBudget` (ext 0x09) в realtime-открытии.
- **Realtime-фреймы**: `StreamRealtimeOpen` (0x0A), `StreamCancel` (0x0B).
- **Размеры**: `MAX_PACKET_SIZE` = 1400, `MAX_PAYLOAD_SIZE` = 1376
  (запас под Ethernet MTU 1500 − IP − UDP).

Полная спецификация — `spec/aether-v0.1.md`.

## 7. Безопасность

- **X25519** ECDH для PFS; **Ed25519** identity для proof-of-ownership.
- **AEAD**: AES-256-GCM (основной) / ChaCha20-Poly1305 (потоковый nonce).
- **HKDF** для сессионных ключей; **эпохальная ротация 3–5 сек**.
- **PQC hybrid (v0.2)**: ML-KEM-768 + X25519; `session_key =
  SHA256("AETHER-HYBRID-v1" ‖ pqc_ss ‖ x_ss)`; интероп-вектор V8 —
  детерминированный (`MlKem768::from_seed` + `encapsulate_deterministic`).
- Верификация identity пиров — до обмена данными.
- **TLS к LLM-провайдерам** (`aether-stream`): tokio-rustls + webpki-roots,
  feature `tls` — обязателен для `https://`.

## 8. Realtime streams (v0.2)

- `RealtimeSegment { sequence, deadline_ms, priority, data }`; wire:
  `u64 seq | u64 deadline_ms | u8 prio | payload`.
- **partial-order**: окно `max_ooo` — буферизация OOO-сегментов до сборки.
- **deadline-based eviction**: `now_ms > deadline_ms` → сегмент выбрасывается
  (anti-HOL, anti-bufferbloat).
- **auto-cancel**: `enforce_budget(now, 0.10)` — доля
  `budget_violations / total_received` > 10% → поток неактивен (отменён).
- **Приоритет**: 0 = bulk, 255 = critical.
- **KPI пилота**: доля просроченных сегментов < 1% (покрыто тестами).

Дефолтные профили SDK (`aether-stream`):

| CoS | Приоритет | Бюджет | OOO-окно | Cancel token |
|---|---|---|---|---|
| Interactive | 255 | 200 мс | 8 | `0xDEAD_BEEF` |
| Agentic | 200 | 400 мс | 16 | `0xCAFE_BABE` |
| Bulk | 0 | — | 32 | `0xB01D_00EE` |

## 9. CoS/SLA canon v0.2

`SlaObligation` — подписанное релеем обязательство доставки (Ed25519),
верифицируемое любой стороной за O(1). Канон версионируется доменным
префиксом:

- **V01** — `"SlaV0.1" ‖ file_id ‖ deadline_secs ‖ loss_pct(bits) ‖ relay ‖ sender ‖ created_at`;
- **V02** — к базовым полям дописываются `delivery_class` (1 байт) и `budget_ms`
  (2 байта, `0xFFFF` = не задан).

Подпись: `sign(sk, file_id, sla, sender, now)` → V01;
`sign_v02(sk, file_id, sla, sender, now, delivery_class, budget_ms)` → V02.
Проверка — `verify(vk)`; `canonical()` — SHA-256 канона.
`DeliveryClass`: `BestEffort = 0`, `Guaranteed = 1`, `Realtime = 2`.

Это чистый транспортный механизм: платёжных схем и компенсаций в нём нет —
только доказуемое обязательство над фактом доставки.

## 10. Конфигурация и CLI

```text
aether-streamd <send|recv|status|llm> [key=value ...] [--network=ADDR]
```

- `send` / `recv`: файлы/потоки; `--network=127.0.0.1:PORT` — реальный
  UDP-транспорт (без флага — локальный стаб-конвейер).
- `llm`: OpenAI/Polza-совместимый `/chat/completions` (stream).
- Env-контракт: `LLM_MODEL`, `LLM_API_KEY` (обязательны), `LLM_BASE_URL`
  (по умолчанию `https://api.openai.com/v1`), `LLM_MAX_TOKENS`,
  `LLM_TEMPERATURE`, `LLM_PROVIDER` (прозрачная строка).
- `--help` / `--version`.

## 11. Тестирование и производительность

```bash
cargo test --workspace                      # все тесты зелёные
cargo test -p aether-core --test interop_vectors    # V1–V8 (framing/erasure/PQC)
cargo test -p aether-transfer --test interop_sla    # SLA-канон V01/V02
cargo test -p aether-transfer --test e2e_lossy      # error-path: loss → retry → heal
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

Бенчмарки (criterion; Apple silicon, opt-level 3 + LTO — старые замеры в `archive/legacy-notes/07_bench/`):

| Бенчмарк | Результат |
|---|---|
| framing encode short 1KiB | ~51 нс |
| framing decode short 1KiB | ~86 нс |
| AEAD AES-256-GCM seal 1KiB | ~9.5 µс |
| AEAD AES-256-GCM open 1KiB | ~9.1 µс |
| HKDF сессионный | ~4.0 µс |
| erasure RS encode 64KiB | ~1.67 мс |
| congestion on_ack | ~147 µс |

Realtime-бенчмарк: `cargo bench -p aether-core --bench realtime_bench`
(encode/decode сегмента, `push` в OOO-окне, `evict_stale`, `enforce_budget`).

## 12. Сборка и фичефлаги

```bash
# Базовый crate (без TLS/мониторинга)
cargo build -p aether-stream

# Реальный TLS (https:// к LLM-провайдерам)
cargo build -p aether-stream --features tls

# KPI-мониторинг (Prometheus-метрики через aether-sdk)
cargo build -p aether-stream --features monitoring

# Весь workspace
cargo build --workspace
```

Features `aether-stream`: `tls` (tokio-rustls + webpki-roots), `monitoring`
(aether-sdk; feature-gated, чтобы основная сборка оставалась лёгкой).

Связанные документы: `docs/STREAMING.md` (realtime v0.2), `docs/QUICKSTART_DEV.md`,
ADR-004 (realtime streams), ADR-005 (CoS/SLA), ADR-006 (latency budget),
`spec/aether-v0.1.md`, `spec/aether-transfer-v0.1.md`.