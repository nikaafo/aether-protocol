# aether-stream — Realtime LLM-стриминг SDK + `aether-streamd`

`aether-stream` — это открытый слой поверх **Aether Protocol v0.2** для
realtime-доставки LLM-токенов (и любых интерактивных данных) с гарантией:

- **PathTelemetry (make-before-break)** — мониторинг путей через `PathId=1`,
  переключение до деградации.
- **CoS/SLA v0.2** — class-of-service в подписанном обязательстве
  (`SlaObligation`, CanonVersion), проверяемом любой стороной по Ed25519.
- **Latency budget** — жёсткий дедлайн на сегмент: просроченные выбрасываются
  (anti-HOL), при переустановленном бюджете поток отменяется (anti-bufferbloat).

## Продукт: `aether-streamd`

Демон командной строки для отправки/приёма realtime-сегментов и реального
LLM-стриминга.

```
aether-streamd <send|recv|status|llm> [key=value ...] [--network=ADDR]
```

### Команды

| Команда | Назначение |
|---|---|
| `send <file> [cos=… budget_ms=… max_ooo=… priority=…]` | Прочитать файл, нарезать на realtime-сегменты с дедлайном и **отправить** (локальный стаб или `--network`). |
| `recv [key=value …]` | Роль получателя: принять соединение, собрать partial-order, применить budget. |
| `status [key=value …]` | Показать конфигурацию демона и приоритет CoS. |
| `llm "промпт"` | Подключиться к OpenAI/Polza-совместимому `/chat/completions` (stream), прогнать токен-стрим через `StreamPipeline` и напечатать отчёт бюджета. |

### Флаг `--network=ADDR` (D1)

По умолчанию `send`/`recv` работают на локальном стаб-конвейере (без сети).
С флагом `--network=127.0.0.1:PORT` команды используют **реальный транспорт**
`StreamTransport` поверх `aether_core::Connection`:

```sh
# Терминал 1 — получатель:
aether-streamd recv --network=127.0.0.1:9137 cos=interactive budget_ms=500

# Терминал 2 — отправитель:
aether-streamd send data.bin --network=127.0.0.1:9137 cos=interactive budget_ms=500
```

`send` подключается, открывает realtime-поток, шлёт сегменты (дедлайн =
`now + budget_ms`). `recv` принимает одно соединение, качает pump и печатает
полученные сегменты.

### Примеры `llm`

```sh
LLM_BASE_URL=http://127.0.0.1:PORT LLM_API_KEY=… LLM_MODEL=… \
  aether-streamd llm "объясни, что такое анти-HOL"
```

Реальный провайдер по `https://` требует фичефлаг `tls`:

```sh
LLM_BASE_URL=https://polza.ai/api/v1 LLM_MODEL=deepseek/deepseek-v4-flash \
LLM_API_KEY=pza_… cargo run -p aether-stream --features tls -- \
  aether-streamd llm "привет"
```

## LLM-интеграция (общий код-путь)

`aether-streamd llm` и live-тест `tests/llm_through_pipeline.rs` используют
**один и тот же прод-код-путь**, который проходит реальные токены через
конвейер realtime-доставки:

```
LlmClient::connect() → TokenStream::open() → next_token() × N
  → StreamPipeline::chunk(token, now)   // deadline = now + budget_ms
  → evict_stale(segs, now)              // anti-HOL: просроченные выброшены
  → should_cancel()                     // anti-bufferbloat: авто-отмена
```

Это отличается от `tests/provider_live.rs`, который проверяет провайдера через
`reqwest` (внешний SSE-парсер, отдельный путь). Для проверки реального
инженерного пути (бюджет, anti-HOL, порядок сегментов) используйте
`tests/llm_through_pipeline.rs`.

### Env-контракт (единый для CLI/тестов/скрипта)

| Переменная | Обязательна | Значение по умолчанию |
|---|---|---|
| `LLM_MODEL` | да | — |
| `LLM_API_KEY` | да | — |
| `LLM_BASE_URL` | нет | `https://api.openai.com/v1` |
| `LLM_PROVIDER` | нет | `openai` |
| `LLM_MAX_TOKENS` | нет | `4096` |
| `LLM_TEMPERATURE` | нет | `0.3` |
| `LLM_TTFT_LIMIT_MS` | нет (live-тест) | `120000` — лимит времени до первого токена |

Полный набор — в `.env.example`.

### Live-тест

```sh
LLM_BASE_URL=https://polza.ai/api/v1 LLM_MODEL=deepseek/deepseek-v4-flash \
LLM_API_KEY=pza_… cargo test -p aether-stream --test llm_through_pipeline -- --nocapture
```

Тест помечен `#[ignore]` (платный провайдер) и в CI скипается автоматически.

### Скрипт `scripts/stream-live.sh`

```sh
LLM_API_KEY=pza_… ./scripts/stream-live.sh "привет одним словом"
```

Скрипт проверяет наличие ключа, опционально подхватывает `LLM_*` из `.env`
и запускает `aether-streamd llm` с фичефлагом `tls`.

## SDK: `StreamTransport` и `StreamPipeline`

- `StreamPipeline::chunk(data, now)` — чистый (не I/O) конвейер: байты →
  realtime-сегменты с `deadline = now + budget_ms`.
- `StreamPipeline::evict_stale(segs, now)` — выбрасывает просроченные (anti-HOL).
- `StreamTransport` — обёртка над `aether_core::Connection`: `connect`, `bind`,
  `open_realtime`, `send_segment`, `recv_segments`, `pump_once`, `ping`, `stats`.

## Документация

- `docs/STREAMING.md` — дизайн realtime-стриминга v0.2 (PathTelemetry, CoS/SLA,
  latency budget).
- `docs/business/aether-stream-pilot.md` — пилот: реальный UDP-транспорт,
  realtime-класс, CoS-профили.
- `docs/adr/ADR-004` — realtime v0.2; `ADR-005` — CoS negotiation;
  `ADR-006` — latency budget.

## Тесты

```
cargo test -p aether-stream          # pipeline + provider mock + transport e2e
cargo test -p aether-stream --test transport_e2e  # реальный loopback UDP
cargo test -p aether-stream --test provider_live  # live HTTPS (LLM_API_KEY, #[ignore])
cargo test -p aether-stream --test llm_through_pipeline  # live TokenStream→Pipeline (LLM_API_KEY, #[ignore])
```