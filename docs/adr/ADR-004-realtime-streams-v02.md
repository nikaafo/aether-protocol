# ADR-004: Realtime streams v0.2 — partial-order, PathTelemetry, CoS/SLA canon, latency budget

Статус: принято · Дата: 2026-08-31 · Контекст: `docs/STREAMING.md`, `docs/business/aether-stream-pilot.md`

## Решение

Cлой **aether-stream** на базе realtime-класса v0.2:

1. **Realtime stream class** (`aether-core/src/realtime.rs`) — частичный порядок
   (`max_ooo` окно), deadline-based eviction, `StreamRealtimeOpen` (0x0A) /
   `StreamCancel` (0x0B), cancel token.
2. **PathTelemetry make-before-break** — `ping()` несёт расширение 0x06,
   `pump_once` → `handle_path_telemetry` → `PathSupervisor` (статический
   `PathId=1`) → `PathAction` (лог/статы). Путь переключается до деградации.
3. **CoS/SLA canonical versioning** — `SlaObligation` с `CanonVersion`
   (`SlaV0.1`/`SlaV0.2`): v0.2 добавляет `delivery_class` + `budget_ms`
   в подписываемый payload; v0.1 не содержит CoS-полей.
4. **Latency budget enforcement** — `open_realtime_stream` переопределяет
   `spec.max_latency_ms` из `capabilities.latency_budget_ms`; приёмник
   дропает stale + auto-cancel при доле просроченных > 10%.

## Почему не альтернативы

| Вариант | Причина отказа |
|---|---|
| Full-order поверх existing Stream | HOL-blocking убивает LLM-интерлив |
| Жёсткий fixed budget без auto-cancel | риск bufferbloat: stale сегменты копятся |
| Версионность SLA через новый тип полностью | ломает обратную совместимость канона |
| Без PQC в интероп | квантовая угроза «harvest now, decrypt later» не закрыта |

## Последствия

- Интероп-векторы V1–V4/V8 (core) и V6–V7 (SLA-канон) поддерживаются;
  канон SLA в v0.1 остаётся стабильным при добавлении CoS-полей в v0.2.
  V8 — детерминированный PQC hybrid handshake: ML-KEM-768 `from_seed` +
  `encapsulate_deterministic` + X25519 + `SHA256("AETHER-HYBRID-v1"||…)`.
- `aether-stream` — отдельный workspace crate (SDK + `aether-streamd`),
  зависит только от `aether-core` (и `aether-transfer` для SLA-канона).
- Пилот — `docs/business/aether-stream-pilot.md`.