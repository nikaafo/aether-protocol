# ADR-005: CoS/SLA canonical — negotiated classes, deterministic intersection, client-side integrity

Статус: принято · Дата: 2026-08-31 · Контекст: `docs/STREAMING.md`, `ADR-004`

## Решение

CoS (Class of Service) — не статическая конфигурация, а **результат детерминированной
переговорной функции** между клиентом и сервером на этапе handshake (`ClientHello` /
`ServerHello`):

1. `Capabilities::negotiate(&peer)` — чистая функция пересечения:
   - числовые лимиты (streams, stream_data, idle_timeout) — `min`;
   - флаги (multipath, pqc_hybrid, realtime, delivery_classes) — битовый AND;
   - `latency_budget_ms` — `or` (не консервативный min: бюджет ограничивает именно
     предоставление, а не потребление);
   - `ack_frequency` — берётся от пира (приёмная сторона диктует частоту ACK).
2. `Capabilities::validate_negotiation(&negotiated)` — отказ (`Error::VersionNegotiation`),
   если:
   - `delivery_classes == 0` (стороны не сошлись ни на одном классе);
   - `realtime_streams == true`, но бит Realtime (0x01) отсутствует в маске CoS.
3. `HandshakeContext::validate_negotiation_with(&peer)` (клиент) — сервер **не может**
   добавить delivery class, которого нет в заявленной клиентом маске.

## Почему не альтернативы

| Вариант | Причина отказа |
|---|---|
| Сервер просто «берёт себе» класс | нарушает детерминизм и peer-проверку |
| Клиент доверяет ServerHello на слово | MITM/битый узел может расширить маску |
| Degradation считается ошибкой | CoS down-negotiation легален: `0x07 ∩ 0x03 = 0x03`, это осознанный выбор |

## Последствия

- Оба пира вычисляют **идентичную** negotiated-структуру → не нужен отдельный фрейм
  подтверждения CoS.
- Degradation (например до BestEffort-only) — не ошибка; ошибка — только внутренне
  неконсистентный результат.
- Расширение маски сервером поверх клиентской — отклоняется на клиенте.
- Публичный API не расширялся: используется существующий `Error::VersionNegotiation`.