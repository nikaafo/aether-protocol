# Architecture — Aether Protocol

> **Status: legacy.** This document describes the transport-era layout, with `aether-core` at the
> centre. It does not mention `aether-control`, which is the product. For the current map read
> START-HERE and [HANDOVER](HANDOVER.md). The transport is frozen.

Два слоя: **открытое ядро** и **опциональные коммерческие рельсы** в отдельном
(не входящем в workspace) hosted‑слое.

## 1. Слои

```
┌────────────────────────────────────────────────────────────────────────┐
│  aether-demo / enterprise-web (UI, не в workspace)                      │
├────────────────────────────────────────────────────────────────────────┤
│  hosted‑сервисы (приоритетная маршрутизация, compliance‑аудит) —         │
│  отдельный репозиторий, проприетарно                                          │
├────────────────────────────────────────────────────────────────────────┤
│  aether-core (открытый: транспорт, identity, reputation, guard,        │
│  erasure, crypto, связь)                                              │
└────────────────────────────────────────────────────────────────────────┘
```

### 1.1 Open core (`aether-core`) — Apache-2.0
- `src/transport` (frame/package, handshake, поток), `connection`
- `reputation` — Proof-of-Delivery, живой control loop качества канала
- `guard` — Aether Guard (риск + сертификат для ИИ‑агентов)
- `erasure`, `crypto` (AEAD / HKDF / X25519), `discovery`
- Входит в workspace, CI, публичный.

### 1.2 Hosted‑слой (опционально; не в workspace, отдельный репо)
- Приоритетная маршрутизация и compliance‑аудит поверх открытого стека.
- SLA‑политики на базе `SlaObligation` из `aether-transfer` (подписанные
  обязательства доставки).
- Зависит от `aether-core` (path). Не входит в workspace.

### 1.3 Опциональный потребительский слой (вне основного workspace)
- `demo/` — демо‑кейсы (echo, network, transport): открыты.
- `enterprise/` — заглушки для Enterprise‑документов.

## 2. Поток данных

```
CLI ─ демо/enterprise ─ compliance / приоритет
         │
         ▼
    aether-core (verify, reputation, связь)
```

## 3. Процесс

1. Открытый узел проходит X25519‑handshake, согласовывает AEAD‑ключи, Ed25519 identity.
2. Ретранслирует файл с erasure‑кодами; `reputation_engine` следит за качеством канала.
3. Релей подписывает `SlaObligation` — доказуемое обязательство доставки (deadline, loss_pct).
4. Hosted‑слой предоставляет опциональные сервисы (приоритет, compliance).

## 4. Принципы изоляции

- `[workspace]` — только открытые крейты (`core/sdk/gateway/relay/transfer/demo`).
- Hosted‑слой изолирован: свой `[workspace]`, чтобы `cargo test --workspace`
  оставался зелёным и не зависел от закрытого кода.
- Проприетарный слой собирается standalone.

## 5. Самокалибрующийся транспорт (Aether-Math)

Пять математических оптимизаций в `aether-core` (модули Aether-Math) живут
**в живой транспортной петле** — никакой ручной настройки порогов:

| Модуль | Файл | Назначение |
|---|---|---|
| PID‑congestion | `src/congestion.rs` | Управление окном перегрузки (cwnd) по RTT‑ошибке; сходится к BDP, интегратор с затуханием — cwnd восстанавливается после затора без истории. Используется в `Connection::congestion`. |
| Байесовский выбор пути | `src/bayesian.rs` + `src/path_supervisor.rs` | UCB1 поверх гамма/нормальных апостериоров: неизвестные пути получают бесконечный бонус (гарантированное исследование), `decide()` пересчитывает UCB‑оценки на лету (глобальный шаг T меняется на каждом наблюдении). |
| Буферизация по теории очередей | `src/queueing.rs` | Pollaczek–Khintchine: бюджет размера буфера из целевой утилизации и дисперсии времени обслуживания; анти‑bufferbloat для realtime‑класса. |
| Адаптивная FEC‑скорость | `src/adaptive_fec.rs` | `R = 1 + max_overhead·(1−e^(−loss/s))` — плавная экспонента без ступенек; `LossEstimator` в `connection.rs` — обёртка, дополн. CPU‑pressure (graceful degradation под нагрузкой процессора). |
| Water‑filling multi‑path | `src/multipath.rs` | Аллокация объёма между путями: мало-объёмные пути насыщаются только когда вода достигает их уровня; при объёме ≤ суммы скоростей распределение пропорционально 1/RTT. |

Сводка по «как это работает вместе»: `PathSupervisor` выбирает лучший путь
(Bayesian/UCB1) и байт‑нагрузку по путям (water‑filling); `CongestionControl`
управляет окном; `AdaptiveFec` подстраивает избыточность по наблюдаемым
потерям — всё на одной телеметрии (`PathTelemetry`), без внешних параметров.
