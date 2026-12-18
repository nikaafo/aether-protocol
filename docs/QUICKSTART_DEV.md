# Aether — developer quickstart

> **Status: legacy (transport era).** This quickstart builds the L4 transport demo. The product
> quickstart is [HANDOVER](HANDOVER.md) §8; `bash scripts/handover_check.sh` verifies the whole
> repository in one command.

Этот документ — путь **developer-first, self-serve**: вы поднимаете открытый
Aether-стек и интегрируетесь через публичный SDK. Всё, что нужно для использования
протокола, — открыто; платные hosted‑рельсы не требуются (они — опция в отдельном
hosted‑слое).

## Минимальный пример

```bash
git clone <repo> && cd aether
cargo run -p aether-demo
```

```rust
use aether_core::{Config, Connection, Identity};
let identity = Identity::generate();
let config = Config::default();

// Сервер
let mut listener = Connection::bind("0.0.0.0:9000", identity, config.clone()).await?;

// Клиент
let mut conn = Connection::connect("127.0.0.1:9000", config).await?;
let mut stream = conn.open_stream().await?;
stream.write(b"hello, aether!").await?;
let mut buf = [0u8; 1024];
let n = stream.read(&mut buf).await?;
```

## Стек разработчика

| Крейт | Назначение |
|---|---|
| `aether-core` | ядро протокола: транспорт, framing, handshake, identity, crypto, reputation |
| `aether-sdk` | публичный SDK для интеграции (API‑клиент) |
| `aether-gateway` | L4‑прокси TCP/HTTP |
| `aether-relay` | relay/store-and-forward для lossy‑каналов с `ReputationEngine` |
| `aether-transfer` | доставка файлов под SLA (договор `SlaObligation`) |

Всё это работает через `cargo test --workspace` и **не требует** hosted‑слоя.

## Демо

- `demo/` — примеры для изучения, **не продающая** поверхность:
  - `cargo run --bin aether-demo -- server` — echo‑сервер (handshake → потоки → ping → close);
  - `cargo run --bin aether-demo -- client` — клиент к этому серверу;
  - `cargo run --bin aether-demo -- network` — error‑path: `loss → retry → fallback → heal`.
- `enterprise/` — заглушки для Enterprise‑документов (не включены в workspace).

## Open-core / Commercial boundary

- Открыто: весь протокол, спецификация, secure‑transport и подписанные SLA‑обязательства
  (`SlaObligation`, Ed25519).
- Опционально (hosted, отдельный репо, не в workspace): приоритетная
  маршрутизация, compliance‑рейлы.
- Лицензия открытого ядра: Apache‑2.0.
