# ─────────────────────────────────────────────────────────────────────────────
# aether-control — образ control plane Ledger (Axum + Postgres через sqlx).
#
# Feature `postgres` обязательна: без неё бинарь не умеет durable-хранилище, и
# `DATABASE_URL` в окружении приводит к отказу старта (см. aether-control/src/main.rs).
# С этой фичей `idempotency_keys` (миграция `0001_init.sql`) переживают рестарт:
# `PgStore::execute` жжёт ключ, пишет journal, receipt и usage одной транзакцией
# (тесты `aether-control/tests/pg_store.rs`: be01 параллельный execute, be02
# restart + replay → 409, be03 tenant isolation).
#
# Миграции эмбедятся `sqlx::migrate!()` в бинарь на этапе компиляции.
# Контекст сборки — корень репозитория (cargo требует все members workspace).
#
#   docker build -f infra/control.Dockerfile -t aether/control:latest .
# ─────────────────────────────────────────────────────────────────────────────
FROM rust:1.97-slim-bookworm AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      pkg-config libssl-dev ca-certificates build-essential \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
# `--locked` — воспроизводимая сборка ровно по `Cargo.lock` из репозитория.
COPY . .
RUN cargo build --release --locked -p aether-control --features postgres

FROM debian:bookworm-slim AS runtime
# ca-certificates — TLS к Postgres/провайдерам, curl — для HEALTHCHECK ниже.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin aether
COPY --from=build /src/target/release/aether-control /usr/local/bin/aether-control

# Non-root: control plane держит signing-ключи и жжёт idempotency-ключи.
USER 10001
EXPOSE 8081

# CONTROL_ADDR по умолчанию 127.0.0.1:8081, в compose задан 0.0.0.0:8081.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS "http://127.0.0.1:8081/health" || exit 1

ENTRYPOINT ["aether-control"]
