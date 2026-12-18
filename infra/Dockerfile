# Многоступенчатая сборка: все бинарники Aether в одном образе.
# Используется docker-compose.yml из этой папки.
FROM rust:1.97-slim-bookworm AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      pkg-config libssl-dev ca-certificates build-essential \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
# Манифесты сначала — для кэша зависимостей
COPY Cargo.toml Cargo.lock ./
COPY aether-core/ aether-core/
COPY aether-sdk/ aether-sdk/
COPY aether-transfer/ aether-transfer/
COPY aether-relay/ aether-relay/
COPY aether-gateway/ aether-gateway/
COPY aether-stream/ aether-stream/
COPY aether-edge/ aether-edge/
COPY aether-cloud/ aether-cloud/
COPY demo/ demo/
# `aether-edge` сам тянет `aether-stream` с `features=["tls"]` (входящий TLS на
# edge + TLS к LLM-провайдеру). `aether-streamd` — демон реалтайм-стриминга.
RUN cargo build --release -p aether-demo -p aether-relay -p aether-gateway \
    -p aether-edge -p aether-stream

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates libssl3 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/aether-demo /usr/local/bin/
COPY --from=build /src/target/release/aether-relayd /usr/local/bin/
COPY --from=build /src/target/release/aether-gateway /usr/local/bin/
COPY --from=build /src/target/release/aether-streamd /usr/local/bin/
COPY --from=build /src/target/release/aether-edge /usr/local/bin/
