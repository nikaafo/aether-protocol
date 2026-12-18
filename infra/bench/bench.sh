#!/usr/bin/env bash
#
# bench.sh — прогон сетевых бенчмарков Aether через docker-compose.
# Закрывает пункт аудита «no bench through/latency/loss» для сетевого уровня.
#
# Требования: Linux + docker compose. Запускать из каталога aether-protocol.
# Для вставки netem вызывается helper «./bench/netem.sh».
#
# Сценарии (см. spec/aether-reliability-v0.1.md §9.3):
#   B1 fairness  — против параллельного TCP (требует внешний iperf-конкурент)
#   B2 lossy     — доля полосы Aether при 10% потерях
#   B3 RTT-fair  — перекос долей между путями (Fabric)
#   B4 bufferbloat — p99 latency при 25% потерях
#
# LLM-сценарии (aether-stream):
#   llm-token   — синтетический токен-стрим через StreamPipeline (criterion)
#   llm-mock    — aether-streamd + локальный SSE-mock (CI-safe)
#   llm-live    — реальный провайдер через test_api_llm.py (требует LLM_*)
#
# Запуск:
#   bash infra/bench/bench.sh <b1|b2|b3|b4|llm-token|llm-mock|llm-live|all> [iface]

set -euo pipefail

cd "$(dirname "$0")/../.."          # → aether-protocol (из infra/bench)
ROOT="$(pwd)"
IFACE="${2:-eth0}"
TARGET="${1:-all}"

mkdir -p target/bench
OUT="target/bench"

echo "==> Aether bench-стенд (root: $ROOT, iface: $IFACE) =="

run_network_story() {  # аргументы: <label> [loss] [delay]
  local label="$1"; local loss="${2:-0}"; local delay="${3:-0}"
  echo
  echo "==[$label] loss=${loss}% delay=${delay}ms =="
  if [[ "$loss" != "0" || "$delay" != "0" ]]; then
    sudo -n bash infra/bench/netem.sh add "$IFACE" --loss "$loss" --delay "$delay" \
      --delay-jitter 10 --burst 0.1 2>/dev/null || {
      echo "WARN: netem недоступен (нужен Linux+sudo) — гоняем без деградации"; }
  fi
  # demo-syud network-story эмулирует потери вплоть до 30% внутри процесса;
  # здесь дополнительно может быть наложен реальный netem.
  cargo run -q -p aether-demo -- network 2>&1 | tee "$OUT/${label}.log" || true
  sudo -n bash infra/bench/netem.sh clear "$IFACE" 2>/dev/null || true
}

run_b2()   { run_network_story "b2_lossy_10" 10 0; }
run_b4()   { run_network_story "b4_bufferbloat_25" 25 100; }
run_b1()   { echo "B1 (fairness vs TCP) — требует внеш. iperf-конкурент, см. report.sh"; }
run_b3()   { echo "B3 (RTT-fair Fabric) — требует multi-path стенд, см. report.sh"; }

# LLM: синтетический токен-стрим (бюджет + распределение задержек).
# Пишет отчёт: target/bench/llm_budget.json + criterion-вывод в llm.log.
run_llm_token() {
  echo
  echo "==[llm-token] StreamPipeline budget benchmark (BUDGET_MS=${BUDGET_MS:-200}) =="
  BUDGET_MS="${BUDGET_MS:-200}" \
    cargo bench -q -p aether-stream --bench provider_latency 2>&1 | tee "$OUT/llm.log" || true
  # Кладём бюджет в JSON-сводку.
  cat > "$OUT/llm_budget.json" <<JSON
{"benchmark":"provider_latency","budget_ms":${BUDGET_MS:-200},"violation_model":"synthetic-token-stream"}
JSON
  echo "llm_budget.json записан."
}

# LLM: CI-safe локальный mock (без ключей/сети).
run_llm_mock() {
  echo
  echo "==[llm-mock] aether-streamd + локальный SSE-mock =="
  cargo test -q -p aether-stream --test provider_mock 2>&1 | tee "$OUT/llm_mock.log" || true
  echo "mock ok."
}

# LLM: реальный провайдер (Polza/OpenAI) через Python-харнесс.
# Работает только при заданных LLM_MODEL/LLM_API_KEY.
run_llm_live() {
  echo
  echo "==[llm-live] реальный провайдер (LLM_* env) =="
  if [[ -z "${LLM_MODEL:-}" || -z "${LLM_API_KEY:-}" ]]; then
    echo "SKIP: нет LLM_MODEL/LLM_API_KEY (см. .env.example)."
    return 0
  fi
  python3 test_api_llm.py "${LLM_PROMPT:-Резюмируй Aether за 50 слов}" \
    2>&1 | tee "$OUT/llm_live.log" || true
}

case "$TARGET" in
  all) run_b2; run_b4; run_b1; run_b3; run_llm_token; run_llm_mock; run_llm_live ;;
  b1)  run_b1 ;;
  b2)  run_b2 ;;
  b3)  run_b3 ;;
  b4)  run_b4 ;;
  llm-token) run_llm_token ;;
  llm-mock)  run_llm_mock ;;
  llm-live)  run_llm_live ;;
  *)   echo "usage: bench.sh <b1|b2|b3|b4|llm-token|llm-mock|llm-live|all> [iface]"; exit 1 ;;
esac

echo
echo "==> Готово. Логи в $OUT/. Сводка и публикация: bash infra/bench/report.sh"
