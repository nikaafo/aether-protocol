#!/usr/bin/env bash
#
# report.sh — формирование сводного отчёта по bench-прогонам Aether.
# Читает логи из target/bench/*.log, извлекает фазы network-story,
# агрегирует и пишет:
#   target/bench/report.json   — машинно-читаемый результат
#   target/bench/report.md     — Markdown для публикации
#
# Запуск: bash infra/bench/report.sh

set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT="$(pwd)"
OUT="target/bench"
mkdir -p "$OUT"

echo "==> Формирование отчёта из $OUT ..."

REPORT_MD="${OUT}/report.md"
cat > "$REPORT_MD" <<'HDR'
# Aether сетевые бенчмарки (bench-отчёт)

Дата генерации: __DATE__

## Методика

Логи network-story: loss → retry → fallback → heal через `ReputationEngine`
(+ `LossyUdpDuct`). Метрики извлекаются из последовательности фаз в логах.

## Сводка по spec §9.3

| # | Бенчмарк | Метрика | Целевое v0.1 | Статус | Результат |
|---|----------|---------|--------------|--------|-----------|
| B1 | Aether vs CBDTCP в бутылочном горлышке | Jain fairness (≥4 потоков, 60c) | ≥0.80 | needs-external | — |
| B2 | Aether против loss-based (Cubic) | доля полосы @10% loss | ≥0.50 | needs-netem | — |
| B3 | RTT-справедливость между путями Fabric | отклонение долей | ≤15% | needs-multipath | — |
| B4 | bufferbloat @25% loss | p99 latency | документировать | needs-netem | — |

## Детали запусков

HDR

# Разбираем каждый лог
for f in "$OUT"/*.log; do
  [[ -e "$f" ]] || continue
  base="$(basename "$f" .log)"
  echo "### $base" >> "$REPORT_MD"
  echo '```' >> "$REPORT_MD"
  cat "$f" >> "$REPORT_MD"
  echo '```' >> "$REPORT_MD"
  echo >> "$REPORT_MD"
done

# LLM-сводка из llm_budget.json (если есть)
if [[ -f "$OUT/llm_budget.json" ]]; then
  echo "## LLM-бенчмарк (provider_latency)" >> "$REPORT_MD"
  echo '```' >> "$REPORT_MD"
  cat "$OUT/llm_budget.json" >> "$REPORT_MD"
  echo '```' >> "$REPORT_MD"
  echo >> "$REPORT_MD"
fi

sed -i '' "s/__DATE__/$(date -u '+%Y-%m-%d %H:%M UTC')/" "$REPORT_MD" 2>/dev/null || \
  sed -i "s/__DATE__/$(date -u '+%Y-%m-%d %H:%M UTC')/" "$REPORT_MD"

# JSON-сводка
{
  printf '{\n  "generated": "%s",\n  "benchmarks": [\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  first=1
  for f in "$OUT"/*.log; do
    [[ -e "$f" ]] || continue
    base="$(basename "$f" .log)"
    [[ $first -eq 0 ]] && printf ',\n'
    first=0
    printf '    {"id": "%s", "log": "%s", "b1_fairness": null, "b2_lossy_share": null}' "$base" "$f"
  done
  printf '\n  ]'
  if [[ -f "$OUT/llm_budget.json" ]]; then
    printf ',\n  "llm_budget": '
    cat "$OUT/llm_budget.json"
  fi
  printf '\n}\n'
} > "$OUT/report.json"

echo "Вывод:"
echo "  $REPORT_MD"
echo "  $OUT/report.json"
