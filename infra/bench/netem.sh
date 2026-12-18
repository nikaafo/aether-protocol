#!/usr/bin/env bash
#
# netem.sh — наложение сетевых деградаций на Aether-трафик через tc/netem.
# Часть bench-стенда (закрывает пункт аудита «нет реальной сети / netem»).
#
# Требования: Linux (macOS не поддерживает tc/netem), iproute2, права root.
# Запускать на хосте-раннере или в привилегированном контейнере.
#
# Пример:
#   sudo ./netem.sh add eth0 --loss 30 --delay 200 --delay-jitter 25 --burst 0.1
#   sudo ./netem.sh del eth0
#   sudo ./netem.sh clear eth0
#   sudo ./netem.sh show eth0

set -euo pipefail

usage() {
  cat <<'EOF'
usage: netem.sh <add|del|show|clear> <iface> [options]

  add   --loss <pct> --delay <ms> --delay-jitter <ms> --burst <pct> \
        [--rate <rate>] [--limit <packets>]
  del   <iface>    # снять netem-дисциплину (оставив root qdisc)
  clear <iface>    # снять ВСЕ qdisc (вернуть интерфейс в дефолт)
  show  <iface>    # показать текущее состояние tc
EOF
}

CMD="${1:-}"
IFACE="${2:-eth0}"
shift 2 2>/dev/null || true

[[ -z "$CMD" ]] && { usage; exit 1; }

if ! command -v tc >/dev/null 2>&1; then
  echo "ERROR: 'tc' (iproute2) не найден. Нужен Linux." >&2
  exit 2
fi

# Парсинг опций key=value
LOSS=0; DELAY=0; JITTER=0; BURST=0; RATE="1000mbit"; LIMIT=1000
while [[ $# -gt 0 ]]; do
  case "$1" in
    --loss) LOSS="${2:-0}"; shift 2;;
    --delay) DELAY="${2:-0}"; shift 2;;
    --delay-jitter) JITTER="${2:-0}"; shift 2;;
    --burst) BURST="${2:-0}"; shift 2;;
    --rate) RATE="${2:-1000mbit}"; shift 2;;
    --limit) LIMIT="${2:-1000}"; shift 2;;
    *) shift;;
  esac
done

do_add() {
  # Базовая дисциплина root (если ещё нет) — HTB для ограничения полосы.
  if ! tc qdisc show dev "$IFACE" | grep -q 'root'; then
    tc qdisc add dev "$IFACE" root handle 1: htb default 10
  fi
  if ! tc class show dev "$IFACE" | grep -q 'classid 1:10'; then
    tc class add dev "$IFACE" parent 1: classid 1:10 htb rate "$RATE"
  fi

  # Только loss
  if [[ "$LOSS" != "0" && "$DELAY" == "0" ]]; then
    tc qdisc add dev "$IFACE" parent 1:10 handle 20: netem loss "${LOSS}%" limit "$LIMIT"
    echo "OK: $IFACE <- loss=${LOSS}%"
    return
  fi

  # Только delay (+jitter/burst)
  if [[ "$LOSS" == "0" && "$DELAY" != "0" ]]; then
    tc qdisc add dev "$IFACE" parent 1:10 handle 20: netem \
      delay "${DELAY}ms" "${JITTER}ms" "${BURST}%" limit "$LIMIT"
    echo "OK: $IFACE <- delay=${DELAY}ms±${JITTER}ms burst=${BURST}%"
    return
  fi

  # Оба
  if [[ "$LOSS" != "0" && "$DELAY" != "0" ]]; then
    tc qdisc add dev "$IFACE" parent 1:10 handle 20: netem \
      loss "${LOSS}%" delay "${DELAY}ms" "${JITTER}ms" "${BURST}%" limit "$LIMIT"
    echo "OK: $IFACE <- loss=${LOSS}% delay=${DELAY}ms±${JITTER}ms"
    return
  fi

  echo "INFO: loss=0, delay=0 — деградация не требуется, pfifo по умолчанию."
}

case "$CMD" in
  add)   do_add ;;
  del)
    tc qdisc del dev "$IFACE" parent 1:10 handle 20: 2>/dev/null || echo "no netem to delete"
    echo "OK: netem снят с $IFACE"
    ;;
  clear)
    tc qdisc del dev "$IFACE" root 2>/dev/null || echo "no root qdisc"
    echo "OK: $IFACE очищен"
    ;;
  show)
    tc qdisc show dev "$IFACE"
    tc class show dev "$IFACE" || true
    ;;
  *)
    usage; exit 1;;
esac
