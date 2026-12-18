#!/usr/bin/env python3
"""Cross-host CI client (job `edge-cross-host`).

Запускается в контейнере `client-host` (python:3.12-slim) на изолированной
bridge-сети рядом с `edge-host` (aether:edge). Два хоста, реальный TCP через
Docker bridge — никакого loopback.

Роли:
  * client-host  —  (1) держит локальный OpenAI-совместимый SSE-mock upstream
    на 0.0.0.0:9320; (2) ходит на edge-host по EDGE_URL.
  * edge-host    —  aether-edge, который на каждый запрос модели обращается к
    upstream по LLM_BASE_URL=http://client-host:9320.

Итого настоящий двусторонний TCP между хостами:
  client-host --GET/POST--> edge-host
  edge-host   --upstream--> client-host:9320
Проверяет: /health, /metrics (Prometheus), SSE-стрим с токенами, [DONE],
`event: sla` и `event: usage`.

Только stdlib — никаких дополнительных зависимостей в python:3.12-slim.
"""

import http.client
import json
import os
import socket
import threading
import time
import urllib.request

EDGE_URL = os.environ["EDGE_URL"].rstrip("/")
MOCK_PORT = 9320
TOKENS = ["При", "вет", " ", "мир", "!"]


def mock_upstream_handle(conn: socket.socket) -> None:
    """Один SSE-ответ, как `infra/bench/mock_sse.py` (но на 0.0.0.0)."""
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
    parts = [
        b"data: {\"choices\":[{\"delta\":{\"content\":\"" + t.encode("utf-8") + b"\"}}]}\n\n"
        for t in TOKENS
    ]
    sse = b"".join(parts) + b"data: [DONE]\n\n"
    head = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/event-stream\r\n"
        b"Content-Length: " + str(len(sse)).encode() + b"\r\n"
        b"Connection: close\r\n\r\n"
    )
    conn.sendall(head + sse)
    conn.close()


def mock_upstream() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", MOCK_PORT))
    srv.listen(8)
    print(f"mock upstream ready on 0.0.0.0:{MOCK_PORT}", flush=True)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=mock_upstream_handle, args=(c,), daemon=True).start()


def http_get(path: str, timeout: int = 30) -> tuple[int, str]:
    req = urllib.request.Request(EDGE_URL + path, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.read().decode("utf-8", "replace")


def http_post_sse(path: str, body: dict, timeout: int = 60) -> tuple[int, str]:
    data = json.dumps(body).encode()
    req = urllib.request.Request(
        EDGE_URL + path,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.read().decode("utf-8", "replace")


def main() -> None:
    threading.Thread(target=mock_upstream, daemon=True).start()

    # Ждём готовности edge-host несколько раз (оба хоста стартуют одновременно).
    for attempt in range(30):
        try:
            status, body = http_get("/health", timeout=5)
            if status == 200:
                break
        except Exception as exc:  # noqa: BLE001 — CI-скрипт: любой сбой перепробуем
            print(f"[{attempt}] /health not ready: {exc}", flush=True)
            time.sleep(1)
    else:
        raise SystemExit("edge-host не поднялся за 30 попыток")

    print("== /health ==")
    print(http_get("/health")[1])

    print("== /metrics (Prometheus) ==")
    status, metrics = http_get("/metrics")
    assert status == 200, f"/metrics status {status}"
    assert "aether_edge" in metrics, "/metrics не содержит aether_edge*"
    print("metrics OK:", [ln for ln in metrics.splitlines() if "aether_edge" in ln][:4])

    print("== POST /v1/chat/completions (SSE) ==")
    status, sse = http_post_sse(
        "/v1/chat/completions",
        {"model": "m1", "messages": [{"role": "user", "content": "hi"}]},
    )
    assert status == 200, f"SSE status {status}"
    assert "data: [DONE]" in sse, "нет data: [DONE]"
    assert "event: sla" in sse, "нет event: sla"
    assert "event: usage" in sse, "нет event: usage"
    assert "SlaEdgeV0.3" in sse, "нет канона SlaEdgeV0.3"
    assert "UsageV0.1" in sse, "нет канона UsageV0.1"
    print(sse[:1200])
    print("cross-host SSE OK: tokens + [DONE] + sla + usage")


if __name__ == "__main__":
    main()