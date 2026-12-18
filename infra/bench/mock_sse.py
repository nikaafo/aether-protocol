#!/usr/bin/env python3
"""Мини-mock OpenAI /chat/completions (stream) для локальной проверки test_api_llm.py."""
import socket
import sys

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 9210
TOKENS = ["При", "вет", " ", "мир", "!"]


def handle(c):
    # Читаем запрос до конца заголовков.
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = c.recv(4096)
        if not chunk:
            break
        data += chunk
    sse = b"".join(
        b'data: {"choices":[{"delta":{"content":"' + t.encode("utf-8") + b'"}}]}\n\n'
        for t in TOKENS
    ) + b"data: [DONE]\n\n"
    head = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/event-stream\r\n"
        b"Content-Length: " + str(len(sse)).encode() + b"\r\n"
        b"Connection: close\r\n\r\n"
    )
    c.sendall(head + sse)
    c.close()


def main():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", PORT))
    s.listen(4)
    print(f"mock ready on 127.0.0.1:{PORT}", flush=True)
    while True:
        conn, _ = s.accept()
        handle(conn)


if __name__ == "__main__":
    main()