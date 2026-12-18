import json
import time
import urllib.request
from typing import Any, Dict


def stream_chat(url: str, model: str, prompt: str, api_key: str = "", timeout: int = 120, max_tokens: int = 256, temperature: float = 0.3) -> Dict[str, Any]:
    """Stream an OpenAI-compatible chat completion and return metrics.

    This is the honest client used by sandboxes and comparison tests: it does
    not reimplement product logic, it only parses the public SSE contract.
    """
    start = time.monotonic()
    first_token_at = None
    tokens = 0
    chars = 0
    text = ""
    status = 0
    error = None
    body = json.dumps({
        "model": model,
        "stream": True,
        "max_tokens": max_tokens,
        "temperature": temperature,
        "messages": [{"role": "user", "content": prompt}],
    }).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "text/event-stream"}
    if api_key:
        headers["Authorization"] = "Bearer " + api_key
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = resp.status
            buf = b""
            for raw in resp:
                buf += raw
                while b"\n" in buf:

                    line, buf = buf.split(b"\n", 1)

                    s = line.decode("utf-8", "replace").strip()
                    if not s.startswith("data:"):
                        continue
                    payload = s[len("data:"):].strip()
                    if not payload or payload == "[DONE]":
                        continue
                    try:
                        val = json.loads(payload)
                    except json.JSONDecodeError:
                        continue
                    content = val.get("choices", [{}])[0].get("delta", {}).get("content")
                    if content:
                        if first_token_at is None:
                            first_token_at = time.monotonic()
                        tokens += 1
                        chars += len(content)
                        text += content
    except Exception as exc:  # noqa: BLE001
        error = repr(exc)
        status = getattr(exc, "code", 0) or 0
    total_ms = (time.monotonic() - start) * 1000
    ttft_ms = ((first_token_at - start) * 1000) if first_token_at is not None else None
    return {
        "status": status,
        "tokens": tokens,
        "chars": chars,
        "ttft_ms": ttft_ms,
        "total_ms": total_ms,
        "text": text,
        "error": error,
    }
