#!/usr/bin/env python3
"""Decision-path latency: p50 / p95 / p99 for POST /v1/actions.

Target from the README Status: "Latency and throughput benchmarks in the decision
path — Not yet (target p99 < 20 ms)". This script closes that gap: it boots the
control plane (the same binary CI builds) and measures the full decision path over
HTTP — parse, org from the key, policy ladder, journal, receipt — plus the response.

    python3 scripts/bench_decision_path.py                 # 1000 requests
    python3 scripts/bench_decision_path.py -n 5000         # more samples
    python3 scripts/bench_decision_path.py --target-ms 20  # fail if p99 exceeds

Exit code 1 when p99 exceeds --target-ms (default 20), so it can gate CI.
"""

import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BINARY = ROOT / "target" / "debug" / "aether-control"
KEY = "sk-control-bench-0123456789"
ORG = "org_acme"


def http(base, method, path, body=None, key=None, timeout=10):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    if key:
        headers["Authorization"] = "Bearer " + key
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp.read()
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_health(base, seconds=15.0):
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            if http(base, "GET", "/health", timeout=1) == 200:
                return True
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(0.1)
    return False


def boot():
    port = free_port()
    log = Path(tempfile.mkdtemp(prefix="bench-")) / "control.log"
    env = dict(os.environ)
    env.update({
        "CONTROL_ADDR": "127.0.0.1:%d" % port,
        "CONTROL_AUTH_MODE": "apikey",
        "CONTROL_API_KEYS": json.dumps({KEY: ORG}),
        "CONTROL_RATE_LIMIT": "1000000",
        "RUST_LOG": "warn",
    })
    handle = open(str(log), "w")
    proc = subprocess.Popen([str(BINARY)], env=env, stdout=handle, stderr=subprocess.STDOUT)
    base = "http://127.0.0.1:%d" % port
    if not wait_health(base):
        handle.close()
        sys.stderr.write("control plane did not start, log: %s\n" % log)
        sys.stderr.write(log.read_text()[-1500:])
        proc.kill()
        raise SystemExit(2)
    return {"proc": proc, "handle": handle, "base": base}


def percentile(sorted_values, p):
    if not sorted_values:
        return 0.0
    k = int(round((p / 100.0) * (len(sorted_values) - 1)))
    return sorted_values[max(0, min(k, len(sorted_values) - 1))]


def intent(stamp, i):
    return {
        "agent": "bench-agent",
        "workflow": "Refunds & credits",
        "action": "issue_credit",
        "target": "order-bench-%d" % i,
        "amountCents": 12000,
        "effect": "irreversible",
        "basis": ["ticket:TCK-BENCH"],
        "idempotencyKey": "bench-%s-%d" % (stamp, i),
    }


def main():
    parser = argparse.ArgumentParser(description="Decision-path p99 for POST /v1/actions")
    parser.add_argument("-n", type=int, default=1000, help="measured requests (default 1000)")
    parser.add_argument("--warmup", type=int, default=50)
    parser.add_argument("--target-ms", type=float, default=20.0)
    args = parser.parse_args()

    if not BINARY.exists():
        sys.stderr.write("no binary at %s - build it: cargo build -p aether-control\n" % BINARY)
        return 2

    srv = boot()
    base = srv["base"]
    stamp = str(int(time.time() * 1000))
    print("control plane: %s (local, same binary as CI)" % base)
    print("requests: %d measured + %d warmup\n" % (args.n, args.warmup))

    try:
        for i in range(args.warmup):
            http(base, "POST", "/v1/actions", intent(stamp + "-w", i), KEY)

        latencies = []
        for i in range(args.n):
            body = intent(stamp, i)
            start = time.perf_counter()
            status = http(base, "POST", "/v1/actions", body, KEY)
            latencies.append((time.perf_counter() - start) * 1000.0)
            if status not in (200, 201):
                sys.stderr.write("unexpected status %s on request %d\n" % (status, i))
                return 2
    finally:
        srv["proc"].terminate()
        try:
            srv["proc"].wait(timeout=5)
        except subprocess.TimeoutExpired:
            srv["proc"].kill()
        srv["handle"].close()

    latencies.sort()
    p50 = percentile(latencies, 50)
    p95 = percentile(latencies, 95)
    p99 = percentile(latencies, 99)
    p999 = percentile(latencies, 99.9)
    mean = sum(latencies) / len(latencies)
    worst = latencies[-1]

    print("%-8s %10s" % ("metric", "ms"))
    print("%s" % ("-" * 20))
    for label, value in (("mean", mean), ("p50", p50), ("p95", p95), ("p99", p99), ("p99.9", p999), ("max", worst)):
        print("%-8s %10.3f" % (label, value))

    print("\n%s" % ("=" * 40))
    if p99 <= args.target_ms:
        print("PASS - p99 %.3f ms <= %.1f ms target (%d requests)" % (p99, args.target_ms, args.n))
        return 0
    print("FAIL - p99 %.3f ms > %.1f ms target" % (p99, args.target_ms))
    return 1


if __name__ == "__main__":
    sys.exit(main())
