"""Ask, execute once, prove. Standard library only.

    cargo run --bin aether-control            # 127.0.0.1:8081
    python3 examples/quickstart/python_client.py
"""

import json
import os
import time
import urllib.error
import urllib.request

CONTROL = os.environ.get("CONTROL", "http://127.0.0.1:8081")

INTENT = {
    "agentId": "refund-agent",
    "action": "issue_credit",
    "target": "order-778",
    "amountCents": 42000,
    "effect": "irreversible",
    "basis": ["ticket:TCK-4412"],
    # A fresh key per run: the same intent sent twice with one key is a replay.
    "idempotencyKey": "demo-%d-%d" % (int(time.time() * 1000), os.getpid()),
}


def call(path, body=None, method="POST"):
    data = None if body is None else json.dumps(body).encode("utf-8")
    request = urllib.request.Request(
        CONTROL + path,
        data=data,
        headers={"content-type": "application/json"},
        method=method,
    )
    try:
        with urllib.request.urlopen(request) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read() or b"{}")


def main():
    status, action = call("/v1/actions", INTENT)
    print("ask:", status, "| verdict:", action["verdict"],
          "| status:", action["status"], "| rule:", action["rule"])
    if action["verdict"] != "allow":
        print("not executing:", action["verdict"])
        return

    status, executed = call("/v1/actions/%s/execute" % action["id"])
    print("execute:", status, "| status:", executed["action"]["status"],
          "| receipt:", executed["receiptId"])

    status, twice = call("/v1/actions/%s/execute" % action["id"])
    print("execute twice:", status, "|", twice.get("error", {}).get("message"))

    status, replay = call("/v1/actions", INTENT)
    print("same key:", status, "| same action", replay["id"], "in status", replay["status"])

    status, receipt = call("/v1/actions/%s/receipt" % action["id"], method="GET")
    print("receipt:", status, "| digest:", receipt["proof"]["hash"])


if __name__ == "__main__":
    main()

