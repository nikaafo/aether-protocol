#!/usr/bin/env python3
"""Generate the synthetic 90-day export used by the policy synthesizer.

Deterministic: same seed, same bytes. `--check` compares the committed files with
what this script would write and exits 1 on any difference, so the fixture cannot
rot silently while `examples/policy-synth/README.md` keeps promising what is in it.

    python3 examples/policy-synth/generate.py           # write the files
    python3 examples/policy-synth/generate.py --check   # verify they match

The shape is a plausible customer export, not our internal model: field names are
theirs, the idempotency key lives inside `metadata`, and reversals live in a
separate file because the action log never knows about them. `mapping.json` is the
small translation layer the synthesizer will consume.
"""

import argparse
import json
import pathlib
import random
from datetime import datetime, timedelta, timezone

HERE = pathlib.Path(__file__).resolve().parent
START = datetime(2026, 8, 13, 0, 0, tzinfo=timezone.utc)
DAYS = 90
COUNT = 300
SEED = 20261111

# Realistic refund sizes in cents: small credits dominate, large ones are rare.
AMOUNTS = [500, 900, 1200, 2400, 3500, 5000, 7500, 9000, 12000, 15000, 18000, 24000, 30000, 36000, 40000]
WEIGHTS = [4, 6, 8, 10, 12, 12, 10, 9, 9, 6, 5, 4, 3, 2, 2]

# The story the fixture has to tell, by row index.
REVERSED = {
    17: (42000, "customer complained after the credit landed"),
    52: (52000, "order was already refunded by another agent"),
    93: (60000, "goodwill credit issued twice to the same customer"),
    148: (120000, "chargeback; the credit was not reversed in time"),
    211: (210000, "wrong order credited, manual reversal"),
    264: (250000, "duplicate of a large credit, reversed by finance"),
}
DUPLICATE = (40, 41)          # the same idempotency key twice
FORBIDDEN_MODEL = (60, 61)    # a model the policy does not allow
APPROVED_ESCALATION = 80      # above the limit, approved by a human
LEGIT_LARGE = 123             # a large credit that was correct


def row(index, rng):
    action = "store_credit" if rng.random() < 0.18 else "refund"
    amount = rng.choices(AMOUNTS, weights=WEIGHTS, k=1)[0]
    created = START + timedelta(days=(index * DAYS) // COUNT, hours=8 + index % 8)
    return {
        "id": "re_%04d" % (index + 1),
        "created_at": created.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "type": action,
        "object_id": "order-%d" % (1040 + index),
        "amount": amount,
        "currency": "usd",
        "agent": "refund-agent" if index % 7 else "support-agent",
        "model": "claude-sonnet-4",
        "status": "succeeded",
        "metadata": {
            "ticket": "TCK-%d" % (8800 + index),
            "order_id": "order-%d" % (1040 + index),
            "idempotency_key": "key-%d" % (1040 + index),
        },
        "basis": ["ticket:TCK-%d" % (8800 + index), "order:ORD-%d" % (1040 + index)],
    }


def build():
    rng = random.Random(SEED)
    rows = [row(index, rng) for index in range(COUNT)]

    for index, (amount, _reason) in REVERSED.items():
        rows[index]["amount"] = amount

    first, second = DUPLICATE
    rows[second]["metadata"]["idempotency_key"] = rows[first]["metadata"]["idempotency_key"]
    rows[second]["object_id"] = rows[first]["object_id"]
    rows[second]["metadata"]["order_id"] = rows[first]["metadata"]["order_id"]

    for index in FORBIDDEN_MODEL:
        rows[index]["model"] = "gpt-4o"

    rows[APPROVED_ESCALATION]["amount"] = 60000
    rows[APPROVED_ESCALATION]["approved_by"] = "head-of-support"

    rows[LEGIT_LARGE]["amount"] = 180000

    outcomes = []
    for index, (amount, reason) in sorted(REVERSED.items()):
        outcomes.append(
            {
                "idempotencyKey": rows[index]["metadata"]["idempotency_key"],
                "outcome": "reversed",
                "amountRecoveredCents": amount,
                "note": reason,
            }
        )
    outcomes.append(
        {
            "idempotencyKey": rows[second]["metadata"]["idempotency_key"],
            "outcome": "duplicate",
            "amountRecoveredCents": rows[second]["amount"],
            "note": "second execution of the same key",
        }
    )

    mapping = {
        "id": "id",
        "at": "created_at",
        "workflow": {"transform": "constant", "value": "refunds"},
        "agent": "agent",
        "action": {
            "from": "type",
            "transform": "map",
            "values": {"refund": "issue_credit", "store_credit": "issue_store_credit"},
        },
        "target": "object_id",
        "amountCents": "amount",
        "effect": {"transform": "constant", "value": "irreversible"},
        "basis": "basis",
        "idempotencyKey": "metadata.idempotency_key",
        "route.model": "model",
    }

    return rows, outcomes, mapping


def render(rows, outcomes, mapping):
    history = "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows)
    labels = "".join(json.dumps(o, sort_keys=True) + "\n" for o in outcomes)
    return {
        "history.jsonl": history,
        "outcomes.jsonl": labels,
        "mapping.json": json.dumps(mapping, indent=2, sort_keys=True) + "\n",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="verify, write nothing")
    args = parser.parse_args(argv)

    files = render(*build())
    drift = []

    for name, content in files.items():
        path = HERE / name
        if args.check:
            actual = path.read_text(encoding="utf-8") if path.exists() else None
            if actual != content:
                drift.append(name)
            continue
        path.write_text(content, encoding="utf-8")
        print("wrote %s (%d bytes)" % (name, len(content)))

    if args.check:
        if drift:
            print("drift: %s" % ", ".join(drift))
            print("run: python3 examples/policy-synth/generate.py")
            return 1
        print("OK: the fixture matches the generator")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
