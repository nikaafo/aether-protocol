#!/usr/bin/env python3
"""Validate every v1.0 vector against `spec/schema/action-receipt-1.0.json`.

The conformance runner checks canonical bytes and error codes. It does not check
the schema, so a schema that is weaker than the verifier would go unnoticed —
which is exactly what happened once: `agent_id` carried `format: uri`, and JSON
Schema treats `format` as an annotation, so a validator that ignores it accepted
a bare agent name that the verifier refuses.

Two rules, both mechanical:

* a positive vector MUST validate;
* a negative vector SHOULD be rejected by the schema too, except where the rule
  cannot be expressed in JSON Schema (an unsupported identity method is a
  verifier property, not a schema property) — those are listed explicitly below.

    python3 scripts/validate_schema.py
"""
from __future__ import annotations

import json
import pathlib
import sys

try:
    import jsonschema
except ImportError:  # pragma: no cover - environment dependent
    print("validate_schema: jsonschema is not installed; skipping")
    sys.exit(0)

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCHEMA = ROOT / "spec" / "schema" / "action-receipt-1.0.json"
VECTORS = ROOT / "spec" / "vectors"

POSITIVE = ["v1_0.json", "v1_0_key_hash_only.json", "v1_0_minimal.json"]

# Negative vectors whose rule cannot be expressed in JSON Schema. Each entry is
# a deliberate, documented exception rather than an oversight.
VERIFIER_ONLY = {
    "neg_v1_actor_method": "which identity methods a verifier can resolve is a verifier property",
}


def load(path: pathlib.Path) -> dict:
    return json.loads(path.read_text())


def main() -> int:
    validator = jsonschema.Draft202012Validator(load(SCHEMA))
    failures: list[str] = []

    for name in POSITIVE:
        receipt = load(VECTORS / "action-receipt" / name)["receipt"]
        errors = list(validator.iter_errors(receipt))
        if errors:
            failures.append(f"{name}: schema rejects a positive vector: {errors[0].message}")

    for path in sorted((VECTORS / "negative").glob("neg_v1_*.json")):
        receipt = load(path)["receipt"]
        errors = list(validator.iter_errors(receipt))
        if not errors and path.stem not in VERIFIER_ONLY:
            failures.append(f"{path.stem}: schema accepts a negative vector")

    if failures:
        for line in failures:
            print(f"FAIL {line}")
        return 1
    print(
        f"validate_schema: ok ({len(POSITIVE)} positive, "
        f"{len(list((VECTORS / 'negative').glob('neg_v1_*.json')))} negative v1.0 vectors)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
