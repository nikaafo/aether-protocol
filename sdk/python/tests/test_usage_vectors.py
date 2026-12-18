"""Conformance tests for ``aether-usage-receipt/0.1`` (second implementation).

Run: ``python3 sdk/python/tests/test_usage_vectors.py``
(Uses only the standard library; no pytest required.)

The point is independence: this file projects the document onto the closed
profile, canonicalises it and hashes it **without** importing the Rust crate.
If the two implementations ever disagree, the vectors below fail.

Rules locked here (see ``spec/usage-receipt-v0.1.md``):

* drop only ``proof`` and ``signature``; ``issued_at`` is inside the digest;
* sorted keys, no whitespace, integers only;
* ``computed_cents`` = ceil(sum(tokens * price) / 1_000_000);
* ``invoice`` is required exactly when ``source == "provider_invoice"``.
"""

import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
REPO = HERE.parents[3]
VECTORS = REPO / "evidence-core" / "vectors" / "usage-receipt"

TOP_LEVEL = (
    "spec",
    "receipt_id",
    "tenant",
    "request_id",
    "model",
    "provider",
    "tokens",
    "prices",
    "computed_cents",
    "source",
    "invoice",
    "legacy",
    "issued_at",
)


def load(name):
    return json.loads((VECTORS / (name + ".json")).read_text(encoding="utf-8"))


def canonical_object(receipt):
    """Project onto the closed schema; unknown members never enter the digest."""
    if not isinstance(receipt, dict):
        raise AssertionError("receipt MUST be a JSON object")
    out = {}
    for key in TOP_LEVEL:
        if key in receipt and receipt[key] is not None:
            out[key] = receipt[key]
    for required in ("spec", "receipt_id", "tenant", "request_id", "model", "provider"):
        if required not in out:
            raise AssertionError("missing required member %r" % required)
    return out


def canonical_string(receipt):
    return json.dumps(
        canonical_object(receipt),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def digest(receipt):
    return hashlib.sha256(canonical_string(receipt).encode("utf-8")).hexdigest()


def computed_cents(receipt):
    tokens = receipt["tokens"]
    prices = receipt["prices"]
    total = (
        tokens["input"] * prices["in_1m_cents"]
        + tokens["output"] * prices["out_1m_cents"]
        + tokens.get("cached_input", 0) * prices.get("cached_1m_cents", 0)
        + tokens.get("reasoning", 0) * prices["out_1m_cents"]
    )
    return -(-total // 1_000_000)  # integer ceiling


def invoice_problems(receipt):
    source = receipt.get("source")
    invoice = receipt.get("invoice")
    problems = []
    if source == "provider_invoice" and invoice is None:
        problems.append("provider_invoice without invoice")
    if source in ("gateway_metered", "self_reported") and invoice is not None:
        problems.append("invoice is only valid with provider_invoice, got %s" % source)
    if invoice is not None:
        for key in ("ref", "cents", "variance_cents"):
            if key not in invoice:
                problems.append("invoice.%s is required" % key)
        if isinstance(invoice.get("variance_cents"), bool) or not isinstance(
            invoice.get("variance_cents"), int
        ):
            problems.append("invoice.variance_cents must be a signed integer")
    return problems


class UsageVectors(unittest.TestCase):
    def test_canonical_and_digest_match(self):
        for name in ("v0_1_gateway", "v0_1_invoice"):
            vector = load(name)
            self.assertEqual(
                canonical_string(vector["receipt"]),
                vector["canonical"],
                "canonical drifted for %s" % name,
            )
            self.assertEqual(
                digest(vector["receipt"]),
                vector["sha256"],
                "digest drifted for %s" % name,
            )

    def test_computed_cents_ceiling_rule(self):
        for name in ("v0_1_gateway", "v0_1_invoice"):
            receipt = load(name)["receipt"]
            self.assertEqual(receipt["computed_cents"], computed_cents(receipt), name)

    def test_tampering_is_detected(self):
        for name in ("v0_1_gateway", "v0_1_invoice"):
            vector = load(name)
            expected = vector["sha256"]

            tokens = copy.deepcopy(vector["receipt"])
            tokens["tokens"]["output"] += 1
            self.assertNotEqual(digest(tokens), expected, "tokens: %s" % name)

            legacy = copy.deepcopy(vector["receipt"])
            legacy["legacy"]["sha256"] = "00" * 32
            self.assertNotEqual(digest(legacy), expected, "legacy: %s" % name)

            issued = copy.deepcopy(vector["receipt"])
            issued["issued_at"] = "2026-11-25T23:59:59Z"
            self.assertNotEqual(digest(issued), expected, "issued_at: %s" % name)

    def test_invoice_rule(self):
        gateway = load("v0_1_gateway")["receipt"]
        invoice = load("v0_1_invoice")["receipt"]
        self.assertEqual(invoice_problems(gateway), [])
        self.assertEqual(invoice_problems(invoice), [])

        missing = copy.deepcopy(invoice)
        missing.pop("invoice")
        self.assertEqual(invoice_problems(missing), ["provider_invoice without invoice"])

        unexpected = copy.deepcopy(gateway)
        unexpected["invoice"] = {"ref": "x", "cents": 1, "variance_cents": 0}
        self.assertEqual(
            invoice_problems(unexpected),
            ["invoice is only valid with provider_invoice, got gateway_metered"],
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
