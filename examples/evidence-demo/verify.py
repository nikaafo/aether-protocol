#!/usr/bin/env python3
"""Independent verifier for the demo artifacts — no Aether server required.

    python3 examples/evidence-demo/verify.py out/usage.json --public-key <hex>
    python3 examples/evidence-demo/verify.py out/telco.json --public-key <hex>
    python3 examples/evidence-demo/verify.py out/action_receipt.json --public-key <hex>

    python3 examples/evidence-demo/verify.py out/telco.json --tamper
    # exit 0 only when the tampering is detected

Action receipts are checked by ``sdk/python`` (its own closed-schema projection);
usage receipts and dispute packets are checked by this file's generic rules
(drop ``proof``/``signature`` for the digest, drop only ``signature`` for the
signature). Two independent implementations is the point: they must agree.
"""

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "sdk" / "python"))

from aether_sdk import ed25519, receipt as action_receipt  # noqa: E402


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def record(document):
    for key in ("receipt", "packet"):
        if isinstance(document.get(key), dict):
            return document[key]
    return document


def decode_signature(value):
    if value.startswith("ed25519:"):
        return bytes.fromhex(value.split(":", 1)[1])
    try:
        return bytes.fromhex(value)
    except ValueError:
        return base64.b64decode(value)


def generic_problems(receipt, public_key_hex):
    problems = []
    if "proof" in receipt:
        body = {k: v for k, v in receipt.items() if k not in ("proof", "signature")}
        expected = hashlib.sha256(canonical(body)).hexdigest()
        if receipt["proof"].get("hash") != expected:
            problems.append("digest mismatch: proof.hash != sha256(canonical form)")
    signature = receipt.get("signature")
    if signature:
        if not public_key_hex:
            problems.append("signature present but no --public-key given")
        else:
            body = {k: v for k, v in receipt.items() if k != "signature"}
            if not ed25519.verify(
                bytes.fromhex(public_key_hex), canonical(body), decode_signature(signature["value"])
            ):
                problems.append("ed25519 signature does not verify")
    return problems


def problems(document, public_key_hex):
    receipt = record(document)
    spec = str(receipt.get("spec", ""))
    if spec.startswith("aether-action-receipt/"):
        return action_receipt.verify_receipt(
            receipt, require_signature=True, public_key=public_key_hex
        )
    return generic_problems(receipt, public_key_hex)


def tamper(node, path="$"):
    """Mutate the first integer member so the digest must change."""
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(value, int) and not isinstance(value, bool):
                node[key] = value + 1
                return f"{path}.{key}"
            found = tamper(value, f"{path}.{key}")
            if found:
                return found
    elif isinstance(node, list):
        for index, value in enumerate(node):
            if isinstance(value, int) and not isinstance(value, bool):
                node[index] = value + 1
                return f"{path}[{index}]"
            found = tamper(value, f"{path}[{index}]")
            if found:
                return found
    return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("file")
    parser.add_argument("--public-key", help="Ed25519 public key, 64 hex chars")
    parser.add_argument("--tamper", action="store_true")
    args = parser.parse_args()

    document = json.loads(Path(args.file).read_text(encoding="utf-8"))

    if args.tamper:
        changed = tamper(record(document))
        if changed is None:
            print("FAIL nothing to tamper with")
            return 1
        found = problems(document, args.public_key)
        if found:
            print(f"TAMPER DETECTED ({changed}): {found[0]}")
            return 0
        print(f"TAMPER UNDETECTED ({changed})")
        return 1

    found = problems(document, args.public_key)
    if found:
        print("FAIL " + "; ".join(found))
        return 1
    print("PASS digest and signature verify offline")
    return 0


if __name__ == "__main__":
    sys.exit(main())
