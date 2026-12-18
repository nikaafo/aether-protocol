#!/usr/bin/env python3
"""Verify an Action Ledger receipt offline.

    python3 sdk/python/verify.py --receipt receipt.json --public-key <hex>

Exit code 0 when the receipt verifies, 1 when it does not, 2 on a usage error.
No network and no API key are required.
"""

import argparse
import json
import sys

from aether_sdk.receipt import verify_receipt


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify an Aether action receipt")
    parser.add_argument("--receipt", required=True, help="path to receipt JSON")
    parser.add_argument("--public-key", help="issuer public key, 64 hex chars")
    parser.add_argument(
        "--require-signature",
        action="store_true",
        help="fail when the receipt is unsigned",
    )
    args = parser.parse_args()

    try:
        with open(args.receipt, "r", encoding="utf-8") as handle:
            receipt = json.load(handle)
    except (OSError, json.JSONDecodeError) as error:
        print(f"cannot read {args.receipt}: {error}", file=sys.stderr)
        return 2

    problems = verify_receipt(
        receipt,
        require_signature=args.require_signature,
        public_key=args.public_key,
    )
    if problems:
        for problem in problems:
            print(f"- {problem}", file=sys.stderr)
        return 1
    print("receipt verifies")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
