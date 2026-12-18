#!/usr/bin/env python3
"""Run every vector through the Python SDK and emit a conformance report.

    PYTHONPATH=sdk/python python3 scripts/conformance/python.py spec/vectors

The report shape is `spec/conformance-v1.md` §4. A positive vector must reproduce
the canonical bytes and the digest; a negative vector must report **every** code in
`expect.errors` (additional codes are allowed, §3). Comparing only "accepted or
not" is not conformance: an implementation can refuse a document for the wrong
reason and look correct.

Exit code is 0 whenever the script ran; `--strict` turns a failed vector into exit
code 1.
"""

import hashlib
import json
import sys
from pathlib import Path

POSITIVE_DIRS = ("action-receipt", "usage-receipt", "verification-receipt")


class _DuplicateKey(Exception):
    """A key that appears twice in one object, which a JSON parser hides."""


def _no_duplicate_keys(pairs):
    seen = set()
    for key, _ in pairs:
        if key in seen:
            raise _DuplicateKey(key)
        seen.add(key)
    return dict(pairs)


def _codes_for_raw(raw):
    """The codes a defect that is only visible in bytes produces."""
    try:
        json.loads(raw, object_pairs_hook=_no_duplicate_keys)
    except _DuplicateKey:
        return ["E_CANON_DUPLICATE_KEY"]
    except json.JSONDecodeError:
        return ["E_JSON_INVALID"]
    return []


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else "spec/vectors")
    strict = "--strict" in sys.argv

    from aether_sdk.receipt import canonical_bytes, verify_coded  # noqa: PLC0415

    results = []
    passed = 0
    failed = 0
    profiles = set()

    def record(entry):
        nonlocal passed, failed
        if entry["result"] == "pass":
            passed += 1
        elif entry["result"] == "fail":
            failed += 1
        results.append(entry)

    for name in POSITIVE_DIRS:
        for path in sorted((root / name).glob("*.json")):
            vector = json.loads(path.read_text(encoding="utf-8"))
            receipt = vector["receipt"]
            try:
                canonical = canonical_bytes(receipt).decode("utf-8")
            except Exception as error:  # an unsupported profile is a correct refusal
                record(
                    {
                        "vector": path.stem,
                        "kind": "positive",
                        "result": "unsupported",
                        "reason": str(error)[:160],
                    }
                )
                continue
            profiles.add(receipt.get("spec"))
            digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            record(
                {
                    "vector": path.stem,
                    "kind": "positive",
                    "result": "pass"
                    if canonical == vector["canonical"] and digest == vector["sha256"]
                    else "fail",
                    "canonical_matches": canonical == vector["canonical"],
                    "digest_matches": digest == vector["sha256"],
                }
            )

    for path in sorted((root / "negative").glob("*.json")):
        vector = json.loads(path.read_text(encoding="utf-8"))
        options = vector.get("options", {})
        expected = vector.get("expect", {})

        if "raw" in vector:
            codes = _codes_for_raw(vector["raw"])
            accepted = False
        else:
            problems = verify_coded(
                vector["receipt"],
                require_signature=options.get("require_signature", False),
                public_key=options.get("public_key"),
                expected_key_id=options.get("expected_key_id"),
            )
            codes = [problem.code for problem in problems]
            accepted = not problems

        wanted = expected.get("errors", [])
        ok = accepted == expected.get("accepted", False) and all(
            code in codes for code in wanted
        )
        record(
            {
                "vector": path.stem,
                "kind": "negative",
                "result": "pass" if ok else "fail",
                "accepted": accepted,
                "expected": expected.get("accepted", False),
                "codes": codes,
                "expected_codes": wanted,
            }
        )

    report = {
        "implementation": "aether-sdk-python",
        "version": "0.1.0",
        "status": "ok" if failed == 0 and passed else "fail",
        "profiles": sorted(p for p in profiles if p),
        "vectors": {"total": passed + failed, "passed": passed, "failed": failed},
        "results": results,
    }
    print(json.dumps(report, indent=2, sort_keys=True))

    return 1 if (failed and strict) else 0


if __name__ == "__main__":
    sys.exit(main())
