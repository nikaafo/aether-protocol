#!/usr/bin/env python3
"""Generate `spec/IMPLEMENTATIONS.md` from `conformance/reports/*.json`.

Why a generator: the page is a claim about who passes the vectors, and a claim
written by hand drifts from the run that produced it. This script cannot drift,
because it only reads the reports `scripts/conformance/run.sh` writes.

    python3 scripts/build_implementations.py
"""
from __future__ import annotations

import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
REPORTS = ROOT / "conformance" / "reports"
OUT = ROOT / "spec" / "IMPLEMENTATIONS.md"

# The profiles a row must cover to count as a full pass of the frozen profile.
FROZEN = "aether-action-receipt/1.0"


def load() -> list[dict]:
    """Read the authoritative matrix, not the per-implementation files.

    `scripts/conformance/run.sh` writes `latest.json` with one row per
    implementation, including the `status` it computed. Reading the matrix means
    this page cannot disagree with the run that produced it.
    """
    latest = REPORTS / "latest.json"
    if latest.exists():
        try:
            rows = json.loads(latest.read_text()).get("rows")
            if isinstance(rows, list) and rows:
                return rows
        except json.JSONDecodeError:
            pass
    # Fallback for a checkout that has only per-implementation reports.
    rows = []
    for path in sorted(REPORTS.glob("*.json")):
        if path.name == "latest.json":
            continue
        try:
            rows.append(json.loads(path.read_text()))
        except json.JSONDecodeError:
            continue
    return rows


def main() -> None:
    rows = load()
    lines: list[str] = []
    lines.append("# Implementations that pass the vectors")
    lines.append("")
    lines.append(
        "> Generated from `conformance/reports/*.json` by "
        "`scripts/build_implementations.py`. Do not edit by hand."
    )
    lines.append("")
    lines.append(
        "This page is the only claim about interoperability that counts. A format is carried by a "
        "third party when a third party's code passes the same vectors — not when a specification "
        "says it should."
    )
    lines.append("")
    lines.append("## How to read a row")
    lines.append("")
    lines.append("| Status | Meaning |")
    lines.append("|---|---|")
    lines.append(
        "| `ok` | Every positive vector reproduced the canonical bytes and every negative vector "
        "was refused with the code in `errors-v1.md`. |"
    )
    lines.append(
        "| `informational` | It runs, but it does not report the stable error codes, so a refusal "
        "cannot be compared. Counts toward nothing. |"
    )
    lines.append("| `unsupported` | The profile is not implemented. Refusing with "
                 "`E_SPEC_UNSUPPORTED` is correct behaviour, not a failure. |")
    lines.append("")
    lines.append("## Current run")
    lines.append("")
    lines.append("| Implementation | Status | Passed | Failed | Profiles | Note |")
    lines.append("|---|---|---|---|---|---|")
    for row in rows:
        profiles = row.get("profiles") or []
        reason = row.get("reason") or ""
        lines.append(
            "| `{}` | {} | {} | {} | {} | {} |".format(
                row.get("implementation", "?"),
                row.get("status", "?"),
                row.get("passed", 0),
                row.get("failed", 0),
                ", ".join(profiles) if profiles else "—",
                reason or "—",
            )
        )
    if not rows:
        lines.append("| — | no reports | 0 | 0 | — | run `scripts/conformance/run.sh` |")
    lines.append("")

    frozen_ok = [
        row
        for row in rows
        if row.get("status") == "ok" and FROZEN in (row.get("profiles") or [])
    ]
    lines.append("## The freeze gate")
    lines.append("")
    lines.append(
        "`spec/FREEZE-POLICY.md` §5 requires **two implementations** to pass every vector before a "
        "version may be called frozen, and the programme's success metric is **at least one "
        "implementation written outside the authors' repository**."
    )
    lines.append("")
    lines.append(
        f"- Implementations passing `{FROZEN}` today: **{len(frozen_ok)}** "
        f"({', '.join('`' + r['implementation'] + '`' for r in frozen_ok) if frozen_ok else 'none'})"
    )
    lines.append(f"- Required: **2**, at least one external")
    lines.append("")
    if len(frozen_ok) < 2:
        lines.append(
            "**The gate is not met.** The profile is published and frozen in form, but it is not "
            "yet carried. See [`BOUNTY.md`](BOUNTY.md) for how the second implementation is funded."
        )
    else:
        lines.append("**The gate is met.**")
    lines.append("")
    lines.append("## How to be listed")
    lines.append("")
    lines.append("1. Implement the verifier from `implementers-guide.md` alone.")
    lines.append(
        "2. Run the vectors and produce a report in the shape of `conformance-v1.md` §4."
    )
    lines.append(
        "3. Open an issue with the report, or send a pull request that adds it to "
        "`conformance/reports/`."
    )
    lines.append(
        "4. The maintainers re-run `scripts/conformance/run.sh` against your implementation. The "
        "row is added when the re-run agrees, not when the report arrives."
    )
    lines.append("")
    lines.append(
        "A refusal is not a failure: an implementation that does not know a profile MUST report "
        "`E_SPEC_UNSUPPORTED` and is listed as `unsupported`."
    )
    lines.append("")
    OUT.write_text("\n".join(lines) + "\n")
    print(f"wrote {OUT.relative_to(ROOT)} ({len(rows)} rows)")


if __name__ == "__main__":
    main()
