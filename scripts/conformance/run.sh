#!/usr/bin/env bash
# Conformance matrix: run every vector against every implementation we ship.
#
#   bash scripts/conformance/run.sh            # Rust gates, the rest is reported
#   bash scripts/conformance/run.sh --strict   # any failing row fails the run
#
# Writes conformance/reports/{rust,python,typescript,latest}.json and prints the
# matrix. Normative rules: spec/conformance-v1.md.
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

strict=0
[[ "${1:-}" == "--strict" ]] && strict=1

reports="conformance/reports"
mkdir -p "$reports"

echo "== Rust: evidence-core"
rust_status=0
if ! cargo run -q -p evidence-core --example conformance -- spec/vectors > "$reports/rust.json"; then
  rust_status=1
fi

echo "== Python: sdk/python"
python_status=0
if command -v python3 > /dev/null 2>&1 &&
  PYTHONPATH="$root/sdk/python" python3 -c "import aether_sdk.receipt" > /dev/null 2>&1; then
  if ! PYTHONPATH="$root/sdk/python" python3 scripts/conformance/python.py spec/vectors \
    > "$reports/python.json"; then
    python_status=1
  fi
else
  printf '%s\n' '{"implementation":"aether-sdk-python","status":"unavailable"}' \
    > "$reports/python.json"
fi

echo "== TypeScript: sdk/typescript"
# Compares canonical bytes, the digest, the verdict and the error codes (`spec/errors-v1.md`).
typescript_status=0
if command -v node > /dev/null 2>&1; then
  if ! node --experimental-strip-types scripts/conformance/typescript.mjs spec/vectors \
    > "$reports/typescript.json" 2> "$reports/typescript.stderr"; then
    typescript_status=1
  fi
else
  printf '%s\n' '{"implementation":"aether-sdk-typescript","status":"unsupported","reason":"node is not installed"}' \
    > "$reports/typescript.json"
fi

python3 - "$reports" <<'PY'
import json
import pathlib
import sys

reports = pathlib.Path(sys.argv[1])
rows = []
for name in ("rust", "python", "typescript"):
    path = reports / f"{name}.json"
    if not path.exists():
        continue
    doc = json.loads(path.read_text())
    vectors = doc.get("vectors")
    rows.append(
        {
            "implementation": doc.get("implementation", name),
            "status": doc.get("status") or ("ok" if vectors else "unavailable"),
            "reason": doc.get("reason") or doc.get("note"),
            "profiles": doc.get("profiles", []),
            "total": (vectors or {}).get("total", 0),
            "passed": (vectors or {}).get("passed", 0),
            "failed": (vectors or {}).get("failed", 0),
        }
    )

latest = {"spec": "aether-conformance-report/1", "rows": rows}
(reports / "latest.json").write_text(json.dumps(latest, indent=2) + "\n")

print("\n== Matrix")
print(f"{'implementation':<24} {'status':<12} {'passed':>7} {'failed':>7}  profiles")
for row in rows:
    profiles = ",".join(row["profiles"]) if row["profiles"] else "-"
    print(
        f"{row['implementation']:<24} {row['status']:<12} "
        f"{row['passed']:>7} {row['failed']:>7}  {profiles}"
    )
    if row["reason"]:
        print(f"{'':<24} note: {row['reason']}")

failed_rows = [row for row in rows if row["failed"]]
if failed_rows:
    print("\nRows with failures: " + ", ".join(row["implementation"] for row in failed_rows))
PY

if [[ $rust_status -ne 0 ]]; then
  echo "FAIL: the reference implementation does not pass the vectors" >&2
  exit 1
fi
if [[ $strict -eq 1 && ( $python_status -ne 0 || $typescript_status -ne 0 ) ]]; then
  echo "FAIL: --strict and an implementation has failing vectors" >&2
  exit 1
fi
echo "OK: Rust passes; see $reports/latest.json"
