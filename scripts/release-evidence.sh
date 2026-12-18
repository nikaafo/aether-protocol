#!/usr/bin/env bash
# Build the evidence-format release artifact: spec + schemas + vectors, hashed.
#
#   bash scripts/release-evidence.sh            # dist/aether-evidence-<version>.tar.gz
#   bash scripts/release-evidence.sh --manifest # regenerate spec/vectors/manifest.json
#
# The tarball is what an external implementer downloads: it must be enough to
# implement and verify the format without cloning the product repository.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

write_manifest() {
  python3 - <<'PY'
import hashlib
import json
import pathlib

# Only the evidence format travels: transport, edge and reliability specs are a
# different artifact and would make the download look like the whole product.
TOKENS = (
    "action-receipt",
    "usage-receipt",
    "verification-receipt",
    "errors-v1",
    "conformance-v1",
    "evidence-canon-v1",
    "implementers-guide",
    # The freeze and patent policies are normative parts of the frozen profile:
    # a manifest that omits them would not describe what an implementer is being
    # asked to carry.
    "FREEZE-POLICY",
    "PATENT-POLICY",
    # The release artifact is what an external implementer downloads, so it has
    # to carry the offer and the list of implementations that pass.
    "BOUNTY",
    "IMPLEMENTATIONS",
)


def included(path: pathlib.Path) -> bool:
    if path.name == "manifest.json":
        return False
    rel = path.as_posix()
    if rel.startswith("spec/vectors/") or rel.startswith("spec/schema/"):
        return path.suffix == ".json"
    return path.suffix in {".md", ".xml"} and any(token in path.name for token in TOKENS)


files = {
    path.as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
    for path in sorted(pathlib.Path("spec").rglob("*"))
    if path.is_file() and included(path)
}

manifest = {
    "spec": "aether-evidence-manifest/1",
    "note": "sha256 of every normative file; regenerate with scripts/release-evidence.sh --manifest",
    "files": files,
}
pathlib.Path("spec/vectors/manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
print(f"manifest: {len(files)} files")
PY
}

if [[ "${1:-}" == "--manifest" ]]; then
  write_manifest
  exit 0
fi

version="$(python3 - <<'PY'
import json
import pathlib
import re

cargo = pathlib.Path("evidence-core/Cargo.toml").read_text()
match = re.search(r'^version\s*=\s*"([^"]+)"', cargo, re.MULTILINE)
print(match.group(1) if match else "0.0.0")
PY
)"

write_manifest

dist="dist"
name="aether-evidence-v${version}"
mkdir -p "$dist"
rm -rf "$dist/$name" "$dist/$name.tar.gz" "$dist/SHA256SUMS"

mkdir -p "$dist/$name"
python3 - "$dist/$name" <<'PY'
import json
import pathlib
import shutil
import sys

target = pathlib.Path(sys.argv[1])
manifest = json.loads(pathlib.Path("spec/vectors/manifest.json").read_text())
for rel in manifest["files"]:
    destination = target / rel
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(rel, destination)
shutil.copy2("spec/vectors/manifest.json", target / "spec/vectors/manifest.json")
print(f"staged {len(manifest['files'])} normative files")
PY
cp LICENSE "$dist/$name/LICENSE" 2>/dev/null || true
cp evidence-core/README.md "$dist/$name/README.md" 2>/dev/null || true

tar -czf "$dist/$name.tar.gz" -C "$dist" "$name"
rm -rf "$dist/$name"

(
  cd "$dist"
  if command -v sha256sum > /dev/null 2>&1; then
    sha256sum "$name.tar.gz" > SHA256SUMS
  else
    shasum -a 256 "$name.tar.gz" > SHA256SUMS
  fi
)

echo "built $dist/$name.tar.gz"
cat "$dist/SHA256SUMS"
