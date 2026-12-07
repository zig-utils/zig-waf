#!/usr/bin/env bash
set -euo pipefail

# Verify documentation completeness, relative markdown links, and zero em/en-dashes
# in the operator/migration/API/security documentation suite (#73).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

python3 - "$ROOT_DIR" <<'PYEOF'
import os
import re
import sys

root = sys.argv[1]

required_docs = [
    "docs/README.md",
    "docs/migration.md",
    "docs/crs-tuning.md",
    "docs/crs-4.28-compatibility.md",
    "docs/fleet-operations.md",
    "docs/postgres-operations.md",
    "docs/fleet-storage.md",
    "docs/api-reference.md",
    "docs/c-abi.md",
    "docs/plugins.md",
    "docs/security.md",
    "docs/packaging-and-upgrades.md",
    "docs/connectors/nginx.md",
    "docs/connectors/caddy.md",
    "docs/connectors/envoy-proxy-wasm.md",
    "docs/connectors/haproxy-spoe.md",
]

for rel in required_docs:
    full = os.path.join(root, rel)
    assert os.path.isfile(full) and os.path.getsize(full) > 200, f"missing or empty required doc: {rel}"

# Check every local markdown link in newly authored docs + docs/README.md
checked_files = [
    "docs/README.md",
    "docs/migration.md",
    "docs/crs-tuning.md",
    "docs/fleet-operations.md",
    "docs/api-reference.md",
    "docs/security.md",
    "docs/packaging-and-upgrades.md",
]

link_re = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
broken = []
for rel in checked_files:
    full = os.path.join(root, rel)
    text = open(full, encoding="utf-8").read()
    assert "\u2014" not in text and "\u2013" not in text, f"em/en-dash found in {rel}"
    base = os.path.dirname(full)
    for target in link_re.findall(text):
        if target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        path_part = target.split("#", 1)[0]
        if not path_part:
            continue
        resolved = os.path.normpath(os.path.join(base, path_part))
        if not os.path.exists(resolved):
            broken.append((rel, target, resolved))

if broken:
    for rel, target, resolved in broken:
        print(f"BROKEN LINK in {rel}: {target} -> {resolved}", file=sys.stderr)
    sys.exit(1)

print(f"Documentation check ok: {len(required_docs)} required docs present, all links valid across {len(checked_files)} guides")
PYEOF
