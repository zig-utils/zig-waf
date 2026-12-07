#!/usr/bin/env bash
set -euo pipefail

# Executable verification gate for packaging artifacts (#72):
# - stages a full release tarball via package-release.sh
# - verifies binaries, C static/shared libraries, header, pkg-config, systemd units
# - runs zig-wafd --check on the shipped baseline ruleset
# - validates CycloneDX 1.5 SBOM structure and dependency completeness
# - verifies systemd hardening directives and Dockerfile non-root / healthcheck rules
# - validates Helm chart templates and values.schema.json (plus helm lint/template if available)

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

ZIG_BIN="${ZIG:-zig}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

TARGET="$(uname -m)-$(uname -s | tr '[:upper:]' '[:lower:]')"
ZIG="$ZIG_BIN" bash scripts/package/package-release.sh "$TARGET" "$TMP_DIR"

STAGE_DIR="$TMP_DIR/stage-${TARGET}"

# 1. Verify required staged files
for rel in \
    bin/zig-waf \
    bin/zig-wafd \
    lib/libzig-waf.a \
    include/zig_waf.h \
    lib/pkgconfig/zig-waf.pc \
    share/zig-waf/sbom.cdx.json \
    share/zig-waf/systemd/zig-wafd.service \
    share/zig-waf/systemd/zig-wafd.env.example \
    share/zig-waf/systemd/zig-waf.sysusers.conf \
    share/zig-waf/systemd/zig-waf.tmpfiles.conf \
    share/zig-waf/systemd/rules.conf.example
do
    test -f "$STAGE_DIR/$rel" || { echo "missing staged artifact: $rel" >&2; exit 1; }
done

# Shared library exists on both macOS and Linux
if [ "$(uname -s)" = "Darwin" ]; then
    test -f "$STAGE_DIR/lib/libzig-waf.dylib" || { echo "missing libzig-waf.dylib" >&2; exit 1; }
else
    test -f "$STAGE_DIR/lib/libzig-waf.so" || { echo "missing libzig-waf.so" >&2; exit 1; }
fi

# 2. Verify binaries execute cleanly
"$STAGE_DIR/bin/zig-waf" version
"$STAGE_DIR/bin/zig-wafd" --version
"$STAGE_DIR/bin/zig-wafd" --check --rules "$STAGE_DIR/share/zig-waf/systemd/rules.conf.example"

# 3. Verify SBOM JSON, pkg-config, systemd hardening, Dockerfile, and Helm chart
python3 - "$ROOT_DIR" "$STAGE_DIR" <<'PYEOF'
import json
import os
import re
import sys

root_dir = sys.argv[1]
stage_dir = sys.argv[2]

# SBOM checks
sbom_path = os.path.join(stage_dir, "share/zig-waf/sbom.cdx.json")
with open(sbom_path, "r", encoding="utf-8") as f:
    sbom = json.load(f)
assert sbom["bomFormat"] == "CycloneDX", "unexpected bomFormat"
assert sbom["specVersion"] == "1.5", "unexpected specVersion"
names = {c["name"] for c in sbom["components"]}
for required in ("zig-injection", "zig-regex", "zig-xml", "zig-mime"):
    assert required in names, f"missing {required} in SBOM"
print(f"SBOM ok: {len(sbom['components'])} components")

# pkg-config checks
pc_text = open(os.path.join(stage_dir, "lib/pkgconfig/zig-waf.pc"), encoding="utf-8").read()
for token in ("Name: zig-waf", "Libs: -L${libdir} -lzig-waf", "Cflags: -I${includedir}"):
    assert token in pc_text, f"pkg-config missing: {token}"
print("pkg-config ok")

# Systemd hardening checks
unit_text = open(os.path.join(root_dir, "deploy/systemd/zig-wafd.service"), encoding="utf-8").read()
for directive in (
    "User=zig-waf",
    "ExecStartPre=/usr/local/bin/zig-wafd --check",
    "ExecReload=/bin/kill -HUP $MAINPID",
    "NoNewPrivileges=true",
    "ProtectSystem=strict",
    "ProtectHome=true",
    "PrivateTmp=true",
    "MemoryMax=",
    "CapabilityBoundingSet=",
):
    assert directive in unit_text, f"systemd unit missing hardening directive: {directive}"
print("systemd unit ok")

# Dockerfile checks
df_text = open(os.path.join(root_dir, "Dockerfile"), encoding="utf-8").read()
for token in ("AS builder", "AS runtime", "USER 65532:65532", "HEALTHCHECK", "ENTRYPOINT [\"/usr/local/bin/zig-wafd\"]"):
    assert token in df_text, f"Dockerfile missing: {token}"
print("Dockerfile ok")

# Helm chart structural & schema checks
chart_dir = os.path.join(root_dir, "deploy/helm/zig-waf")
for rel in (
    "Chart.yaml",
    "values.yaml",
    "values.schema.json",
    "templates/_helpers.tpl",
    "templates/deployment.yaml",
    "templates/service.yaml",
    "templates/serviceaccount.yaml",
    "templates/configmap.yaml",
    "templates/pdb.yaml",
    "templates/hpa.yaml",
    "templates/networkpolicy.yaml",
    "templates/servicemonitor.yaml",
    "templates/NOTES.txt",
):
    p = os.path.join(chart_dir, rel)
    assert os.path.isfile(p) and os.path.getsize(p) > 0, f"missing Helm file: {rel}"

schema = json.load(open(os.path.join(chart_dir, "values.schema.json"), encoding="utf-8"))
assert schema["type"] == "object" and "image" in schema["properties"]

dep_tpl = open(os.path.join(chart_dir, "templates/deployment.yaml"), encoding="utf-8").read()
for token in ("kind: Deployment", "readOnly: true", "automountServiceAccountToken", "livenessProbe", "readinessProbe"):
    assert token in dep_tpl, f"Helm deployment missing: {token}"

vals_text = open(os.path.join(chart_dir, "values.yaml"), encoding="utf-8").read()
for token in ("runAsNonRoot: true", "readOnlyRootFilesystem: true", "allowPrivilegeEscalation: false", "type: RuntimeDefault"):
    assert token in vals_text, f"Helm values missing security default: {token}"

print("Helm chart structure and security defaults ok")
PYEOF

if command -v helm >/dev/null 2>&1; then
    helm lint deploy/helm/zig-waf
    helm template zig-waf-release deploy/helm/zig-waf >/dev/null
    helm package deploy/helm/zig-waf --destination "$TMP_DIR"
    echo "helm lint, template, and package ok"
else
    echo "helm binary not installed locally; structural and schema verification passed"
fi

echo "ALL PACKAGING VERIFICATIONS PASSED"
