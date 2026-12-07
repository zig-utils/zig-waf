#!/usr/bin/env bash
set -euo pipefail

# Build and stage a complete release archive for the current host target:
# binaries (zig-waf, zig-wafd), static/shared C libraries, header, pkg-config,
# systemd units, CycloneDX 1.5 SBOM, and SHA256SUMS.txt.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

ZIG_BIN="${ZIG:-zig}"
TARGET="${1:-$(uname -m)-$(uname -s | tr '[:upper:]' '[:lower:]')}"
OUT_DIR="${2:-$ROOT_DIR/dist}"
STAGE_DIR="$OUT_DIR/stage-${TARGET}"
SBOM_TIMESTAMP="${SBOM_TIMESTAMP:-1970-01-01T00:00:00Z}"

rm -rf "$STAGE_DIR"
mkdir -p "$OUT_DIR" "$STAGE_DIR"

"$ZIG_BIN" build -Doptimize=ReleaseFast -p "$STAGE_DIR"
mkdir -p "$STAGE_DIR/share/zig-waf"
"$ZIG_BIN" build sbom -Dsbom-timestamp="$SBOM_TIMESTAMP" > "$STAGE_DIR/share/zig-waf/sbom.cdx.json"

ARCHIVE="$OUT_DIR/zig-waf-${TARGET}.tar.gz"
tar -C "$STAGE_DIR" -czf "$ARCHIVE" .
cp "$STAGE_DIR/share/zig-waf/sbom.cdx.json" "$OUT_DIR/zig-waf-${TARGET}.cdx.json"

if command -v sha256sum >/dev/null 2>&1; then
    (cd "$OUT_DIR" && sha256sum "zig-waf-${TARGET}.tar.gz" "zig-waf-${TARGET}.cdx.json" > "SHA256SUMS-${TARGET}.txt")
    (cd "$OUT_DIR" && sha256sum -c "SHA256SUMS-${TARGET}.txt")
else
    (cd "$OUT_DIR" && shasum -a 256 "zig-waf-${TARGET}.tar.gz" "zig-waf-${TARGET}.cdx.json" > "SHA256SUMS-${TARGET}.txt")
    (cd "$OUT_DIR" && shasum -a 256 -c "SHA256SUMS-${TARGET}.txt")
fi

echo "Staged release artifacts in $OUT_DIR:"
ls -lh "$ARCHIVE" "$OUT_DIR/zig-waf-${TARGET}.cdx.json" "$OUT_DIR/SHA256SUMS-${TARGET}.txt"
