---
name: crs-conformance
description: Validate zig-waf against OWASP CRS 4.28.0, FTW regression suites, and pinned ModSecurity 3.0.16 / Coraza 3.7.0 upstream inventories and corpora. Use when running test-crs-ftw, test-crs-configuration, test-directive-inventory, test-transformation-inventory, test-parser-corpus, matrix, or debugging upstream parity gaps.
---

# OWASP CRS and upstream ModSecurity / Coraza conformance

Compatibility is measured strictly against pinned upstream snapshots recorded in
[`build.zig.zon`](../../../build.zig.zon), [`compatibility/crs-4.28-overrides.yaml`](../../../compatibility/crs-4.28-overrides.yaml), and [`src/compatibility/features.json`](../../../src/compatibility/features.json) (ModSecurity 3.0.16,
Coraza 3.7.0, OWASP CRS 4.28.0).

## 1. Prerequisites and sibling checkouts

Local compatibility checks expect sibling checkouts next to `zig-waf` (and
`../../Tools/stx`) matching the pinned upstream versions in `build.zig.zon` and `src/compatibility/features.json`. Do not add
git submodules.

## 2. Corpus and inventory gates

```bash
zig build test-directive-inventory
zig build test-transformation-inventory
zig build test-parser-corpus
zig build test-plan-corpus
zig build test-directive-corpus
zig build test-crs-configuration
zig build test-crs-ftw
zig build matrix
```

Pass repeatable `-Dparser-corpus=<path>`, `-Dplan-corpus=<path>`,
`-Ddirective-corpus=<path>`, and `-D*-unsupported=<path>` options when targeting
specific rule files or directories.

## 3. Benchmarking against ModSecurity and Coraza

```bash
zig build lab                 # head-to-head lab (see docs/benchmark-lab.md)
zig build bench-parser -Doptimize=ReleaseFast
zig build bench-plan -Doptimize=ReleaseFast
zig build bench-directives -Doptimize=ReleaseFast
zig build bench-transformations -Doptimize=ReleaseFast
zig build bench-operators -Doptimize=ReleaseFast
zig build bench-request -Doptimize=ReleaseFast
zig build bench-scalars -Doptimize=ReleaseFast
zig build bench-collections -Doptimize=ReleaseFast
```

Always check [`src/compatibility/`](../../../src/compatibility/) and regenerate
`zig build matrix` whenever directive, operator, or transformation support
changes.
