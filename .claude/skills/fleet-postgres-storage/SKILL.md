---
name: fleet-postgres-storage
description: Develop and test zig-waf's PostgreSQL fleet control-plane storage, SQLite isolated backend, libxml2 XML/XPath adapter, and event ingestion benchmarks. Use when editing src/pg.zig, src/fleet*.zig, src/fleet_sqlite.zig, running zig build pg-test, sqlite-test, xml2-test, bench-ingestion, or troubleshooting libpq/libxml2 DYLD_LIBRARY_PATH errors.
---

# Fleet PostgreSQL storage and optional C adapters

Core request inspection in `zig-waf` never depends on database availability.
Production fleet mode uses PostgreSQL 18 (`libpq`); SQLite is strictly for
isolated tests and single-node demos.

## 1. Key source files

- Fleet & PostgreSQL storage: [`src/fleet.zig`](../../../src/fleet.zig), [`src/fleet_nodes.zig`](../../../src/fleet_nodes.zig), [`src/fleet_auth.zig`](../../../src/fleet_auth.zig), [`src/fleet_metrics.zig`](../../../src/fleet_metrics.zig), [`src/mtls_ca.zig`](../../../src/mtls_ca.zig)
- Isolated SQLite backend: [`src/fleet_sqlite.zig`](../../../src/fleet_sqlite.zig)
- Qualification harness: `zig build test-v1-qualification` (1000-node fleet, hot-reload soak, rollback, security qualification)

## 2. Running `pg-test` and `xml2-test` locally on macOS

Both `libpq` and `libxml2` are linked as shared libraries from Pantry, so macOS
requires `DYLD_LIBRARY_PATH` (otherwise the binary dies with `Library not loaded`):

```bash
# PostgreSQL integration suite (needs running Postgres + PG_TEST_DSN)
DYLD_LIBRARY_PATH="pantry/postgresql.org/libpq/v18.0.0/lib"   PG_TEST_DSN="postgres://localhost:5432/zig_waf_test"   zig build pg-test --summary all

# Ingestion throughput benchmark
DYLD_LIBRARY_PATH="pantry/postgresql.org/libpq/v18.0.0/lib"   PG_TEST_DSN="postgres://localhost:5432/zig_waf_test"   zig build bench-ingestion -Doptimize=ReleaseFast

# SQLite isolated suite (no external server required)
zig build sqlite-test --summary all

# libxml2 XPath/XSD/DTD adapter suite (pass libxml2 lib dir in DYLD_LIBRARY_PATH)
zig build xml2-test --summary all
```

Always check `--summary all` so Zig's test cache does not mask skipped runs.
