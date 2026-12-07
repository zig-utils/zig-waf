# zig-waf Documentation

Complete operator, migration, developer, and security reference for `zig-waf`.

## Getting Started and Migration

- [Migration from ModSecurity 3.0.16 and Coraza 3.7.0](migration.md): step-by-step cutover, directive parity, linear-time regex guarantees, and shadow validation
- [OWASP CRS 4.28.0 Compatibility](crs-4.28-compatibility.md): 5003/5003 FTW and multiphase evidence and override ledger
- [OWASP CRS 4.28.0 Deployment and Tuning](crs-tuning.md): paranoia levels, anomaly scoring, safe false-positive exclusions, and CI regression gates
- [Packaging, Deployment, Verification, and Upgrades](packaging-and-upgrades.md): Linux/macOS tarballs, C libraries, Docker, systemd, Helm, SBOM, Cosign verification, and rollbacks

## Connectors and Protocols

- [Nginx Connector](connectors/nginx.md)
- [Caddy Connector](connectors/caddy.md)
- [Envoy Proxy-WASM Connector](connectors/envoy-proxy-wasm.md)
- [HAProxy SPOE Connector](connectors/haproxy-spoe.md)
- [HTTP/2 Adapter](http2.md)
- [Guardian `@inspectFile` Integration](guardian-inspectfile.md)

## Operations, Fleet, and Storage

- [Fleet Operations, Incident Recovery, and Storage Sizing](fleet-operations.md): enrollment, rollouts, incident playbooks, and capacity sizing up to 1,000 nodes
- [PostgreSQL Operations](postgres-operations.md): schema migrations, backups, restore drills, vacuuming, and retention
- [Fleet Storage Architecture](fleet-storage.md): node queues, zstd compression, and control-plane ingestion
- [Observability and Metrics](observability.md): Prometheus counters, debug logs, and request tracing
- [Audit Logging](audit-logging.md): structured JSON and serial formats, redaction, and non-blocking sinks
- [Web Console](console.md): embedded operator UI, sessions, and command palette

## APIs, Plugins, and Engine Reference

- [API Reference](api-reference.md): Control-Plane REST v1, `zig-wafd` endpoints, Zig API, and C ABI
- [C ABI Reference](c-abi.md): `include/zig_waf.h`, ABI versioning, ownership, and FFI embedding
- [Plugin Authoring Guide](plugins.md): registering custom operators (`@inspectFile`, custom threat feeds)
- [Architecture](architecture.md) and ADRs ([ADR 0001: Ownership and Hot Reload](adr/0001-ownership-concurrency-hot-reload.md), [ADR 0002: Multipart Parser Evaluation](adr/0002-multipart-parser-zig-mime-evaluation.md))
- [SecLang Parser](seclang-parser.md), [Structural Plans](structural-plans.md), [Directives](directives.md), [Targets](targets.md), [Scalar Variables](scalar-variables.md), [Collections](collections.md), [Transformations](transformations.md), [Operators](operators.md), [Matchers](matchers.md), [Non-Disruptive Actions](non-disruptive-actions.md), [Disruptive Flow Controls](disruptive-flow-controls.md), [Request Parsing](request-parsing.md), [Persistence](persistence.md), [Remote Rules](remote-rules.md)

## Security and Benchmarking

- [Security Architecture and Hardening](security.md): threat model, deterministic bounds, ReDoS prevention, mTLS/RBAC, and supply-chain verification
- [Benchmark Lab](benchmark-lab.md): head-to-head methodology against ModSecurity and Coraza
- [v1.0 Qualification Report](v1.0-qualification-report.md) and [v1.0 Release Notes](release-notes-v1.0.md)
