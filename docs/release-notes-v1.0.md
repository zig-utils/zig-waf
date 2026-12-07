# zig-waf v1.0 Release Notes

`zig-waf` reaches v1.0 qualification as a high-performance, embeddable Zig Web Application Firewall engine, standalone inspection daemon (`zig-wafd`), C connector ABI, and fleet platform.

## Highlights

- **100.00% OWASP CRS 4.28.0 FTW Compatibility**: passes all **5003/5003** FTW tests in both standard and multiphase (`tx.early_blocking=1`) execution modes against unmodified OWASP CRS 4.28.0 (`703` rules) with zero skipped tests.
- **ModSecurity 3.0.16 and Coraza 3.7.0 Parity**: verified continuously by STS, ModSecurity differential, and Coraza E2E differential suites across `86` directives, `35` transformations, `21` operators, and `78` variables.
- **Linear-Time Security and High Throughput**:
  - Request-path gate: **`218,544 req/s`**, `p50 = 4.0 us`, `p99 = 7.9 us`, peak RSS `4.26 MiB`.
  - Phrase matching (`@pm` / `@pmFromFile`) powered by `zig-regex v0.5.3` SIMD Teddy / Aho-Corasick at `16 ns/op` (16x faster than trie search).
  - Linear-time Thompson NFA / PikeVM `@rx` evaluation eliminates PCRE catastrophic backtracking stalls.
- **Embeddable Everywhere**:
  - Stable versioned C ABI (`include/zig_waf.h`, `libzig-waf.a`, `libzig-waf.{so,dylib}`, `zig-waf.pc`) with plugin operator hooks (`@inspectFile` for Guardian/zav).
  - First-class connectors for Nginx, Caddy, Envoy Proxy-WASM, HAProxy SPOE, HTTP/2, and `rpx-dataplane`.
- **Production Operations and Packaging**:
  - Operational `zig-wafd` daemon with `/healthz`, `/readyz`, `/metrics`, `/v1/inspect`, `--check` preflight, and atomic `SIGHUP` hot reload.
  - Hardened systemd unit, multi-arch non-root OCI container (`linux/amd64`, `linux/arm64`), and Helm v2 chart with NetworkPolicy, PDB, HPA, and ServiceMonitor.
  - Reproducible CycloneDX 1.5 SBOM (`zig build sbom`), `SHA256SUMS.txt`, and Sigstore Cosign keyless OIDC release signatures.
- **Strict Blast-Radius Isolation**: the request path never touches the Web Console UI, PostgreSQL, or blocking audit I/O.

## Qualification Evidence

See [docs/v1.0-qualification-report.md](v1.0-qualification-report.md) for the complete compatibility, benchmark, fuzzing, 1,000-node fleet scale, hot-reload soak, and rollback rehearsal results.

## Upgrade and Rollback

See [docs/packaging-and-upgrades.md](packaging-and-upgrades.md) and [docs/migration.md](migration.md).
