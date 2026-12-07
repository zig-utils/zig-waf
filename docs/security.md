# Security Architecture and Hardening Guide

This document describes `zig-waf`'s security boundaries, deterministic resource bounds, defense against WAF bypasses and DoS vectors, and deployment hardening controls.

## 1. Threat Model and Design Invariants

`zig-waf` inspects untrusted attacker-controlled HTTP traffic directly at the network edge. Every request-path subsystem adheres to four invariants:

1. **Deterministic bounds**: request targets, header counts, argument counts, JSON/XML nesting depth, multipart part counts, transformation chain expansion, and body sizes all enforce explicit compile-time or configured upper bounds.
2. **Linear-time pattern matching (ReDoS prevention)**: `@rx` runs on `zig-regex`'s linear-time Thompson NFA / PikeVM engine (including byte-mode inline modifiers with single-entry captures as verified on OWASP CRS 942521), eliminating catastrophic backtracking stalls. `@pm` and `@pmFromFile` run on SIMD Teddy / Aho-Corasick with bounded pattern counts and state sizes.
3. **Fail-closed on ambiguity**: malformed multipart boundaries, oversized/deep JSON or XML payloads, duplicate conflicting `Content-Length` / `Transfer-Encoding` framing (in `rpx-dataplane`), and invalid rule bundles fail closed or raise explicit `REQBODY_ERROR` / `MULTIPART_*` anomaly flags rather than silently passing uninspected bytes.
4. **Data-plane isolation**: no UI rendering, no PostgreSQL queries, and no blocking network or disk audit writes occur on the request path.

## 2. Audit Log Redaction and Secret Hygiene

Never leak credentials or session tokens into audit logs or alerts:

- Configure `SecAuditLogParts` conservatively (avoid logging full `C`/`F` bodies globally unless required).
- Redact sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `Proxy-Authorization`) and form fields (`password`, `token`, `secret`, `cvv`) using `sanitiseArg`, `sanitiseRequestHeader`, and `sanitiseMatched`.
- Restrict audit log files and spool directories to mode `0750` / `0640` owned by the dedicated `zig-waf` service user.

## 3. Control-Plane and Fleet Security

- **Authentication**: enforce OIDC (`src/oidc.zig`) or high-entropy bearer tokens with short session lifetimes and explicit RBAC roles (`viewer`, `operator`, `admin`).
- **Transport**: terminate TLS 1.3 on all control-plane endpoints and require mutual TLS (`src/mtls_ca.zig`) for node enrollment, policy fetches, and audit ingestion.
- **Console headers**: serve the embedded console with strict `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.

## 4. Runtime and OS Hardening

### systemd (`deploy/systemd/zig-wafd.service`)
- Dedicated unprivileged user (`zig-waf`), `NoNewPrivileges=true`, empty `CapabilityBoundingSet=`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `PrivateDevices=true`, `MemoryDenyWriteExecute=true`, `SystemCallFilter=@system-service`, and `MemoryMax=512M`.

### Containers and Kubernetes (`Dockerfile`, `deploy/helm/zig-waf`)
- Non-root UID/GID `65532:65532`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile.type: RuntimeDefault`, `automountServiceAccountToken: false`, and an egress-free `NetworkPolicy` (`egress: []`).

## 5. Supply-Chain Verification

- Every Zig dependency is pinned by cryptographic content hash in `build.zig.zon`, and every native library (`liblmdb`, `libxml2`, `zstd`, `libpq`) is locked in `pantry.lock`. No Git submodules are used.
- Every release publishes a reproducible CycloneDX 1.5 SBOM (`zig build sbom`), `SHA256SUMS.txt`, and Sigstore Cosign keyless OIDC bundles (`*.sigstore.json`). Always verify both checksums and signatures before deploying ([docs/packaging-and-upgrades.md](packaging-and-upgrades.md)).

## 6. Vulnerability Reporting

To report a security issue, follow [SECURITY.md](../SECURITY.md). Do not open public GitHub issues for undisclosed vulnerabilities.
