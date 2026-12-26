---
name: c-abi-and-connectors
description: Maintain zig-waf's C connector ABI (include/zig_waf.h, src/c_api.zig), Nginx/Caddy/Envoy/HAProxy connectors, Guardian @inspectFile integration (-Dguardian), and CycloneDX SBOM / releases. Use when modifying exported C symbols, connector bridges, zig-anti-virus integration, or running bench-c-abi, guardian-test, and sbom.
---

# C ABI, proxy connectors, Guardian integration, and releases

## 1. Surfaces

- Public C ABI: [`src/c_api.zig`](../../../src/c_api.zig) and [`include/zig_waf.h`](../../../include/zig_waf.h)
- Proxy connectors: [`src/connector_nginx.zig`](../../../src/connector_nginx.zig), [`src/connector_caddy.zig`](../../../src/connector_caddy.zig)
- Guardian `@inspectFile` in-process AV operator: [`src/guardian_inspect.zig`](../../../src/guardian_inspect.zig) (links `zig-anti-virus` / `zav` when `-Dguardian=true`)

## 2. Verification commands

```bash
zig build check
zig build bench-c-abi -Doptimize=ReleaseFast
zig build guardian-test -Dguardian=true --summary all
zig build test-v1-qualification --summary all
zig build sbom
```

## 3. Ownership and ABI discipline

- `Waf` instances are immutable once compiled and safe to share across threads;
  each request owns a separate `Transaction` pinned to a ruleset generation for
  lock-free hot-reload. Never mutate `Waf` state during transaction processing.
- Keep `include/zig_waf.h` and `src/c_api.zig` strictly synchronized in every
  commit that changes an exported struct, enum, or function signature.
- Commit directly to `origin/main` in small conventional commits referencing the
  tracking issue (`Refs #N`), with no `Co-Authored-By` trailers.
