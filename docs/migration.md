# Migrating from ModSecurity 3.0.16 and Coraza 3.7.0

`zig-waf` targets drop-in SecLang and OWASP CRS 4.28.0 compatibility while eliminating GC pauses, PCRE backtracking stalls, and external database coupling on the request path.

## 1. Compatibility Baselines

Every compatibility claim in `zig-waf` is backed by automated test suites rather than prose:

- **ModSecurity 3.0.16**: verified by `tests/modsecurity_differential.zig` and `tests/sts_suite.zig`
- **Coraza 3.7.0**: verified by `tests/coraza_differential_e2e.zig`
- **OWASP CRS 4.28.0**: verified at **5003/5003 (100.00%)** in both standard and multiphase (`tx.early_blocking=1`) modes (`docs/crs-4.28-compatibility.md`)
- **libinjection 4.0.0**: SQLi (`@detectSQLi`) and XSS (`@detectXSS`) verified via pinned `zig-injection`

Generate the live machine-readable inventory of supported directives, operators, transformations, actions, and variables at any time:

```bash
zig build matrix > compatibility-matrix.json
```

## 2. Step-by-Step Cutover Plan

### Step 1: Static Validation in CI

Run `zig-waf validate` against your existing ModSecurity or Coraza rule tree before deploying:

```bash
zig-waf validate /etc/modsecurity/modsecurity.conf \
  /etc/crs/crs-setup.conf \
  /etc/crs/rules/*.conf
```

`zig-waf validate` parses, resolves includes, compiles the structural execution plan, and checks every directive with source-anchored diagnostics. Any unsupported directive or malformed action fails with a non-zero exit code rather than silently ignoring rules.

### Step 2: Inspect Compiled Rules and Replay Traffic

```bash
# List compiled rules with phase, ID, and disruptive action
zig-waf explain /etc/zig-waf/rules.conf

# Test individual requests (including simulated responses)
zig-waf test /etc/zig-waf/rules.conf GET "/?id=1%20UNION%20SELECT%201"

# Replay captured HTTP requests from production logs
zig-waf replay /etc/zig-waf/rules.conf captured-request.http

# Measure rule-set latency before rollout
zig-waf benchmark /etc/zig-waf/rules.conf 10000 "/api/v1/items?page=2"
```

### Step 3: Shadow / DetectionOnly Rollout

1. Start with `SecRuleEngine DetectionOnly` on a canary instance or connector.
2. Compare `waf_rule_matches_total` and structured JSON audit events against your existing ModSecurity/Coraza telemetry for 24 to 72 hours.
3. Tune any application-specific exclusions (see [OWASP CRS Tuning](crs-tuning.md)).
4. Switch to `SecRuleEngine On` with atomic `SIGHUP` reload or rolling Helm deployment.

## 3. Notable Differences to Check

| Area | ModSecurity 3.0.16 | Coraza 3.7.0 | `zig-waf` |
|---|---|---|---|
| Regex execution | PCRE2 (backtracking risk on crafted inputs) | RE2 (linear-time) | `zig-regex` linear-time Thompson NFA / PikeVM with bounded fallback |
| Phrase matching (`@pm` / `@pmFromFile`) | Aho-Corasick | Aho-Corasick | `zig-regex` SIMD Teddy (<= 64 literals) + Aho-Corasick (`~16 ns/op`) |
| Persistent collections (`initcol`) | SDBM / LMDB | In-memory | Bounded LMDB (`liblmdb`) or pluggable backend with explicit limits |
| Structured body `REQUEST_BODY` | Omitted for JSON/XML/Multipart unless `ctl:forceRequestBodyVariable=On` | Same | Same |
| Hot reload | Requires proxy reload | New WAF instance | Atomic `waf.Runtime` generation swap (`SIGHUP`) pinning in-flight requests |
| Unsupported directives | Often warns and continues | Varies | Fail-closed at compile time unless explicitly configured |

### Connector Cutover Guides

- **Nginx**: replace `ModSecurityEnabled on` / `ModSecurityConfig` with the `zig-waf` Nginx connector ([docs/connectors/nginx.md](connectors/nginx.md)).
- **Caddy**: swap `coraza_waf` middleware directives for the `zig-waf` Caddy connector ([docs/connectors/caddy.md](connectors/caddy.md)).
- **Envoy**: load the `zig-waf` Proxy-WASM filter ([docs/connectors/envoy-proxy-wasm.md](connectors/envoy-proxy-wasm.md)).
- **HAProxy**: point your SPOE backend to the `zig-waf` SPOE agent ([docs/connectors/haproxy-spoe.md](connectors/haproxy-spoe.md)).
- **Bun / TypeScript / rpx**: load `libzig-waf.{so,dylib}` via `@stacksjs/waf` or link `libzig-waf.a` directly in `rpx-dataplane`.
