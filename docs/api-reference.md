# API Reference

`zig-waf` exposes four clear API surfaces: the standalone `zig-wafd` HTTP API, the Fleet Control-Plane REST API v1, the C ABI (`include/zig_waf.h`), and the native Zig module API.

## 1. Standalone Daemon (`zig-wafd`) HTTP API

All endpoints run in-process with zero dependency on PostgreSQL or the UI.

| Method | Path | Response | Purpose |
|---|---|---|---|
| `GET` | `/healthz` | `200 OK` JSON `{"status":"ok","version":"..."}` | Liveness probe |
| `GET` | `/readyz` | `200 OK` JSON `{"status":"ready","generation":N,"rules":M,"reload_failures":K}` | Readiness and active generation state |
| `GET` | `/metrics` | `200 OK` Prometheus text `0.0.4` | Request-path counters (`waf_transactions_total`, `waf_transactions_active`, `waf_rule_matches_total`, `waf_interventions_total`, `waf_plugin_unavailable_total`, `waf_body_processor_errors_total`) |
| `POST` | `/v1/inspect` | `200 OK` JSON `{"allowed":bool,"status":N,"rule_id":M}` | Evaluate a JSON request payload (`method`, `uri`, `client_ip`, `client_port`, `body`, `content_type`) through phases 1 and 2 |

Example `/v1/inspect` call:

```bash
curl -sf http://127.0.0.1:8080/v1/inspect \
  -H 'Content-Type: application/json' \
  -d '{"method":"GET","uri":"/?q=union%20select%201","client_ip":"203.0.113.10"}'
```

## 2. Fleet Control-Plane REST API (`/api/v1`)

The full OpenAPI specification is committed at [src/api-v1.json](../src/api-v1.json) and implemented in `src/api.zig`.

### Authentication and RBAC

- Authenticate via session cookie (`POST /api/v1/auth/session`) or bearer token (`Authorization: Bearer <token>`).
- Roles enforced by `src/authz.zig`:
  - `viewer`: read-only access to health, metrics, nodes, events, saved searches, and rulesets.
  - `operator`: viewer permissions plus rule testing, alert silencing, and saved search management.
  - `admin`: full lifecycle including token issuance/revocation, node enrollment/revocation, policy publication, and alert channel configuration.

### Key Endpoint Groups

| Group | Endpoints |
|---|---|
| Health & Metrics | `GET /api/v1/health`, `GET /api/v1/metrics` |
| Auth & Tokens | `POST /api/v1/auth/session`, `DELETE /api/v1/auth/session`, `GET /api/v1/auth/whoami`, `POST /api/v1/auth/tokens`, `DELETE /api/v1/auth/tokens/{name}` |
| Fleet Nodes | `GET /api/v1/nodes`, `POST /api/v1/nodes`, `DELETE /api/v1/nodes/{id}` |
| Security Events | `GET /api/v1/events`, `POST /api/v1/events`, `GET /api/v1/events/export` |
| Audit Searches | `GET /api/v1/audits/searches`, `PUT /api/v1/audits/searches/{name}` |
| Alerts | `GET /api/v1/alerts`, `POST /api/v1/alerts`, `GET /api/v1/alerts/failing`, `POST /api/v1/alerts/{name}/silence` |

## 3. C ABI (`include/zig_waf.h`)

Used by Nginx, Caddy, `rpx-dataplane`, `@stacksjs/waf` (Bun FFI), and any C/C++/Rust/Go/Python host.

- Version negotiation: every struct carries `struct_size` and `abi_version` (`ZIG_WAF_ABI_VERSION`, currently `0x00010001`).
- Ownership: caller creates and destroys `zig_waf_t` and `zig_waf_tx_t`; all returned string views remain valid until the next mutating call or transaction destroy.
- Plugins: `zig_waf_plugins_create()` + `zig_waf_register_operator()` register custom operators such as `@inspectFile` with explicit host context and error reporting.
- Full specification and C examples: [docs/c-abi.md](c-abi.md) and [docs/plugins.md](plugins.md).

## 4. Native Zig Module API (`@import("waf")`)

```zig
const waf = @import("waf");

var builder = waf.engine.Builder.init(allocator);
builder.setRetainedPlan(compiled_plan);
const runtime = try builder.buildRuntime();
defer runtime.deinit() catch {};

var tx = try runtime.newTransaction();
defer tx.deinit();
try tx.processConnection("192.0.2.10", 54321, "198.51.100.1", 443);
try tx.processUri("/api/items?id=1", "GET", "HTTP/1.1");
try tx.processRequestHeaders();
try tx.evaluatePhase(allocator, .request_headers);
if (try tx.intervention()) |inter| {
    // Reject with inter.status and log inter.rule_id
}
```

See [docs/adr/0001-ownership-concurrency-hot-reload.md](adr/0001-ownership-concurrency-hot-reload.md) for allocator, thread-safety, and hot-reload ownership invariants.
