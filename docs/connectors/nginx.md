# Nginx Connector (`zig-waf`)

The Nginx connector combines the C ABI dynamic module (`connectors/nginx/ngx_http_zig_waf_module.c` + `connectors/nginx/config`) with the tested Zig configuration hierarchy and reload runtime (`src/connector_nginx.zig`).

## Capabilities

- **Hierarchical configuration**: `http -> server -> location` inheritance and per-location overrides for `enabled`, `mode`, `rules_files`, `inline_rules`, `remote_rules`, `transaction_id_header`, and request/response body buffer limits.
- **Transaction IDs**: Propagates caller-provided IDs or emits deterministic `ngx-<hex>` transaction IDs into `X-Zig-Waf-Transaction-Id`.
- **Bounded buffering & 5-phase evaluation**: Enforces request/response body buffer limits (HTTP 413 when exceeded in enforcing mode) and translates interventions (`deny`, `redirect`, `drop`, `pause`) to Nginx status codes.
- **Atomic hot reload**: `NginxLocation.reload` publishes a new `engine.Waf` generation via `engine.Runtime`, pinning in-flight transactions to their generation and reclaiming drained generations once complete.

## Building the Dynamic Module

```sh
zig build -Doptimize=ReleaseFast
./configure --with-compat --add-dynamic-module=/path/to/zig-waf/connectors/nginx
make modules
```
