# Caddy Connector (`zig-waf`)

The Caddy v2 connector pairs the Zig streaming handler & reload runtime (`src/connector_caddy.zig`) with the CGO C-ABI Caddy module (`connectors/caddy/zigwaf.go`, `connectors/caddy/go.mod`).

## Capabilities

- **Handler ordering**: Registers `order zig_waf before reverse_proxy` via `httpcaddyfile.RegisterDirectiveOrder`, verified by `HandlerOrder.validateChain`.
- **Streaming request & response interception**: `StreamContext` inspects headers and chunked request/response bodies under explicit byte limits and short-circuits immediately on enforced interventions.
- **Atomic configuration reload**: `CaddyHandler.reload` publishes a new `engine.Waf` generation via `engine.Runtime` without blocking active requests.
- **C ABI packaging**: Links `libzig-waf` directly through `include/zig_waf.h` (`ABI 1.1`).
