# Envoy Proxy-WASM Connector (`zig-waf`)

`src/proxy_wasm.zig` implements the Proxy-WASM ABI v0.2.1 root and HTTP stream lifecycle directly over the portable `zig-waf` core (`engine.Runtime` + `engine.Transaction`).

## Capabilities

- **Lifecycle callbacks**: `onVmStart`, `onConfigure` (atomic rule generation updates with retired-generation draining), `onContextCreate`, `onRequestHeaders`, `onRequestBody`, `onResponseHeaders`, `onResponseBody`, `onLog`, and `onDelete`.
- **Bounded streaming & local responses**: Enforces `max_request_body_bytes` (HTTP 413 local response when exceeded in enforcing mode) and `max_response_body_bytes`, sending local responses via `HostCalls.send_local_response`.
- **Metadata**: Emits `zig_waf.action` and `zig_waf.rule_id` stream properties via `HostCalls.set_property`.
- **Envoy filter template**: See [connectors/envoy/envoy-zig-waf.yaml](../../connectors/envoy/envoy-zig-waf.yaml).
