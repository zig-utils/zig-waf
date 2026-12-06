# HAProxy SPOE Connector (`zig-waf`)

`src/spoe.zig` implements the HAProxy Stream Processing Offload Engine (SPOE v2.0) protocol directly against `engine.Waf` with zero UI, PostgreSQL, or blocking audit I/O on the request path.

## Protocol Coverage

- **Framing & Negotiation**: 4-byte big-endian length-prefixed frames (`HAPROXY_HELLO`, `AGENT_HELLO`, `HAPROXY_DISCON`, `AGENT_DISCON`, `NOTIFY`, `ACK`), SPOE v2.0 version negotiation, `max-frame-size` clamping (`256..65536`), `healthcheck` probes, and capability negotiation (`fragmentation`, `pipelining`).
- **Fragmentation & Pipelining**: Concurrent in-flight `(stream_id, frame_id)` fragment reassembly bounded by `max_in_flight_fragments` and `max_reassembled_bytes`, with `ABORT` cleanup and `processing_timeout_ns` expiration.
- **Variable Mapping**: Maps `zig-waf-req` / `coraza-req` and `zig-waf-res` / `coraza-res` arguments (`id`, `src-ip`, `src-port`, `dst-ip`, `dst-port`, `method`, `path`, `query`, `version`, `headers`, `body`, `status`, `res-headers`, `res-body`) into `engine.Transaction` across all five WAF phases.
- **Actions**: Emits `ACTION_SET_VAR` entries in `ACK` frames under `txn.zig_waf.*` (`action`, `status`, `enforced`, `rule_id`, `id`).
- **Reconnect & Timeouts**: `ReconnectPolicy` provides capped exponential backoff; `Session` enforces `idle_timeout_ns` and `processing_timeout_ns`.

## HAProxy Configuration

See [connectors/haproxy/zig-waf-spoe.cfg](../../connectors/haproxy/zig-waf-spoe.cfg) for a ready-to-use SPOE filter template:

```haproxy
frontend http_in
    bind *:8080
    unique-id-format %[uuid()]
    filter spoe engine zig-waf config /etc/haproxy/zig-waf-spoe.cfg
    http-request deny deny_status 403 if { var(txn.zig_waf.action) -m str deny }
    default_backend app_upstream
```
