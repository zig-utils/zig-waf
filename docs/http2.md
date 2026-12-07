# HTTP/2 Adapter (`zig-waf`)

`src/http2.zig` implements RFC 9113 HTTP/2 framing, RFC 7301 ALPN protocol selection, bounded RFC 7541 HPACK header decoding/encoding, per-stream and connection flow control, rapid-reset protection (CVE-2023-44487), graceful `GOAWAY`, trailer blocks, configurable `CONNECT` policy, and HTTP/1.1 <-> HTTP/2 translation wired directly into `engine.Transaction`.

## Security & Resource Bounds

- **HPACK limits**: `max_dynamic_table_size` (default 4096 B), `max_header_list_bytes` (64 KiB), and `max_header_count` (128).
- **Flow control**: Tracks connection and per-stream windows and rejects window overflow (`> 2^31 - 1`) with `FlowControlError`.
- **Rapid-reset cap**: `max_resets_per_connection` emits `GOAWAY(ENHANCE_YOUR_CALM)` when exceeded.
- **Header hygiene & CONNECT policy**: Rejects hop-by-hop headers (`Connection`, `Transfer-Encoding`, `Keep-Alive`, `Upgrade`, `Proxy-Connection`) and denies `CONNECT` by default (`ConnectPolicy.deny`).
