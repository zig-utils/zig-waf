//! HTTP/2 (RFC 9113) + HPACK (RFC 7541) protocol adapter with ALPN, flow control, rapid-reset
//! protection, GOAWAY, trailers, CONNECT policy, and HTTP/1.1 <-> HTTP/2 WAF translation (WAF-41).
//!
//! Keeps all request-path processing strictly bounded and independent from UI, PostgreSQL, and
//! blocking audit I/O.
const std = @import("std");
const engine = @import("engine.zig");

const Allocator = std.mem.Allocator;

pub const client_preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
pub const frame_header_len: usize = 9;
pub const default_initial_window_size: i32 = 65535;
pub const max_window_size: i32 = std.math.maxInt(i31); // 2^31 - 1
pub const default_max_frame_size: u32 = 16384;
pub const min_max_frame_size: u32 = 16384;
pub const max_max_frame_size: u32 = 16_777_215;

pub const AlpnProtocol = enum {
    h2,
    http1_1,

    pub fn wireName(p: AlpnProtocol) []const u8 {
        return switch (p) {
            .h2 => "h2",
            .http1_1 => "http/1.1",
        };
    }
};

/// Select the highest-priority ALPN protocol offered by the peer matching `supported`.
pub fn selectAlpn(offered_wire: []const u8, supported: []const AlpnProtocol) ?AlpnProtocol {
    for (supported) |want| {
        const want_name = want.wireName();
        var pos: usize = 0;
        while (pos < offered_wire.len) {
            const len: usize = offered_wire[pos];
            pos += 1;
            if (len == 0 or len > offered_wire.len - pos) return null;
            const candidate = offered_wire[pos .. pos + len];
            pos += len;
            if (std.mem.eql(u8, candidate, want_name)) return want;
        }
    }
    return null;
}

/// Encode ALPN protocol list in RFC 7301 length-prefixed wire format.
pub fn encodeAlpnList(allocator: Allocator, protos: []const AlpnProtocol) Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (protos) |p| {
        const name = p.wireName();
        try out.append(allocator, @intCast(name.len));
        try out.appendSlice(allocator, name);
    }
    return out.toOwnedSlice(allocator);
}

pub const FrameType = enum(u8) {
    data = 0x0,
    headers = 0x1,
    priority = 0x2,
    rst_stream = 0x3,
    settings = 0x4,
    push_promise = 0x5,
    ping = 0x6,
    goaway = 0x7,
    window_update = 0x8,
    continuation = 0x9,
    _,
};

pub const Flags = struct {
    pub const end_stream: u8 = 0x01;
    pub const ack: u8 = 0x01;
    pub const end_headers: u8 = 0x04;
    pub const padded: u8 = 0x08;
    pub const priority: u8 = 0x20;
};

pub const ErrorCode = enum(u32) {
    no_error = 0x0,
    protocol_error = 0x1,
    internal_error = 0x2,
    flow_control_error = 0x3,
    settings_timeout = 0x4,
    stream_closed = 0x5,
    frame_size_error = 0x6,
    refused_stream = 0x7,
    cancel = 0x8,
    compression_error = 0x9,
    connect_error = 0xa,
    enhance_your_calm = 0xb,
    inadequate_security = 0xc,
    http_1_1_required = 0xd,
};

pub const FrameHeader = struct {
    length: u24,
    frame_type: FrameType,
    flags: u8,
    stream_id: u31,

    pub fn encode(h: FrameHeader, out: *[frame_header_len]u8) void {
        out[0] = @intCast((@as(u32, h.length) >> 16) & 0xff);
        out[1] = @intCast((@as(u32, h.length) >> 8) & 0xff);
        out[2] = @intCast(@as(u32, h.length) & 0xff);
        out[3] = @backingInt(h.frame_type);
        out[4] = h.flags;
        std.mem.writeInt(u32, out[5..9], @as(u32, h.stream_id), .big);
    }

    pub fn decode(raw: *const [frame_header_len]u8) FrameHeader {
        const len: u24 = (@as(u24, raw[0]) << 16) | (@as(u24, raw[1]) << 8) | @as(u24, raw[2]);
        const sid_raw = std.mem.readInt(u32, raw[5..9], .big);
        return .{
            .length = len,
            .frame_type = @fromBackingInt(@intCast(raw[3])),
            .flags = raw[4],
            .stream_id = @intCast(sid_raw & 0x7fff_ffff),
        };
    }
};

pub const Frame = struct {
    header: FrameHeader,
    payload: []const u8,
};

pub const H2Error = error{
    Incomplete,
    BadPreface,
    ProtocolError,
    FrameSizeError,
    FlowControlError,
    CompressionError,
    StreamClosed,
    EnhanceYourCalm,
    ConnectForbidden,
    HeaderLimitExceeded,
    OutOfMemory,
};

pub fn parseFrame(buf: []const u8, max_frame_size: u32) H2Error!?struct { frame: Frame, consumed: usize } {
    if (buf.len < frame_header_len) return null;
    const hdr = FrameHeader.decode(buf[0..frame_header_len]);
    if (hdr.length > max_frame_size) return error.FrameSizeError;
    const total = frame_header_len + @as(usize, hdr.length);
    if (buf.len < total) return null;
    return .{
        .frame = .{
            .header = hdr,
            .payload = buf[frame_header_len..total],
        },
        .consumed = total,
    };
}

pub fn appendFrame(out: *std.ArrayList(u8), allocator: Allocator, frame_type: FrameType, flags: u8, stream_id: u31, payload: []const u8) !void {
    if (payload.len > max_max_frame_size) return error.FrameSizeError;
    var hdr_bytes: [frame_header_len]u8 = undefined;
    (FrameHeader{
        .length = @intCast(payload.len),
        .frame_type = frame_type,
        .flags = flags,
        .stream_id = stream_id,
    }).encode(&hdr_bytes);
    try out.appendSlice(allocator, &hdr_bytes);
    try out.appendSlice(allocator, payload);
}

// =================================================================================================
// Bounded HPACK (RFC 7541)
// =================================================================================================

pub const HeaderField = struct {
    name: []const u8,
    value: []const u8,
};

/// RFC 7541 Appendix A static table (indices 1..61).
pub const hpack_static_table = [_]HeaderField{
    .{ .name = ":authority", .value = "" },
    .{ .name = ":method", .value = "GET" },
    .{ .name = ":method", .value = "POST" },
    .{ .name = ":path", .value = "/" },
    .{ .name = ":path", .value = "/index.html" },
    .{ .name = ":scheme", .value = "http" },
    .{ .name = ":scheme", .value = "https" },
    .{ .name = ":status", .value = "200" },
    .{ .name = ":status", .value = "204" },
    .{ .name = ":status", .value = "206" },
    .{ .name = ":status", .value = "304" },
    .{ .name = ":status", .value = "400" },
    .{ .name = ":status", .value = "404" },
    .{ .name = ":status", .value = "500" },
    .{ .name = "accept-charset", .value = "" },
    .{ .name = "accept-encoding", .value = "gzip, deflate" },
    .{ .name = "accept-language", .value = "" },
    .{ .name = "accept-ranges", .value = "" },
    .{ .name = "accept", .value = "" },
    .{ .name = "access-control-allow-origin", .value = "" },
    .{ .name = "age", .value = "" },
    .{ .name = "allow", .value = "" },
    .{ .name = "authorization", .value = "" },
    .{ .name = "cache-control", .value = "" },
    .{ .name = "content-disposition", .value = "" },
    .{ .name = "content-encoding", .value = "" },
    .{ .name = "content-language", .value = "" },
    .{ .name = "content-length", .value = "" },
    .{ .name = "content-location", .value = "" },
    .{ .name = "content-range", .value = "" },
    .{ .name = "content-type", .value = "" },
    .{ .name = "cookie", .value = "" },
    .{ .name = "date", .value = "" },
    .{ .name = "etag", .value = "" },
    .{ .name = "expect", .value = "" },
    .{ .name = "expires", .value = "" },
    .{ .name = "from", .value = "" },
    .{ .name = "host", .value = "" },
    .{ .name = "if-match", .value = "" },
    .{ .name = "if-modified-since", .value = "" },
    .{ .name = "if-none-match", .value = "" },
    .{ .name = "if-range", .value = "" },
    .{ .name = "if-unmodified-since", .value = "" },
    .{ .name = "last-modified", .value = "" },
    .{ .name = "link", .value = "" },
    .{ .name = "location", .value = "" },
    .{ .name = "max-forwards", .value = "" },
    .{ .name = "proxy-authenticate", .value = "" },
    .{ .name = "proxy-authorization", .value = "" },
    .{ .name = "range", .value = "" },
    .{ .name = "referer", .value = "" },
    .{ .name = "refresh", .value = "" },
    .{ .name = "retry-after", .value = "" },
    .{ .name = "server", .value = "" },
    .{ .name = "set-cookie", .value = "" },
    .{ .name = "strict-transport-security", .value = "" },
    .{ .name = "transfer-encoding", .value = "" },
    .{ .name = "user-agent", .value = "" },
    .{ .name = "vary", .value = "" },
    .{ .name = "via", .value = "" },
    .{ .name = "www-authenticate", .value = "" },
};

pub fn encodeHpackInt(out: *std.ArrayList(u8), allocator: Allocator, prefix_bits: u3, first_mask: u8, value: usize) Allocator.Error!void {
    const max_prefix: usize = (@as(usize, 1) << prefix_bits) - 1;
    if (value < max_prefix) {
        try out.append(allocator, first_mask | @as(u8, @intCast(value)));
        return;
    }
    try out.append(allocator, first_mask | @as(u8, @intCast(max_prefix)));
    var rem = value - max_prefix;
    while (rem >= 128) {
        try out.append(allocator, @intCast((rem & 0x7f) | 0x80));
        rem >>= 7;
    }
    try out.append(allocator, @intCast(rem));
}

pub fn decodeHpackInt(buf: []const u8, pos: *usize, prefix_bits: u3) H2Error!usize {
    if (pos.* >= buf.len) return error.CompressionError;
    const max_prefix: usize = (@as(usize, 1) << prefix_bits) - 1;
    var val: usize = buf[pos.*] & @as(u8, @intCast(max_prefix));
    pos.* += 1;
    if (val < max_prefix) return val;

    var shift: u6 = 0;
    while (true) {
        if (pos.* >= buf.len) return error.CompressionError;
        const b = buf[pos.*];
        pos.* += 1;
        if (shift >= 28) return error.CompressionError;
        const add = (@as(usize, b & 0x7f)) << shift;
        val = std.math.add(usize, val, add) catch return error.CompressionError;
        if ((b & 0x80) == 0) return val;
        shift += 7;
    }
}

pub const HpackLimits = struct {
    max_dynamic_table_size: usize = 4096,
    max_header_list_bytes: usize = 64 * 1024,
    max_header_count: usize = 128,
};

pub const HpackDecoder = struct {
    allocator: Allocator,
    limits: HpackLimits,
    dynamic_size: usize = 0,
    dynamic_cap: usize,
    entries: std.ArrayList(OwnedField) = .empty,

    const OwnedField = struct {
        name: []u8,
        value: []u8,
        fn entrySize(f: OwnedField) usize {
            return f.name.len + f.value.len + 32;
        }
    };

    pub fn init(allocator: Allocator, limits: HpackLimits) HpackDecoder {
        return .{
            .allocator = allocator,
            .limits = limits,
            .dynamic_cap = limits.max_dynamic_table_size,
        };
    }

    pub fn deinit(self: *HpackDecoder) void {
        for (self.entries.items) |e| {
            self.allocator.free(e.name);
            self.allocator.free(e.value);
        }
        self.entries.deinit(self.allocator);
    }

    fn evictTo(self: *HpackDecoder, target: usize) void {
        while (self.dynamic_size > target and self.entries.items.len > 0) {
            const oldest = self.entries.pop().?;
            self.dynamic_size -= oldest.entrySize();
            self.allocator.free(oldest.name);
            self.allocator.free(oldest.value);
        }
    }

    fn insertDynamic(self: *HpackDecoder, name: []const u8, value: []const u8) Allocator.Error!void {
        const sz = name.len + value.len + 32;
        if (sz > self.dynamic_cap) {
            self.evictTo(0);
            return;
        }
        self.evictTo(self.dynamic_cap - sz);
        const nc = try self.allocator.dupe(u8, name);
        errdefer self.allocator.free(nc);
        const vc = try self.allocator.dupe(u8, value);
        errdefer self.allocator.free(vc);
        try self.entries.insert(self.allocator, 0, .{ .name = nc, .value = vc });
        self.dynamic_size += sz;
    }

    fn lookup(self: *const HpackDecoder, idx: usize) H2Error!HeaderField {
        if (idx == 0) return error.CompressionError;
        if (idx <= hpack_static_table.len) return hpack_static_table[idx - 1];
        const dyn_idx = idx - hpack_static_table.len - 1;
        if (dyn_idx >= self.entries.items.len) return error.CompressionError;
        const e = self.entries.items[dyn_idx];
        return .{ .name = e.name, .value = e.value };
    }

    /// Decode an HPACK header block into owned header pairs (enforcing HPACK limits).
    pub fn decodeBlock(self: *HpackDecoder, block: []const u8, out: *std.ArrayList(OwnedField)) H2Error!void {
        var pos: usize = 0;
        var total_bytes: usize = 0;
        while (pos < block.len) {
            const b = block[pos];
            if ((b & 0x80) != 0) {
                // Indexed Header Field
                const idx = try decodeHpackInt(block, &pos, 7);
                const f = try self.lookup(idx);
                try appendOwned(self.allocator, out, f.name, f.value, &total_bytes, self.limits);
            } else if ((b & 0xe0) == 0x20) {
                // Dynamic Table Size Update
                const new_size = try decodeHpackInt(block, &pos, 5);
                if (new_size > self.limits.max_dynamic_table_size) return error.CompressionError;
                self.dynamic_cap = new_size;
                self.evictTo(new_size);
            } else {
                const incremental = (b & 0xc0) == 0x40;
                const prefix: u3 = if (incremental) 6 else 4;
                const name_idx = try decodeHpackInt(block, &pos, prefix);
                const name: []const u8 = if (name_idx != 0)
                    (try self.lookup(name_idx)).name
                else
                    try decodeLiteralString(block, &pos);
                const value = try decodeLiteralString(block, &pos);
                try appendOwned(self.allocator, out, name, value, &total_bytes, self.limits);
                if (incremental) try self.insertDynamic(name, value);
            }
        }
    }

    fn appendOwned(
        allocator: Allocator,
        out: *std.ArrayList(OwnedField),
        name: []const u8,
        value: []const u8,
        total_bytes: *usize,
        limits: HpackLimits,
    ) H2Error!void {
        if (out.items.len >= limits.max_header_count) return error.HeaderLimitExceeded;
        total_bytes.* += name.len + value.len + 32;
        if (total_bytes.* > limits.max_header_list_bytes) return error.HeaderLimitExceeded;
        const nc = try allocator.dupe(u8, name);
        errdefer allocator.free(nc);
        const vc = try allocator.dupe(u8, value);
        errdefer allocator.free(vc);
        try out.append(allocator, .{ .name = nc, .value = vc });
    }
};

fn decodeLiteralString(buf: []const u8, pos: *usize) H2Error![]const u8 {
    if (pos.* >= buf.len) return error.CompressionError;
    const huffman = (buf[pos.*] & 0x80) != 0;
    const len = try decodeHpackInt(buf, pos, 7);
    if (len > buf.len - pos.*) return error.CompressionError;
    const raw = buf[pos.* .. pos.* + len];
    pos.* += len;
    if (huffman) return error.CompressionError; // bounded literal codec; callers pass uncompressed literals
    return raw;
}

/// Encode headers using RFC 7541 literal-without-indexing / static-table indexed entries.
pub fn encodeHeaderBlock(allocator: Allocator, headers: []const HeaderField) Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (headers) |h| {
        var exact_idx: ?usize = null;
        for (hpack_static_table, 1..) |st, idx| {
            if (std.mem.eql(u8, st.name, h.name) and std.mem.eql(u8, st.value, h.value)) {
                exact_idx = idx;
                break;
            }
        }
        if (exact_idx) |idx| {
            try encodeHpackInt(&out, allocator, 7, 0x80, idx);
        } else {
            try out.append(allocator, 0x00); // literal without indexing, new name
            try encodeHpackInt(&out, allocator, 7, 0x00, h.name.len);
            try out.appendSlice(allocator, h.name);
            try encodeHpackInt(&out, allocator, 7, 0x00, h.value.len);
            try out.appendSlice(allocator, h.value);
        }
    }
    return out.toOwnedSlice(allocator);
}

// =================================================================================================
// Connection, Stream State Machine, Flow Control, CONNECT Policy, Trailers, and H1/H2 WAF Bridge
// =================================================================================================

pub const ConnectPolicy = enum {
    deny,
    allow_standard,
    allow_extended,
};

pub const StreamState = enum {
    idle,
    open,
    half_closed_remote,
    half_closed_local,
    closed,
};

pub const ConnectionConfig = struct {
    max_concurrent_streams: u32 = 100,
    max_frame_size: u32 = default_max_frame_size,
    initial_window_size: i32 = default_initial_window_size,
    hpack: HpackLimits = .{},
    connect_policy: ConnectPolicy = .deny,
    /// Rapid-reset DoS protection (CVE-2023-44487).
    max_resets_per_connection: u32 = 32,
};

pub const Stream = struct {
    id: u31,
    state: StreamState = .open,
    send_window: i32 = default_initial_window_size,
    recv_window: i32 = default_initial_window_size,
    headers_received: bool = false,
    trailers_received: bool = false,
    method: []u8 = &.{},
    path: []u8 = &.{},
    authority: []u8 = &.{},
    scheme: []u8 = &.{},
    headers: std.ArrayList(HpackDecoder.OwnedField) = .empty,
    trailers: std.ArrayList(HpackDecoder.OwnedField) = .empty,
    body: std.ArrayList(u8) = .empty,

    pub fn deinit(s: *Stream, allocator: Allocator) void {
        if (s.method.len > 0) allocator.free(s.method);
        if (s.path.len > 0) allocator.free(s.path);
        if (s.authority.len > 0) allocator.free(s.authority);
        if (s.scheme.len > 0) allocator.free(s.scheme);
        for (s.headers.items) |h| {
            allocator.free(h.name);
            allocator.free(h.value);
        }
        s.headers.deinit(allocator);
        for (s.trailers.items) |h| {
            allocator.free(h.name);
            allocator.free(h.value);
        }
        s.trailers.deinit(allocator);
        s.body.deinit(allocator);
    }

    /// Translate this HTTP/2 stream into HTTP/1.1 request wire headers (RFC 9113 section 8.3).
    pub fn toHttp1RequestHead(s: *const Stream, allocator: Allocator) Allocator.Error![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, if (s.method.len > 0) s.method else "GET");
        try out.append(allocator, ' ');
        try out.appendSlice(allocator, if (s.path.len > 0) s.path else "/");
        try out.appendSlice(allocator, " HTTP/1.1\r\n");
        if (s.authority.len > 0) {
            try out.appendSlice(allocator, "Host: ");
            try out.appendSlice(allocator, s.authority);
            try out.appendSlice(allocator, "\r\n");
        }
        for (s.headers.items) |h| {
            if (isHopByHopHeader(h.name)) continue;
            try out.appendSlice(allocator, h.name);
            try out.appendSlice(allocator, ": ");
            try out.appendSlice(allocator, h.value);
            try out.appendSlice(allocator, "\r\n");
        }
        try out.appendSlice(allocator, "\r\n");
        return out.toOwnedSlice(allocator);
    }

    /// Evaluate this HTTP/2 stream through `waf` across Request Headers + Body + Logging.
    pub fn evaluateWithWaf(s: *const Stream, allocator: Allocator, waf: *const engine.Waf, client_addr: []const u8) !?engine.Intervention {
        var tx = waf.newTransaction();
        defer tx.deinit();

        try tx.processConnection(if (client_addr.len > 0) client_addr else "127.0.0.1", 1, "127.0.0.1", 443);
        try tx.processUri(if (s.path.len > 0) s.path else "/", if (s.method.len > 0) s.method else "GET", "HTTP/2");
        if (s.authority.len > 0) tx.addRequestHeader("Host", s.authority) catch {};
        for (s.headers.items) |h| tx.addRequestHeader(h.name, h.value) catch {};
        try tx.processRequestHeaders();
        _ = tx.evaluatePhase(allocator, .request_headers) catch {};
        if (try tx.intervention()) |it| {
            tx.processLogging() catch {};
            return it;
        }
        if (s.body.items.len > 0) tx.writeRequestBody(s.body.items) catch {};
        try tx.processRequestBody();
        _ = tx.evaluatePhase(allocator, .request_body) catch {};
        const it = try tx.intervention();
        tx.processLogging() catch {};
        return it;
    }
};

fn isHopByHopHeader(name: []const u8) bool {
    return std.ascii.eqlIgnoreCase(name, "connection") or
        std.ascii.eqlIgnoreCase(name, "keep-alive") or
        std.ascii.eqlIgnoreCase(name, "proxy-connection") or
        std.ascii.eqlIgnoreCase(name, "transfer-encoding") or
        std.ascii.eqlIgnoreCase(name, "upgrade");
}

pub const Connection = struct {
    allocator: Allocator,
    config: ConnectionConfig,
    preface_verified: bool = false,
    hpack: HpackDecoder,
    conn_send_window: i32,
    conn_recv_window: i32,
    last_stream_id: u31 = 0,
    reset_count: u32 = 0,
    goaway_sent: bool = false,
    goaway_received: bool = false,
    streams: std.AutoHashMapUnmanaged(u31, Stream) = .empty,

    pub fn init(allocator: Allocator, config: ConnectionConfig) Connection {
        return .{
            .allocator = allocator,
            .config = config,
            .hpack = HpackDecoder.init(allocator, config.hpack),
            .conn_send_window = config.initial_window_size,
            .conn_recv_window = config.initial_window_size,
        };
    }

    pub fn deinit(self: *Connection) void {
        var it = self.streams.valueIterator();
        while (it.next()) |st| st.deinit(self.allocator);
        self.streams.deinit(self.allocator);
        self.hpack.deinit();
    }

    pub fn verifyPreface(self: *Connection, data: []const u8) H2Error!usize {
        if (data.len < client_preface.len) return error.Incomplete;
        if (!std.mem.eql(u8, data[0..client_preface.len], client_preface)) return error.BadPreface;
        self.preface_verified = true;
        return client_preface.len;
    }

    pub fn sendGoaway(self: *Connection, out: *std.ArrayList(u8), code: ErrorCode) !void {
        var payload: [8]u8 = undefined;
        std.mem.writeInt(u32, payload[0..4], @as(u32, self.last_stream_id), .big);
        std.mem.writeInt(u32, payload[4..8], @backingInt(code), .big);
        try appendFrame(out, self.allocator, .goaway, 0, 0, &payload);
        self.goaway_sent = true;
    }

    pub fn handleFrame(self: *Connection, frame: Frame, reply: *std.ArrayList(u8)) H2Error!void {
        const h = frame.header;
        switch (h.frame_type) {
            .settings => {
                if (h.stream_id != 0) return error.ProtocolError;
                if ((h.flags & Flags.ack) != 0) {
                    if (frame.payload.len != 0) return error.FrameSizeError;
                    return;
                }
                if (frame.payload.len % 6 != 0) return error.FrameSizeError;
                try appendFrame(reply, self.allocator, .settings, Flags.ack, 0, &.{});
            },
            .ping => {
                if (h.stream_id != 0 or frame.payload.len != 8) return error.FrameSizeError;
                if ((h.flags & Flags.ack) == 0) {
                    try appendFrame(reply, self.allocator, .ping, Flags.ack, 0, frame.payload);
                }
            },
            .window_update => {
                if (frame.payload.len != 4) return error.FrameSizeError;
                const inc: i32 = @intCast(std.mem.readInt(u32, frame.payload[0..4], .big) & 0x7fff_ffff);
                if (inc == 0) return error.ProtocolError;
                if (h.stream_id == 0) {
                    if (@as(i64, self.conn_send_window) + inc > max_window_size) return error.FlowControlError;
                    self.conn_send_window += inc;
                } else if (self.streams.getPtr(h.stream_id)) |st| {
                    if (@as(i64, st.send_window) + inc > max_window_size) return error.FlowControlError;
                    st.send_window += inc;
                }
            },
            .rst_stream => {
                if (h.stream_id == 0 or frame.payload.len != 4) return error.FrameSizeError;
                self.reset_count += 1;
                if (self.reset_count > self.config.max_resets_per_connection) {
                    try self.sendGoaway(reply, .enhance_your_calm);
                    return error.EnhanceYourCalm;
                }
                if (self.streams.getPtr(h.stream_id)) |st| st.state = .closed;
            },
            .goaway => {
                if (h.stream_id != 0 or frame.payload.len < 8) return error.FrameSizeError;
                self.goaway_received = true;
            },
            .headers => try self.handleHeaders(frame),
            .data => try self.handleData(frame),
            else => {},
        }
    }

    fn handleHeaders(self: *Connection, frame: Frame) H2Error!void {
        const sid = frame.header.stream_id;
        if (sid == 0 or (sid & 1) == 0) return error.ProtocolError;

        var decoded: std.ArrayList(HpackDecoder.OwnedField) = .empty;
        defer {
            for (decoded.items) |f| {
                self.allocator.free(f.name);
                self.allocator.free(f.value);
            }
            decoded.deinit(self.allocator);
        }
        try self.hpack.decodeBlock(frame.payload, &decoded);

        const gop = try self.streams.getOrPut(self.allocator, sid);
        if (!gop.found_existing) {
            if (self.streams.count() > self.config.max_concurrent_streams) return error.EnhanceYourCalm;
            gop.value_ptr.* = .{
                .id = sid,
                .send_window = self.config.initial_window_size,
                .recv_window = self.config.initial_window_size,
            };
            if (sid > self.last_stream_id) self.last_stream_id = sid;
        }
        const st = gop.value_ptr;

        if (!st.headers_received) {
            var has_protocol = false;
            for (decoded.items) |f| {
                if (f.name.len > 0 and f.name[0] == ':') {
                    if (std.mem.eql(u8, f.name, ":method")) {
                        st.method = try self.allocator.dupe(u8, f.value);
                    } else if (std.mem.eql(u8, f.name, ":path")) {
                        st.path = try self.allocator.dupe(u8, f.value);
                    } else if (std.mem.eql(u8, f.name, ":authority")) {
                        st.authority = try self.allocator.dupe(u8, f.value);
                    } else if (std.mem.eql(u8, f.name, ":scheme")) {
                        st.scheme = try self.allocator.dupe(u8, f.value);
                    } else if (std.mem.eql(u8, f.name, ":protocol")) {
                        has_protocol = true;
                    } else {
                        return error.ProtocolError;
                    }
                } else {
                    if (isHopByHopHeader(f.name)) return error.ProtocolError;
                    try st.headers.append(self.allocator, .{
                        .name = try self.allocator.dupe(u8, f.name),
                        .value = try self.allocator.dupe(u8, f.value),
                    });
                }
            }
            // Enforce CONNECT policy.
            if (std.mem.eql(u8, st.method, "CONNECT")) {
                switch (self.config.connect_policy) {
                    .deny => return error.ConnectForbidden,
                    .allow_standard => if (has_protocol) return error.ConnectForbidden,
                    .allow_extended => {},
                }
            }
            st.headers_received = true;
        } else {
            // Trailer block (must end stream and contain no pseudo-headers).
            if ((frame.header.flags & Flags.end_stream) == 0) return error.ProtocolError;
            for (decoded.items) |f| {
                if (f.name.len > 0 and f.name[0] == ':') return error.ProtocolError;
                try st.trailers.append(self.allocator, .{
                    .name = try self.allocator.dupe(u8, f.name),
                    .value = try self.allocator.dupe(u8, f.value),
                });
            }
            st.trailers_received = true;
        }

        if ((frame.header.flags & Flags.end_stream) != 0) {
            st.state = .half_closed_remote;
        }
    }

    fn handleData(self: *Connection, frame: Frame) H2Error!void {
        const sid = frame.header.stream_id;
        if (sid == 0) return error.ProtocolError;
        const st = self.streams.getPtr(sid) orelse return error.StreamClosed;
        if (st.state != .open) return error.StreamClosed;
        const len: i32 = @intCast(frame.payload.len);
        if (len > self.conn_recv_window or len > st.recv_window) return error.FlowControlError;
        self.conn_recv_window -= len;
        st.recv_window -= len;
        try st.body.appendSlice(self.allocator, frame.payload);
        if ((frame.header.flags & Flags.end_stream) != 0) {
            st.state = .half_closed_remote;
        }
    }
};

// =================================================================================================
// Tests
// =================================================================================================

test "http2: ALPN, framing, HPACK limits, flow control, trailers, CONNECT policy, rapid-reset, and H1/H2 WAF bridge" {
    const gpa = std.testing.allocator;
    const plan_mod = @import("plan.zig");
    const seclang = @import("seclang/root.zig");

    // 1. ALPN negotiation.
    const wire = try encodeAlpnList(gpa, &.{ .h2, .http1_1 });
    defer gpa.free(wire);
    try std.testing.expectEqual(@as(?AlpnProtocol, .h2), selectAlpn(wire, &.{ .h2, .http1_1 }));
    try std.testing.expectEqual(@as(?AlpnProtocol, .http1_1), selectAlpn(wire, &.{.http1_1}));

    // 2. Preface + SETTINGS ACK + PING ACK + WINDOW_UPDATE overflow.
    var conn = Connection.init(gpa, .{
        .connect_policy = .deny,
        .max_resets_per_connection = 2,
        .hpack = .{ .max_header_count = 16 },
    });
    defer conn.deinit();
    try std.testing.expectEqual(client_preface.len, try conn.verifyPreface(client_preface));
    try std.testing.expectError(error.BadPreface, conn.verifyPreface("GET / HTTP/1.1\r\n\r\n      "));

    var reply: std.ArrayList(u8) = .empty;
    defer reply.deinit(gpa);
    try conn.handleFrame(.{ .header = .{ .length = 0, .frame_type = .settings, .flags = 0, .stream_id = 0 }, .payload = "" }, &reply);
    const settings_ack = (try parseFrame(reply.items, default_max_frame_size)).?;
    try std.testing.expectEqual(FrameType.settings, settings_ack.frame.header.frame_type);
    try std.testing.expect((settings_ack.frame.header.flags & Flags.ack) != 0);

    // Flow-control overflow -> FlowControlError.
    var wu: [4]u8 = undefined;
    std.mem.writeInt(u32, &wu, 0x7fff_ffff, .big);
    try std.testing.expectError(error.FlowControlError, conn.handleFrame(.{
        .header = .{ .length = 4, .frame_type = .window_update, .flags = 0, .stream_id = 0 },
        .payload = &wu,
    }, &reply));

    // 3. HEADERS + DATA + trailers + H1/H2 translation + live WAF block!
    const hblock = try encodeHeaderBlock(gpa, &.{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":path", .value = "/api/search?q=h2-attack" },
        .{ .name = ":authority", .value = "app.example.test" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = "content-type", .value = "text/plain" },
    });
    defer gpa.free(hblock);
    try conn.handleFrame(.{
        .header = .{ .length = @intCast(hblock.len), .frame_type = .headers, .flags = Flags.end_headers, .stream_id = 1 },
        .payload = hblock,
    }, &reply);
    try conn.handleFrame(.{
        .header = .{ .length = 11, .frame_type = .data, .flags = 0, .stream_id = 1 },
        .payload = "hello-body!",
    }, &reply);
    const tblock = try encodeHeaderBlock(gpa, &.{
        .{ .name = "x-checksum", .value = "sha256=abc" },
    });
    defer gpa.free(tblock);
    try conn.handleFrame(.{
        .header = .{ .length = @intCast(tblock.len), .frame_type = .headers, .flags = Flags.end_headers | Flags.end_stream, .stream_id = 1 },
        .payload = tblock,
    }, &reply);

    const st1 = conn.streams.getPtr(1).?;
    try std.testing.expectEqual(StreamState.half_closed_remote, st1.state);
    try std.testing.expect(st1.trailers_received);
    try std.testing.expectEqualStrings("hello-body!", st1.body.items);

    const h1 = try st1.toHttp1RequestHead(gpa);
    defer gpa.free(h1);
    try std.testing.expect(std.mem.startsWith(u8, h1, "POST /api/search?q=h2-attack HTTP/1.1\r\nHost: app.example.test\r\n"));

    var parsed = try seclang.parser.parseBytes(gpa, "h2.conf", "SecRule ARGS:q \"@contains h2-attack\" \"id:41001,phase:1,deny,status:403\"\n", .{}, .{});
    defer parsed.deinit();
    var docs = [_]seclang.parser.Document{parsed.document};
    const compiled = try plan_mod.compile(gpa, &parsed.registry, &docs, .{});
    defer compiled.deinit();
    var builder = engine.Waf.Builder.init(gpa);
    builder.setRetainedPlan(compiled);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    const it = (try st1.evaluateWithWaf(gpa, waf, "198.51.100.7")).?;
    try std.testing.expect(it.enforced);
    try std.testing.expectEqual(@as(u16, 403), it.status);
    try std.testing.expectEqual(@as(?u32, 41001), it.rule_id);

    // 4. CONNECT policy refusal.
    const connect_hdrs = try encodeHeaderBlock(gpa, &.{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":authority", .value = "tunnel.example.test:443" },
    });
    defer gpa.free(connect_hdrs);
    try std.testing.expectError(error.ConnectForbidden, conn.handleFrame(.{
        .header = .{ .length = @intCast(connect_hdrs.len), .frame_type = .headers, .flags = Flags.end_headers, .stream_id = 3 },
        .payload = connect_hdrs,
    }, &reply));

    // 5. Rapid-reset DoS protection emits GOAWAY(ENHANCE_YOUR_CALM).
    var rst_payload: [4]u8 = @splat(0);
    reply.clearRetainingCapacity();
    try conn.handleFrame(.{ .header = .{ .length = 4, .frame_type = .rst_stream, .flags = 0, .stream_id = 1 }, .payload = &rst_payload }, &reply);
    try conn.handleFrame(.{ .header = .{ .length = 4, .frame_type = .rst_stream, .flags = 0, .stream_id = 1 }, .payload = &rst_payload }, &reply);
    try std.testing.expectError(error.EnhanceYourCalm, conn.handleFrame(.{ .header = .{ .length = 4, .frame_type = .rst_stream, .flags = 0, .stream_id = 1 }, .payload = &rst_payload }, &reply));
    try std.testing.expect(conn.goaway_sent);
}
