//! HAProxy Stream Processing Offload Engine (SPOE v2.0) connector (WAF-47).
//!
//! Pure-Zig implementation of the HAProxy SPOE v2.0 binary wire protocol:
//! - 4-byte big-endian length-prefixed framing (`HAPROXY_HELLO`, `HAPROXY_DISCON`, `NOTIFY`,
//!   `AGENT_HELLO`, `AGENT_DISCON`, `ACK`).
//! - Exact HAProxy SPOE variable-length integer (varint) and typed data codecs (NULL, BOOL,
//!   INT32, UINT32, INT64, UINT64, IPV4, IPV6, STRING, BINARY).
//! - Negotiated capabilities (`fragmentation`, `pipelining`), bounded `max-frame-size`, and
//!   healthcheck probes.
//! - Multi-fragment frame reassembly across concurrent pipelined `(stream_id, frame_id)` streams
//!   with explicit caps (`max_in_flight_fragments`, `max_reassembled_bytes`) and `ABORT` cleanup.
//! - Direct mapping of HAProxy request/response messages (`zig-waf-req`/`coraza-req`,
//!   `zig-waf-res`/`coraza-res`) onto `engine.Transaction` with zero UI, PostgreSQL, or blocking
//!   audit I/O on the request path, returning `ACTION_SET_VAR` instructions in `ACK` frames.
//! - Explicit reconnect backoff policy and per-connection idle / processing timeout checks.
const std = @import("std");
const engine = @import("engine.zig");

const Allocator = std.mem.Allocator;

pub const protocol_version = "2.0";
pub const default_max_frame_size: u32 = 16384;
pub const min_frame_size: u32 = 256;
pub const max_frame_size_limit: u32 = 65536;
pub const default_max_in_flight_fragments: usize = 64;
pub const default_max_reassembled_bytes: usize = 256 * 1024;
pub const default_max_messages_per_frame: usize = 32;
pub const default_max_args_per_message: usize = 64;

pub const FrameType = enum(u8) {
    unset = 0,
    haproxy_hello = 1,
    haproxy_discon = 2,
    notify = 3,
    agent_hello = 101,
    agent_discon = 102,
    ack = 103,
    _,
};

pub const FrameFlags = struct {
    pub const fin: u32 = 0x0000_0001;
    pub const abort: u32 = 0x0000_0002;
};

pub const StatusCode = enum(u32) {
    normal = 0,
    io_error = 1,
    timeout = 2,
    frame_too_big = 3,
    invalid_frame = 4,
    version_not_found = 5,
    max_frame_size_invalid = 6,
    fragmentation_not_supported = 7,
    invalid_interlaced_frames = 8,
    frame_id_not_found = 9,
    resource_allocation_error = 10,
    unknown = 99,
};

pub const DataType = enum(u4) {
    null_val = 0,
    boolean = 1,
    int32 = 2,
    uint32 = 3,
    int64 = 4,
    uint64 = 5,
    ipv4 = 6,
    ipv6 = 7,
    string = 8,
    binary = 9,
    _,
};

pub const VarScope = enum(u8) {
    proc = 0,
    sess = 1,
    txn = 2,
    req = 3,
    res = 4,
};

pub const ActionType = enum(u8) {
    set_var = 1,
    unset_var = 2,
};

pub const TypedValue = union(enum) {
    null_val,
    boolean: bool,
    int32: i32,
    uint32: u32,
    int64: i64,
    uint64: u64,
    ipv4: [4]u8,
    ipv6: [16]u8,
    string: []const u8,
    binary: []const u8,
};

pub const KeyValue = struct {
    key: []const u8,
    value: TypedValue,
};

pub const SetVarAction = struct {
    scope: VarScope = .txn,
    name: []const u8,
    value: TypedValue,
};

pub const CodecError = error{
    UnexpectedEof,
    VarintOverflow,
    InvalidTypeTag,
    FrameTooLarge,
    InvalidFrame,
    OutOfMemory,
};

/// Encode an unsigned 64-bit integer using the HAProxy SPOE varint encoding.
pub fn encodeVarint(out: *std.ArrayList(u8), allocator: Allocator, value: u64) Allocator.Error!void {
    if (value < 240) {
        try out.append(allocator, @intCast(value));
        return;
    }
    try out.append(allocator, @intCast(240 + (value & 0x0f)));
    var rem = (value - 240) >> 4;
    while (rem >= 128) {
        try out.append(allocator, @intCast((rem & 0x7f) + 128));
        rem = (rem - 128) >> 7;
    }
    try out.append(allocator, @intCast(rem));
}

/// Decode a HAProxy SPOE varint from `buf[pos.*..]`.
pub fn decodeVarint(buf: []const u8, pos: *usize) CodecError!u64 {
    if (pos.* >= buf.len) return error.UnexpectedEof;
    const first: u64 = buf[pos.*];
    pos.* += 1;
    if (first < 240) return first;

    var val: u64 = first;
    var shift: u6 = 4;
    while (true) {
        if (pos.* >= buf.len) return error.UnexpectedEof;
        const b: u64 = buf[pos.*];
        pos.* += 1;
        if (shift >= 64) return error.VarintOverflow;
        const add = std.math.shlExact(u64, b, shift) catch return error.VarintOverflow;
        val = std.math.add(u64, val, add) catch return error.VarintOverflow;
        if (b < 128) return val;
        if (shift > 56) return error.VarintOverflow;
        shift += 7;
    }
}

pub fn encodeString(out: *std.ArrayList(u8), allocator: Allocator, s: []const u8) Allocator.Error!void {
    try encodeVarint(out, allocator, s.len);
    try out.appendSlice(allocator, s);
}

pub fn decodeString(buf: []const u8, pos: *usize) CodecError![]const u8 {
    const len_u64 = try decodeVarint(buf, pos);
    const len = std.math.cast(usize, len_u64) orelse return error.InvalidFrame;
    if (len > buf.len - pos.*) return error.UnexpectedEof;
    const slice = buf[pos.* .. pos.* + len];
    pos.* += len;
    return slice;
}

pub fn encodeTypedValue(out: *std.ArrayList(u8), allocator: Allocator, val: TypedValue) Allocator.Error!void {
    switch (val) {
        .null_val => try out.append(allocator, @backingInt(DataType.null_val)),
        .boolean => |b| {
            const flag: u8 = if (b) 0x10 else 0x00;
            try out.append(allocator, @as(u8, @backingInt(DataType.boolean)) | flag);
        },
        .int32 => |v| {
            try out.append(allocator, @backingInt(DataType.int32));
            try encodeVarint(out, allocator, @as(u32, @bitCast(v)));
        },
        .uint32 => |v| {
            try out.append(allocator, @backingInt(DataType.uint32));
            try encodeVarint(out, allocator, v);
        },
        .int64 => |v| {
            try out.append(allocator, @backingInt(DataType.int64));
            try encodeVarint(out, allocator, @bitCast(v));
        },
        .uint64 => |v| {
            try out.append(allocator, @backingInt(DataType.uint64));
            try encodeVarint(out, allocator, v);
        },
        .ipv4 => |addr| {
            try out.append(allocator, @backingInt(DataType.ipv4));
            try out.appendSlice(allocator, &addr);
        },
        .ipv6 => |addr| {
            try out.append(allocator, @backingInt(DataType.ipv6));
            try out.appendSlice(allocator, &addr);
        },
        .string => |s| {
            try out.append(allocator, @backingInt(DataType.string));
            try encodeString(out, allocator, s);
        },
        .binary => |b| {
            try out.append(allocator, @backingInt(DataType.binary));
            try encodeString(out, allocator, b);
        },
    }
}

pub fn decodeTypedValue(buf: []const u8, pos: *usize) CodecError!TypedValue {
    if (pos.* >= buf.len) return error.UnexpectedEof;
    const raw_tag = buf[pos.*];
    pos.* += 1;
    const dtype: DataType = @fromBackingInt(@intCast(@as(u4, @truncate(raw_tag & 0x0f))));
    const flags: u4 = @truncate(raw_tag >> 4);
    return switch (dtype) {
        .null_val => .null_val,
        .boolean => .{ .boolean = (flags & 0x01) != 0 },
        .int32 => blk: {
            const v = try decodeVarint(buf, pos);
            if (v > std.math.maxInt(u32)) return error.InvalidFrame;
            break :blk .{ .int32 = @bitCast(@as(u32, @intCast(v))) };
        },
        .uint32 => blk: {
            const v = try decodeVarint(buf, pos);
            if (v > std.math.maxInt(u32)) return error.InvalidFrame;
            break :blk .{ .uint32 = @intCast(v) };
        },
        .int64 => .{ .int64 = @bitCast(try decodeVarint(buf, pos)) },
        .uint64 => .{ .uint64 = try decodeVarint(buf, pos) },
        .ipv4 => blk: {
            if (buf.len - pos.* < 4) return error.UnexpectedEof;
            var addr: [4]u8 = undefined;
            @memcpy(&addr, buf[pos.* .. pos.* + 4]);
            pos.* += 4;
            break :blk .{ .ipv4 = addr };
        },
        .ipv6 => blk: {
            if (buf.len - pos.* < 16) return error.UnexpectedEof;
            var addr: [16]u8 = undefined;
            @memcpy(&addr, buf[pos.* .. pos.* + 16]);
            pos.* += 16;
            break :blk .{ .ipv6 = addr };
        },
        .string => .{ .string = try decodeString(buf, pos) },
        .binary => .{ .binary = try decodeString(buf, pos) },
        _ => return error.InvalidTypeTag,
    };
}

pub fn encodeKeyValue(out: *std.ArrayList(u8), allocator: Allocator, kv: KeyValue) Allocator.Error!void {
    try encodeString(out, allocator, kv.key);
    try encodeTypedValue(out, allocator, kv.value);
}

pub fn encodeSetVarAction(out: *std.ArrayList(u8), allocator: Allocator, act: SetVarAction) Allocator.Error!void {
    try out.append(allocator, @backingInt(ActionType.set_var));
    try out.append(allocator, 3); // nb_args = 3: scope, name, value
    try out.append(allocator, @backingInt(act.scope));
    try encodeString(out, allocator, act.name);
    try encodeTypedValue(out, allocator, act.value);
}

pub const Frame = struct {
    frame_type: FrameType,
    flags: u32,
    stream_id: u64,
    frame_id: u64,
    payload: []const u8,

    pub fn isFin(f: Frame) bool {
        return (f.flags & FrameFlags.fin) != 0;
    }

    pub fn isAbort(f: Frame) bool {
        return (f.flags & FrameFlags.abort) != 0;
    }
};

/// Encode one length-prefixed SPOE frame (`[u32 be len][type][u32 be flags][stream_id][frame_id][payload]`).
pub fn encodeFrame(out: *std.ArrayList(u8), allocator: Allocator, frame: Frame, max_frame_size: u32) CodecError!void {
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(allocator);
    try body.append(allocator, @backingInt(frame.frame_type));
    var flags_be: [4]u8 = undefined;
    std.mem.writeInt(u32, &flags_be, frame.flags, .big);
    try body.appendSlice(allocator, &flags_be);
    try encodeVarint(&body, allocator, frame.stream_id);
    try encodeVarint(&body, allocator, frame.frame_id);
    try body.appendSlice(allocator, frame.payload);
    if (body.items.len > max_frame_size) return error.FrameTooLarge;

    var len_be: [4]u8 = undefined;
    std.mem.writeInt(u32, &len_be, @intCast(body.items.len), .big);
    try out.appendSlice(allocator, &len_be);
    try out.appendSlice(allocator, body.items);
}

/// Decode one length-prefixed SPOE frame from `wire`. Returns `null` if more bytes are needed.
pub fn decodeFrame(wire: []const u8, max_frame_size: u32) CodecError!?struct { frame: Frame, consumed: usize } {
    if (wire.len < 4) return null;
    const frame_len = std.mem.readInt(u32, wire[0..4], .big);
    if (frame_len == 0) return error.InvalidFrame;
    if (frame_len > max_frame_size) return error.FrameTooLarge;
    if (wire.len < 4 + frame_len) return null;

    const body = wire[4 .. 4 + frame_len];
    if (body.len < 5) return error.InvalidFrame;
    const frame_type: FrameType = @fromBackingInt(@intCast(body[0]));
    const flags = std.mem.readInt(u32, body[1..5], .big);
    var pos: usize = 5;
    const stream_id = try decodeVarint(body, &pos);
    const frame_id = try decodeVarint(body, &pos);
    return .{
        .frame = .{
            .frame_type = frame_type,
            .flags = flags,
            .stream_id = stream_id,
            .frame_id = frame_id,
            .payload = body[pos..],
        },
        .consumed = 4 + frame_len,
    };
}

/// Exponential backoff reconnect policy for HAProxy SPOE agent loops.
pub const ReconnectPolicy = struct {
    initial_delay_ms: u64 = 100,
    max_delay_ms: u64 = 10_000,
    max_attempts: u32 = 0, // 0 = unlimited
    attempts: u32 = 0,

    pub fn nextDelayMs(self: *ReconnectPolicy) ?u64 {
        if (self.max_attempts > 0 and self.attempts >= self.max_attempts) return null;
        const shift: u6 = @intCast(@min(self.attempts, 16));
        const raw = self.initial_delay_ms <<| shift;
        self.attempts += 1;
        return @min(raw, self.max_delay_ms);
    }

    pub fn reset(self: *ReconnectPolicy) void {
        self.attempts = 0;
    }
};

pub const AgentConfig = struct {
    max_frame_size: u32 = default_max_frame_size,
    support_fragmentation: bool = true,
    support_pipelining: bool = true,
    max_in_flight_fragments: usize = default_max_in_flight_fragments,
    max_reassembled_bytes: usize = default_max_reassembled_bytes,
    idle_timeout_ns: u64 = 30 * std.time.ns_per_s,
    processing_timeout_ns: u64 = 5 * std.time.ns_per_s,
    var_prefix: []const u8 = "zig_waf",
};

const FragmentKey = struct {
    stream_id: u64,
    frame_id: u64,
};

const FragmentBuffer = struct {
    key: FragmentKey,
    data: std.ArrayList(u8) = .empty,
    started_at_ns: u64 = 0,
};

pub const HandledOutcome = struct {
    should_close: bool = false,
    healthcheck: bool = false,
    status: StatusCode = .normal,
};

/// Stateful per-connection SPOE v2.0 session handling handshake, fragmentation, pipelining,
/// timeouts, disconnect, and WAF evaluation over an immutable `engine.Waf` or `engine.Runtime`.
pub const Session = struct {
    allocator: Allocator,
    waf: *const engine.Waf,
    config: AgentConfig,
    handshake_done: bool = false,
    negotiated_frame_size: u32,
    peer_fragmentation: bool = false,
    peer_pipelining: bool = false,
    last_activity_ns: u64 = 0,
    fragments: std.ArrayList(FragmentBuffer) = .empty,

    pub fn init(allocator: Allocator, waf: *const engine.Waf, config: AgentConfig, now_ns: u64) Session {
        return .{
            .allocator = allocator,
            .waf = waf,
            .config = config,
            .negotiated_frame_size = @min(config.max_frame_size, max_frame_size_limit),
            .last_activity_ns = now_ns,
        };
    }

    pub fn deinit(self: *Session) void {
        for (self.fragments.items) |*frag| frag.data.deinit(self.allocator);
        self.fragments.deinit(self.allocator);
    }

    pub fn isIdleTimedOut(self: *const Session, now_ns: u64) bool {
        if (self.config.idle_timeout_ns == 0) return false;
        return now_ns > self.last_activity_ns and (now_ns - self.last_activity_ns) >= self.config.idle_timeout_ns;
    }

    /// Expire any incomplete fragmented streams that exceeded `processing_timeout_ns`.
    pub fn expireStaleFragments(self: *Session, now_ns: u64) usize {
        if (self.config.processing_timeout_ns == 0) return 0;
        var expired: usize = 0;
        var i: usize = 0;
        while (i < self.fragments.items.len) {
            const frag = &self.fragments.items[i];
            if (now_ns > frag.started_at_ns and (now_ns - frag.started_at_ns) >= self.config.processing_timeout_ns) {
                frag.data.deinit(self.allocator);
                _ = self.fragments.swapRemove(i);
                expired += 1;
            } else {
                i += 1;
            }
        }
        return expired;
    }

    /// Process one decoded inbound SPOE frame and append any outbound response frame(s) to `reply_wire`.
    pub fn handleFrame(
        self: *Session,
        frame: Frame,
        now_ns: u64,
        reply_wire: *std.ArrayList(u8),
    ) !HandledOutcome {
        self.last_activity_ns = now_ns;
        _ = self.expireStaleFragments(now_ns);

        switch (frame.frame_type) {
            .haproxy_hello => return self.handleHello(frame, reply_wire),
            .haproxy_discon => {
                try self.writeDiscon(reply_wire, .normal, "normal");
                return .{ .should_close = true, .status = .normal };
            },
            .notify => {
                if (!self.handshake_done) {
                    try self.writeDiscon(reply_wire, .invalid_frame, "notify before hello");
                    return .{ .should_close = true, .status = .invalid_frame };
                }
                return self.handleNotify(frame, now_ns, reply_wire);
            },
            else => {
                try self.writeDiscon(reply_wire, .invalid_frame, "unexpected frame type");
                return .{ .should_close = true, .status = .invalid_frame };
            },
        }
    }

    fn handleHello(self: *Session, frame: Frame, reply_wire: *std.ArrayList(u8)) !HandledOutcome {
        var pos: usize = 0;
        var supports_v2 = false;
        var peer_max: u32 = 0;
        var healthcheck = false;
        var peer_frag = false;
        var peer_pipe = false;

        while (pos < frame.payload.len) {
            const key = decodeString(frame.payload, &pos) catch {
                try self.writeDiscon(reply_wire, .invalid_frame, "malformed hello key");
                return .{ .should_close = true, .status = .invalid_frame };
            };
            const val = decodeTypedValue(frame.payload, &pos) catch {
                try self.writeDiscon(reply_wire, .invalid_frame, "malformed hello value");
                return .{ .should_close = true, .status = .invalid_frame };
            };
            if (std.mem.eql(u8, key, "supported-versions")) {
                if (val == .string and containsCsvToken(val.string, protocol_version)) {
                    supports_v2 = true;
                }
            } else if (std.mem.eql(u8, key, "max-frame-size")) {
                if (val == .uint32) peer_max = val.uint32 else if (val == .int32 and val.int32 > 0) peer_max = @intCast(val.int32);
            } else if (std.mem.eql(u8, key, "capabilities")) {
                if (val == .string) {
                    peer_frag = containsCsvToken(val.string, "fragmentation");
                    peer_pipe = containsCsvToken(val.string, "pipelining");
                }
            } else if (std.mem.eql(u8, key, "healthcheck")) {
                if (val == .boolean) healthcheck = val.boolean;
            }
        }

        if (!supports_v2) {
            try self.writeDiscon(reply_wire, .version_not_found, "unsupported SPOE version");
            return .{ .should_close = true, .status = .version_not_found };
        }
        if (peer_max < min_frame_size) {
            try self.writeDiscon(reply_wire, .max_frame_size_invalid, "max-frame-size too small");
            return .{ .should_close = true, .status = .max_frame_size_invalid };
        }

        self.negotiated_frame_size = @min(peer_max, @min(self.config.max_frame_size, max_frame_size_limit));
        self.peer_fragmentation = peer_frag and self.config.support_fragmentation;
        self.peer_pipelining = peer_pipe and self.config.support_pipelining;
        self.handshake_done = true;

        var cap_buf: [64]u8 = undefined;
        var cap_len: usize = 0;
        if (self.peer_fragmentation) {
            @memcpy(cap_buf[cap_len..][0.."fragmentation".len], "fragmentation");
            cap_len += "fragmentation".len;
        }
        if (self.peer_pipelining) {
            if (cap_len > 0) {
                cap_buf[cap_len] = ',';
                cap_len += 1;
            }
            @memcpy(cap_buf[cap_len..][0.."pipelining".len], "pipelining");
            cap_len += "pipelining".len;
        }

        var payload: std.ArrayList(u8) = .empty;
        defer payload.deinit(self.allocator);
        try encodeKeyValue(&payload, self.allocator, .{ .key = "version", .value = .{ .string = protocol_version } });
        try encodeKeyValue(&payload, self.allocator, .{ .key = "max-frame-size", .value = .{ .uint32 = self.negotiated_frame_size } });
        try encodeKeyValue(&payload, self.allocator, .{ .key = "capabilities", .value = .{ .string = cap_buf[0..cap_len] } });

        try encodeFrame(reply_wire, self.allocator, .{
            .frame_type = .agent_hello,
            .flags = FrameFlags.fin,
            .stream_id = 0,
            .frame_id = 0,
            .payload = payload.items,
        }, self.negotiated_frame_size);

        return .{ .should_close = healthcheck, .healthcheck = healthcheck, .status = .normal };
    }

    fn handleNotify(self: *Session, frame: Frame, now_ns: u64, reply_wire: *std.ArrayList(u8)) !HandledOutcome {
        const key: FragmentKey = .{ .stream_id = frame.stream_id, .frame_id = frame.frame_id };
        const existing_idx = self.findFragment(key);

        if (frame.isAbort()) {
            if (existing_idx) |idx| {
                self.fragments.items[idx].data.deinit(self.allocator);
                _ = self.fragments.swapRemove(idx);
            }
            return .{ .should_close = false, .status = .normal };
        }

        if (!frame.isFin()) {
            if (!self.peer_fragmentation) {
                try self.writeDiscon(reply_wire, .fragmentation_not_supported, "fragmentation not negotiated");
                return .{ .should_close = true, .status = .fragmentation_not_supported };
            }
            if (existing_idx) |idx| {
                const frag = &self.fragments.items[idx];
                if (frag.data.items.len + frame.payload.len > self.config.max_reassembled_bytes) {
                    try self.writeDiscon(reply_wire, .frame_too_big, "fragment exceeds reassembly limit");
                    return .{ .should_close = true, .status = .frame_too_big };
                }
                try frag.data.appendSlice(self.allocator, frame.payload);
            } else {
                if (self.fragments.items.len >= self.config.max_in_flight_fragments) {
                    try self.writeDiscon(reply_wire, .resource_allocation_error, "too many in-flight fragments");
                    return .{ .should_close = true, .status = .resource_allocation_error };
                }
                if (frame.payload.len > self.config.max_reassembled_bytes) {
                    try self.writeDiscon(reply_wire, .frame_too_big, "fragment exceeds reassembly limit");
                    return .{ .should_close = true, .status = .frame_too_big };
                }
                var fb: FragmentBuffer = .{ .key = key, .started_at_ns = now_ns };
                errdefer fb.data.deinit(self.allocator);
                try fb.data.appendSlice(self.allocator, frame.payload);
                try self.fragments.append(self.allocator, fb);
            }
            return .{ .should_close = false, .status = .normal };
        }

        // Final fragment (or complete single-frame NOTIFY).
        var reassembled: ?std.ArrayList(u8) = null;
        defer if (reassembled) |*buf| buf.deinit(self.allocator);

        const full_payload: []const u8 = if (existing_idx) |idx| blk: {
            var frag = self.fragments.swapRemove(idx);
            errdefer frag.data.deinit(self.allocator);
            if (frag.data.items.len + frame.payload.len > self.config.max_reassembled_bytes) {
                frag.data.deinit(self.allocator);
                try self.writeDiscon(reply_wire, .frame_too_big, "fragment exceeds reassembly limit");
                return .{ .should_close = true, .status = .frame_too_big };
            }
            try frag.data.appendSlice(self.allocator, frame.payload);
            reassembled = frag.data;
            break :blk reassembled.?.items;
        } else frame.payload;

        var ack_payload: std.ArrayList(u8) = .empty;
        defer ack_payload.deinit(self.allocator);

        self.evaluateNotifyPayload(full_payload, &ack_payload) catch {
            try self.writeDiscon(reply_wire, .invalid_frame, "malformed notify payload");
            return .{ .should_close = true, .status = .invalid_frame };
        };

        try encodeFrame(reply_wire, self.allocator, .{
            .frame_type = .ack,
            .flags = FrameFlags.fin,
            .stream_id = frame.stream_id,
            .frame_id = frame.frame_id,
            .payload = ack_payload.items,
        }, self.negotiated_frame_size);

        return .{ .should_close = false, .status = .normal };
    }

    fn findFragment(self: *const Session, key: FragmentKey) ?usize {
        for (self.fragments.items, 0..) |frag, i| {
            if (frag.key.stream_id == key.stream_id and frag.key.frame_id == key.frame_id) return i;
        }
        return null;
    }

    fn writeDiscon(self: *Session, reply_wire: *std.ArrayList(u8), status: StatusCode, message: []const u8) !void {
        var payload: std.ArrayList(u8) = .empty;
        defer payload.deinit(self.allocator);
        try encodeKeyValue(&payload, self.allocator, .{ .key = "status-code", .value = .{ .uint32 = @backingInt(status) } });
        try encodeKeyValue(&payload, self.allocator, .{ .key = "message", .value = .{ .string = message } });
        try encodeFrame(reply_wire, self.allocator, .{
            .frame_type = .agent_discon,
            .flags = FrameFlags.fin,
            .stream_id = 0,
            .frame_id = 0,
            .payload = payload.items,
        }, self.negotiated_frame_size);
    }

    /// Decode SPOE NOTIFY messages, map variables to an `engine.Transaction`, and write `ACTION_SET_VAR` entries.
    fn evaluateNotifyPayload(self: *Session, payload: []const u8, ack_out: *std.ArrayList(u8)) !void {
        var pos: usize = 0;
        var msg_count: usize = 0;

        while (pos < payload.len) {
            if (msg_count >= default_max_messages_per_frame) return error.InvalidFrame;
            msg_count += 1;

            const msg_name = try decodeString(payload, &pos);
            if (pos >= payload.len) return error.UnexpectedEof;
            const nb_args: usize = payload[pos];
            pos += 1;
            if (nb_args > default_max_args_per_message) return error.InvalidFrame;

            var tx_id: []const u8 = "";
            var src_ip_buf: [64]u8 = undefined;
            var src_ip: []const u8 = "127.0.0.1";
            var src_port: u16 = 1;
            var dst_ip_buf: [64]u8 = undefined;
            var dst_ip: []const u8 = "127.0.0.1";
            var dst_port: u16 = 80;
            var method: []const u8 = "GET";
            var path: []const u8 = "/";
            var query: []const u8 = "";
            var version: []const u8 = "HTTP/1.1";
            var raw_headers: []const u8 = "";
            var req_body: []const u8 = "";
            var res_status: ?u16 = null;
            var res_headers: []const u8 = "";
            var res_body: []const u8 = "";

            for (0..nb_args) |_| {
                const arg_name = try decodeString(payload, &pos);
                const arg_val = try decodeTypedValue(payload, &pos);

                if (std.mem.eql(u8, arg_name, "id")) {
                    if (arg_val == .string) tx_id = arg_val.string;
                } else if (std.mem.eql(u8, arg_name, "src-ip")) {
                    src_ip = formatIpArg(arg_val, &src_ip_buf) orelse src_ip;
                } else if (std.mem.eql(u8, arg_name, "src-port")) {
                    src_port = asPort(arg_val) orelse src_port;
                } else if (std.mem.eql(u8, arg_name, "dst-ip")) {
                    dst_ip = formatIpArg(arg_val, &dst_ip_buf) orelse dst_ip;
                } else if (std.mem.eql(u8, arg_name, "dst-port")) {
                    dst_port = asPort(arg_val) orelse dst_port;
                } else if (std.mem.eql(u8, arg_name, "method")) {
                    if (arg_val == .string) method = arg_val.string;
                } else if (std.mem.eql(u8, arg_name, "path")) {
                    if (arg_val == .string) path = arg_val.string;
                } else if (std.mem.eql(u8, arg_name, "query")) {
                    if (arg_val == .string) query = arg_val.string;
                } else if (std.mem.eql(u8, arg_name, "version")) {
                    if (arg_val == .string) version = arg_val.string;
                } else if (std.mem.eql(u8, arg_name, "headers")) {
                    if (arg_val == .string) raw_headers = arg_val.string else if (arg_val == .binary) raw_headers = arg_val.binary;
                } else if (std.mem.eql(u8, arg_name, "body")) {
                    if (arg_val == .binary) req_body = arg_val.binary else if (arg_val == .string) req_body = arg_val.string;
                } else if (std.mem.eql(u8, arg_name, "status")) {
                    res_status = asPort(arg_val);
                } else if (std.mem.eql(u8, arg_name, "res-headers")) {
                    if (arg_val == .string) res_headers = arg_val.string else if (arg_val == .binary) res_headers = arg_val.binary;
                } else if (std.mem.eql(u8, arg_name, "res-body")) {
                    if (arg_val == .binary) res_body = arg_val.binary else if (arg_val == .string) res_body = arg_val.string;
                }
            }

            if (!isWafMessage(msg_name)) continue;

            var tx = self.waf.newTransaction();
            defer tx.deinit();

            try tx.processConnection(src_ip, src_port, dst_ip, dst_port);

            var uri_buf: std.ArrayList(u8) = .empty;
            defer uri_buf.deinit(self.allocator);
            try uri_buf.appendSlice(self.allocator, path);
            if (query.len > 0) {
                try uri_buf.append(self.allocator, '?');
                try uri_buf.appendSlice(self.allocator, query);
            }
            const proto = if (std.mem.startsWith(u8, version, "HTTP/")) version else "HTTP/1.1";
            try tx.processUri(uri_buf.items, method, proto);

            if (raw_headers.len > 0) {
                var h_it = std.mem.splitScalar(u8, raw_headers, '\n');
                while (h_it.next()) |raw_line| {
                    const line = std.mem.trim(u8, raw_line, "\r \t");
                    if (line.len == 0) continue;
                    const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
                    const hname = std.mem.trim(u8, line[0..colon], " \t");
                    const hval = std.mem.trim(u8, line[colon + 1 ..], " \t");
                    if (hname.len > 0) tx.addRequestHeader(hname, hval) catch {};
                }
            }

            tx.processRequestHeaders() catch {};
            _ = tx.evaluatePhase(self.allocator, .request_headers) catch {};
            var maybe_it = tx.intervention() catch null;

            if (maybe_it == null or !maybe_it.?.enforced) {
                if (req_body.len > 0) {
                    tx.writeRequestBody(req_body) catch {};
                }
                tx.processRequestBody() catch {};
                _ = tx.evaluatePhase(self.allocator, .request_body) catch {};
                maybe_it = tx.intervention() catch maybe_it;
            }

            if ((maybe_it == null or !maybe_it.?.enforced) and res_status != null) {
                if (res_headers.len > 0) {
                    var rh_it = std.mem.splitScalar(u8, res_headers, '\n');
                    while (rh_it.next()) |raw_line| {
                        const line = std.mem.trim(u8, raw_line, "\r \t");
                        if (line.len == 0) continue;
                        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
                        const hname = std.mem.trim(u8, line[0..colon], " \t");
                        const hval = std.mem.trim(u8, line[colon + 1 ..], " \t");
                        if (hname.len > 0) tx.addResponseHeader(hname, hval) catch {};
                    }
                }
                tx.processResponseHeaders(res_status.?, proto) catch {};
                _ = tx.evaluatePhase(self.allocator, .response_headers) catch {};
                maybe_it = tx.intervention() catch maybe_it;
                if (maybe_it == null or !maybe_it.?.enforced) {
                    if (res_body.len > 0) tx.writeResponseBody(res_body) catch {};
                    tx.processResponseBody() catch {};
                    _ = tx.evaluatePhase(self.allocator, .response_body) catch {};
                    maybe_it = tx.intervention() catch maybe_it;
                }
            }

            tx.processLogging() catch {};
            _ = tx.evaluatePhase(self.allocator, .logging) catch {};

            const action_str: []const u8 = if (maybe_it) |it| switch (it.action) {
                .deny => "deny",
                .redirect => "redirect",
                .drop => "drop",
                .pause => "pause",
                .proxy => "proxy",
            } else "allow";
            const status_code: u32 = if (maybe_it) |it| it.status else 200;
            const enforced: bool = if (maybe_it) |it| it.enforced else false;
            const rule_id: u32 = if (maybe_it) |it| (it.rule_id orelse 0) else 0;

            var name_buf: [64]u8 = undefined;
            try encodeSetVarAction(ack_out, self.allocator, .{
                .scope = .txn,
                .name = std.fmt.bufPrint(&name_buf, "{s}.action", .{self.config.var_prefix}) catch "zig_waf.action",
                .value = .{ .string = action_str },
            });
            try encodeSetVarAction(ack_out, self.allocator, .{
                .scope = .txn,
                .name = std.fmt.bufPrint(&name_buf, "{s}.status", .{self.config.var_prefix}) catch "zig_waf.status",
                .value = .{ .uint32 = status_code },
            });
            try encodeSetVarAction(ack_out, self.allocator, .{
                .scope = .txn,
                .name = std.fmt.bufPrint(&name_buf, "{s}.enforced", .{self.config.var_prefix}) catch "zig_waf.enforced",
                .value = .{ .boolean = enforced },
            });
            if (rule_id != 0) {
                try encodeSetVarAction(ack_out, self.allocator, .{
                    .scope = .txn,
                    .name = std.fmt.bufPrint(&name_buf, "{s}.rule_id", .{self.config.var_prefix}) catch "zig_waf.rule_id",
                    .value = .{ .uint32 = rule_id },
                });
            }
            if (tx_id.len > 0) {
                try encodeSetVarAction(ack_out, self.allocator, .{
                    .scope = .txn,
                    .name = std.fmt.bufPrint(&name_buf, "{s}.id", .{self.config.var_prefix}) catch "zig_waf.id",
                    .value = .{ .string = tx_id },
                });
            }
        }
    }
};

fn isWafMessage(name: []const u8) bool {
    return std.mem.eql(u8, name, "zig-waf-req") or
        std.mem.eql(u8, name, "zig-waf-res") or
        std.mem.eql(u8, name, "coraza-req") or
        std.mem.eql(u8, name, "coraza-res") or
        std.mem.eql(u8, name, "check-request") or
        std.mem.eql(u8, name, "check-response");
}

fn containsCsvToken(csv: []const u8, token: []const u8) bool {
    var it = std.mem.splitScalar(u8, csv, ',');
    while (it.next()) |raw| {
        if (std.mem.eql(u8, std.mem.trim(u8, raw, " \t"), token)) return true;
    }
    return false;
}

fn asPort(val: TypedValue) ?u16 {
    return switch (val) {
        .uint32 => |v| std.math.cast(u16, v),
        .int32 => |v| if (v >= 0) std.math.cast(u16, @as(u32, @intCast(v))) else null,
        .uint64 => |v| std.math.cast(u16, v),
        .int64 => |v| if (v >= 0) std.math.cast(u16, @as(u64, @intCast(v))) else null,
        else => null,
    };
}

fn formatIpArg(val: TypedValue, buf: *[64]u8) ?[]const u8 {
    return switch (val) {
        .string => |s| s,
        .ipv4 => |a| std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{ a[0], a[1], a[2], a[3] }) catch null,
        .ipv6 => |a| std.fmt.bufPrint(
            buf,
            "{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}",
            .{ a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15] },
        ) catch null,
        else => null,
    };
}

// =================================================================================================
// Tests
// =================================================================================================

test "spoe varint and typed value codecs round-trip across boundary values" {
    const gpa = std.testing.allocator;
    const vals = [_]u64{ 0, 1, 127, 239, 240, 241, 255, 2287, 2288, 16384, 264431, 264432, 0xffff_ffff, 0x0123_4567_89ab_cdef };
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(gpa);

    for (vals) |v| {
        buf.clearRetainingCapacity();
        try encodeVarint(&buf, gpa, v);
        var pos: usize = 0;
        const decoded = try decodeVarint(buf.items, &pos);
        try std.testing.expectEqual(v, decoded);
        try std.testing.expectEqual(buf.items.len, pos);
    }

    const typed_vals = [_]TypedValue{
        .null_val,
        .{ .boolean = false },
        .{ .boolean = true },
        .{ .int32 = -42 },
        .{ .uint32 = 403 },
        .{ .int64 = -9_000_000_000 },
        .{ .uint64 = 12_345_678_901 },
        .{ .ipv4 = .{ 198, 51, 100, 7 } },
        .{ .ipv6 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } },
        .{ .string = "zig-waf-spoe" },
        .{ .binary = "\x00\x01\xfe\xff" },
    };
    for (typed_vals) |tv| {
        buf.clearRetainingCapacity();
        try encodeTypedValue(&buf, gpa, tv);
        var pos: usize = 0;
        const dec = try decodeTypedValue(buf.items, &pos);
        try std.testing.expectEqual(buf.items.len, pos);
        try std.testing.expectEqual(std.meta.activeTag(tv), std.meta.activeTag(dec));
    }
}

test "spoe handshake, pipelined fragmentation, WAF deny/allow actions, timeouts, and reconnect" {
    const gpa = std.testing.allocator;
    const plan_mod = @import("plan.zig");
    const seclang = @import("seclang/root.zig");

    const rules_src =
        \\SecRuleEngine On
        \\SecRule ARGS:q "@contains attack" "id:47001,phase:1,deny,status:403"
        \\
    ;
    var parsed = try seclang.parser.parseBytes(gpa, "spoe.conf", rules_src, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const compiled = try plan_mod.compile(gpa, &parsed.registry, &documents, .{});
    defer compiled.deinit();

    var builder = engine.Waf.Builder.init(gpa);
    builder.setRetainedPlan(compiled);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    var session = Session.init(gpa, waf, .{
        .max_frame_size = 16384,
        .idle_timeout_ns = 1000,
        .processing_timeout_ns = 500,
    }, 100);
    defer session.deinit();

    // 1. HAPROXY_HELLO -> AGENT_HELLO
    var hello_payload: std.ArrayList(u8) = .empty;
    defer hello_payload.deinit(gpa);
    try encodeKeyValue(&hello_payload, gpa, .{ .key = "supported-versions", .value = .{ .string = "2.0" } });
    try encodeKeyValue(&hello_payload, gpa, .{ .key = "max-frame-size", .value = .{ .uint32 = 8192 } });
    try encodeKeyValue(&hello_payload, gpa, .{ .key = "capabilities", .value = .{ .string = "fragmentation,pipelining" } });

    var reply: std.ArrayList(u8) = .empty;
    defer reply.deinit(gpa);
    const hello_res = try session.handleFrame(.{
        .frame_type = .haproxy_hello,
        .flags = FrameFlags.fin,
        .stream_id = 0,
        .frame_id = 0,
        .payload = hello_payload.items,
    }, 110, &reply);
    try std.testing.expect(!hello_res.should_close);
    try std.testing.expect(session.handshake_done);
    try std.testing.expectEqual(@as(u32, 8192), session.negotiated_frame_size);
    try std.testing.expect(session.peer_fragmentation);
    try std.testing.expect(session.peer_pipelining);

    const decoded_hello = (try decodeFrame(reply.items, 16384)).?;
    try std.testing.expectEqual(FrameType.agent_hello, decoded_hello.frame.frame_type);

    // 2. Build two NOTIFY payloads (stream 1 = attack -> deny 403, stream 2 = benign -> allow 200)
    //    and deliver them interleaved as fragmented frames (pipelining + fragmentation!).
    var attack_notify: std.ArrayList(u8) = .empty;
    defer attack_notify.deinit(gpa);
    try encodeString(&attack_notify, gpa, "zig-waf-req");
    try attack_notify.append(gpa, 6);
    try encodeKeyValue(&attack_notify, gpa, .{ .key = "id", .value = .{ .string = "tx-attack-1" } });
    try encodeKeyValue(&attack_notify, gpa, .{ .key = "src-ip", .value = .{ .ipv4 = .{ 203, 0, 113, 9 } } });
    try encodeKeyValue(&attack_notify, gpa, .{ .key = "method", .value = .{ .string = "GET" } });
    try encodeKeyValue(&attack_notify, gpa, .{ .key = "path", .value = .{ .string = "/search" } });
    try encodeKeyValue(&attack_notify, gpa, .{ .key = "query", .value = .{ .string = "q=attack-payload" } });
    try encodeKeyValue(&attack_notify, gpa, .{ .key = "headers", .value = .{ .string = "Host: example.test\r\n" } });

    var benign_notify: std.ArrayList(u8) = .empty;
    defer benign_notify.deinit(gpa);
    try encodeString(&benign_notify, gpa, "zig-waf-req");
    try benign_notify.append(gpa, 4);
    try encodeKeyValue(&benign_notify, gpa, .{ .key = "id", .value = .{ .string = "tx-ok-2" } });
    try encodeKeyValue(&benign_notify, gpa, .{ .key = "method", .value = .{ .string = "GET" } });
    try encodeKeyValue(&benign_notify, gpa, .{ .key = "path", .value = .{ .string = "/health" } });
    try encodeKeyValue(&benign_notify, gpa, .{ .key = "query", .value = .{ .string = "q=clean" } });

    // Interleave: stream 1 frag 1, stream 2 frag 1, stream 2 frag 2 (FIN), stream 1 frag 2 (FIN).
    reply.clearRetainingCapacity();
    const s1_mid = attack_notify.items.len / 2;
    const s2_mid = benign_notify.items.len / 2;
    _ = try session.handleFrame(.{ .frame_type = .notify, .flags = 0, .stream_id = 1, .frame_id = 1, .payload = attack_notify.items[0..s1_mid] }, 120, &reply);
    _ = try session.handleFrame(.{ .frame_type = .notify, .flags = 0, .stream_id = 2, .frame_id = 1, .payload = benign_notify.items[0..s2_mid] }, 121, &reply);
    try std.testing.expectEqual(@as(usize, 0), reply.items.len);

    // Finish stream 2 first (benign -> allow 200).
    _ = try session.handleFrame(.{ .frame_type = .notify, .flags = FrameFlags.fin, .stream_id = 2, .frame_id = 1, .payload = benign_notify.items[s2_mid..] }, 122, &reply);
    const ack2 = (try decodeFrame(reply.items, 16384)).?;
    try std.testing.expectEqual(FrameType.ack, ack2.frame.frame_type);
    try std.testing.expectEqual(@as(u64, 2), ack2.frame.stream_id);
    try std.testing.expect(std.mem.indexOf(u8, ack2.frame.payload, "allow") != null);

    // Finish stream 1 next (attack -> deny 403, rule 47001).
    reply.clearRetainingCapacity();
    _ = try session.handleFrame(.{ .frame_type = .notify, .flags = FrameFlags.fin, .stream_id = 1, .frame_id = 1, .payload = attack_notify.items[s1_mid..] }, 123, &reply);
    const ack1 = (try decodeFrame(reply.items, 16384)).?;
    try std.testing.expectEqual(FrameType.ack, ack1.frame.frame_type);
    try std.testing.expectEqual(@as(u64, 1), ack1.frame.stream_id);
    try std.testing.expect(std.mem.indexOf(u8, ack1.frame.payload, "deny") != null);

    // 3. Fragment ABORT + stale fragment timeout + idle timeout + reconnect backoff.
    _ = try session.handleFrame(.{ .frame_type = .notify, .flags = 0, .stream_id = 9, .frame_id = 1, .payload = "partial" }, 130, &reply);
    try std.testing.expectEqual(@as(usize, 1), session.fragments.items.len);
    _ = try session.handleFrame(.{ .frame_type = .notify, .flags = FrameFlags.abort, .stream_id = 9, .frame_id = 1, .payload = "" }, 131, &reply);
    try std.testing.expectEqual(@as(usize, 0), session.fragments.items.len);

    _ = try session.handleFrame(.{ .frame_type = .notify, .flags = 0, .stream_id = 10, .frame_id = 1, .payload = "stale" }, 140, &reply);
    try std.testing.expectEqual(@as(usize, 1), session.expireStaleFragments(700));
    try std.testing.expect(session.isIdleTimedOut(1200));

    var rp: ReconnectPolicy = .{ .initial_delay_ms = 100, .max_delay_ms = 500, .max_attempts = 4 };
    try std.testing.expectEqual(@as(?u64, 100), rp.nextDelayMs());
    try std.testing.expectEqual(@as(?u64, 200), rp.nextDelayMs());
    try std.testing.expectEqual(@as(?u64, 400), rp.nextDelayMs());
    try std.testing.expectEqual(@as(?u64, 500), rp.nextDelayMs());
    try std.testing.expectEqual(@as(?u64, null), rp.nextDelayMs());
    rp.reset();
    try std.testing.expectEqual(@as(?u64, 100), rp.nextDelayMs());

    // 4. HAPROXY_DISCON -> AGENT_DISCON + close.
    reply.clearRetainingCapacity();
    const discon_res = try session.handleFrame(.{ .frame_type = .haproxy_discon, .flags = FrameFlags.fin, .stream_id = 0, .frame_id = 0, .payload = "" }, 150, &reply);
    try std.testing.expect(discon_res.should_close);
    const ack_discon = (try decodeFrame(reply.items, 16384)).?;
    try std.testing.expectEqual(FrameType.agent_discon, ack_discon.frame.frame_type);
}
