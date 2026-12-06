//! Caddy v2 HTTP middleware connector runtime (WAF-45).
//!
//! Provides the core request/response streaming interceptor, Caddyfile handler-ordering contract
//! (`order zig_waf before reverse_proxy`), atomic hot-reload via `engine.Runtime`, and C ABI
//! lifecycle semantics paired with the Go/CGO Caddy module in `connectors/caddy/`.
const std = @import("std");
const engine = @import("engine.zig");
const plan_mod = @import("plan.zig");
const seclang = @import("seclang/root.zig");

const Allocator = std.mem.Allocator;

pub const directive_name = "zig_waf";
pub const default_order_before = "reverse_proxy";
pub const default_stream_limit: usize = 2 * 1024 * 1024;

pub const HandlerOrder = struct {
    directive: []const u8 = directive_name,
    before: []const u8 = default_order_before,

    /// Verify that `zig_waf` executes ahead of `reverse_proxy` (or the configured anchor) in a
    /// Caddy handler chain.
    pub fn validateChain(self: HandlerOrder, handlers: []const []const u8) bool {
        var self_pos: ?usize = null;
        var before_pos: ?usize = null;
        for (handlers, 0..) |name, idx| {
            if (std.mem.eql(u8, name, self.directive)) self_pos = idx;
            if (std.mem.eql(u8, name, self.before)) before_pos = idx;
        }
        const sp = self_pos orelse return false;
        if (before_pos) |bp| return sp < bp;
        return true;
    }
};

pub const CaddyConfig = struct {
    mode: engine.Mode = .enabled,
    order: HandlerOrder = .{},
    max_request_body_bytes: usize = default_stream_limit,
    max_response_body_bytes: usize = default_stream_limit,
    inspect_response_body: bool = true,
};

pub const HeaderPair = struct {
    name: []const u8,
    value: []const u8,
};

pub const InterceptionResult = struct {
    interrupted: bool = false,
    status: u16 = 200,
    action: ?engine.Intervention.Action = null,
    rule_id: ?u32 = null,
    enforced: bool = false,
    request_bytes: usize = 0,
    response_bytes: usize = 0,
};

/// Hot-reloadable Caddy HTTP handler instance backed by `engine.Runtime`.
pub const CaddyHandler = struct {
    allocator: Allocator,
    runtime: *engine.Runtime,
    config: CaddyConfig,
    generation: std.atomic.Value(u64) = .init(1),
    retired: std.ArrayList(engine.RetiredGeneration) = .empty,

    pub fn init(allocator: Allocator, config: CaddyConfig, rules_src: []const u8) !CaddyHandler {
        const waf = try compileWaf(allocator, config, rules_src);
        errdefer waf.deinit() catch {};
        const rt = try engine.Runtime.init(allocator, waf);
        return .{
            .allocator = allocator,
            .runtime = rt,
            .config = config,
        };
    }

    pub fn deinit(self: *CaddyHandler) void {
        _ = self.reclaimRetired();
        for (self.retired.items) |*r| r.tryReclaim() catch {};
        self.retired.deinit(self.allocator);
        self.runtime.deinit() catch {};
    }

    pub fn reload(self: *CaddyHandler, new_config: CaddyConfig, new_rules_src: []const u8) !u64 {
        const next_waf = try compileWaf(self.allocator, new_config, new_rules_src);
        errdefer next_waf.deinit() catch {};
        const retired_gen = try self.runtime.reload(next_waf);
        self.config = new_config;
        try self.retired.append(self.allocator, retired_gen);
        _ = self.reclaimRetired();
        return self.generation.fetchAdd(1, .acq_rel) + 1;
    }

    pub fn reclaimRetired(self: *CaddyHandler) usize {
        var count: usize = 0;
        var i: usize = 0;
        while (i < self.retired.items.len) {
            if (self.retired.items[i].tryReclaim()) |_| {
                _ = self.retired.swapRemove(i);
                count += 1;
            } else |_| {
                i += 1;
            }
        }
        return count;
    }

    pub fn openStream(self: *CaddyHandler) !StreamContext {
        return .{
            .allocator = self.allocator,
            .tx = try self.runtime.newTransaction(),
            .config = self.config,
        };
    }
};

/// Per-request streaming request/response interceptor used by Caddy's `ServeHTTP`.
pub const StreamContext = struct {
    allocator: Allocator,
    tx: engine.Transaction,
    config: CaddyConfig,
    result: InterceptionResult = .{},
    logged: bool = false,

    pub fn deinit(self: *StreamContext) void {
        if (!self.logged) {
            self.tx.processLogging() catch {};
            _ = self.tx.evaluatePhase(self.allocator, .logging) catch {};
            self.logged = true;
        }
        self.tx.deinit();
    }

    pub fn onRequestHeaders(
        self: *StreamContext,
        client_addr: []const u8,
        client_port: u16,
        server_addr: []const u8,
        server_port: u16,
        method: []const u8,
        uri: []const u8,
        protocol: []const u8,
        headers: []const HeaderPair,
    ) !bool {
        try self.tx.processConnection(
            client_addr,
            if (client_port == 0) 1 else client_port,
            server_addr,
            if (server_port == 0) 80 else server_port,
        );
        try self.tx.processUri(uri, method, protocol);
        for (headers) |h| self.tx.addRequestHeader(h.name, h.value) catch {};
        try self.tx.processRequestHeaders();
        _ = self.tx.evaluatePhase(self.allocator, .request_headers) catch {};
        return self.captureIntervention();
    }

    pub fn feedRequestBodyChunk(self: *StreamContext, chunk: []const u8) !bool {
        if (self.result.request_bytes + chunk.len > self.config.max_request_body_bytes) {
            self.result.interrupted = self.config.mode == .enabled;
            self.result.status = 413;
            self.result.action = .deny;
            self.result.enforced = self.config.mode == .enabled;
            return self.result.interrupted;
        }
        if (chunk.len > 0) {
            self.tx.writeRequestBody(chunk) catch {};
            self.result.request_bytes += chunk.len;
        }
        return false;
    }

    pub fn finishRequestBody(self: *StreamContext) !bool {
        try self.tx.processRequestBody();
        _ = self.tx.evaluatePhase(self.allocator, .request_body) catch {};
        return self.captureIntervention();
    }

    pub fn onResponseHeaders(self: *StreamContext, status: u16, protocol: []const u8, headers: []const HeaderPair) !bool {
        self.result.status = status;
        for (headers) |h| self.tx.addResponseHeader(h.name, h.value) catch {};
        try self.tx.processResponseHeaders(status, protocol);
        _ = self.tx.evaluatePhase(self.allocator, .response_headers) catch {};
        return self.captureIntervention();
    }

    pub fn feedResponseBodyChunk(self: *StreamContext, chunk: []const u8) void {
        if (!self.config.inspect_response_body) return;
        if (self.result.response_bytes + chunk.len > self.config.max_response_body_bytes) return;
        if (chunk.len > 0) {
            self.tx.writeResponseBody(chunk) catch {};
            self.result.response_bytes += chunk.len;
        }
    }

    pub fn finishResponseBody(self: *StreamContext) !bool {
        try self.tx.processResponseBody();
        _ = self.tx.evaluatePhase(self.allocator, .response_body) catch {};
        return self.captureIntervention();
    }

    fn captureIntervention(self: *StreamContext) bool {
        const it = (self.tx.intervention() catch null) orelse return false;
        self.result.action = it.action;
        self.result.rule_id = it.rule_id;
        self.result.enforced = it.enforced;
        if (it.enforced) {
            self.result.interrupted = true;
            self.result.status = if (it.status != 0) it.status else 403;
            return true;
        }
        return false;
    }
};

fn compileWaf(allocator: Allocator, config: CaddyConfig, rules_src: []const u8) !*engine.Waf {
    var builder = engine.Waf.Builder.init(allocator);
    builder.config.mode = config.mode;
    builder.config.limits.max_request_body_bytes = config.max_request_body_bytes;
    builder.config.limits.max_response_body_bytes = config.max_response_body_bytes;

    if (rules_src.len > 0) {
        var parsed = try seclang.parser.parseBytes(allocator, "caddy-zig-waf.conf", rules_src, .{}, .{});
        defer parsed.deinit();
        var docs = [_]seclang.parser.Document{parsed.document};
        const compiled = try plan_mod.compile(allocator, &parsed.registry, &docs, .{});
        return builder.buildTransferringPlan(compiled);
    }
    return builder.build();
}

// =================================================================================================
// Tests
// =================================================================================================

test "caddy connector: handler ordering, request/response streaming interception, and hot reload" {
    const gpa = std.testing.allocator;

    const order: HandlerOrder = .{};
    try std.testing.expect(order.validateChain(&.{ "encode", "zig_waf", "reverse_proxy" }));
    try std.testing.expect(!order.validateChain(&.{ "reverse_proxy", "zig_waf" }));

    const rules_v1 =
        \\SecRuleEngine On
        \\SecRequestBodyAccess On
        \\SecResponseBodyAccess On
        \\SecRule REQUEST_HEADERS:X-Block "@streq yes" "id:45001,phase:1,deny,status:403"
        \\SecRule REQUEST_BODY "@contains secret-leak" "id:45002,phase:2,deny,status:400"
        \\SecRule RESPONSE_BODY "@contains internal-stacktrace" "id:45003,phase:4,deny,status:502"
        \\
    ;
    var handler = try CaddyHandler.init(gpa, .{ .max_request_body_bytes = 256 }, rules_v1);
    defer handler.deinit();

    // 1. Phase 1 request header interception.
    {
        var sc = try handler.openStream();
        defer sc.deinit();
        const blocked = try sc.onRequestHeaders("198.51.100.2", 5000, "198.51.100.1", 443, "GET", "/api", "HTTP/1.1", &.{
            .{ .name = "X-Block", .value = "yes" },
        });
        try std.testing.expect(blocked);
        try std.testing.expectEqual(@as(u16, 403), sc.result.status);
        try std.testing.expectEqual(@as(?u32, 45001), sc.result.rule_id);
    }

    // 2. Phase 2 streaming request body interception across chunks.
    {
        var sc = try handler.openStream();
        defer sc.deinit();
        try std.testing.expect(!try sc.onRequestHeaders("198.51.100.2", 5001, "198.51.100.1", 443, "POST", "/submit", "HTTP/1.1", &.{
            .{ .name = "Content-Type", .value = "text/plain" },
        }));
        try std.testing.expect(!try sc.feedRequestBodyChunk("chunk1 "));
        try std.testing.expect(!try sc.feedRequestBodyChunk("secret-leak"));
        try std.testing.expect(try sc.finishRequestBody());
        try std.testing.expectEqual(@as(u16, 400), sc.result.status);
        try std.testing.expectEqual(@as(?u32, 45002), sc.result.rule_id);
    }

    // 3. Phase 4 streaming response body interception.
    {
        var sc = try handler.openStream();
        defer sc.deinit();
        try std.testing.expect(!try sc.onRequestHeaders("198.51.100.2", 5002, "198.51.100.1", 443, "GET", "/ok", "HTTP/1.1", &.{}));
        try std.testing.expect(!try sc.finishRequestBody());
        try std.testing.expect(!try sc.onResponseHeaders(200, "HTTP/1.1", &.{
            .{ .name = "Content-Type", .value = "text/plain" },
        }));
        sc.feedResponseBodyChunk("error: internal-stacktrace at line 9");
        try std.testing.expect(try sc.finishResponseBody());
        try std.testing.expectEqual(@as(u16, 502), sc.result.status);
        try std.testing.expectEqual(@as(?u32, 45003), sc.result.rule_id);
    }

    // 4. Atomic hot reload to detection-only mode (non-enforcing).
    const gen2 = try handler.reload(
        .{ .mode = .detection_only },
        "SecRule ARGS:probe \"@streq 1\" \"id:45010,phase:1,deny,status:403\"\n",
    );
    try std.testing.expectEqual(@as(u64, 2), gen2);
    {
        var sc = try handler.openStream();
        defer sc.deinit();
        const interrupted = try sc.onRequestHeaders("198.51.100.2", 5003, "198.51.100.1", 443, "GET", "/?probe=1", "HTTP/1.1", &.{});
        try std.testing.expect(!interrupted);
        try std.testing.expect(!sc.result.enforced);
        try std.testing.expectEqual(@as(?u32, 45010), sc.result.rule_id);
    }
}
