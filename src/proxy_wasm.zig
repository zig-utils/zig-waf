//! Envoy Proxy-WASM ABI v0.2.1 connector runtime (WAF-46).
//!
//! Portable core integration implementing the Proxy-WASM VM/Root/HTTP context lifecycle callbacks,
//! bounded request/response body streaming, local responses, Envoy metadata property updates,
//! live configuration reloads via `engine.Runtime`, and deterministic Envoy host-harness tests.
const std = @import("std");
const engine = @import("engine.zig");
const plan_mod = @import("plan.zig");
const seclang = @import("seclang/root.zig");

const Allocator = std.mem.Allocator;

pub const abi_version = "0.2.1";
pub const default_body_limit: usize = 1024 * 1024;

pub const Action = enum(u32) {
    continue_stream = 0,
    pause = 1,
};

pub const Status = enum(u32) {
    ok = 0,
    not_found = 1,
    bad_argument = 2,
    empty = 7,
    internal_failure = 10,
};

pub const HeaderPair = struct {
    name: []const u8,
    value: []const u8,
};

pub const LocalResponse = struct {
    status_code: u32,
    body: []const u8,
    grpc_status: i32 = -1,
};

/// Host-call vtable matching Proxy-WASM host imports (`proxy_send_local_response`, `proxy_set_property`).
pub const HostCalls = struct {
    ctx: *anyopaque,
    send_local_response: *const fn (ctx: *anyopaque, context_id: u32, resp: LocalResponse) void,
    set_property: *const fn (ctx: *anyopaque, context_id: u32, path: []const u8, value: []const u8) void,
};

pub const PluginConfig = struct {
    mode: engine.Mode = .enabled,
    max_request_body_bytes: usize = default_body_limit,
    max_response_body_bytes: usize = default_body_limit,
    deny_body: []const u8 = "Request blocked by zig-waf",
};

/// Proxy-WASM RootContext (`proxy_on_vm_start`, `proxy_on_configure`, HTTP stream factory).
pub const PluginRoot = struct {
    allocator: Allocator,
    runtime: ?*engine.Runtime = null,
    config: PluginConfig = .{},
    vm_started: bool = false,
    generation: std.atomic.Value(u64) = .init(0),
    retired: std.ArrayList(engine.RetiredGeneration) = .empty,

    pub fn init(allocator: Allocator) PluginRoot {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *PluginRoot) void {
        _ = self.reclaimRetired();
        for (self.retired.items) |*r| r.tryReclaim() catch {};
        self.retired.deinit(self.allocator);
        if (self.runtime) |rt| rt.deinit() catch {};
        self.runtime = null;
    }

    /// `proxy_on_vm_start`: initializes VM state.
    pub fn onVmStart(self: *PluginRoot) bool {
        self.vm_started = true;
        return true;
    }

    /// `proxy_on_configure`: compiles SecLang rules and atomically installs or updates the active
    /// `engine.Waf` generation via `engine.Runtime`.
    pub fn onConfigure(self: *PluginRoot, config: PluginConfig, rules_src: []const u8) !bool {
        const waf = try compileWaf(self.allocator, config, rules_src);
        errdefer waf.deinit() catch {};

        if (self.runtime) |rt| {
            const retired_gen = try rt.reload(waf);
            try self.retired.append(self.allocator, retired_gen);
            _ = self.reclaimRetired();
        } else {
            self.runtime = try engine.Runtime.init(self.allocator, waf);
        }
        self.config = config;
        _ = self.generation.fetchAdd(1, .acq_rel);
        return true;
    }

    pub fn reclaimRetired(self: *PluginRoot) usize {
        var n: usize = 0;
        var i: usize = 0;
        while (i < self.retired.items.len) {
            if (self.retired.items[i].tryReclaim()) |_| {
                _ = self.retired.swapRemove(i);
                n += 1;
            } else |_| {
                i += 1;
            }
        }
        return n;
    }

    /// `proxy_on_context_create`: creates an HTTP stream context pinned to the current generation.
    pub fn onContextCreate(self: *PluginRoot, context_id: u32, host: HostCalls) !HttpContext {
        const rt = self.runtime orelse return error.NotConfigured;
        return .{
            .allocator = self.allocator,
            .context_id = context_id,
            .host = host,
            .config = self.config,
            .tx = try rt.newTransaction(),
        };
    }
};

/// Proxy-WASM HTTP stream context (`proxy_on_request_headers` .. `proxy_on_delete`).
pub const HttpContext = struct {
    allocator: Allocator,
    context_id: u32,
    host: HostCalls,
    config: PluginConfig,
    tx: engine.Transaction,
    interrupted: bool = false,
    req_body_bytes: usize = 0,
    res_body_bytes: usize = 0,
    done: bool = false,

    pub fn onDelete(self: *HttpContext) void {
        if (!self.done) self.onLog();
        self.tx.deinit();
    }

    /// `proxy_on_request_headers`: maps Envoy `:method`, `:path`, `:authority`, `:scheme` and
    /// regular headers into `engine.Transaction` and evaluates Phase 1.
    pub fn onRequestHeaders(
        self: *HttpContext,
        headers: []const HeaderPair,
        client_addr: []const u8,
        end_of_stream: bool,
    ) !Action {
        var method: []const u8 = "GET";
        var path: []const u8 = "/";
        var authority: []const u8 = "";

        for (headers) |h| {
            if (std.mem.eql(u8, h.name, ":method")) {
                method = h.value;
            } else if (std.mem.eql(u8, h.name, ":path")) {
                path = h.value;
            } else if (std.mem.eql(u8, h.name, ":authority")) {
                authority = h.value;
            }
        }

        const caddr = if (client_addr.len > 0) client_addr else "127.0.0.1";
        try self.tx.processConnection(caddr, 1, "127.0.0.1", 80);
        try self.tx.processUri(path, method, "HTTP/2");

        if (authority.len > 0) {
            self.tx.addRequestHeader("Host", authority) catch {};
        }
        for (headers) |h| {
            if (h.name.len == 0 or h.name[0] == ':') continue;
            self.tx.addRequestHeader(h.name, h.value) catch {};
        }

        try self.tx.processRequestHeaders();
        _ = self.tx.evaluatePhase(self.allocator, .request_headers) catch {};
        if (self.handleIntervention()) return .pause;

        if (end_of_stream) {
            try self.tx.processRequestBody();
            _ = self.tx.evaluatePhase(self.allocator, .request_body) catch {};
            if (self.handleIntervention()) return .pause;
        }
        return .continue_stream;
    }

    /// `proxy_on_request_body`: bounded chunked request-body streaming into Phase 2.
    pub fn onRequestBody(self: *HttpContext, chunk: []const u8, end_of_stream: bool) !Action {
        if (self.interrupted) return .pause;
        if (self.req_body_bytes + chunk.len > self.config.max_request_body_bytes) {
            if (self.config.mode == .enabled) {
                self.interrupted = true;
                self.host.set_property(self.host.ctx, self.context_id, "zig_waf.action", "deny");
                self.host.send_local_response(self.host.ctx, self.context_id, .{
                    .status_code = 413,
                    .body = "Request body limit exceeded",
                });
                return .pause;
            }
            return .continue_stream;
        }
        if (chunk.len > 0) {
            self.tx.writeRequestBody(chunk) catch {};
            self.req_body_bytes += chunk.len;
        }
        if (!end_of_stream) return .pause; // buffer until EOS for Phase 2 decision
        try self.tx.processRequestBody();
        _ = self.tx.evaluatePhase(self.allocator, .request_body) catch {};
        if (self.handleIntervention()) return .pause;
        return .continue_stream;
    }

    /// `proxy_on_response_headers`: Phase 3 response header evaluation.
    pub fn onResponseHeaders(self: *HttpContext, status: u16, headers: []const HeaderPair, end_of_stream: bool) !Action {
        if (self.interrupted) return .pause;
        for (headers) |h| {
            if (h.name.len == 0 or h.name[0] == ':') continue;
            self.tx.addResponseHeader(h.name, h.value) catch {};
        }
        try self.tx.processResponseHeaders(status, "HTTP/2");
        _ = self.tx.evaluatePhase(self.allocator, .response_headers) catch {};
        if (self.handleIntervention()) return .pause;
        if (end_of_stream) {
            try self.tx.processResponseBody();
            _ = self.tx.evaluatePhase(self.allocator, .response_body) catch {};
            if (self.handleIntervention()) return .pause;
        }
        return .continue_stream;
    }

    /// `proxy_on_response_body`: bounded chunked response-body streaming into Phase 4.
    pub fn onResponseBody(self: *HttpContext, chunk: []const u8, end_of_stream: bool) !Action {
        if (self.interrupted) return .pause;
        if (self.res_body_bytes + chunk.len <= self.config.max_response_body_bytes and chunk.len > 0) {
            self.tx.writeResponseBody(chunk) catch {};
            self.res_body_bytes += chunk.len;
        }
        if (!end_of_stream) return .pause;
        try self.tx.processResponseBody();
        _ = self.tx.evaluatePhase(self.allocator, .response_body) catch {};
        if (self.handleIntervention()) return .pause;
        return .continue_stream;
    }

    /// `proxy_on_log` / `proxy_on_done`: finalizes Phase 5 logging once.
    pub fn onLog(self: *HttpContext) void {
        if (self.done) return;
        self.tx.processLogging() catch {};
        _ = self.tx.evaluatePhase(self.allocator, .logging) catch {};
        self.done = true;
    }

    fn handleIntervention(self: *HttpContext) bool {
        const it = (self.tx.intervention() catch null) orelse return false;
        const action_name: []const u8 = switch (it.action) {
            .deny => "deny",
            .redirect => "redirect",
            .drop => "drop",
            .pause => "pause",
            .proxy => "proxy",
        };
        self.host.set_property(self.host.ctx, self.context_id, "zig_waf.action", action_name);
        if (it.rule_id) |rid| {
            var buf: [16]u8 = undefined;
            const s = std.fmt.bufPrint(&buf, "{d}", .{rid}) catch "0";
            self.host.set_property(self.host.ctx, self.context_id, "zig_waf.rule_id", s);
        }
        if (it.enforced) {
            self.interrupted = true;
            self.host.send_local_response(self.host.ctx, self.context_id, .{
                .status_code = if (it.status != 0) it.status else 403,
                .body = self.config.deny_body,
            });
            return true;
        }
        return false;
    }
};

fn compileWaf(allocator: Allocator, config: PluginConfig, rules_src: []const u8) !*engine.Waf {
    var builder = engine.Waf.Builder.init(allocator);
    builder.config.mode = config.mode;
    builder.config.limits.max_request_body_bytes = config.max_request_body_bytes;
    builder.config.limits.max_response_body_bytes = config.max_response_body_bytes;
    if (rules_src.len > 0) {
        var parsed = try seclang.parser.parseBytes(allocator, "envoy-proxy-wasm.conf", rules_src, .{}, .{});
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

test "proxy-wasm connector: VM lifecycle, body streaming, local response, metadata, limits, and config reload" {
    const gpa = std.testing.allocator;

    const MockHost = struct {
        last_status: u32 = 0,
        local_responses: usize = 0,
        last_action: [32]u8 = @splat(0),
        last_action_len: usize = 0,
        last_rule: [16]u8 = @splat(0),
        last_rule_len: usize = 0,

        fn sendLocal(ctx: *anyopaque, _: u32, resp: LocalResponse) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.last_status = resp.status_code;
            self.local_responses += 1;
        }

        fn setProp(ctx: *anyopaque, _: u32, path: []const u8, value: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (std.mem.eql(u8, path, "zig_waf.action")) {
                const n = @min(value.len, self.last_action.len);
                @memcpy(self.last_action[0..n], value[0..n]);
                self.last_action_len = n;
            } else if (std.mem.eql(u8, path, "zig_waf.rule_id")) {
                const n = @min(value.len, self.last_rule.len);
                @memcpy(self.last_rule[0..n], value[0..n]);
                self.last_rule_len = n;
            }
        }
    };

    var mock: MockHost = .{};
    const host: HostCalls = .{
        .ctx = &mock,
        .send_local_response = MockHost.sendLocal,
        .set_property = MockHost.setProp,
    };

    var root = PluginRoot.init(gpa);
    defer root.deinit();
    try std.testing.expect(root.onVmStart());

    const rules_v1 =
        \\SecRuleEngine On
        \\SecRequestBodyAccess On
        \\SecRule ARGS:cmd "@contains rm" "id:46001,phase:1,deny,status:403"
        \\SecRule REQUEST_BODY "@contains pwn" "id:46002,phase:2,deny,status:422"
        \\
    ;
    try std.testing.expect(try root.onConfigure(.{ .max_request_body_bytes = 64 }, rules_v1));

    // 1. Phase 1 attack triggers local 403 response and Envoy metadata properties.
    {
        var ctx = try root.onContextCreate(1, host);
        defer ctx.onDelete();
        const act = try ctx.onRequestHeaders(&.{
            .{ .name = ":method", .value = "GET" },
            .{ .name = ":path", .value = "/run?cmd=rm-rf" },
            .{ .name = ":authority", .value = "api.example.test" },
        }, "198.51.100.4", true);
        try std.testing.expectEqual(Action.pause, act);
        try std.testing.expectEqual(@as(u32, 403), mock.last_status);
        try std.testing.expectEqualStrings("deny", mock.last_action[0..mock.last_action_len]);
        try std.testing.expectEqualStrings("46001", mock.last_rule[0..mock.last_rule_len]);
    }

    // 2. Streaming request body split across two chunks blocks on EOS with 422.
    {
        var ctx = try root.onContextCreate(2, host);
        defer ctx.onDelete();
        try std.testing.expectEqual(Action.continue_stream, try ctx.onRequestHeaders(&.{
            .{ .name = ":method", .value = "POST" },
            .{ .name = ":path", .value = "/ingest" },
            .{ .name = "content-type", .value = "text/plain" },
        }, "198.51.100.4", false));
        try std.testing.expectEqual(Action.pause, try ctx.onRequestBody("prefix-", false));
        try std.testing.expectEqual(Action.pause, try ctx.onRequestBody("pwn-suffix", true));
        try std.testing.expectEqual(@as(u32, 422), mock.last_status);
        try std.testing.expectEqualStrings("46002", mock.last_rule[0..mock.last_rule_len]);
    }

    // 3. Body limit exceeded returns local 413 response.
    {
        var ctx = try root.onContextCreate(3, host);
        defer ctx.onDelete();
        try std.testing.expectEqual(Action.continue_stream, try ctx.onRequestHeaders(&.{
            .{ .name = ":method", .value = "POST" },
            .{ .name = ":path", .value = "/upload" },
        }, "198.51.100.4", false));
        const big_chunk: [70]u8 = @splat('x');
        try std.testing.expectEqual(Action.pause, try ctx.onRequestBody(&big_chunk, true));
        try std.testing.expectEqual(@as(u32, 413), mock.last_status);
    }

    // 4. Live config update via onConfigure swaps rules atomically while older stream drains.
    var active = try root.onContextCreate(4, host);
    try std.testing.expect(try root.onConfigure(.{}, "SecRule ARGS:gen \"@streq two\" \"id:46009,phase:1,deny,status:451\"\n"));
    try std.testing.expectEqual(@as(u64, 2), root.generation.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), root.reclaimRetired());

    {
        var ctx2 = try root.onContextCreate(5, host);
        defer ctx2.onDelete();
        try std.testing.expectEqual(Action.pause, try ctx2.onRequestHeaders(&.{
            .{ .name = ":method", .value = "GET" },
            .{ .name = ":path", .value = "/v2?gen=two" },
        }, "198.51.100.5", true));
        try std.testing.expectEqual(@as(u32, 451), mock.last_status);
    }
    active.onDelete();
    try std.testing.expectEqual(@as(usize, 1), root.reclaimRetired());
}
