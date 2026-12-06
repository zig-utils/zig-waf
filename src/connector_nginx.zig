//! Nginx dynamic-module connector runtime and configuration hierarchy (WAF-44).
//!
//! Mirrors Nginx's `http -> server -> location` configuration inheritance and drives
//! `engine.Runtime` with zero UI, PostgreSQL, or blocking audit I/O on the request path:
//! - Inherited and per-location overrides (`enabled`, `mode`, `rules_files`, `inline_rules`,
//!   `remote_rules`, `transaction_id`, request/response body buffer limits).
//! - Atomic hot-reload via `engine.Runtime.reload` while pinning in-flight requests to their
//!   active generation and reclaiming drained generations.
//! - Deterministic transaction ID generation and propagation, bounded request/response body
//!   buffering, and 5-phase intervention translation to Nginx HTTP status codes.
const std = @import("std");
const engine = @import("engine.zig");
const plan_mod = @import("plan.zig");
const seclang = @import("seclang/root.zig");

const Allocator = std.mem.Allocator;

pub const default_tx_id_header = "X-Zig-Waf-Transaction-Id";
pub const default_body_limit: usize = 1024 * 1024;

pub const RemoteRuleSource = struct {
    url: []const u8,
    key: []const u8 = "",
    fail_open: bool = false,
};

/// Nginx directive block (`http`, `server`, or `location`). Null fields inherit from parent.
pub const LocationConfig = struct {
    enabled: ?bool = null,
    mode: ?engine.Mode = null,
    transaction_id_header: ?[]const u8 = null,
    request_body_buffer_limit: ?usize = null,
    response_body_buffer_limit: ?usize = null,
    rules_files: []const []const u8 = &.{},
    inline_rules: []const []const u8 = &.{},
    remote_rules: []const RemoteRuleSource = &.{},
    inherit_rules: bool = true,
};

/// Merged effective configuration for a specific Nginx location.
pub const MergedLocationConfig = struct {
    enabled: bool = false,
    mode: engine.Mode = .enabled,
    transaction_id_header: []const u8 = default_tx_id_header,
    request_body_buffer_limit: usize = default_body_limit,
    response_body_buffer_limit: usize = default_body_limit,
    rules_files: std.ArrayList([]const u8) = .empty,
    inline_rules: std.ArrayList([]const u8) = .empty,
    remote_rules: std.ArrayList(RemoteRuleSource) = .empty,

    pub fn deinit(self: *MergedLocationConfig, allocator: Allocator) void {
        self.rules_files.deinit(allocator);
        self.inline_rules.deinit(allocator);
        self.remote_rules.deinit(allocator);
    }

    /// Merge `parent` (`http` or `server`) with `child` (`server` or `location`), following Nginx
    /// `merge_loc_conf` semantics.
    pub fn merge(allocator: Allocator, parent: LocationConfig, child: LocationConfig) Allocator.Error!MergedLocationConfig {
        var out: MergedLocationConfig = .{
            .enabled = child.enabled orelse parent.enabled orelse false,
            .mode = child.mode orelse parent.mode orelse .enabled,
            .transaction_id_header = child.transaction_id_header orelse parent.transaction_id_header orelse default_tx_id_header,
            .request_body_buffer_limit = child.request_body_buffer_limit orelse parent.request_body_buffer_limit orelse default_body_limit,
            .response_body_buffer_limit = child.response_body_buffer_limit orelse parent.response_body_buffer_limit orelse default_body_limit,
        };
        errdefer out.deinit(allocator);

        if (child.inherit_rules) {
            try out.rules_files.appendSlice(allocator, parent.rules_files);
            try out.inline_rules.appendSlice(allocator, parent.inline_rules);
            try out.remote_rules.appendSlice(allocator, parent.remote_rules);
        }
        try out.rules_files.appendSlice(allocator, child.rules_files);
        try out.inline_rules.appendSlice(allocator, child.inline_rules);
        try out.remote_rules.appendSlice(allocator, child.remote_rules);
        return out;
    }
};

pub const Header = struct {
    name: []const u8,
    value: []const u8,
};

pub const NginxRequest = struct {
    client_addr: []const u8 = "127.0.0.1",
    client_port: u16 = 12345,
    server_addr: []const u8 = "127.0.0.1",
    server_port: u16 = 80,
    method: []const u8 = "GET",
    uri: []const u8 = "/",
    protocol: []const u8 = "HTTP/1.1",
    headers: []const Header = &.{},
    body_chunks: []const []const u8 = &.{},
    explicit_tx_id: ?[]const u8 = null,
};

pub const NginxResponse = struct {
    status: u16 = 200,
    protocol: []const u8 = "HTTP/1.1",
    headers: []const Header = &.{},
    body_chunks: []const []const u8 = &.{},
};

pub const NginxDecision = struct {
    blocked: bool = false,
    http_status: u16 = 200,
    action: ?engine.Intervention.Action = null,
    rule_id: ?u32 = null,
    enforced: bool = false,
    generation: u64 = 0,
    transaction_id: [32]u8 = @splat(0),
    transaction_id_len: usize = 0,
    request_bytes_buffered: usize = 0,
    response_bytes_buffered: usize = 0,

    pub fn txId(self: *const NginxDecision) []const u8 {
        return self.transaction_id[0..self.transaction_id_len];
    }
};

/// Hot-reloadable Nginx WAF location instance backed by `engine.Runtime`.
pub const NginxLocation = struct {
    allocator: Allocator,
    runtime: *engine.Runtime,
    config: MergedLocationConfig,
    generation: std.atomic.Value(u64) = .init(1),
    tx_counter: std.atomic.Value(u64) = .init(0),
    retired: std.ArrayList(engine.RetiredGeneration) = .empty,

    pub fn init(allocator: Allocator, config: MergedLocationConfig, rules_source: []const u8) !NginxLocation {
        const waf = try buildWafFromRules(allocator, config, rules_source);
        errdefer waf.deinit() catch {};
        const rt = try engine.Runtime.init(allocator, waf);
        return .{
            .allocator = allocator,
            .runtime = rt,
            .config = config,
        };
    }

    pub fn deinit(self: *NginxLocation) void {
        _ = self.reclaimRetired();
        for (self.retired.items) |*r| r.tryReclaim() catch {};
        self.retired.deinit(self.allocator);
        self.runtime.deinit() catch {};
        self.config.deinit(self.allocator);
    }

    /// Atomically reload the compiled rule generation without interrupting in-flight transactions.
    pub fn reload(self: *NginxLocation, new_rules_source: []const u8) !u64 {
        const next_waf = try buildWafFromRules(self.allocator, self.config, new_rules_source);
        errdefer next_waf.deinit() catch {};
        const retired_gen = try self.runtime.reload(next_waf);
        try self.retired.append(self.allocator, retired_gen);
        _ = self.reclaimRetired();
        return self.generation.fetchAdd(1, .acq_rel) + 1;
    }

    /// Reclaim any retired generations whose in-flight transactions have completed.
    pub fn reclaimRetired(self: *NginxLocation) usize {
        var reclaimed: usize = 0;
        var i: usize = 0;
        while (i < self.retired.items.len) {
            if (self.retired.items[i].tryReclaim()) |_| {
                _ = self.retired.swapRemove(i);
                reclaimed += 1;
            } else |_| {
                i += 1;
            }
        }
        return reclaimed;
    }

    /// Open a pinned transaction handle (allows callers and tests to hold an active transaction
    /// across a hot reload).
    pub fn beginTransaction(self: *NginxLocation) !engine.Transaction {
        return self.runtime.newTransaction();
    }

    /// Evaluate a full Nginx request (and optional upstream response) through all 5 WAF phases.
    pub fn handle(self: *NginxLocation, req: NginxRequest, maybe_res: ?NginxResponse) !NginxDecision {
        var decision: NginxDecision = .{
            .generation = self.generation.load(.acquire),
        };
        const seq = self.tx_counter.fetchAdd(1, .monotonic) + 1;
        if (req.explicit_tx_id) |id| {
            const n = @min(id.len, decision.transaction_id.len);
            @memcpy(decision.transaction_id[0..n], id[0..n]);
            decision.transaction_id_len = n;
        } else {
            const formatted = std.fmt.bufPrint(&decision.transaction_id, "ngx-{x:0>16}", .{seq}) catch "ngx-0";
            decision.transaction_id_len = formatted.len;
        }

        if (!self.config.enabled) return decision;

        var tx = try self.runtime.newTransaction();
        defer tx.deinit();

        const cport: u16 = if (req.client_port == 0) 1 else req.client_port;
        const sport: u16 = if (req.server_port == 0) 80 else req.server_port;
        try tx.processConnection(req.client_addr, cport, req.server_addr, sport);
        try tx.processUri(req.uri, req.method, req.protocol);

        for (req.headers) |hdr| {
            tx.addRequestHeader(hdr.name, hdr.value) catch {};
        }
        tx.addRequestHeader(self.config.transaction_id_header, decision.txId()) catch {};

        try tx.processRequestHeaders();
        _ = tx.evaluatePhase(self.allocator, .request_headers) catch {};
        if (applyIntervention(&decision, tx.intervention() catch null)) {
            tx.processLogging() catch {};
            _ = tx.evaluatePhase(self.allocator, .logging) catch {};
            return decision;
        }

        // Bounded request body buffering.
        for (req.body_chunks) |chunk| {
            if (decision.request_bytes_buffered + chunk.len > self.config.request_body_buffer_limit) {
                decision.blocked = self.config.mode == .enabled;
                decision.http_status = 413;
                decision.action = .deny;
                decision.enforced = self.config.mode == .enabled;
                tx.processLogging() catch {};
                return decision;
            }
            if (chunk.len > 0) {
                tx.writeRequestBody(chunk) catch {};
                decision.request_bytes_buffered += chunk.len;
            }
        }
        try tx.processRequestBody();
        _ = tx.evaluatePhase(self.allocator, .request_body) catch {};
        if (applyIntervention(&decision, tx.intervention() catch null)) {
            tx.processLogging() catch {};
            _ = tx.evaluatePhase(self.allocator, .logging) catch {};
            return decision;
        }

        if (maybe_res) |res| {
            for (res.headers) |hdr| {
                tx.addResponseHeader(hdr.name, hdr.value) catch {};
            }
            try tx.processResponseHeaders(res.status, res.protocol);
            _ = tx.evaluatePhase(self.allocator, .response_headers) catch {};
            if (applyIntervention(&decision, tx.intervention() catch null)) {
                tx.processLogging() catch {};
                _ = tx.evaluatePhase(self.allocator, .logging) catch {};
                return decision;
            }

            for (res.body_chunks) |chunk| {
                if (decision.response_bytes_buffered + chunk.len > self.config.response_body_buffer_limit) {
                    break;
                }
                if (chunk.len > 0) {
                    tx.writeResponseBody(chunk) catch {};
                    decision.response_bytes_buffered += chunk.len;
                }
            }
            try tx.processResponseBody();
            _ = tx.evaluatePhase(self.allocator, .response_body) catch {};
            _ = applyIntervention(&decision, tx.intervention() catch null);
        }

        tx.processLogging() catch {};
        _ = tx.evaluatePhase(self.allocator, .logging) catch {};
        return decision;
    }

    fn applyIntervention(decision: *NginxDecision, maybe_it: ?engine.Intervention) bool {
        const it = maybe_it orelse return false;
        decision.action = it.action;
        decision.rule_id = it.rule_id;
        decision.enforced = it.enforced;
        if (it.enforced) {
            decision.blocked = true;
            decision.http_status = if (it.status != 0) it.status else 403;
            return true;
        }
        return false;
    }
};

fn buildWafFromRules(allocator: Allocator, config: MergedLocationConfig, extra_rules: []const u8) !*engine.Waf {
    var combined: std.ArrayList(u8) = .empty;
    defer combined.deinit(allocator);

    for (config.inline_rules.items) |rule| {
        try combined.appendSlice(allocator, rule);
        try combined.append(allocator, '\n');
    }
    if (extra_rules.len > 0) {
        try combined.appendSlice(allocator, extra_rules);
        try combined.append(allocator, '\n');
    }

    var builder = engine.Waf.Builder.init(allocator);
    builder.config.mode = config.mode;
    builder.config.limits.max_request_body_bytes = config.request_body_buffer_limit;
    builder.config.limits.max_response_body_bytes = config.response_body_buffer_limit;

    if (combined.items.len > 0) {
        var parsed = try seclang.parser.parseBytes(allocator, "nginx-zig-waf.conf", combined.items, .{}, .{});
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

test "nginx connector: config inheritance, per-location overrides, buffering, tx ids, and atomic hot reload" {
    const gpa = std.testing.allocator;

    const http_cfg: LocationConfig = .{
        .enabled = true,
        .mode = .enabled,
        .transaction_id_header = "X-Request-WAF-ID",
        .request_body_buffer_limit = 64,
        .rules_files = &.{"/etc/nginx/waf/base.conf"},
        .inline_rules = &.{"SecRule ARGS:q \"@contains sqli\" \"id:44001,phase:1,deny,status:403\""},
        .remote_rules = &.{.{ .url = "https://rules.example.test/crs.conf", .key = "k1" }},
    };
    const loc_cfg: LocationConfig = .{
        .inline_rules = &.{"SecRule REQUEST_BODY \"@contains badbody\" \"id:44002,phase:2,deny,status:406\""},
    };

    const merged = try MergedLocationConfig.merge(gpa, http_cfg, loc_cfg);
    try std.testing.expect(merged.enabled);
    try std.testing.expectEqualStrings("X-Request-WAF-ID", merged.transaction_id_header);
    try std.testing.expectEqual(@as(usize, 64), merged.request_body_buffer_limit);
    try std.testing.expectEqual(@as(usize, 1), merged.rules_files.items.len);
    try std.testing.expectEqual(@as(usize, 2), merged.inline_rules.items.len);
    try std.testing.expectEqual(@as(usize, 1), merged.remote_rules.items.len);

    var loc = try NginxLocation.init(gpa, merged, "SecRequestBodyAccess On\n");
    defer loc.deinit();

    // 1. Phase 1 inherited rule blocks SQLi and assigns deterministic transaction ID.
    const d1 = try loc.handle(.{ .uri = "/items?q=sqli-test", .method = "GET" }, null);
    try std.testing.expect(d1.blocked);
    try std.testing.expectEqual(@as(u16, 403), d1.http_status);
    try std.testing.expectEqual(@as(?u32, 44001), d1.rule_id);
    try std.testing.expect(std.mem.startsWith(u8, d1.txId(), "ngx-"));

    // 2. Phase 2 per-location body rule blocks chunked POST body.
    const d2 = try loc.handle(.{
        .uri = "/submit",
        .method = "POST",
        .headers = &.{.{ .name = "Content-Type", .value = "text/plain" }},
        .body_chunks = &.{ "hello ", "badbody", " tail" },
        .explicit_tx_id = "custom-tx-42",
    }, null);
    try std.testing.expect(d2.blocked);
    try std.testing.expectEqual(@as(u16, 406), d2.http_status);
    try std.testing.expectEqual(@as(?u32, 44002), d2.rule_id);
    try std.testing.expectEqualStrings("custom-tx-42", d2.txId());

    // 3. Body over configured request_body_buffer_limit (64B) is rejected with 413.
    const chunk_a: [40]u8 = @splat('a');
    const chunk_b: [40]u8 = @splat('b');
    const d_big = try loc.handle(.{
        .uri = "/upload",
        .method = "POST",
        .body_chunks = &.{ &chunk_a, &chunk_b },
    }, null);
    try std.testing.expect(d_big.blocked);
    try std.testing.expectEqual(@as(u16, 413), d_big.http_status);

    // 4. Atomic hot reload while an older transaction is pinned in flight.
    var in_flight = try loc.beginTransaction();
    const new_gen = try loc.reload("SecRule ARGS:v \"@streq v2block\" \"id:44009,phase:1,deny,status:451\"\n");
    try std.testing.expectEqual(@as(u64, 2), new_gen);
    try std.testing.expectEqual(@as(usize, 0), loc.reclaimRetired()); // pinned!

    const d_new = try loc.handle(.{ .uri = "/check?v=v2block" }, null);
    try std.testing.expect(d_new.blocked);
    try std.testing.expectEqual(@as(u16, 451), d_new.http_status);
    try std.testing.expectEqual(@as(?u32, 44009), d_new.rule_id);

    in_flight.deinit();
    try std.testing.expectEqual(@as(usize, 1), loc.reclaimRetired());
}
