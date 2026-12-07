//! zig-wafd: standalone inspection, health, and metrics daemon.
//!
//! Keeps the request path completely decoupled from UI, PostgreSQL, and
//! blocking audit I/O: rules compile into an immutable generation published
//! into `waf.Runtime`, `SIGHUP` atomically reloads from disk while pinning
//! in-flight requests to their generation, and `/healthz`, `/readyz`,
//! `/metrics`, and `/v1/inspect` serve bounded HTTP/1.1 requests.

const std = @import("std");
const waf = @import("waf");

const net = std.Io.net;

const max_config_bytes: usize = 32 * 1024 * 1024;
const max_request_bytes: usize = 64 * 1024;

pub const Options = struct {
    listen_host: []const u8 = "127.0.0.1",
    listen_port: u16 = 8080,
    rules_path: ?[]const u8 = null,
    check_only: bool = false,
    show_version: bool = false,
    show_help: bool = false,
};

pub const ParseError = error{
    MissingValue,
    InvalidListenAddress,
    UnknownFlag,
};

pub fn parseArgs(argv: []const []const u8) ParseError!Options {
    var opts: Options = .{};
    var i: usize = 0;
    while (i < argv.len) : (i += 1) {
        const arg = argv[i];
        if (std.mem.eql(u8, arg, "--listen")) {
            i += 1;
            if (i >= argv.len) return error.MissingValue;
            const host_port = try splitHostPort(argv[i]);
            opts.listen_host = host_port.host;
            opts.listen_port = host_port.port;
        } else if (std.mem.eql(u8, arg, "--rules")) {
            i += 1;
            if (i >= argv.len) return error.MissingValue;
            opts.rules_path = argv[i];
        } else if (std.mem.eql(u8, arg, "--check")) {
            opts.check_only = true;
        } else if (std.mem.eql(u8, arg, "--version") or std.mem.eql(u8, arg, "-V")) {
            opts.show_version = true;
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            opts.show_help = true;
        } else {
            return error.UnknownFlag;
        }
    }
    return opts;
}

const HostPort = struct {
    host: []const u8,
    port: u16,
};

pub fn splitHostPort(input: []const u8) ParseError!HostPort {
    if (input.len == 0) return error.InvalidListenAddress;
    if (input[0] == '[') {
        const close = std.mem.indexOfScalar(u8, input, ']') orelse return error.InvalidListenAddress;
        if (close + 2 > input.len or input[close + 1] != ':') return error.InvalidListenAddress;
        const port = std.fmt.parseInt(u16, input[close + 2 ..], 10) catch return error.InvalidListenAddress;
        if (port == 0) return error.InvalidListenAddress;
        return .{ .host = input[1..close], .port = port };
    }
    const colon = std.mem.lastIndexOfScalar(u8, input, ':') orelse return error.InvalidListenAddress;
    const host = input[0..colon];
    if (host.len == 0) return error.InvalidListenAddress;
    const port = std.fmt.parseInt(u16, input[colon + 1 ..], 10) catch return error.InvalidListenAddress;
    if (port == 0) return error.InvalidListenAddress;
    return .{ .host = host, .port = port };
}

const CompiledGeneration = struct {
    waf_instance: *waf.Waf,
    rule_count: usize,
};

fn buildGenerationFromBytes(allocator: std.mem.Allocator, io: std.Io, name: []const u8, bytes: []const u8) !CompiledGeneration {
    var parsed = try waf.seclang.parser.parseBytesOutcome(allocator, name, bytes, .{}, .{});
    defer parsed.deinit();
    const document = switch (parsed.outcome) {
        .diagnostic => |diag| {
            const rendered = waf.seclang.diagnostic.renderHuman(allocator, &parsed.registry, diag, .{}) catch null;
            if (rendered) |text| {
                defer allocator.free(text);
                std.debug.print("{s}", .{text});
            }
            return error.RuleParseFailed;
        },
        .document => |doc| doc,
    };
    var documents = [_]waf.seclang.parser.Document{document};
    const compiled = try waf.plan.compile(allocator, &parsed.registry, &documents, .{});
    defer compiled.deinit();
    const rule_count = compiled.rules.len;

    var builder = waf.engine.Builder.init(allocator);
    builder.setIo(io);
    builder.setRetainedPlan(compiled);
    const engine = try builder.build();
    return .{
        .waf_instance = engine,
        .rule_count = rule_count,
    };
}

fn loadGeneration(allocator: std.mem.Allocator, io: std.Io, rules_path: ?[]const u8) !CompiledGeneration {
    if (rules_path) |path| {
        const bytes = try std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(max_config_bytes));
        defer allocator.free(bytes);
        return buildGenerationFromBytes(allocator, io, path, bytes);
    }
    var builder = waf.engine.Builder.init(allocator);
    builder.setIo(io);
    const engine = try builder.build();
    return .{
        .waf_instance = engine,
        .rule_count = 0,
    };
}

pub const DaemonState = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    runtime: *waf.Runtime,
    rules_path: ?[]const u8,
    generation: std.atomic.Value(u64),
    rule_count: std.atomic.Value(usize),
    reload_failures: std.atomic.Value(u64),

    pub fn init(allocator: std.mem.Allocator, io: std.Io, rules_path: ?[]const u8) !DaemonState {
        const initial = try loadGeneration(allocator, io, rules_path);
        errdefer initial.waf_instance.deinit() catch {};
        const runtime = try waf.Runtime.init(allocator, initial.waf_instance);
        return .{
            .allocator = allocator,
            .io = io,
            .runtime = runtime,
            .rules_path = rules_path,
            .generation = std.atomic.Value(u64).init(1),
            .rule_count = std.atomic.Value(usize).init(initial.rule_count),
            .reload_failures = std.atomic.Value(u64).init(0),
        };
    }

    pub fn deinit(self: *DaemonState) void {
        self.runtime.deinit() catch {};
    }

    /// Compile a fresh generation from disk and swap it atomically into the
    /// runtime. If loading or compilation fails, the previous generation
    /// remains active so traffic is never interrupted.
    pub fn reloadFromDisk(self: *DaemonState) !u64 {
        const replacement = loadGeneration(self.allocator, self.io, self.rules_path) catch |err| {
            _ = self.reload_failures.fetchAdd(1, .monotonic);
            return err;
        };
        var retired = self.runtime.reload(replacement.waf_instance) catch |err| {
            replacement.waf_instance.deinit() catch {};
            _ = self.reload_failures.fetchAdd(1, .monotonic);
            return err;
        };
        const gen = self.generation.fetchAdd(1, .acq_rel) + 1;
        self.rule_count.store(replacement.rule_count, .release);
        // Drain any brief in-flight transactions pinned to the retired generation.
        var attempts: usize = 0;
        while (!retired.isReclaimed() and attempts < 1000) : (attempts += 1) {
            retired.tryReclaim() catch {
                std.Thread.yield() catch {};
                continue;
            };
        }
        return gen;
    }

    pub fn handleHttpRequest(self: *DaemonState, raw: []const u8, out: *std.ArrayList(u8)) !void {
        const line_end = std.mem.indexOf(u8, raw, "\r\n") orelse std.mem.indexOfScalar(u8, raw, '\n') orelse raw.len;
        var fields = std.mem.tokenizeScalar(u8, raw[0..line_end], ' ');
        const method = fields.next() orelse {
            try writeHttpResponse(self.allocator, out, 400, "Bad Request", "application/json", "{\"error\":\"malformed_request\"}\n");
            return;
        };
        const target = fields.next() orelse {
            try writeHttpResponse(self.allocator, out, 400, "Bad Request", "application/json", "{\"error\":\"malformed_request\"}\n");
            return;
        };

        const path_only = if (std.mem.indexOfScalar(u8, target, '?')) |q| target[0..q] else target;

        if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, path_only, "/healthz")) {
            var body_buf: [160]u8 = undefined;
            const body = std.fmt.bufPrint(&body_buf, "{{\"status\":\"ok\",\"version\":\"{s}\"}}\n", .{waf.version}) catch unreachable;
            try writeHttpResponse(self.allocator, out, 200, "OK", "application/json", body);
            return;
        }

        if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, path_only, "/readyz")) {
            var body_buf: [256]u8 = undefined;
            const body = std.fmt.bufPrint(&body_buf, "{{\"status\":\"ready\",\"generation\":{d},\"rules\":{d},\"reload_failures\":{d}}}\n", .{
                self.generation.load(.acquire),
                self.rule_count.load(.acquire),
                self.reload_failures.load(.monotonic),
            }) catch unreachable;
            try writeHttpResponse(self.allocator, out, 200, "OK", "application/json", body);
            return;
        }

        if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, path_only, "/metrics")) {
            const snap = self.runtime.metricsSnapshot() catch waf.metrics.Snapshot{};
            var metrics_buf: [waf.metrics.max_document_bytes]u8 = undefined;
            const rendered = waf.metrics.render(snap, &metrics_buf);
            try writeHttpResponse(self.allocator, out, 200, "OK", "text/plain; version=0.0.4; charset=utf-8", rendered);
            return;
        }

        if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, path_only, "/v1/inspect")) {
            try self.handleInspect(raw, out);
            return;
        }

        try writeHttpResponse(self.allocator, out, 404, "Not Found", "application/json", "{\"error\":\"not_found\"}\n");
    }

    fn handleInspect(self: *DaemonState, raw: []const u8, out: *std.ArrayList(u8)) !void {
        const sep = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse std.mem.indexOf(u8, raw, "\n\n") orelse {
            try writeHttpResponse(self.allocator, out, 400, "Bad Request", "application/json", "{\"error\":\"missing_body\"}\n");
            return;
        };
        const skip: usize = if (raw[sep] == '\r') 4 else 2;
        const body = raw[sep + skip ..];

        const InspectPayload = struct {
            method: []const u8 = "GET",
            uri: []const u8 = "/",
            client_ip: []const u8 = "127.0.0.1",
            client_port: u16 = 40000,
            body: []const u8 = "",
            content_type: []const u8 = "",
        };

        var parsed = std.json.parseFromSlice(InspectPayload, self.allocator, body, .{
            .ignore_unknown_fields = true,
        }) catch {
            try writeHttpResponse(self.allocator, out, 400, "Bad Request", "application/json", "{\"error\":\"invalid_json\"}\n");
            return;
        };
        defer parsed.deinit();

        var tx = self.runtime.newTransaction() catch {
            try writeHttpResponse(self.allocator, out, 503, "Service Unavailable", "application/json", "{\"error\":\"shutting_down\"}\n");
            return;
        };
        defer tx.deinit();

        const client_port: u16 = if (parsed.value.client_port == 0) 40000 else parsed.value.client_port;
        tx.processConnection(parsed.value.client_ip, client_port, "127.0.0.1", 8080) catch {
            try writeHttpResponse(self.allocator, out, 400, "Bad Request", "application/json", "{\"error\":\"invalid_client_address\"}\n");
            return;
        };
        tx.processUri(parsed.value.uri, parsed.value.method, "HTTP/1.1") catch {
            try writeHttpResponse(self.allocator, out, 400, "Bad Request", "application/json", "{\"error\":\"invalid_request\"}\n");
            return;
        };
        tx.addRequestHeader("Host", "localhost") catch {};
        if (parsed.value.content_type.len > 0) {
            tx.addRequestHeader("Content-Type", parsed.value.content_type) catch {};
        }
        if (parsed.value.body.len > 0) {
            var len_buf: [20]u8 = undefined;
            const len_str = std.fmt.bufPrint(&len_buf, "{d}", .{parsed.value.body.len}) catch unreachable;
            tx.addRequestHeader("Content-Length", len_str) catch {};
        }
        tx.processRequestHeaders() catch {};
        tx.evaluatePhase(self.allocator, .request_headers) catch {};

        var decision = tx.intervention() catch null;
        if (decision == null) {
            if (parsed.value.body.len > 0) {
                tx.writeRequestBody(parsed.value.body) catch {};
            }
            tx.processRequestBody() catch {};
            tx.evaluatePhase(self.allocator, .request_body) catch {};
            decision = tx.intervention() catch null;
        }

        var resp_buf: [256]u8 = undefined;
        if (decision) |inter| {
            const rule_id: u32 = inter.rule_id orelse 0;
            const resp = std.fmt.bufPrint(&resp_buf, "{{\"allowed\":false,\"status\":{d},\"rule_id\":{d}}}\n", .{
                inter.status,
                rule_id,
            }) catch unreachable;
            try writeHttpResponse(self.allocator, out, 200, "OK", "application/json", resp);
        } else {
            try writeHttpResponse(self.allocator, out, 200, "OK", "application/json", "{\"allowed\":true,\"status\":200,\"rule_id\":0}\n");
        }
    }
};

fn writeHttpResponse(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    status: u16,
    reason: []const u8,
    content_type: []const u8,
    body: []const u8,
) !void {
    try out.print(
        allocator,
        "HTTP/1.1 {d} {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n\r\n{s}",
        .{ status, reason, content_type, body.len, body },
    );
}

var reload_requested = std.atomic.Value(bool).init(false);
var shutdown_requested = std.atomic.Value(bool).init(false);

fn handleSignal(sig: std.posix.SIG) callconv(.c) void {
    switch (sig) {
        .HUP => reload_requested.store(true, .release),
        .TERM, .INT => shutdown_requested.store(true, .release),
        else => {},
    }
}

fn installSignalHandlers() void {
    if (@import("builtin").os.tag == .windows) return;
    const action: std.posix.Sigaction = .{
        .handler = .{ .handler = handleSignal },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(.HUP, &action, null);
    std.posix.sigaction(.TERM, &action, null);
    std.posix.sigaction(.INT, &action, null);
}

fn usage() void {
    std.debug.print(
        \\zig-wafd {s}: standalone inspection, health, and metrics daemon
        \\
        \\usage:
        \\  zig-wafd [--listen HOST:PORT] [--rules PATH] [--check]
        \\  zig-wafd --version
        \\  zig-wafd --help
        \\
        \\options:
        \\  --listen HOST:PORT   Bind address (default: 127.0.0.1:8080)
        \\  --rules PATH         SecLang configuration file to compile and enforce
        \\  --check              Validate configuration and exit without binding
        \\  --version, -V        Print daemon version
        \\  --help, -h           Show this help
        \\
        \\signals:
        \\  SIGHUP               Atomically reload rules from --rules
        \\  SIGTERM, SIGINT      Drain and shut down cleanly
        \\
    , .{waf.version});
}

fn serveClient(state: *DaemonState, stream: net.Stream) void {
    defer stream.close(state.io);

    var req_buf: [max_request_bytes]u8 = undefined;
    var read_total: usize = 0;
    while (read_total < req_buf.len) {
        var vec: [1][]u8 = .{req_buf[read_total..]};
        const n = stream.read(state.io, &vec) catch break;
        if (n == 0) break;
        read_total += n;
        if (std.mem.indexOf(u8, req_buf[0..read_total], "\r\n\r\n") != null or
            std.mem.indexOf(u8, req_buf[0..read_total], "\n\n") != null)
        {
            break;
        }
    }
    if (read_total == 0) return;

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(state.allocator);
    state.handleHttpRequest(req_buf[0..read_total], &out) catch return;

    var write_buf: [4096]u8 = undefined;
    var writer = stream.writer(state.io, &write_buf);
    writer.interface.writeAll(out.items) catch return;
    writer.interface.flush() catch return;
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    var raw_args: std.ArrayList([]const u8) = .empty;
    defer raw_args.deinit(gpa);
    var it = std.process.Args.Iterator.init(init.minimal.args);
    _ = it.next();
    while (it.next()) |arg| try raw_args.append(gpa, arg);

    const opts = parseArgs(raw_args.items) catch |err| {
        std.debug.print("zig-wafd: argument error: {t}\n\n", .{err});
        usage();
        std.process.exit(2);
    };

    if (opts.show_help) {
        usage();
        return;
    }
    if (opts.show_version) {
        std.debug.print("zig-wafd {s}\n", .{waf.version});
        return;
    }

    var state = DaemonState.init(gpa, io, opts.rules_path) catch |err| {
        std.debug.print("zig-wafd: startup failed: {t}\n", .{err});
        std.process.exit(1);
    };
    defer state.deinit();

    if (opts.check_only) {
        std.debug.print("zig-wafd: configuration ok (rules={d}, version={s})\n", .{
            state.rule_count.load(.acquire),
            waf.version,
        });
        return;
    }

    installSignalHandlers();

    var addr = net.IpAddress.parse(opts.listen_host, opts.listen_port) catch {
        std.debug.print("zig-wafd: invalid listen address {s}:{d}\n", .{ opts.listen_host, opts.listen_port });
        std.process.exit(2);
    };
    var server = addr.listen(io, .{ .reuse_address = true }) catch |err| {
        std.debug.print("zig-wafd: listen {s}:{d} failed: {t}\n", .{ opts.listen_host, opts.listen_port, err });
        std.process.exit(1);
    };
    defer server.deinit(io);

    std.debug.print("zig-wafd {s} listening on {s}:{d} (rules={d})\n", .{
        waf.version,
        opts.listen_host,
        opts.listen_port,
        state.rule_count.load(.acquire),
    });

    while (!shutdown_requested.load(.acquire)) {
        if (reload_requested.swap(false, .acq_rel)) {
            if (state.reloadFromDisk()) |gen| {
                std.debug.print("zig-wafd: reloaded rules generation={d} rules={d}\n", .{
                    gen,
                    state.rule_count.load(.acquire),
                });
            } else |err| {
                std.debug.print("zig-wafd: reload failed ({t}); keeping generation={d}\n", .{
                    err,
                    state.generation.load(.acquire),
                });
            }
        }
        const client = server.accept(io) catch |err| switch (err) {
            error.Canceled => break,
            else => {
                if (shutdown_requested.load(.acquire)) break;
                continue;
            },
        };
        serveClient(&state, client);
    }
}

test "parseArgs handles listen, rules, check, version, and errors" {
    const opts = try parseArgs(&.{ "--listen", "0.0.0.0:9090", "--rules", "/etc/zig-waf/rules.conf", "--check" });
    try std.testing.expectEqualStrings("0.0.0.0", opts.listen_host);
    try std.testing.expectEqual(@as(u16, 9090), opts.listen_port);
    try std.testing.expectEqualStrings("/etc/zig-waf/rules.conf", opts.rules_path.?);
    try std.testing.expect(opts.check_only);

    const ipv6 = try parseArgs(&.{ "--listen", "[::1]:8443" });
    try std.testing.expectEqualStrings("::1", ipv6.listen_host);
    try std.testing.expectEqual(@as(u16, 8443), ipv6.listen_port);

    try std.testing.expectError(error.InvalidListenAddress, parseArgs(&.{ "--listen", "badaddr" }));
    try std.testing.expectError(error.MissingValue, parseArgs(&.{"--rules"}));
    try std.testing.expectError(error.UnknownFlag, parseArgs(&.{"--nope"}));
}

test "daemon HTTP endpoints serve healthz, readyz, metrics, and inspect" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const rules =
        \\SecRuleEngine On
        \\SecRule ARGS:q "@contains attack" "id:1001,phase:1,deny,status:403,msg:'blocked'"
        \\
    ;
    const initial = try buildGenerationFromBytes(allocator, io, "test.conf", rules);
    const runtime = try waf.Runtime.init(allocator, initial.waf_instance);
    var state: DaemonState = .{
        .allocator = allocator,
        .io = io,
        .runtime = runtime,
        .rules_path = null,
        .generation = std.atomic.Value(u64).init(1),
        .rule_count = std.atomic.Value(usize).init(initial.rule_count),
        .reload_failures = std.atomic.Value(u64).init(0),
    };
    defer state.deinit();

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);

    try state.handleHttpRequest("GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n", &out);
    try std.testing.expect(std.mem.indexOf(u8, out.items, "200 OK") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.items, "\"status\":\"ok\"") != null);

    out.clearRetainingCapacity();
    try state.handleHttpRequest("GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n", &out);
    try std.testing.expect(std.mem.indexOf(u8, out.items, "\"status\":\"ready\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.items, "\"rules\":1") != null);

    out.clearRetainingCapacity();
    try state.handleHttpRequest(
        "POST /v1/inspect HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\r\n{\"method\":\"GET\",\"uri\":\"/?q=attack\"}",
        &out,
    );
    try std.testing.expect(std.mem.indexOf(u8, out.items, "\"allowed\":false") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.items, "\"rule_id\":1001") != null);

    out.clearRetainingCapacity();
    try state.handleHttpRequest(
        "POST /v1/inspect HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\r\n{\"method\":\"GET\",\"uri\":\"/?q=hello\"}",
        &out,
    );
    try std.testing.expect(std.mem.indexOf(u8, out.items, "\"allowed\":true") != null);

    out.clearRetainingCapacity();
    try state.handleHttpRequest("GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n", &out);
    try std.testing.expect(std.mem.indexOf(u8, out.items, "waf_transactions_total 2") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.items, "waf_interventions_total 1") != null);
}
