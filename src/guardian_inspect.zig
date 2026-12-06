//! In-process Guardian `@inspectFile guardian` operator (#76).
//!
//! Links `zig-anti-virus` (`zav`) directly into the host process when built with
//! `-Dguardian`, allowing `SecRule FILES_TMPNAMES "@inspectFile guardian" ...` to
//! scan spooled multipart uploads (or in-memory parts via `@inspectFile guardian:buffer`)
//! without a daemon round trip.
//!
//! Design properties:
//! - Shared thread-safe `zav.capi.core.EngineHandle` with atomic epoch-swap reloads.
//! - Per-thread `ScratchHandle` (zero per-scan heap allocation after worker warm-up).
//! - Explicit size (`max_file_bytes`, `max_scan_bytes`) and wall-clock time (`max_scan_ns`)
//!   budgets; exceeded budgets return `waf.plugin.Outcome.unavailable` so the WAF engine
//!   counts unanswered inspections (`tx.pluginUnavailableCount()`) instead of treating
//!   unscanned uploads as clean.

const std = @import("std");
const waf = @import("waf");
const zav = @import("zav");
const capi = zav.capi.core;

pub const Config = struct {
    /// Maximum single uploaded file or buffer size scanned in process (bytes).
    max_file_bytes: u64 = 16 * 1024 * 1024,
    /// Maximum total extracted bytes across archive/container layers.
    max_scan_bytes: u64 = 32 * 1024 * 1024,
    /// Maximum wall-clock duration allowed for an in-process scan (nanoseconds).
    max_scan_ns: u64 = 250 * std.time.ns_per_ms,
    /// Allow unsigned `.zavdb` databases (development and tests only).
    allow_unsigned_db: bool = false,
    /// Enable potentially unwanted application (PUA) detections.
    detect_pua: bool = false,
    /// Optional trusted Ed25519 public keys for signed `.zavdb` verification.
    trusted_keys: []const [32]u8 = &.{},
};

pub const Stats = struct {
    scans_total: u64,
    infected_total: u64,
    clean_total: u64,
    unavailable_budget_total: u64,
    unavailable_error_total: u64,
    reloads_total: u64,
};

const ThreadScratchSlot = struct {
    engine_ptr: usize = 0,
    scratch: ?*capi.ScratchHandle = null,

    fn getOrInit(self: *ThreadScratchSlot, gpa: std.mem.Allocator, engine: *capi.EngineHandle) !*capi.ScratchHandle {
        const ptr_val = @intFromPtr(engine);
        if (self.scratch) |existing| {
            if (self.engine_ptr == ptr_val) return existing;
            existing.deinit();
            self.scratch = null;
            self.engine_ptr = 0;
        }
        const created = try capi.ScratchHandle.init(gpa, engine);
        self.scratch = created;
        self.engine_ptr = ptr_val;
        return created;
    }

    fn reset(self: *ThreadScratchSlot) void {
        if (self.scratch) |existing| {
            existing.deinit();
            self.scratch = null;
            self.engine_ptr = 0;
        }
    }
};

threadlocal var tls_scratch: ThreadScratchSlot = .{};

/// Release the current thread's cached `zav` scratch handle. Call before worker
/// thread exit or at the end of a test using `std.testing.allocator`.
pub fn releaseThreadScratch() void {
    tls_scratch.reset();
}

pub const GuardianInspector = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    engine: *capi.EngineHandle,
    config: Config,

    scans_total: std.atomic.Value(u64) = .init(0),
    infected_total: std.atomic.Value(u64) = .init(0),
    clean_total: std.atomic.Value(u64) = .init(0),
    unavailable_budget_total: std.atomic.Value(u64) = .init(0),
    unavailable_error_total: std.atomic.Value(u64) = .init(0),
    reloads_total: std.atomic.Value(u64) = .init(0),

    pub fn init(gpa: std.mem.Allocator, io: std.Io, db_path: []const u8, config: Config) !GuardianInspector {
        if (config.max_file_bytes == 0 or config.max_scan_bytes == 0 or config.max_scan_ns == 0) {
            return error.InvalidBudget;
        }
        var open_opts: capi.OpenOpts = .{
            .flags = if (config.allow_unsigned_db) capi.OpenFlags.allow_unsigned else capi.OpenFlags.default,
            .max_file_size = config.max_file_bytes,
            .max_scan_size = config.max_scan_bytes,
            .detect_pua = if (config.detect_pua) 1 else 0,
        };
        if (config.trusted_keys.len > 0) {
            open_opts.trusted_keys = @ptrCast(config.trusted_keys.ptr);
            open_opts.trusted_key_count = @intCast(config.trusted_keys.len);
        }
        const engine = try capi.EngineHandle.open(gpa, io, db_path, &open_opts);
        return .{
            .gpa = gpa,
            .io = io,
            .engine = engine,
            .config = config,
        };
    }

    pub fn deinit(self: *GuardianInspector) void {
        // Release the current thread's cached scratch if it points at this engine.
        if (tls_scratch.engine_ptr == @intFromPtr(self.engine)) {
            tls_scratch.reset();
        }
        self.engine.release();
        self.* = undefined;
    }

    /// Atomically swap the active `.zavdb` snapshot without pausing in-flight scans.
    pub fn reload(self: *GuardianInspector, db_path: []const u8) !void {
        try self.engine.reload(db_path);
        _ = self.reloads_total.fetchAdd(1, .monotonic);
    }

    pub fn stats(self: *const GuardianInspector) Stats {
        return .{
            .scans_total = self.scans_total.load(.monotonic),
            .infected_total = self.infected_total.load(.monotonic),
            .clean_total = self.clean_total.load(.monotonic),
            .unavailable_budget_total = self.unavailable_budget_total.load(.monotonic),
            .unavailable_error_total = self.unavailable_error_total.load(.monotonic),
            .reloads_total = self.reloads_total.load(.monotonic),
        };
    }

    /// Expose this inspector as a `waf.plugin.Operator` for `@inspectFile`.
    pub fn operator(self: *GuardianInspector) waf.plugin.Operator {
        return .{
            .name = "inspectFile",
            .context = self,
            .evaluateFn = evaluate,
        };
    }

    fn scanFlags(self: *const GuardianInspector) u32 {
        return if (self.config.detect_pua) capi.ScanFlags.detect_pua else capi.ScanFlags.default;
    }

    /// Inspect a spooled file path against size and time budgets.
    pub fn inspectPath(self: *GuardianInspector, path: []const u8) waf.plugin.Outcome {
        _ = self.scans_total.fetchAdd(1, .monotonic);
        if (path.len == 0) {
            _ = self.unavailable_error_total.fetchAdd(1, .monotonic);
            return .unavailable;
        }

        const file = std.Io.Dir.cwd().openFile(self.io, path, .{}) catch {
            _ = self.unavailable_error_total.fetchAdd(1, .monotonic);
            return .unavailable;
        };
        defer file.close(self.io);

        const st = file.stat(self.io) catch {
            _ = self.unavailable_error_total.fetchAdd(1, .monotonic);
            return .unavailable;
        };
        if (st.kind != .file) {
            _ = self.unavailable_error_total.fetchAdd(1, .monotonic);
            return .unavailable;
        }
        if (st.size > self.config.max_file_bytes) {
            _ = self.unavailable_budget_total.fetchAdd(1, .monotonic);
            return .unavailable;
        }

        const scratch = tls_scratch.getOrInit(self.gpa, self.engine) catch {
            _ = self.unavailable_error_total.fetchAdd(1, .monotonic);
            return .unavailable;
        };

        const started_ns = std.Io.Clock.now(.awake, self.io).nanoseconds;
        var res: capi.Result = .{};
        const status = scratch.scanPath(path, self.scanFlags(), &res);
        const elapsed_ns = std.Io.Clock.now(.awake, self.io).nanoseconds - started_ns;

        return self.interpretResult(status, &res, elapsed_ns);
    }

    /// Inspect an in-memory upload part against size and time budgets.
    pub fn inspectBuffer(self: *GuardianInspector, data: []const u8) waf.plugin.Outcome {
        _ = self.scans_total.fetchAdd(1, .monotonic);
        if (data.len > self.config.max_file_bytes) {
            _ = self.unavailable_budget_total.fetchAdd(1, .monotonic);
            return .unavailable;
        }

        const scratch = tls_scratch.getOrInit(self.gpa, self.engine) catch {
            _ = self.unavailable_error_total.fetchAdd(1, .monotonic);
            return .unavailable;
        };

        const started_ns = std.Io.Clock.now(.awake, self.io).nanoseconds;
        var res: capi.Result = .{};
        const status = scratch.scanBuffer(data, self.scanFlags(), &res);
        const elapsed_ns = std.Io.Clock.now(.awake, self.io).nanoseconds - started_ns;

        return self.interpretResult(status, &res, elapsed_ns);
    }

    fn interpretResult(self: *GuardianInspector, status: capi.Status, res: *const capi.Result, elapsed_ns: i96) waf.plugin.Outcome {
        if (status != .ok) {
            _ = self.unavailable_error_total.fetchAdd(1, .monotonic);
            return .unavailable;
        }
        const verdict: capi.Verdict = std.enums.fromInt(capi.Verdict, res.verdict) orelse {
            _ = self.unavailable_error_total.fetchAdd(1, .monotonic);
            return .unavailable;
        };
        switch (verdict) {
            .infected => {
                _ = self.infected_total.fetchAdd(1, .monotonic);
                return .{ .matched = true };
            },
            .clean => {
                if (elapsed_ns > @as(i96, self.config.max_scan_ns)) {
                    _ = self.unavailable_budget_total.fetchAdd(1, .monotonic);
                    return .unavailable;
                }
                _ = self.clean_total.fetchAdd(1, .monotonic);
                return .{ .matched = false };
            },
            .limited => {
                _ = self.unavailable_budget_total.fetchAdd(1, .monotonic);
                return .unavailable;
            },
            .err => {
                _ = self.unavailable_error_total.fetchAdd(1, .monotonic);
                return .unavailable;
            },
        }
    }

    fn evaluate(context: *anyopaque, parameter: []const u8, input: []const u8) waf.plugin.Outcome {
        const self: *GuardianInspector = @ptrCast(@alignCast(context));
        const mode = std.mem.trim(u8, parameter, " \t");
        if (std.ascii.eqlIgnoreCase(mode, "guardian")) {
            return self.inspectPath(input);
        }
        if (std.ascii.eqlIgnoreCase(mode, "guardian:buffer")) {
            return self.inspectBuffer(input);
        }
        _ = self.unavailable_error_total.fetchAdd(1, .monotonic);
        return .unavailable;
    }
};

// ---- tests --------------------------------------------------------------

const testing = std.testing;

const eicar_bytes = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

fn compileTestDb(gpa: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, name: []const u8, extra_ndb: ?[]const u8) !void {
    var c = zav.compile.compiler.Compiler.init(gpa);
    defer c.deinit();
    try c.addFile("eicar.hdb", "44d88612fea8a8f36de82e1278abb02f:68:Eicar-Test-Signature\n");
    if (extra_ndb) |ndb| {
        try c.addFile("extra.ndb", ndb);
    }
    _ = try c.write(io, dir, name, .{ .db_version = 1 });
}

fn absPathInTmp(gpa: std.mem.Allocator, tmp: *std.testing.TmpDir, sub: []const u8) ![]u8 {
    return std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/{s}", .{ tmp.sub_path, sub });
}

test "multipart upload carrying EICAR matches @inspectFile guardian and clean upload passes" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    try compileTestDb(gpa, io, tmp.dir, "guardian.zavdb", null);
    try tmp.dir.writeFile(io, .{ .sub_path = "eicar.bin", .data = eicar_bytes });
    try tmp.dir.writeFile(io, .{ .sub_path = "clean.txt", .data = "hello benign upload" });

    const db_path = try absPathInTmp(gpa, &tmp, "guardian.zavdb");
    defer gpa.free(db_path);
    const eicar_path = try absPathInTmp(gpa, &tmp, "eicar.bin");
    defer gpa.free(eicar_path);
    const clean_path = try absPathInTmp(gpa, &tmp, "clean.txt");
    defer gpa.free(clean_path);

    var inspector = try GuardianInspector.init(gpa, io, db_path, .{
        .allow_unsigned_db = true,
        .max_file_bytes = 1024 * 1024,
    });
    defer inspector.deinit();
    defer releaseThreadScratch();

    const ops = [_]waf.plugin.Operator{inspector.operator()};
    const registry = waf.plugin.Registry{ .operators = &ops };

    const rules =
        \\SecRuleEngine On
        \\SecRequestBodyAccess On
        \\SecRule FILES_TMPNAMES "@inspectFile guardian" "id:900810,phase:2,deny,status:403,t:none,log,msg:'Guardian malware detected'"
    ;

    var parsed = try waf.seclang.parser.parseBytes(gpa, "guardian.conf", rules, .{}, .{});
    defer parsed.deinit();
    var documents = [_]waf.seclang.parser.Document{parsed.document};
    var names: [4][]const u8 = undefined;
    const compiled = try waf.plan.compileWithPlugins(
        gpa,
        &parsed.registry,
        &documents,
        .{},
        null,
        .{ .operators = registry.operatorNames(&names) },
    );
    defer compiled.deinit();

    var builder = waf.engine.Builder.init(gpa);
    builder.setRetainedPlan(compiled);
    builder.setPluginRegistry(&registry);
    const engine = try builder.build();
    defer engine.deinit() catch unreachable;

    // 1. Multipart request carrying EICAR -> blocked with 403 on rule 900810.
    {
        var tx = engine.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.10", 54321, "198.51.100.1", 443);
        try tx.processUri("/upload", "POST", "HTTP/1.1");
        try tx.addRequestHeader("Host", "upload.example");
        try tx.addRequestHeader("Content-Type", "multipart/form-data; boundary=----WafBound");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(gpa, .request_headers);

        const body =
            "------WafBound\r\n" ++
            "Content-Disposition: form-data; name=\"file\"; filename=\"eicar.bin\"\r\n" ++
            "Content-Type: application/octet-stream\r\n\r\n" ++
            eicar_bytes ++ "\r\n" ++
            "------WafBound--\r\n";
        _ = try tx.writeRequestBody(body);
        try tx.addFileMetadata("file", "eicar.bin", eicar_path, eicar_bytes.len, .{ .origin = .request_body, .offset = 0, .length = eicar_bytes.len });
        try tx.processRequestBody();
        try tx.evaluatePhase(gpa, .request_body);

        const intervention = (try tx.intervention()) orelse return error.ExpectedIntervention;
        try testing.expectEqual(@as(u16, 403), intervention.status);
        try testing.expectEqual(@as(usize, 0), tx.pluginUnavailableCount());
    }

    // 2. Multipart request carrying clean file -> allowed, zero unavailable counts.
    {
        var tx = engine.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.11", 54322, "198.51.100.1", 443);
        try tx.processUri("/upload", "POST", "HTTP/1.1");
        try tx.addRequestHeader("Host", "upload.example");
        try tx.addRequestHeader("Content-Type", "multipart/form-data; boundary=----WafBound");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(gpa, .request_headers);

        const body =
            "------WafBound\r\n" ++
            "Content-Disposition: form-data; name=\"file\"; filename=\"clean.txt\"\r\n" ++
            "Content-Type: text/plain\r\n\r\n" ++
            "hello benign upload\r\n" ++
            "------WafBound--\r\n";
        _ = try tx.writeRequestBody(body);
        try tx.addFileMetadata("file", "clean.txt", clean_path, 19, .{ .origin = .request_body, .offset = 0, .length = 19 });
        try tx.processRequestBody();
        try tx.evaluatePhase(gpa, .request_body);

        try testing.expect((try tx.intervention()) == null);
        try testing.expectEqual(@as(usize, 0), tx.pluginUnavailableCount());
    }

    const s = inspector.stats();
    try testing.expectEqual(@as(u64, 2), s.scans_total);
    try testing.expectEqual(@as(u64, 1), s.infected_total);
    try testing.expectEqual(@as(u64, 1), s.clean_total);
}

test "oversized spooled upload answers unavailable and is counted by WAF and inspector" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    try compileTestDb(gpa, io, tmp.dir, "guardian.zavdb", null);
    var big_payload: [1024]u8 = @splat('A');
    try tmp.dir.writeFile(io, .{ .sub_path = "oversized.bin", .data = &big_payload });

    const db_path = try absPathInTmp(gpa, &tmp, "guardian.zavdb");
    defer gpa.free(db_path);
    const big_path = try absPathInTmp(gpa, &tmp, "oversized.bin");
    defer gpa.free(big_path);

    var inspector = try GuardianInspector.init(gpa, io, db_path, .{
        .allow_unsigned_db = true,
        .max_file_bytes = 256,
    });
    defer inspector.deinit();
    defer releaseThreadScratch();

    const ops = [_]waf.plugin.Operator{inspector.operator()};
    const registry = waf.plugin.Registry{ .operators = &ops };

    const rules =
        \\SecRuleEngine On
        \\SecRequestBodyAccess On
        \\SecRule FILES_TMPNAMES "@inspectFile guardian" "id:900810,phase:2,deny,status:403,t:none"
    ;
    var parsed = try waf.seclang.parser.parseBytes(gpa, "budget.conf", rules, .{}, .{});
    defer parsed.deinit();
    var documents = [_]waf.seclang.parser.Document{parsed.document};
    var names: [4][]const u8 = undefined;
    const compiled = try waf.plan.compileWithPlugins(
        gpa,
        &parsed.registry,
        &documents,
        .{},
        null,
        .{ .operators = registry.operatorNames(&names) },
    );
    defer compiled.deinit();

    var builder = waf.engine.Builder.init(gpa);
    builder.setRetainedPlan(compiled);
    builder.setPluginRegistry(&registry);
    const engine = try builder.build();
    defer engine.deinit() catch unreachable;

    var tx = engine.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.12", 54323, "198.51.100.1", 443);
    try tx.processUri("/upload", "POST", "HTTP/1.1");
    try tx.addRequestHeader("Host", "upload.example");
    try tx.processRequestHeaders();
    try tx.evaluatePhase(gpa, .request_headers);
    try tx.addFileMetadata("file", "oversized.bin", big_path, big_payload.len, .{ .origin = .request_body, .offset = 0, .length = big_payload.len });
    try tx.processRequestBody();
    try tx.evaluatePhase(gpa, .request_body);

    // Unavailable does not match, and both WAF and inspector count it explicitly.
    try testing.expect((try tx.intervention()) == null);
    try testing.expectEqual(@as(usize, 1), tx.pluginUnavailableCount());
    try testing.expectEqual(@as(u64, 1), inspector.stats().unavailable_budget_total);
}

test "atomic database reload swaps zav snapshot without pausing the WAF" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    try compileTestDb(gpa, io, tmp.dir, "v1.zavdb", null);
    // Custom body signature matching ASCII "GUARDIAN_MALWARE_TOKEN"
    try compileTestDb(gpa, io, tmp.dir, "v2.zavdb", "Test.Custom.Reload:0:*:475541524449414e5f4d414c574152455f544f4b454e\n");

    const v1_path = try absPathInTmp(gpa, &tmp, "v1.zavdb");
    defer gpa.free(v1_path);
    const v2_path = try absPathInTmp(gpa, &tmp, "v2.zavdb");
    defer gpa.free(v2_path);

    var inspector = try GuardianInspector.init(gpa, io, v1_path, .{ .allow_unsigned_db = true });
    defer inspector.deinit();
    defer releaseThreadScratch();

    const payload = "prefix GUARDIAN_MALWARE_TOKEN suffix";
    try testing.expectEqual(waf.plugin.Outcome{ .matched = false }, inspector.inspectBuffer(payload));

    try inspector.reload(v2_path);
    try testing.expectEqual(@as(u64, 1), inspector.stats().reloads_total);
    try testing.expectEqual(waf.plugin.Outcome{ .matched = true }, inspector.inspectBuffer(payload));
}
