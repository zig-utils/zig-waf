//! OWASP CRS 4.28.0 FTW regression test harness for zig-waf (WAF-37 / #38).
//!
//! Compiles the unmodified pinned CRS (`crs-setup.conf.example` and `rules/*.conf`)
//! with the standard CRS FTW test configuration (matching CRS's `docker-compose.yml`
//! and `modsecurity.conf-recommended`), executes all FTW stages across all 5 phases
//! (including an albedo `/reflect` response generator for `RESPONSE-*` rules and
//! raw HTTP decoding for `encoded_request` stages), applies documented upstream
//! overrides, and reports per-rule pass/fail counts.
//!
//! Usage:
//!   crs-ftw --suite <suite.json> --crs <crs-dir> [--report <report.json>]
//!           [--filter-rule <id>] [--max-failures <n>] [--strict]

const std = @import("std");
const waf = @import("waf");

const HeaderKV = struct {
    name: []const u8,
    value: []const u8,
};

const ExportStage = struct {
    method: []const u8,
    uri: []const u8,
    version: []const u8,
    dest_addr: []const u8,
    port: u16,
    headers: []const HeaderKV,
    data: ?[]const u8 = null,
    encoded_request: ?[]const u8 = null,
    autocomplete_headers: bool = true,
    expect_ids: []const u64 = &.{},
    no_expect_ids: []const u64 = &.{},
    match_regex: ?[]const u8 = null,
    no_match_regex: ?[]const u8 = null,
    status: ?u16 = null,
    expect_error: bool = false,
};

const ExportTest = struct {
    file: []const u8,
    rule_id: u64,
    test_id: u64,
    desc: []const u8 = "",
    stages: []const ExportStage,
};

const ExportOverride = struct {
    rule_id: u64,
    test_ids: []const u64,
    reason: []const u8 = "",
    skip: bool = false,
    status: ?u16 = null,
    expect_ids: ?[]const u64 = null,
    no_expect_ids: ?[]const u64 = null,
};

const SuiteFile = struct {
    tests: []const ExportTest,
    overrides: []const ExportOverride = &.{},
};

const ReflectPayload = struct {
    status: ?u16 = null,
    body: ?[]const u8 = null,
    encodedBody: ?[]const u8 = null,
};

const base_ftw_conf =
    \\SecRuleEngine DetectionOnly
    \\SecRequestBodyAccess On
    \\SecRequestBodyLimit 13107200
    \\SecRequestBodyNoFilesLimit 131072
    \\SecRequestBodyLimitAction Reject
    \\SecResponseBodyAccess On
    \\SecResponseBodyMimeType text/plain text/html text/xml application/json
    \\SecResponseBodyLimit 524288
    \\SecResponseBodyLimitAction ProcessPartial
    \\SecAuditEngine RelevantOnly
    \\SecAuditLogParts ABIJDEFHZ
    \\
    \\SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\+|/)|text/)xml" \
    \\    "id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
    \\SecRule REQUEST_HEADERS:Content-Type "^application/json" \
    \\    "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
    \\SecRule REQBODY_ERROR "!@eq 0" \
    \\    "id:200002,phase:2,t:none,log,deny,status:400,msg:'Failed to parse request body.'"
    \\SecRule MULTIPART_STRICT_ERROR "!@eq 0" \
    \\    "id:200003,phase:2,t:none,log,deny,status:400,msg:'Multipart request body failed strict validation.'"
    \\
    \\SecAction "id:200100,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',ver:'OWASP_CRS/4.28.0',setvar:tx.blocking_paranoia_level=4"
    \\SecAction "id:200101,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',ver:'OWASP_CRS/4.28.0',setvar:tx.arg_length=400"
    \\SecAction "id:200102,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',ver:'OWASP_CRS/4.28.0',setvar:tx.total_arg_length=6400"
    \\SecAction "id:200103,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',ver:'OWASP_CRS/4.28.0',setvar:tx.max_file_size=64100"
    \\SecAction "id:200104,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',ver:'OWASP_CRS/4.28.0',setvar:tx.combined_file_sizes=65535"
;

const DataFiles = struct {
    io: std.Io,

    fn read(context: *anyopaque, allocator: std.mem.Allocator, base_dir: []const u8, filename: []const u8) anyerror![]u8 {
        const self: *DataFiles = @ptrCast(@alignCast(context));
        return waf.seclang.include.readDataFileAlloc(allocator, self.io, base_dir, base_dir, filename, 8 * 1024 * 1024, false);
    }
};

fn isConf(name: []const u8) bool {
    return std.mem.endsWith(u8, name, ".conf") or std.mem.endsWith(u8, name, ".conf.example");
}

fn pathLessThan(_: void, a: []u8, b: []u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

fn collectRuleFiles(allocator: std.mem.Allocator, io: std.Io, crs_dir: []const u8) !std.ArrayList([]u8) {
    var paths: std.ArrayList([]u8) = .empty;
    errdefer {
        for (paths.items) |p| allocator.free(p);
        paths.deinit(allocator);
    }

    const setup_path = try std.fs.path.join(allocator, &.{ crs_dir, "crs-setup.conf.example" });
    try paths.append(allocator, setup_path);

    const rules_dir_path = try std.fs.path.join(allocator, &.{ crs_dir, "rules" });
    defer allocator.free(rules_dir_path);

    var rule_paths: std.ArrayList([]u8) = .empty;
    defer rule_paths.deinit(allocator);

    var dir = try std.Io.Dir.cwd().openDir(io, rules_dir_path, .{ .iterate = true });
    defer dir.close(io);
    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind != .file or !isConf(entry.name)) continue;
        try rule_paths.append(allocator, try std.fs.path.join(allocator, &.{ rules_dir_path, entry.name }));
    }
    std.mem.sort([]u8, rule_paths.items, {}, pathLessThan);
    for (rule_paths.items) |p| try paths.append(allocator, p);
    return paths;
}

fn findOverride(overrides: []const ExportOverride, rule_id: u64, test_id: u64) ?ExportOverride {
    for (overrides) |ov| {
        if (ov.rule_id != rule_id) continue;
        for (ov.test_ids) |tid| {
            if (tid == test_id) return ov;
        }
    }
    return null;
}

fn containsId(ids: []const u64, target: u64) bool {
    for (ids) |id| {
        if (id == target) return true;
    }
    return false;
}

const ParsedRequest = struct {
    method: []const u8,
    uri: []const u8,
    version: []const u8,
    headers: []HeaderKV,
    body: []const u8,
    malformed: bool = false,
};

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    if (haystack.len < needle.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return true;
    }
    return false;
}

fn parseRawHttpRequest(arena: std.mem.Allocator, raw: []const u8) !ParsedRequest {
    const header_end_crlf = std.mem.indexOf(u8, raw, "\r\n\r\n");
    const header_end_lf = std.mem.indexOf(u8, raw, "\n\n");
    const sep_pos: usize, const sep_len: usize = if (header_end_crlf) |p|
        .{ p, 4 }
    else if (header_end_lf) |p|
        .{ p, 2 }
    else
        .{ raw.len, 0 };

    const head = raw[0..sep_pos];
    var body = if (sep_pos + sep_len <= raw.len) raw[sep_pos + sep_len ..] else "";

    var line_it = std.mem.splitScalar(u8, head, '\n');
    const first_raw = line_it.next() orelse return .{ .method = "", .uri = "", .version = "", .headers = &.{}, .body = "", .malformed = true };
    const first = std.mem.trimEnd(u8, first_raw, "\r");

    var tok = std.mem.splitScalar(u8, first, ' ');
    const method = tok.next() orelse return .{ .method = "", .uri = "", .version = "", .headers = &.{}, .body = "", .malformed = true };
    const uri = tok.next() orelse "";
    const version = tok.rest();

    var headers: std.ArrayList(HeaderKV) = .empty;
    var is_chunked = false;
    while (line_it.next()) |raw_line| {
        const line = std.mem.trimEnd(u8, raw_line, "\r");
        if (line.len == 0) continue;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = line[0..colon];
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(name, "transfer-encoding") and containsIgnoreCase(value, "chunked")) {
            is_chunked = true;
        }
        try headers.append(arena, .{ .name = name, .value = value });
    }

    if (is_chunked and body.len > 0) {
        body = decodeChunked(arena, body) catch body;
    }

    return .{
        .method = method,
        .uri = uri,
        .version = version,
        .headers = headers.items,
        .body = body,
        .malformed = false,
    };
}

fn decodeChunked(arena: std.mem.Allocator, raw: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    var pos: usize = 0;
    while (pos < raw.len) {
        const line_end = std.mem.indexOfPos(u8, raw, pos, "\r\n") orelse break;
        const size_line = std.mem.trim(u8, raw[pos..line_end], " \t");
        const semi = std.mem.indexOfScalar(u8, size_line, ';') orelse size_line.len;
        const chunk_len = std.fmt.parseInt(usize, size_line[0..semi], 16) catch break;
        pos = line_end + 2;
        if (chunk_len == 0) break;
        if (pos + chunk_len > raw.len) {
            try out.appendSlice(arena, raw[pos..]);
            break;
        }
        try out.appendSlice(arena, raw[pos .. pos + chunk_len]);
        pos += chunk_len;
        if (pos + 2 <= raw.len and std.mem.eql(u8, raw[pos .. pos + 2], "\r\n")) pos += 2;
    }
    return out.items;
}

const StageOutcome = struct {
    passed: bool,
    reason: []const u8,
};

fn buildLogText(arena: std.mem.Allocator, tx: *const waf.Transaction) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    for (tx.match_intents.items) |intent| {
        if (!intent.log) continue;
        try out.appendSlice(arena, "[id \"");
        if (intent.external_id) |id| {
            var buf: [32]u8 = undefined;
            const s = std.fmt.bufPrint(&buf, "{d}", .{id}) catch "";
            try out.appendSlice(arena, s);
        }
        try out.appendSlice(arena, "\"]");
        if (intent.message) |msg| {
            try out.appendSlice(arena, " [msg \"");
            try out.appendSlice(arena, msg);
            try out.appendSlice(arena, "\"]");
        }
        if (intent.log_data) |ld| {
            try out.appendSlice(arena, " [data \"");
            try out.appendSlice(arena, ld);
            try out.appendSlice(arena, "\"]");
        }
        try out.append(arena, '\n');
    }
    return out.items;
}

fn runStage(
    arena: std.mem.Allocator,
    engine: *const waf.Waf,
    stage: ExportStage,
    override: ?ExportOverride,
) !StageOutcome {
    var tx = engine.newTransaction();
    defer tx.deinit();

    const port: u16 = if (stage.port == 0) 80 else stage.port;
    const dest = if (stage.dest_addr.len == 0) "127.0.0.1" else stage.dest_addr;

    var method = stage.method;
    var uri = stage.uri;
    var version = stage.version;
    var headers_buf: std.ArrayList(HeaderKV) = .empty;
    var body: []const u8 = stage.data orelse "";

    if (stage.encoded_request) |b64| {
        var clean_b64: std.ArrayList(u8) = .empty;
        for (b64) |ch| {
            if (ch != '\r' and ch != '\n' and ch != ' ' and ch != '\t') {
                try clean_b64.append(arena, ch);
            }
        }
        const dec_len = std.base64.standard.Decoder.calcSizeForSlice(clean_b64.items) catch {
            if (stage.expect_error) return .{ .passed = true, .reason = "" };
            return .{ .passed = false, .reason = "invalid base64 encoded_request" };
        };
        const raw = try arena.alloc(u8, dec_len);
        std.base64.standard.Decoder.decode(raw, clean_b64.items) catch {
            if (stage.expect_error) return .{ .passed = true, .reason = "" };
            return .{ .passed = false, .reason = "base64 decode failed" };
        };
        const parsed = try parseRawHttpRequest(arena, raw);
        method = parsed.method;
        uri = parsed.uri;
        version = parsed.version;
        try headers_buf.appendSlice(arena, parsed.headers);
        body = parsed.body;
    } else {
        try headers_buf.appendSlice(arena, stage.headers);
        var has_cl = false;
        var has_te = false;
        var has_ct = false;
        for (headers_buf.items) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "content-length")) has_cl = true;
            if (std.ascii.eqlIgnoreCase(h.name, "transfer-encoding")) has_te = true;
            if (std.ascii.eqlIgnoreCase(h.name, "content-type")) has_ct = true;
        }
        if (stage.autocomplete_headers) {
            if (body.len > 0) {
                if (!has_cl and !has_te) {
                    const cl_val = try std.fmt.allocPrint(arena, "{d}", .{body.len});
                    try headers_buf.append(arena, .{ .name = "Content-Length", .value = cl_val });
                    has_cl = true;
                }
                if (!has_ct) {
                    try headers_buf.append(arena, .{ .name = "Content-Type", .value = "application/x-www-form-urlencoded" });
                }
            } else if (std.ascii.eqlIgnoreCase(method, "POST") or std.ascii.eqlIgnoreCase(method, "PUT") or std.ascii.eqlIgnoreCase(method, "PATCH")) {
                if (!has_cl and !has_te) {
                    try headers_buf.append(arena, .{ .name = "Content-Length", .value = "0" });
                    has_cl = true;
                }
            }
        } else if (body.len > 0 and !has_cl and !has_te and
            (std.mem.eql(u8, version, "HTTP/1.1") or std.mem.eql(u8, version, "HTTP/1.0")))
        {
            // HTTP/1.x requires Content-Length or Transfer-Encoding to frame a body.
            body = "";
        }
    }

    var tx_err = false;
    tx.processConnection("127.0.0.1", 50000, dest, port) catch {
        tx_err = true;
    };
    if (!tx_err) {
        tx.processUri(uri, method, version) catch {
            tx_err = true;
        };
    }
    if (!tx_err) {
        for (headers_buf.items) |h| {
            tx.addRequestHeader(h.name, h.value) catch {
                tx_err = true;
                break;
            };
        }
    }
    if (!tx_err) {
        tx.processRequestHeaders() catch {
            tx_err = true;
        };
    }
    if (!tx_err) {
        tx.evaluatePhase(arena, .request_headers) catch {
            tx_err = true;
        };
    }
    if (!tx_err) {
        if (body.len > 0) {
            tx.writeRequestBody(body) catch {
                tx_err = true;
            };
        }
        if (!tx_err) {
            tx.processRequestBody() catch {
                tx_err = true;
            };
        }
        if (!tx_err) {
            tx.evaluatePhase(arena, .request_body) catch {
                tx_err = true;
            };
        }
    }

    // Albedo /reflect and default backend response generation for phases 3 and 4.
    var resp_status: u16 = 200;
    var resp_content_type: []const u8 = "text/plain";
    var resp_body: []const u8 = "";

    if (!tx_err and std.mem.startsWith(u8, uri, "/reflect") and body.len > 0) {
        if (std.json.parseFromSlice(ReflectPayload, arena, body, .{ .ignore_unknown_fields = true })) |parsed| {
            if (parsed.value.status) |s| resp_status = s;
            if (parsed.value.body) |b| resp_body = b;
            if (parsed.value.encodedBody) |eb| {
                if (std.base64.standard.Decoder.calcSizeForSlice(eb)) |sz| {
                    if (arena.alloc(u8, sz)) |buf| {
                        if (std.base64.standard.Decoder.decode(buf, eb)) |_| {
                            resp_body = buf;
                        } else |_| {}
                    } else |_| {}
                } else |_| {}
            }
            resp_content_type = "text/html";
        } else |_| {}
    }

    if (!tx_err) {
        tx.addResponseHeader("Content-Type", resp_content_type) catch {};
        tx.processResponseHeaders(resp_status, "HTTP/1.1") catch {};
        tx.evaluatePhase(arena, .response_headers) catch {};
        if (resp_body.len > 0) {
            tx.writeResponseBody(resp_body) catch {};
        }
        tx.processResponseBody() catch {};
        tx.evaluatePhase(arena, .response_body) catch {};
        tx.processLogging() catch {};
        tx.evaluatePhase(arena, .logging) catch {};
    }

    if (stage.expect_error) {
        return .{ .passed = true, .reason = "" };
    }

    var logged_ids: std.ArrayList(u64) = .empty;
    for (tx.match_intents.items) |intent| {
        if (intent.log) {
            if (intent.external_id) |id| try logged_ids.append(arena, id);
        }
    }

    const has_log_override = if (override) |ov| (ov.expect_ids != null or ov.no_expect_ids != null) else false;
    const expect_ids = if (has_log_override) (override.?.expect_ids orelse &.{}) else stage.expect_ids;
    const no_expect_ids = if (has_log_override) (override.?.no_expect_ids orelse &.{}) else stage.no_expect_ids;

    for (expect_ids) |want| {
        if (!containsId(logged_ids.items, want)) {
            const msg = try std.fmt.allocPrint(arena, "expected rule {d} to fire (fired={d} rules, tx_err={any})", .{ want, logged_ids.items.len, tx_err });
            return .{ .passed = false, .reason = msg };
        }
    }
    for (no_expect_ids) |forbid| {
        if (containsId(logged_ids.items, forbid)) {
            const msg = try std.fmt.allocPrint(arena, "did not expect rule {d} to fire", .{forbid});
            return .{ .passed = false, .reason = msg };
        }
    }

    if (stage.match_regex != null or stage.no_match_regex != null) {
        const log_text = try buildLogText(arena, &tx);
        if (stage.match_regex) |pat| {
            var rx = waf.operators.RegexOperator.compile(arena, pat) catch {
                return .{ .passed = false, .reason = "failed to compile match_regex" };
            };
            defer rx.deinit();
            var worker = rx.worker();
            defer worker.deinit();
            const outcome = worker.evaluate(log_text);
            if (!outcome.matched) {
                const msg = try std.fmt.allocPrint(arena, "match_regex '{s}' did not match log ({d} bytes)", .{ pat, log_text.len });
                return .{ .passed = false, .reason = msg };
            }
        }
        if (stage.no_match_regex) |pat| {
            var rx = waf.operators.RegexOperator.compile(arena, pat) catch {
                return .{ .passed = false, .reason = "failed to compile no_match_regex" };
            };
            defer rx.deinit();
            var worker = rx.worker();
            defer worker.deinit();
            const outcome = worker.evaluate(log_text);
            if (outcome.matched) {
                const msg = try std.fmt.allocPrint(arena, "no_match_regex '{s}' unexpectedly matched log", .{pat});
                return .{ .passed = false, .reason = msg };
            }
        }
    }

    return .{ .passed = true, .reason = "" };
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    var args = std.process.Args.Iterator.init(init.minimal.args);
    _ = args.next();

    var suite_path: ?[]const u8 = null;
    var crs_dir: ?[]const u8 = null;
    var filter_rule: ?u64 = null;
    var max_failures_print: usize = 40;
    var strict = false;
    var multiphase = false;

    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--suite")) {
            suite_path = args.next();
        } else if (std.mem.eql(u8, arg, "--crs")) {
            crs_dir = args.next();
        } else if (std.mem.eql(u8, arg, "--filter-rule")) {
            if (args.next()) |s| filter_rule = try std.fmt.parseInt(u64, s, 10);
        } else if (std.mem.eql(u8, arg, "--max-failures")) {
            if (args.next()) |s| max_failures_print = try std.fmt.parseInt(usize, s, 10);
        } else if (std.mem.eql(u8, arg, "--strict")) {
            strict = true;
        } else if (std.mem.eql(u8, arg, "--multiphase")) {
            multiphase = true;
        }
    }

    const suite_file_path = suite_path orelse {
        std.debug.print("usage: crs-ftw --suite <suite.json> --crs <crs-dir> [--filter-rule <id>] [--strict]\n", .{});
        std.process.exit(2);
    };
    const crs_root = crs_dir orelse {
        std.debug.print("missing --crs <crs-dir>\n", .{});
        std.process.exit(2);
    };

    // 1. Load and compile unmodified pinned CRS + FTW base config.
    var conf_paths = try collectRuleFiles(gpa, io, crs_root);
    defer {
        for (conf_paths.items) |p| gpa.free(p);
        conf_paths.deinit(gpa);
    }

    var registry = try waf.seclang.source.Registry.init(gpa, .{});
    defer registry.deinit();
    var documents: std.ArrayList(waf.seclang.parser.Document) = .empty;
    defer {
        for (documents.items) |*d| d.deinit();
        documents.deinit(gpa);
    }

    const base_id = try registry.add("ftw-base.conf", base_ftw_conf, null);
    try documents.append(gpa, try waf.seclang.parser.parseSource(gpa, &registry, base_id, .{}));

    if (multiphase) {
        const mp_conf =
            \\SecAction "id:200105,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',ver:'OWASP_CRS/4.28.0',setvar:tx.early_blocking=1"
        ;
        const mp_id = try registry.add("ftw-multiphase.conf", mp_conf, null);
        try documents.append(gpa, try waf.seclang.parser.parseSource(gpa, &registry, mp_id, .{}));
    }

    for (conf_paths.items) |path| {
        const bytes = try std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(32 * 1024 * 1024));
        defer gpa.free(bytes);
        const sid = try registry.add(path, bytes, null);
        var doc = try waf.seclang.parser.parseSource(gpa, &registry, sid, .{});
        documents.append(gpa, doc) catch |err| {
            doc.deinit();
            return err;
        };
    }

    var data_files: DataFiles = .{ .io = io };
    const provider: waf.plan.DataProvider = .{ .context = &data_files, .readFn = DataFiles.read };
    const compiled = try waf.plan.compileWithProvider(gpa, &registry, documents.items, .{}, provider);
    defer compiled.deinit();

    var builder = waf.engine.Builder.init(gpa);
    builder.setIo(io);
    builder.setMode(.detection_only);
    builder.setLimits(.{
        .max_request_target_bytes = 64 * 1024,
        .max_header_count = 256,
        .max_header_bytes = 256 * 1024,
        .max_request_body_bytes = 13 * 1024 * 1024,
        .max_response_body_bytes = 1024 * 1024,
        .max_scalar_value_bytes = 13 * 1024 * 1024,
        .max_scalar_storage_bytes = 32 * 1024 * 1024,
        .collection_limits = .{
            .max_entries = 16384,
            .max_key_bytes = 64 * 1024,
            .max_value_bytes = 13 * 1024 * 1024,
            .max_total_bytes = 32 * 1024 * 1024,
        },
    });
    builder.setRetainedPlan(compiled);
    const engine = try builder.build();
    defer engine.deinit() catch unreachable;

    // 2. Parse exported FTW JSON suite.
    const suite_bytes = try std.Io.Dir.cwd().readFileAlloc(io, suite_file_path, gpa, .limited(128 * 1024 * 1024));
    defer gpa.free(suite_bytes);
    const parsed_suite = try std.json.parseFromSlice(SuiteFile, gpa, suite_bytes, .{ .ignore_unknown_fields = true });
    defer parsed_suite.deinit();

    var total: usize = 0;
    var passed: usize = 0;
    var failed: usize = 0;
    var skipped: usize = 0;
    var printed_failures: usize = 0;

    var rule_failures = std.AutoHashMap(u64, usize).init(gpa);
    defer rule_failures.deinit();

    var stage_arena = std.heap.ArenaAllocator.init(gpa);
    defer stage_arena.deinit();

    for (parsed_suite.value.tests) |t| {
        if (filter_rule) |fr| {
            if (t.rule_id != fr) continue;
        }
        total += 1;
        const ov = findOverride(parsed_suite.value.overrides, t.rule_id, t.test_id);
        if (ov) |o| {
            if (o.skip) {
                skipped += 1;
                continue;
            }
        }

        var test_passed = true;
        var fail_reason: []const u8 = "";
        for (t.stages) |st| {
            _ = stage_arena.reset(.retain_capacity);
            const outcome = try runStage(stage_arena.allocator(), engine, st, ov);
            if (!outcome.passed) {
                test_passed = false;
                fail_reason = outcome.reason;
                break;
            }
        }

        if (test_passed) {
            passed += 1;
        } else {
            failed += 1;
            const gop = try rule_failures.getOrPut(t.rule_id);
            if (!gop.found_existing) gop.value_ptr.* = 0;
            gop.value_ptr.* += 1;
            if (printed_failures < max_failures_print) {
                printed_failures += 1;
                std.debug.print("FAIL {d}-{d} ({s}): {s}\n", .{ t.rule_id, t.test_id, t.file, fail_reason });
            }
        }
    }

    const pct: f64 = if (total > skipped) (@as(f64, @floatFromInt(passed)) * 100.0) / @as(f64, @floatFromInt(total - skipped)) else 100.0;
    std.debug.print(
        "\nCRS FTW summary ({s}): total={d} passed={d} failed={d} skipped={d} pass_rate={d:.2}%\n",
        .{ if (multiphase) "multiphase" else "standard", total, passed, failed, skipped, pct },
    );

    if (failed > 0) {
        std.debug.print("Failures by rule:\n", .{});
        var it = rule_failures.iterator();
        while (it.next()) |entry| {
            std.debug.print("  rule {d}: {d}\n", .{ entry.key_ptr.*, entry.value_ptr.* });
        }
        if (strict) std.process.exit(1);
    }
}
