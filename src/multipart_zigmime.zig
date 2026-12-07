//! Prototype multipart/form-data body processor backed by `zig-mime`
//! (evaluation behind `-Dzigmime-multipart`, issue #78 / P9.10).
//!
//! Translates `zig-mime`'s streaming `Walker` events and `DiagnosticKind`s
//! into the exact part/anomaly structure `engine.zig` expects, without
//! re-implementing a parallel raw-body scanner, so differential suites measure
//! what `zig-mime` itself detects versus `src/multipart.zig`.

const std = @import("std");
const mime = @import("mime");
const multipart = @import("multipart.zig");

pub const ParsedPart = struct {
    header_block: []u8,
    body: []u8,
    name: ?[]u8 = null,
    filename: ?[]u8 = null,
    incomplete: bool = false,

    pub fn deinit(self: *ParsedPart, allocator: std.mem.Allocator) void {
        allocator.free(self.header_block);
        allocator.free(self.body);
        if (self.name) |n| allocator.free(n);
        if (self.filename) |f| allocator.free(f);
    }
};

pub const ParseResult = struct {
    allocator: std.mem.Allocator,
    parts: std.ArrayList(ParsedPart) = .empty,
    anomalies: multipart.Anomalies = .{},
    strict_error: bool = false,
    saw_multipart_container: bool = false,

    pub fn deinit(self: *ParseResult) void {
        for (self.parts.items) |*p| p.deinit(self.allocator);
        self.parts.deinit(self.allocator);
    }
};

const Collector = struct {
    allocator: std.mem.Allocator,
    result: *ParseResult,
    active_header: std.ArrayList(u8) = .empty,
    active_body: std.ArrayList(u8) = .empty,
    active_name: ?[]u8 = null,
    active_filename: ?[]u8 = null,
    in_leaf: bool = false,
    failed: bool = false,

    fn deinit(self: *Collector) void {
        self.active_header.deinit(self.allocator);
        self.active_body.deinit(self.allocator);
        if (self.active_name) |n| self.allocator.free(n);
        if (self.active_filename) |f| self.allocator.free(f);
    }

    pub fn onEvent(self: *Collector, event: mime.Event) mime.Sink.Error!void {
        switch (event) {
            .part_begin => |part| {
                if (part.depth == 0) {
                    if (part.kind == .multipart) {
                        self.result.saw_multipart_container = true;
                    }
                    return;
                }
                if (part.depth == 1) {
                    self.in_leaf = true;
                    self.active_header.clearRetainingCapacity();
                    self.active_body.clearRetainingCapacity();
                    if (self.active_name) |n| self.allocator.free(n);
                    if (self.active_filename) |f| self.allocator.free(f);
                    self.active_name = null;
                    self.active_filename = null;

                    self.active_header.appendSlice(self.allocator, part.headers.block) catch {
                        self.failed = true;
                        return error.Aborted;
                    };
                    // Extract form-data name/filename from Content-Disposition.
                    if (part.headers.get("content-disposition")) |disp| {
                        if (extractParam(disp, "name")) |n| {
                            self.active_name = self.allocator.dupe(u8, n) catch {
                                self.failed = true;
                                return error.Aborted;
                            };
                        }
                        if (extractParam(disp, "filename")) |f| {
                            if (f.len > 0) {
                                self.active_filename = self.allocator.dupe(u8, f) catch {
                                    self.failed = true;
                                    return error.Aborted;
                                };
                            }
                        }
                    }
                    if (self.active_filename == null) {
                        if (part.filename) |f| {
                            if (f.len > 0) {
                                self.active_filename = self.allocator.dupe(u8, f) catch {
                                    self.failed = true;
                                    return error.Aborted;
                                };
                            }
                        }
                    }
                }
            },
            .body => |body_ev| {
                if (self.in_leaf and body_ev.region == .content) {
                    self.active_body.appendSlice(self.allocator, body_ev.bytes) catch {
                        self.failed = true;
                        return error.Aborted;
                    };
                }
            },
            .part_end => |end_ev| {
                if (end_ev.part.depth == 1 and self.in_leaf) {
                    self.in_leaf = false;
                    const hdr = self.active_header.toOwnedSlice(self.allocator) catch {
                        self.failed = true;
                        return error.Aborted;
                    };
                    const b = self.active_body.toOwnedSlice(self.allocator) catch {
                        self.allocator.free(hdr);
                        self.failed = true;
                        return error.Aborted;
                    };
                    const n = self.active_name;
                    const f = self.active_filename;
                    self.active_name = null;
                    self.active_filename = null;
                    self.result.parts.append(self.allocator, .{
                        .header_block = hdr,
                        .body = b,
                        .name = n,
                        .filename = f,
                        .incomplete = false,
                    }) catch {
                        self.allocator.free(hdr);
                        self.allocator.free(b);
                        if (n) |nv| self.allocator.free(nv);
                        if (f) |fv| self.allocator.free(fv);
                        self.failed = true;
                        return error.Aborted;
                    };
                }
            },
            .diagnostic => |diag| {
                switch (diag.kind) {
                    .multipart_without_boundary,
                    .boundary_too_long,
                    .boundary_invalid,
                    .missing_close_delimiter,
                    .boundary_suffix,
                    .part_after_close,
                    .conflicting_boundary,
                    .missing_header_separator,
                    => {
                        self.result.anomalies.invalid_part = true;
                        self.result.strict_error = true;
                    },
                    else => {},
                }
            },
        }
    }
};

fn extractParam(disposition: []const u8, target: []const u8) ?[]const u8 {
    const semi = std.mem.indexOfScalar(u8, disposition, ';') orelse return null;
    var rest = disposition[semi + 1 ..];
    while (rest.len > 0) {
        var i: usize = 0;
        var in_quotes = false;
        while (i < rest.len) : (i += 1) {
            if (rest[i] == '"' and (i == 0 or rest[i - 1] != '\\')) in_quotes = !in_quotes;
            if (rest[i] == ';' and !in_quotes) break;
        }
        const seg = std.mem.trim(u8, rest[0..i], " \t");
        rest = if (i < rest.len) rest[i + 1 ..] else "";
        const eq = std.mem.indexOfScalar(u8, seg, '=') orelse continue;
        const k = std.mem.trim(u8, seg[0..eq], " \t");
        if (!std.ascii.eqlIgnoreCase(k, target)) continue;
        var v = std.mem.trim(u8, seg[eq + 1 ..], " \t");
        if (v.len >= 2 and v[0] == '"' and v[v.len - 1] == '"') {
            v = v[1 .. v.len - 1];
        }
        return v;
    }
    return null;
}

pub fn parse(allocator: std.mem.Allocator, content_type: []const u8, body: []const u8) !ParseResult {
    var result: ParseResult = .{ .allocator = allocator };
    errdefer result.deinit();

    const scratch = try allocator.alloc(u8, 64 * 1024);
    defer allocator.free(scratch);

    var collector: Collector = .{ .allocator = allocator, .result = &result };
    defer collector.deinit();

    var walker = mime.Walker.init(scratch, mime.Sink.init(&collector), .{
        .max_depth = 4,
        .max_parts = 1024,
        .max_header_bytes = 32 * 1024,
    });

    const outer_header = try std.fmt.allocPrint(allocator, "Content-Type: {s}\r\n\r\n", .{content_type});
    defer allocator.free(outer_header);

    walker.beginWithHeaders(outer_header) catch {
        result.strict_error = true;
        return result;
    };
    walker.feed(body) catch {
        result.strict_error = true;
        return result;
    };
    walker.finish() catch {
        result.strict_error = true;
        return result;
    };

    if (!result.saw_multipart_container) {
        result.strict_error = true;
    }
    return result;
}
