//! Embedded static assets for the STX operations console (#61).
//!
//! Production binaries embed pre-rendered HTML, fingerprinted CSS/JS, and
//! pre-compressed gzip and zstd representations directly in read-only data.
//! Serving the console requires zero heap allocation, zero filesystem I/O,
//! and no Bun or STX runtime.

const std = @import("std");
const generated = @import("console_assets_generated.zig");

pub const EmbeddedAsset = generated.EmbeddedAsset;
pub const assets = generated.assets;
pub const content_security_policy = generated.content_security_policy;

/// Upper bound on request path length accepted by the asset router.
pub const max_path_len: usize = 256;

/// Upper bound on Accept-Encoding header length inspected during negotiation.
pub const max_accept_encoding_len: usize = 512;

pub const Encoding = enum {
    identity,
    gzip,
    zstd,

    pub fn headerValue(self: Encoding) ?[]const u8 {
        return switch (self) {
            .identity => null,
            .gzip => "gzip",
            .zstd => "zstd",
        };
    }
};

pub const SelectedBody = struct {
    encoding: Encoding,
    bytes: []const u8,
};

pub const SecurityHeader = struct {
    name: []const u8,
    value: []const u8,
};

pub const security_headers = [_]SecurityHeader{
    .{ .name = "Content-Security-Policy", .value = content_security_policy },
    .{ .name = "X-Content-Type-Options", .value = "nosniff" },
    .{ .name = "X-Frame-Options", .value = "DENY" },
    .{ .name = "Referrer-Policy", .value = "no-referrer" },
    .{ .name = "Vary", .value = "Accept-Encoding" },
};

/// Reject paths containing traversal, backslashes, NUL bytes, control chars,
/// or exceeding `max_path_len`.
pub fn isSafePath(path: []const u8) bool {
    if (path.len == 0 or path.len > max_path_len) return false;
    if (path[0] != '/') return false;
    for (path) |ch| {
        if (ch == 0 or ch == '\\' or ch < 0x20 or ch == 0x7f) return false;
    }
    var segments = std.mem.splitScalar(u8, path, '/');
    while (segments.next()) |seg| {
        if (std.mem.eql(u8, seg, "..")) return false;
    }
    return true;
}

/// Strip query string or fragment before lookup.
fn stripQuery(raw_path: []const u8) []const u8 {
    if (std.mem.indexOfAny(u8, raw_path, "?#")) |idx| {
        return raw_path[0..idx];
    }
    return raw_path;
}

/// Look up an exact embedded asset by URL path, or fall back to `/index.html`
/// for client-side console SPA routes. Never intercepts `/api/` or missing
/// `/assets/` files.
pub fn lookup(raw_path: []const u8) ?*const EmbeddedAsset {
    const path = stripQuery(raw_path);
    if (!isSafePath(path)) return null;

    if (std.mem.eql(u8, path, "/") or std.mem.eql(u8, path, "/index.html")) {
        return findExact("/index.html");
    }

    if (findExact(path)) |asset| return asset;

    // Never shadow API endpoints or mask missing static asset files.
    if (std.mem.startsWith(u8, path, "/api/") or std.mem.eql(u8, path, "/api")) return null;
    if (std.mem.startsWith(u8, path, "/assets/")) return null;

    // File-extension paths other than HTML are treated as real missing files.
    const last_slash = std.mem.lastIndexOfScalar(u8, path, '/') orelse 0;
    const tail = path[last_slash + 1 ..];
    if (std.mem.indexOfScalar(u8, tail, '.') != null) return null;

    return findExact("/index.html");
}

pub fn findExact(path: []const u8) ?*const EmbeddedAsset {
    for (&assets) |*asset| {
        if (std.mem.eql(u8, asset.url_path, path)) return asset;
    }
    return null;
}

/// Return the Cache-Control policy for an embedded asset.
pub fn cacheControl(asset: *const EmbeddedAsset) []const u8 {
    return if (asset.immutable)
        "public, max-age=31536000, immutable"
    else
        "no-cache";
}

/// Select the best pre-compressed payload supported by `accept_encoding`.
/// Prefers zstd over gzip over identity when smaller than or equal to raw bytes,
/// and honors explicit `q=0` refusals.
pub fn selectEncoding(asset: *const EmbeddedAsset, accept_encoding: ?[]const u8) SelectedBody {
    const header = accept_encoding orelse return .{ .encoding = .identity, .bytes = asset.raw };
    if (header.len == 0 or header.len > max_accept_encoding_len) {
        return .{ .encoding = .identity, .bytes = asset.raw };
    }

    if (acceptsToken(header, "zstd") and asset.zstd.len > 0 and asset.zstd.len < asset.raw.len) {
        return .{ .encoding = .zstd, .bytes = asset.zstd };
    }
    if (acceptsToken(header, "gzip") and asset.gzip.len > 0 and asset.gzip.len < asset.raw.len) {
        return .{ .encoding = .gzip, .bytes = asset.gzip };
    }
    return .{ .encoding = .identity, .bytes = asset.raw };
}

fn acceptsToken(header: []const u8, token: []const u8) bool {
    var parts = std.mem.splitScalar(u8, header, ',');
    while (parts.next()) |raw_part| {
        const part = std.mem.trim(u8, raw_part, " \t");
        if (part.len == 0) continue;

        var semi = std.mem.splitScalar(u8, part, ';');
        const name = std.mem.trim(u8, semi.next() orelse "", " \t");
        if (!std.ascii.eqlIgnoreCase(name, token)) continue;

        var refused = false;
        while (semi.next()) |param_raw| {
            const param = std.mem.trim(u8, param_raw, " \t");
            if (param.len >= 2 and (param[0] == 'q' or param[0] == 'Q') and param[1] == '=') {
                const qval = std.mem.trim(u8, param[2..], " \t");
                if (std.mem.eql(u8, qval, "0") or
                    std.mem.eql(u8, qval, "0.0") or
                    std.mem.eql(u8, qval, "0.00") or
                    std.mem.eql(u8, qval, "0.000"))
                {
                    refused = true;
                }
            }
        }
        return !refused;
    }
    return false;
}

/// Match an `If-None-Match` header against the asset's ETag (strong or weak).
pub fn matchesIfNoneMatch(asset: *const EmbeddedAsset, header: ?[]const u8) bool {
    const value = header orelse return false;
    if (value.len == 0 or value.len > max_accept_encoding_len) return false;
    var parts = std.mem.splitScalar(u8, value, ',');
    while (parts.next()) |raw| {
        var tag = std.mem.trim(u8, raw, " \t");
        if (std.mem.eql(u8, tag, "*")) return true;
        if (std.mem.startsWith(u8, tag, "W/")) {
            tag = tag[2..];
        }
        if (std.mem.eql(u8, tag, asset.etag)) return true;
    }
    return false;
}

// ---- tests --------------------------------------------------------------

const testing = std.testing;

test "embedded assets include index.html plus fingerprinted css and js" {
    const index = lookup("/").?;
    try testing.expectEqualStrings("/index.html", index.url_path);
    try testing.expect(!index.immutable);
    try testing.expectEqualStrings("no-cache", cacheControl(index));
    try testing.expect(std.mem.indexOf(u8, index.raw, "waf-console-root") != null);

    var found_css = false;
    var found_js = false;
    for (&assets) |*asset| {
        try testing.expect(asset.raw.len > 0);
        try testing.expect(asset.gzip.len > 0);
        try testing.expect(asset.zstd.len > 0);
        try testing.expect(asset.etag.len >= 10);

        // Verify SHA-256 digest matches embedded raw bytes.
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(asset.raw, &digest, .{});
        const hex = std.fmt.bytesToHex(digest, .lower);
        try testing.expectEqualStrings(&hex, asset.sha256);

        if (std.mem.startsWith(u8, asset.url_path, "/assets/") and std.mem.endsWith(u8, asset.url_path, ".css")) {
            found_css = true;
            try testing.expect(asset.immutable);
            try testing.expectEqualStrings("public, max-age=31536000, immutable", cacheControl(asset));
            try testing.expect(lookup(asset.url_path) == asset);
        }
        if (std.mem.startsWith(u8, asset.url_path, "/assets/") and std.mem.endsWith(u8, asset.url_path, ".js")) {
            found_js = true;
            try testing.expect(asset.immutable);
            try testing.expect(lookup(asset.url_path) == asset);
        }
    }
    try testing.expect(found_css);
    try testing.expect(found_js);
}

test "lookup routes SPA paths to index.html and rejects traversal, API, and missing assets" {
    try testing.expectEqualStrings("/index.html", lookup("/events").?.url_path);
    try testing.expectEqualStrings("/index.html", lookup("/rulesets?version=2").?.url_path);
    try testing.expectEqualStrings("/index.html", lookup("/fleet/nodes/abc").?.url_path);

    try testing.expect(lookup("/api/v1/health") == null);
    try testing.expect(lookup("/api") == null);
    try testing.expect(lookup("/assets/nonexistent.js") == null);
    try testing.expect(lookup("/favicon.ico") == null);
    try testing.expect(lookup("/../etc/passwd") == null);
    try testing.expect(lookup("/assets/../../secret") == null);
    try testing.expect(lookup("relative/path") == null);
    try testing.expect(lookup("") == null);
    try testing.expect(lookup("/bad\x00path") == null);

    var too_long: [max_path_len + 8]u8 = undefined;
    too_long[0] = '/';
    @memset(too_long[1..], 'a');
    try testing.expect(lookup(&too_long) == null);
}

test "encoding negotiation prefers zstd then gzip and respects q=0" {
    const index = lookup("/").?;
    const zstd_sel = selectEncoding(index, "gzip, deflate, br, zstd");
    try testing.expectEqual(Encoding.zstd, zstd_sel.encoding);
    try testing.expectEqualStrings("zstd", zstd_sel.encoding.headerValue().?);
    try testing.expect(zstd_sel.bytes.len < index.raw.len);

    const gzip_sel = selectEncoding(index, "gzip, zstd;q=0");
    try testing.expectEqual(Encoding.gzip, gzip_sel.encoding);
    try testing.expectEqualStrings("gzip", gzip_sel.encoding.headerValue().?);

    const id_sel = selectEncoding(index, "gzip;q=0, zstd;q=0");
    try testing.expectEqual(Encoding.identity, id_sel.encoding);
    try testing.expect(id_sel.encoding.headerValue() == null);
    try testing.expectEqual(index.raw.len, id_sel.bytes.len);

    const no_header = selectEncoding(index, null);
    try testing.expectEqual(Encoding.identity, no_header.encoding);
}

test "ETag matching and strict CSP policy" {
    const index = lookup("/").?;
    try testing.expect(matchesIfNoneMatch(index, index.etag));
    try testing.expect(matchesIfNoneMatch(index, "*"));
    try testing.expect(!matchesIfNoneMatch(index, "\"different\""));
    try testing.expect(!matchesIfNoneMatch(index, null));

    try testing.expect(std.mem.indexOf(u8, content_security_policy, "default-src 'self'") != null);
    try testing.expect(std.mem.indexOf(u8, content_security_policy, "unsafe-inline") == null);
    try testing.expect(std.mem.indexOf(u8, content_security_policy, "unsafe-eval") == null);
    try testing.expect(std.mem.indexOf(u8, content_security_policy, "sha256-") != null);
}
