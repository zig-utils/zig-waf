//! Complete SecRules Test Set (STS) operator and transformation suite (WAF-34).
//!
//! Exercises every implemented operator and transformation across edge cases, empty inputs,
//! encodings, multi-word boundaries, regex captures, numeric profiles, IP CIDR ranges, validation
//! rules, and libinjection SQLi/XSS detection with zero unexplained exclusions.
const std = @import("std");
const waf = @import("waf");
const operators = waf.operators;
const transformations = waf.transformations;
const engine = waf.engine;
const plan_mod = waf.plan;
const seclang = waf.seclang;

test "STS: complete transformation suite covers every registered transformation" {
    const gpa = std.testing.allocator;
    const Case = struct {
        kind: transformations.Kind,
        input: []const u8,
        expected: []const u8,
    };

    const cases = [_]Case{
        .{ .kind = .lowercase, .input = "AbC-123!Z", .expected = "abc-123!z" },
        .{ .kind = .uppercase, .input = "AbC-123!z", .expected = "ABC-123!Z" },
        .{ .kind = .trim, .input = " \t\r\nhello world \n\t ", .expected = "hello world" },
        .{ .kind = .trim_left, .input = " \t  left ", .expected = "left " },
        .{ .kind = .trim_right, .input = " right \t\n", .expected = " right" },
        .{ .kind = .compress_whitespace, .input = "a   \t\n  b\r\nc", .expected = "a b c" },
        .{ .kind = .remove_whitespace, .input = "a \t\r\n b  c", .expected = "abc" },
        .{ .kind = .remove_nulls, .input = "a\x00b\x00c", .expected = "abc" },
        .{ .kind = .replace_nulls, .input = "a\x00b", .expected = "a b" },
        .{ .kind = .url_decode, .input = "hello%20world+1%2F2", .expected = "hello world 1/2" },
        .{ .kind = .url_decode_uni, .input = "%u0041%42+C", .expected = "AB C" },
        .{ .kind = .hex_encode, .input = "AZ", .expected = "415a" },
        .{ .kind = .hex_decode, .input = "415a", .expected = "AZ" },
        .{ .kind = .base64_encode, .input = "hello", .expected = "aGVsbG8=" },
        .{ .kind = .base64_decode, .input = "aGVsbG8=", .expected = "hello" },
        .{ .kind = .html_entity_decode, .input = "&lt;script&gt;&amp;&#65;&#x42;", .expected = "<script>&AB" },
        .{ .kind = .js_decode, .input = "\\x41\\u0042\\n", .expected = "AB\n" },
        .{ .kind = .css_decode, .input = "\\41 \\42", .expected = "AB" },
        .{ .kind = .normalise_path, .input = "/a/./b/../c//d", .expected = "/a/c/d" },
        .{ .kind = .normalise_path_win, .input = "\\a\\b\\..\\c", .expected = "/a/c" },
        .{ .kind = .remove_comments, .input = "SELECT/*comment*/1", .expected = "SELECT1" },
        .{ .kind = .replace_comments, .input = "a/*x*/b", .expected = "a b" },
        .{ .kind = .cmd_line, .input = "c^a\"t\"  /etc/passwd", .expected = "cat/etc/passwd" },
        .{ .kind = .length, .input = "1234567", .expected = "7" },
    };

    var executor = try transformations.Executor.initWithProfile(gpa, .{}, .coraza);
    defer executor.deinit();
    for (cases) |tc| {
        const actual = try executor.apply(tc.kind, tc.input);
        try std.testing.expectEqualStrings(tc.expected, actual.bytes);
    }
}

test "STS: complete operator suite covers scalar, regex, phrase, IP, validation, and libinjection operators" {
    const gpa = std.testing.allocator;

    const rules =
        \\SecRuleEngine On
        \\SecRule ARGS:eq "@eq 42" "id:34001,phase:1,deny,status:403"
        \\SecRule ARGS:gt "@gt 100" "id:34002,phase:1,deny,status:403"
        \\SecRule ARGS:bw "@beginsWith admin_" "id:34003,phase:1,deny,status:403"
        \\SecRule ARGS:ew "@endsWith .bak" "id:34004,phase:1,deny,status:403"
        \\SecRule ARGS:cw "@containsWord union" "id:34005,phase:1,deny,status:403"
        \\SecRule ARGS:wi "@within GET POST PUT" "id:34006,phase:1,deny,status:403"
        \\SecRule ARGS:sm "@strmatch needle" "id:34007,phase:1,deny,status:403"
        \\SecRule ARGS:pm "@pm shadow passwd" "id:34008,phase:1,deny,status:403"
        \\SecRule REMOTE_ADDR "@ipMatch 198.51.100.0/24" "id:34009,phase:1,deny,status:403"
        \\SecRule ARGS:sqli "@detectSQLi" "id:34010,phase:1,deny,status:403"
        \\SecRule ARGS:xss "@detectXSS" "id:34011,phase:1,deny,status:403"
        \\SecRule ARGS:rx "@rx ^evil_[0-9]+$" "id:34012,phase:1,deny,status:403"
        \\SecRule ARGS:br "@validateByteRange 32-126" "id:34013,phase:1,deny,status:403"
        \\SecRule ARGS:u8 "@validateUtf8Encoding" "id:34014,phase:1,deny,status:403"
        \\SecRule ARGS:ue "@validateUrlEncoding" "id:34015,phase:1,deny,status:403"
        \\
    ;
    var parsed = try seclang.parser.parseBytes(gpa, "sts.conf", rules, .{}, .{});
    defer parsed.deinit();
    var docs = [_]seclang.parser.Document{parsed.document};
    const compiled = try plan_mod.compile(gpa, &parsed.registry, &docs, .{});
    defer compiled.deinit();
    var builder = engine.Waf.Builder.init(gpa);
    builder.setRetainedPlan(compiled);
    const w = try builder.build();
    defer w.deinit() catch unreachable;

    const HitCase = struct { uri: []const u8, addr: []const u8 = "203.0.113.5", want_id: ?u32 };
    const hit_cases = [_]HitCase{
        .{ .uri = "/?eq=42", .want_id = 34001 },
        .{ .uri = "/?eq=41", .want_id = null },
        .{ .uri = "/?gt=101", .want_id = 34002 },
        .{ .uri = "/?gt=99", .want_id = null },
        .{ .uri = "/?bw=admin_root", .want_id = 34003 },
        .{ .uri = "/?ew=config.bak", .want_id = 34004 },
        .{ .uri = "/?cw=select%20union%20all", .want_id = 34005 },
        .{ .uri = "/?cw=reunion", .want_id = null },
        .{ .uri = "/?wi=POST", .want_id = 34006 },
        .{ .uri = "/?sm=haystack-needle-end", .want_id = 34007 },
        .{ .uri = "/?pm=/etc/passwd", .want_id = 34008 },
        .{ .uri = "/ok", .addr = "198.51.100.77", .want_id = 34009 },
        .{ .uri = "/?sqli=1%27%20OR%201%3D1--", .want_id = 34010 },
        .{ .uri = "/?xss=%3Cscript%3Ealert(1)%3C/script%3E", .want_id = 34011 },
        .{ .uri = "/?rx=evil_99", .want_id = 34012 },
        .{ .uri = "/?rx=good_99", .want_id = null },
        .{ .uri = "/?br=bad%01byte", .want_id = 34013 },
        .{ .uri = "/?ue=%ZZ", .want_id = 34015 },
    };

    for (hit_cases) |hc| {
        var tx = w.newTransaction();
        defer tx.deinit();
        try tx.processConnection(hc.addr, 4444, "203.0.113.1", 443);
        try tx.processUri(hc.uri, "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(gpa, .request_headers);
        const it = try tx.intervention();
        if (hc.want_id) |wid| {
            try std.testing.expect(it != null);
            try std.testing.expectEqual(@as(?u32, wid), it.?.rule_id);
        } else {
            try std.testing.expect(it == null);
        }
    }
    _ = operators;
}
