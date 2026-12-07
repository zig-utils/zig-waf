//! Offline OWASP CRS 4.28.0 FTW and multiphase compatibility regression suite
//! (WAF-37 / #38). Exercises every SecLang execution semantic required by
//! unmodified OWASP CRS 4.28.0 so regressions are caught directly by
//! `zig build test` even without an external CRS checkout.

const std = @import("std");
const waf = @import("waf");

fn buildWafFromRules(allocator: std.mem.Allocator, rules: []const u8, mode: waf.engine.Mode) !struct {
    plan: *waf.plan.Plan,
    engine: *waf.Waf,
} {
    var parsed = try waf.seclang.parser.parseBytes(allocator, "crs-ftw.conf", rules, .{}, .{});
    defer parsed.deinit();
    var docs = [_]waf.seclang.parser.Document{parsed.document};
    const compiled = try waf.plan.compile(allocator, &parsed.registry, &docs, .{});
    errdefer compiled.deinit();
    var builder = waf.engine.Builder.init(allocator);
    builder.setMode(mode);
    builder.setRetainedPlan(compiled);
    const engine = try builder.build();
    return .{ .plan = compiled, .engine = engine };
}

fn hasLoggedRule(tx: *const waf.Transaction, id: u64) bool {
    for (tx.match_intents.items) |intent| {
        if (intent.log and intent.external_id == id) return true;
    }
    return false;
}

test "CRS 920420 pattern: chain head capture and setvar visible to chained @within" {
    const allocator = std.testing.allocator;
    const rules =
        \\SecRuleEngine DetectionOnly
        \\SecAction "id:900220,phase:1,pass,t:none,nolog,setvar:'tx.allowed_request_content_type=|application/x-www-form-urlencoded| |application/json|'"
        \\SecRule REQUEST_HEADERS:Content-Type "@rx ^[^;\s]+" \
        \\    "id:920420,phase:1,pass,log,capture,t:none,setvar:'tx.content_type=|%{tx.0}|',chain"
        \\    SecRule TX:content_type "!@within %{tx.allowed_request_content_type}" \
        \\        "t:lowercase,setvar:'tx.inbound_anomaly_score_pl1=+5'"
    ;
    const built = try buildWafFromRules(allocator, rules, .detection_only);
    defer built.plan.deinit();
    defer built.engine.deinit() catch unreachable;

    // Disallowed content type fires 920420.
    {
        var tx = built.engine.newTransaction();
        defer tx.deinit();
        try tx.processConnection("127.0.0.1", 50000, "127.0.0.1", 80);
        try tx.processUri("/", "POST", "HTTP/1.1");
        try tx.addRequestHeader("Content-Type", "my-custom/type; charset=utf-8");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(allocator, .request_headers);
        try std.testing.expect(hasLoggedRule(&tx, 920420));
    }

    // Allowed content type does not fire 920420.
    {
        var tx = built.engine.newTransaction();
        defer tx.deinit();
        try tx.processConnection("127.0.0.1", 50000, "127.0.0.1", 80);
        try tx.processUri("/", "POST", "HTTP/1.1");
        try tx.addRequestHeader("Content-Type", "application/json; charset=utf-8");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(allocator, .request_headers);
        try std.testing.expect(!hasLoggedRule(&tx, 920420));
    }
}

test "CRS 944120 pattern: MATCHED_VARS chain and XML REQUEST_BODY isolation" {
    const allocator = std.testing.allocator;
    const rules =
        \\SecRuleEngine DetectionOnly
        \\SecRequestBodyAccess On
        \\SecRule REQUEST_HEADERS:Content-Type "^application/xml" "id:200000,phase:1,pass,nolog,t:lowercase,ctl:requestBodyProcessor=XML"
        \\SecRule ARGS|ARGS_NAMES|REQUEST_BODY|REQUEST_HEADERS|!REQUEST_HEADERS:Cookie|XML:/*|XML://@* \
        \\    "@rx (?:clonetransform|xmldecod)er" \
        \\    "id:944120,phase:2,pass,log,t:none,t:lowercase,logdata:'Matched Data: %{MATCHED_VAR} found within %{MATCHED_VAR_NAME}',chain"
        \\    SecRule MATCHED_VARS "@rx (?:runtime|processbuilder)" "setvar:'tx.rce_score=+5'"
    ;
    const built = try buildWafFromRules(allocator, rules, .detection_only);
    defer built.plan.deinit();
    defer built.engine.deinit() catch unreachable;

    // Form POST carrying both keywords triggers 944120 with qualified MATCHED_VAR_NAME.
    {
        var tx = built.engine.newTransaction();
        defer tx.deinit();
        try tx.processConnection("127.0.0.1", 50000, "127.0.0.1", 80);
        try tx.processUri("/post", "POST", "HTTP/1.1");
        try tx.addRequestHeader("Content-Type", "application/x-www-form-urlencoded");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(allocator, .request_headers);
        try tx.writeRequestBody("test=ProcessBuilder.evil.clonetransformer");
        try tx.processRequestBody();
        try tx.evaluatePhase(allocator, .request_body);
        try std.testing.expect(hasLoggedRule(&tx, 944120));
        var saw_qualified = false;
        for (tx.match_intents.items) |intent| {
            if (intent.external_id == 944120) {
                if (intent.log_data) |ld| {
                    if (std.mem.indexOf(u8, ld, "ARGS:test") != null) saw_qualified = true;
                }
            }
        }
        try std.testing.expect(saw_qualified);
    }

    // XML element tag name must not trigger 944120 because REQUEST_BODY is not
    // populated for XML bodies unless forceRequestBodyVariable=On is set.
    {
        var tx = built.engine.newTransaction();
        defer tx.deinit();
        try tx.processConnection("127.0.0.1", 50000, "127.0.0.1", 80);
        try tx.processUri("/post", "POST", "HTTP/1.1");
        try tx.addRequestHeader("Content-Type", "application/xml");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(allocator, .request_headers);
        try tx.writeRequestBody("<?xml version=\"1.0\"?><xml><ProcessBuilder.evil.clonetransformer>safe</ProcessBuilder.evil.clonetransformer></xml>");
        try tx.processRequestBody();
        try tx.evaluatePhase(allocator, .request_body);
        try std.testing.expect(!hasLoggedRule(&tx, 944120));
    }

    // Negated target !REQUEST_HEADERS:Cookie must prevent Cookie header match.
    {
        var tx = built.engine.newTransaction();
        defer tx.deinit();
        try tx.processConnection("127.0.0.1", 50000, "127.0.0.1", 80);
        try tx.processUri("/get", "GET", "HTTP/1.1");
        try tx.addRequestHeader("Cookie", "sid=ProcessBuilder.evil.clonetransformer");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(allocator, .request_headers);
        try tx.processRequestBody();
        try tx.evaluatePhase(allocator, .request_body);
        try std.testing.expect(!hasLoggedRule(&tx, 944120));
    }
}

test "CRS 922150 + 922110 pattern: multi-match pass and case-insensitive TX regex selector" {
    const allocator = std.testing.allocator;
    const rules =
        \\SecRuleEngine DetectionOnly
        \\SecRequestBodyAccess On
        \\SecRule &MULTIPART_PART_HEADERS "@gt 0" "id:922140,phase:2,pass,t:none,nolog,setvar:'tx.multipart_headers_content_counter=0'"
        \\SecRule MULTIPART_PART_HEADERS "@rx ^content-type\s*:\s*(.*)$" \
        \\    "id:922150,phase:2,pass,capture,t:none,t:lowercase,nolog,setvar:'tx.multipart_headers_content_types_%{tx.multipart_headers_content_counter}=%{tx.1}',setvar:'tx.multipart_headers_content_counter=+1'"
        \\SecRule TX:/MULTIPART_HEADERS_CONTENT_TYPES_*/ "!@rx ^text/plain(?:;\s*charset=utf-8)?$" \
        \\    "id:922110,phase:2,pass,log,t:none,t:lowercase"
    ;
    const built = try buildWafFromRules(allocator, rules, .detection_only);
    defer built.plan.deinit();
    defer built.engine.deinit() catch unreachable;

    var tx = built.engine.newTransaction();
    defer tx.deinit();
    try tx.processConnection("127.0.0.1", 50000, "127.0.0.1", 80);
    try tx.processUri("/upload", "POST", "HTTP/1.1");
    try tx.addRequestHeader("Content-Type", "multipart/form-data; boundary=BOUND");
    try tx.processRequestHeaders();
    try tx.evaluatePhase(allocator, .request_headers);
    const body =
        "--BOUND\r\n" ++
        "Content-Disposition: form-data; name=\"a\"\r\n" ++
        "Content-Type: text/plain; charset=utf-8\r\n" ++
        "\r\n" ++
        "ok\r\n" ++
        "--BOUND\r\n" ++
        "Content-Disposition: form-data; name=\"b\"\r\n" ++
        "Content-Type: text/plain; charset=ibm037\r\n" ++
        "\r\n" ++
        "bad\r\n" ++
        "--BOUND--\r\n";
    try tx.writeRequestBody(body);
    try tx.processRequestBody();
    try tx.evaluatePhase(allocator, .request_body);
    try std.testing.expect(hasLoggedRule(&tx, 922110));
}

test "CRS 933151 + 942521 patterns: percent-decoded REQUEST_FILENAME and long-input linear capture" {
    const allocator = std.testing.allocator;
    const rules =
        \\SecRuleEngine DetectionOnly
        \\SecRequestBodyAccess On
        \\SecRule REQUEST_FILENAME "@rx (?i)\barray_diff[\s\x0b]*\(" "id:933151,phase:2,pass,log,t:none"
        \\SecRule ARGS "@rx (?i)^(?:[^']*?(?:'[^']*?'[^']*?)*?'|[^\"]*?(?:\"[^\"]*?\"[^\"]*?)*?\"|[^`]*?(?:`[^`]*?`[^`]*?)*?`)[\s\x0b]*([0-9A-Z_a-z]+)\b" \
        \\    "id:942521,phase:2,pass,log,capture,t:none,t:urlDecodeUni,chain"
        \\    SecRule TX:1 "@rx ^(?:and|or)$" "t:none"
    ;
    const built = try buildWafFromRules(allocator, rules, .detection_only);
    defer built.plan.deinit();
    defer built.engine.deinit() catch unreachable;

    // Percent-decoded REQUEST_FILENAME matches 933151 with t:none.
    {
        var tx = built.engine.newTransaction();
        defer tx.deinit();
        try tx.processConnection("127.0.0.1", 50000, "127.0.0.1", 80);
        try tx.processUri("/get/array_diff%20%28", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(allocator, .request_headers);
        try tx.processRequestBody();
        try tx.evaluatePhase(allocator, .request_body);
        try std.testing.expect(hasLoggedRule(&tx, 933151));
    }

    // 2,127-byte quote alternation payload matches 942521 in linear time with TX:1="or".
    {
        var payload: std.ArrayList(u8) = .empty;
        defer payload.deinit(allocator);
        try payload.appendSlice(allocator, "var=");
        for (0..1060) |_| try payload.appendSlice(allocator, "'.");
        try payload.appendSlice(allocator, "'or");

        var tx = built.engine.newTransaction();
        defer tx.deinit();
        try tx.processConnection("127.0.0.1", 50000, "127.0.0.1", 80);
        try tx.processUri("/post", "POST", "HTTP/1.1");
        try tx.addRequestHeader("Content-Type", "application/x-www-form-urlencoded");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(allocator, .request_headers);
        try tx.writeRequestBody(payload.items);
        try tx.processRequestBody();
        try tx.evaluatePhase(allocator, .request_body);
        try std.testing.expect(hasLoggedRule(&tx, 942521));
    }
}
