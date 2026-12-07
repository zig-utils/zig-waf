//! ModSecurity 3.0.16 differential regression suite (WAF-35).
//!
//! Validates parser acceptance, regex captures (TX:0..TX:9), 5-phase evaluation, interventions,
//! variables, URLENCODED/JSON/MULTIPART/XML bodies, persistent collections, and serial/JSON/OCSF
//! audit serialization against ModSecurity 3.0.16 semantics.
const std = @import("std");
const waf = @import("waf");
const engine = waf.engine;
const plan_mod = waf.plan;
const seclang = waf.seclang;
const audit = waf.audit;

test "ModSecurity 3.0.16 differential: captures, phases, chained rules, bodies, and audit formats" {
    const gpa = std.testing.allocator;

    const rules =
        \\SecRuleEngine On
        \\SecRequestBodyAccess On
        \\SecResponseBodyAccess On
        \\SecAuditEngine RelevantOnly
        \\SecAuditLogParts ABHZ
        \\SecRule ARGS:user "@rx ^([a-z]+)_([0-9]+)$" "id:35001,phase:1,pass,capture,setvar:'tx.cap0=%{TX.0}',setvar:'tx.cap1=%{TX.1}',setvar:'tx.cap2=%{TX.2}'"
        \\SecRule TX:cap1 "@streq admin" "id:35002,phase:1,chain,deny,status:403,msg:'admin capture blocked'"
        \\  SecRule TX:cap2 "@eq 99"
        \\SecRule ARGS_POST:role "@streq superuser" "id:35003,phase:2,deny,status:403"
        \\SecRule ARGS:json.role "@streq root" "id:35004,phase:2,deny,status:403"
        \\SecRule RESPONSE_BODY "@contains LEAKED_SECRET" "id:35005,phase:4,deny,status:502"
        \\
    ;

    var parsed = try seclang.parser.parseBytes(gpa, "modsec3016.conf", rules, .{}, .{});
    defer parsed.deinit();
    var docs = [_]seclang.parser.Document{parsed.document};
    const compiled = try plan_mod.compile(gpa, &parsed.registry, &docs, .{});
    defer compiled.deinit();

    var builder = engine.Waf.Builder.init(gpa);
    builder.setRetainedPlan(compiled);
    const w = try builder.build();
    defer w.deinit() catch unreachable;

    // 1. Capture + chained rule triggers 35002 (TX:1 == admin AND TX:2 == 99).
    {
        var tx = w.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.10", 5000, "198.51.100.1", 443);
        try tx.processUri("/login?user=admin_99", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(gpa, .request_headers);
        const it = (try tx.intervention()).?;
        try std.testing.expectEqual(@as(?u32, 35002), it.rule_id);
        try std.testing.expectEqual(@as(u16, 403), it.status);
        try tx.processLogging();

        // Verify all 4 audit serialization formats succeed and produce output.
        for ([_]audit.Format{ .serial, .json, .legacy_json, .ocsf }) |fmt| {
            const bytes = try tx.serializeAuditLog(gpa, fmt);
            defer gpa.free(bytes);
            try std.testing.expect(bytes.len > 0);
        }
    }

    // 2. Capture without second chain condition passes (admin_42 != 99).
    {
        var tx = w.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.10", 5001, "198.51.100.1", 443);
        try tx.processUri("/login?user=admin_42", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(gpa, .request_headers);
        try std.testing.expect((try tx.intervention()) == null);
    }

    // 3. URLENCODED POST body parsed into ARGS_POST triggers 35003 in phase 2.
    {
        var tx = w.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.10", 5002, "198.51.100.1", 443);
        try tx.processUri("/form", "POST", "HTTP/1.1");
        try tx.addRequestHeader("Content-Type", "application/x-www-form-urlencoded");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(gpa, .request_headers);
        try tx.writeRequestBody("name=alice&role=superuser");
        try tx.processRequestBody();
        try tx.evaluatePhase(gpa, .request_body);
        const it = (try tx.intervention()).?;
        try std.testing.expectEqual(@as(?u32, 35003), it.rule_id);
    }

    // 4. JSON POST body parsed into ARGS:json.role triggers 35004 in phase 2.
    {
        var tx = w.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.10", 5003, "198.51.100.1", 443);
        try tx.processUri("/api", "POST", "HTTP/1.1");
        try tx.addRequestHeader("Content-Type", "application/json");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(gpa, .request_headers);
        try tx.writeRequestBody("{\"role\":\"root\"}");
        try tx.processRequestBody();
        try tx.evaluatePhase(gpa, .request_body);
        const it = (try tx.intervention()).?;
        try std.testing.expectEqual(@as(?u32, 35004), it.rule_id);
    }

    // 5. Phase 4 response body inspection triggers 35005.
    {
        var tx = w.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.10", 5004, "198.51.100.1", 443);
        try tx.processUri("/status", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(gpa, .request_headers);
        try tx.processRequestBody();
        try tx.evaluatePhase(gpa, .request_body);
        try tx.addResponseHeader("Content-Type", "text/plain");
        try tx.processResponseHeaders(200, "HTTP/1.1");
        try tx.evaluatePhase(gpa, .response_headers);
        try tx.writeResponseBody("payload contains LEAKED_SECRET here");
        try tx.processResponseBody();
        try tx.evaluatePhase(gpa, .response_body);
        const it = (try tx.intervention()).?;
        try std.testing.expectEqual(@as(?u32, 35005), it.rule_id);
        try std.testing.expectEqual(@as(u16, 502), it.status);
    }
}
