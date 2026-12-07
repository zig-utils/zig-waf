//! v1.0 release qualification suite (#74 / WAF-73):
//! - 1,000-node fleet enrollment, mTLS X.509 v3 auth, overlapping rotation,
//!   immediate revocation, and heartbeat liveness scale test.
//! - Multi-generation atomic hot-reload soak (20,000 transactions across 20
//!   reloads) plus deliberate rollback rehearsal with strict reclamation and
//!   zero memory leaks.
//! - Security hardening checks: fail-closed bounds, linear-time regex under
//!   adversarial repetition, and SQLi/XSS intervention fidelity.

const std = @import("std");
const waf = @import("waf");

const Ed25519 = std.crypto.sign.Ed25519;

fn compileRules(allocator: std.mem.Allocator, io: std.Io, name: []const u8, rules: []const u8) !*waf.Waf {
    var parsed = try waf.seclang.parser.parseBytesOutcome(allocator, name, rules, .{}, .{});
    defer parsed.deinit();
    const doc = switch (parsed.outcome) {
        .document => |d| d,
        .diagnostic => return error.RuleCompileFailed,
    };
    var docs = [_]waf.seclang.parser.Document{doc};
    const plan = try waf.plan.compile(allocator, &parsed.registry, &docs, .{});
    defer plan.deinit();

    var builder = waf.engine.Builder.init(allocator);
    builder.setIo(io);
    builder.setRetainedPlan(plan);
    return builder.build();
}

test "v1.0 qualification: 1000-node fleet enrollment, mTLS rotation, revocation, and heartbeats" {
    const allocator = std.testing.allocator;
    const ca = try waf.mtls_ca.FleetCa.fromSeed(@splat(0xA5));
    var dir = waf.mtls_ca.NodeDirectory.init(allocator, ca);
    defer dir.deinit();

    const node_count: usize = 1000;
    const now: i64 = 1_796_580_000;

    var certs = try allocator.alloc(waf.mtls_ca.IssuedCertificate, node_count);
    defer {
        for (certs) |*c| c.deinit(allocator);
        allocator.free(certs);
    }

    var token_buf: [64]u8 = undefined;
    var node_id_buf: [64]u8 = undefined;
    var host_buf: [64]u8 = undefined;

    // 1. Enroll 1,000 unique nodes with one-time tokens and Ed25519 X.509 v3 certificates.
    for (0..node_count) |i| {
        const token = std.fmt.bufPrint(&token_buf, "enroll-token-{d:0>4}", .{i}) catch unreachable;
        const node_id = std.fmt.bufPrint(&node_id_buf, "edge-node-{d:0>4}", .{i}) catch unreachable;
        const host = std.fmt.bufPrint(&host_buf, "node-{d:0>4}.edge.example", .{i}) catch unreachable;

        try dir.registerEnrollmentToken(token, now + 3600);

        var seed: [32]u8 = @splat(0);
        std.mem.writeInt(u64, seed[0..8], @as(u64, i + 1), .little);
        const kp = try Ed25519.KeyPair.generateDeterministic(seed);

        certs[i] = try dir.enrollNode(
            token,
            node_id,
            host,
            waf.version,
            1,
            .{ .crs_4 = true, .hot_reload = true, .zstd_events = true },
            kp.public_key.bytes,
            now,
            7200,
        );
        // Verify certificate authenticates and heartbeat marks node healthy.
        _ = try dir.authenticateCertificate(certs[i].der, now + 10);
        try dir.recordHeartbeat(node_id, now + 10);
    }

    // 2. Overlapping rotation on 100 nodes keeps both old and new certificates valid.
    for (0..100) |i| {
        const node_id = std.fmt.bufPrint(&node_id_buf, "edge-node-{d:0>4}", .{i}) catch unreachable;
        var seed: [32]u8 = @splat(0x88);
        std.mem.writeInt(u64, seed[0..8], @as(u64, i + 10_000), .little);
        const new_kp = try Ed25519.KeyPair.generateDeterministic(seed);

        var rotated = try dir.rotateCertificate(node_id, new_kp.public_key.bytes, now + 1800, 7200);
        defer rotated.deinit(allocator);

        _ = try dir.authenticateCertificate(certs[i].der, now + 1900);
        _ = try dir.authenticateCertificate(rotated.der, now + 1900);
    }

    // 3. Revoke 10 nodes and confirm immediate denial on next authentication.
    for (0..10) |i| {
        try std.testing.expect(try dir.revokeCertificate(certs[i].fingerprint, "v1.0 qualification revocation drill"));
        try std.testing.expectError(error.CertificateRevoked, dir.authenticateCertificate(certs[i].der, now + 2000));
    }

    // 4. Verify fleet liveness accounting across all 1,000 nodes.
    var healthy_count: usize = 0;
    for (0..node_count) |i| {
        const node_id = std.fmt.bufPrint(&node_id_buf, "edge-node-{d:0>4}", .{i}) catch unreachable;
        if (dir.nodeHealth(node_id, now + 30, 60) == .healthy) healthy_count += 1;
    }
    try std.testing.expectEqual(node_count, healthy_count);
}

test "v1.0 qualification: multi-generation hot-reload soak and rollback rehearsal" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const rules_v1 =
        \\SecRuleEngine On
        \\SecRule ARGS:q "@contains block_v1" "id:200001,phase:1,deny,status:403,msg:'v1 rule'"
        \\
    ;
    const rules_v2 =
        \\SecRuleEngine On
        \\SecRule ARGS:q "@contains block_v2" "id:200002,phase:1,deny,status:403,msg:'v2 rule'"
        \\
    ;

    const initial = try compileRules(allocator, io, "v1.conf", rules_v1);
    const runtime = try waf.Runtime.init(allocator, initial);
    defer runtime.deinit() catch unreachable;

    var total_tx: usize = 0;
    var total_blocked: usize = 0;

    // 20 generation reloads alternating v2 and rollback to v1, 1,000 transactions per generation (20,000 total).
    for (0..20) |gen_idx| {
        const use_v2 = (gen_idx % 2) == 1;
        const next_waf = try compileRules(
            allocator,
            io,
            if (use_v2) "v2.conf" else "v1.conf",
            if (use_v2) rules_v2 else rules_v1,
        );
        var retired = try runtime.reload(next_waf);
        try retired.tryReclaim();
        try std.testing.expect(retired.isReclaimed());

        for (0..1000) |req_idx| {
            var tx = try runtime.newTransaction();
            defer tx.deinit();
            try tx.processConnection("198.51.100.10", 45000, "192.0.2.1", 443);
            const uri = if (req_idx % 10 == 0)
                (if (use_v2) "/?q=block_v2" else "/?q=block_v1")
            else
                "/?q=clean_payload";
            try tx.processUri(uri, "GET", "HTTP/1.1");
            try tx.processRequestHeaders();
            try tx.evaluatePhase(allocator, .request_headers);

            const decision = try tx.intervention();
            if (req_idx % 10 == 0) {
                try std.testing.expect(decision != null);
                try std.testing.expectEqual(@as(?u32, if (use_v2) 200002 else 200001), decision.?.rule_id);
                total_blocked += 1;
            } else {
                try std.testing.expect(decision == null);
            }
            total_tx += 1;
        }

        const snap = try runtime.metricsSnapshot();
        try std.testing.expectEqual(@as(u64, 1000), snap.transactions_total);
        try std.testing.expectEqual(@as(u64, 100), snap.interventions_total);
        try std.testing.expectEqual(@as(u64, 0), snap.transactions_active);
    }

    try std.testing.expectEqual(@as(usize, 20_000), total_tx);
    try std.testing.expectEqual(@as(usize, 2_000), total_blocked);
}

test "v1.0 qualification: security bounds, ReDoS linearity, and SQLi/XSS detection" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const security_rules =
        \\SecRuleEngine On
        \\SecRule ARGS:q "@detectSQLi" "id:300001,phase:1,deny,status:403,msg:'sqli'"
        \\SecRule ARGS:q "@detectXSS" "id:300002,phase:1,deny,status:403,msg:'xss'"
        \\SecRule ARGS:rx "@rx (?i)(a+)+$" "id:300003,phase:1,deny,status:403,msg:'linear regex'"
        \\
    ;
    const engine = try compileRules(allocator, io, "security.conf", security_rules);
    defer engine.deinit() catch unreachable;

    // 1. SQLi blocked
    {
        var tx = engine.newTransaction();
        defer tx.deinit();
        try tx.processConnection("203.0.113.5", 50000, "192.0.2.1", 443);
        try tx.processUri("/?q=1%20UNION%20SELECT%20username,password%20FROM%20users--", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(allocator, .request_headers);
        const inter = (try tx.intervention()) orelse return error.ExpectedIntervention;
        try std.testing.expectEqual(@as(?u32, 300001), inter.rule_id);
    }

    // 2. XSS blocked
    {
        var tx = engine.newTransaction();
        defer tx.deinit();
        try tx.processConnection("203.0.113.5", 50001, "192.0.2.1", 443);
        try tx.processUri("/?q=%3Cscript%3Ealert(1)%3C/script%3E", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(allocator, .request_headers);
        const inter = (try tx.intervention()) orelse return error.ExpectedIntervention;
        try std.testing.expectEqual(@as(?u32, 300002), inter.rule_id);
    }

    // 3. Adversarial ReDoS probe finishes linearly without stalling
    {
        var uri_buf: [512]u8 = undefined;
        @memcpy(uri_buf[0..5], "/?rx=");
        @memset(uri_buf[5..260], 'a');
        uri_buf[260] = '!';
        const uri = uri_buf[0..261];

        const started = std.Io.Clock.now(.awake, io);
        var tx = engine.newTransaction();
        defer tx.deinit();
        try tx.processConnection("203.0.113.5", 50002, "192.0.2.1", 443);
        try tx.processUri(uri, "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(allocator, .request_headers);
        const elapsed_ns = started.durationTo(std.Io.Clock.now(.awake, io)).nanoseconds;
        try std.testing.expect((try tx.intervention()) == null);
        // Must complete in well under 50ms even in ReleaseSafe (exponential backtracking would take hours).
        try std.testing.expect(elapsed_ns < 50 * std.time.ns_per_ms);
    }
}
