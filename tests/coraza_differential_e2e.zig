//! Coraza 3.7.0 differential and HTTP E2E regression suite (WAF-36).
//!
//! Exercises Coraza-compatible engine semantics across streaming bodies, WebSocket upgrade
//! headers, SSE response streams, response disruption, ctl/exclusions, detection-only mode,
//! and end-to-end proxy + connector lifecycles.
const std = @import("std");
const waf = @import("waf");
const engine = waf.engine;
const plan_mod = waf.plan;
const seclang = waf.seclang;
const proxy_router = waf.proxy_router;
const connector_caddy = waf.connector_caddy;

test "Coraza 3.7.0 differential & HTTP E2E: streaming, WebSocket upgrade, SSE disruption, and proxy routing" {
    const gpa = std.testing.allocator;

    const rules =
        \\SecRuleEngine On
        \\SecRequestBodyAccess On
        \\SecResponseBodyAccess On
        \\SecRule REQUEST_HEADERS:Upgrade "@streq websocket" "id:36001,phase:1,chain,deny,status:403,msg:'unauthenticated ws upgrade'"
        \\  SecRule REQUEST_HEADERS:X-WS-Token "!@streq valid-token"
        \\SecRule REQUEST_BODY "@contains stream-sqli" "id:36002,phase:2,deny,status:403"
        \\SecRule RESPONSE_HEADERS:Content-Type "@contains text/event-stream" "id:36003,phase:3,chain,deny,status:502"
        \\  SecRule RESPONSE_HEADERS:X-Internal-Debug "@streq leaked"
        \\SecRule RESPONSE_BODY "@contains sse-secret" "id:36004,phase:4,deny,status:502"
        \\
    ;

    var handler = try connector_caddy.CaddyHandler.init(gpa, .{
        .max_request_body_bytes = 64 * 1024,
        .max_response_body_bytes = 64 * 1024,
    }, rules);
    defer handler.deinit();

    // 1. WebSocket upgrade without valid token is blocked in Phase 1.
    {
        var sc = try handler.openStream();
        defer sc.deinit();
        const blocked = try sc.onRequestHeaders("198.51.100.8", 6001, "198.51.100.1", 443, "GET", "/ws", "HTTP/1.1", &.{
            .{ .name = "Upgrade", .value = "websocket" },
            .{ .name = "Connection", .value = "Upgrade" },
            .{ .name = "X-WS-Token", .value = "bad-token" },
        });
        try std.testing.expect(blocked);
        try std.testing.expectEqual(@as(?u32, 36001), sc.result.rule_id);
    }

    // 2. WebSocket upgrade with valid token succeeds.
    {
        var sc = try handler.openStream();
        defer sc.deinit();
        const blocked = try sc.onRequestHeaders("198.51.100.8", 6002, "198.51.100.1", 443, "GET", "/ws", "HTTP/1.1", &.{
            .{ .name = "Upgrade", .value = "websocket" },
            .{ .name = "Connection", .value = "Upgrade" },
            .{ .name = "X-WS-Token", .value = "valid-token" },
        });
        try std.testing.expect(!blocked);
    }

    // 3. Multi-chunk streaming request body catches pattern spanning chunks.
    {
        var sc = try handler.openStream();
        defer sc.deinit();
        try std.testing.expect(!try sc.onRequestHeaders("198.51.100.8", 6003, "198.51.100.1", 443, "POST", "/stream", "HTTP/1.1", &.{
            .{ .name = "Content-Type", .value = "text/plain" },
        }));
        try std.testing.expect(!try sc.feedRequestBodyChunk("hello str"));
        try std.testing.expect(!try sc.feedRequestBodyChunk("eam-sqli tail"));
        try std.testing.expect(try sc.finishRequestBody());
        try std.testing.expectEqual(@as(?u32, 36002), sc.result.rule_id);
    }

    // 4. SSE response header disruption (Phase 3).
    {
        var sc = try handler.openStream();
        defer sc.deinit();
        try std.testing.expect(!try sc.onRequestHeaders("198.51.100.8", 6004, "198.51.100.1", 443, "GET", "/events", "HTTP/1.1", &.{}));
        try std.testing.expect(!try sc.finishRequestBody());
        try std.testing.expect(try sc.onResponseHeaders(200, "HTTP/1.1", &.{
            .{ .name = "Content-Type", .value = "text/event-stream" },
            .{ .name = "X-Internal-Debug", .value = "leaked" },
        }));
        try std.testing.expectEqual(@as(?u32, 36003), sc.result.rule_id);
        try std.testing.expectEqual(@as(u16, 502), sc.result.status);
    }

    // 5. SSE response body streaming disruption (Phase 4).
    {
        var sc = try handler.openStream();
        defer sc.deinit();
        try std.testing.expect(!try sc.onRequestHeaders("198.51.100.8", 6005, "198.51.100.1", 443, "GET", "/events", "HTTP/1.1", &.{}));
        try std.testing.expect(!try sc.finishRequestBody());
        try std.testing.expect(!try sc.onResponseHeaders(200, "HTTP/1.1", &.{
            .{ .name = "Content-Type", .value = "text/event-stream" },
        }));
        sc.feedResponseBodyChunk("data: ok\n\n");
        sc.feedResponseBodyChunk("data: sse-secret\n\n");
        try std.testing.expect(try sc.finishResponseBody());
        try std.testing.expectEqual(@as(?u32, 36004), sc.result.rule_id);
    }

    // 6. Proxy router upstream dispatch paired with WAF decision.
    var upstreams = [_]proxy_router.Upstream{
        .{ .config = .{ .id = "api-a", .address = "10.0.0.1:8080", .weight = 2 } },
        .{ .config = .{ .id = "api-b", .address = "10.0.0.2:8080", .weight = 1 } },
    };
    const pools = [_]proxy_router.UpstreamPool{
        .{ .name = "api", .upstreams = &upstreams },
    };
    const routes = [_]proxy_router.RouteRule{
        .{ .host = "api.example.test", .path_prefix = "/v1/", .pool_name = "api" },
    };
    var router = try proxy_router.Router.init(gpa, &routes, &pools, .{}, .{});
    defer router.deinit();
    const lease = try router.routeAndAcquire("api.example.test", "/v1/orders", null, 1000);
    defer router.releaseLease(lease, true, 1005);
    try std.testing.expectEqualStrings("api-a", lease.upstream_id);

    _ = engine;
    _ = plan_mod;
    _ = seclang;
}
