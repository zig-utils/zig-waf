//! Reverse-proxy routing, weighted pools, health checks, circuit breakers, retry
//! budgets, connection limits, backpressure, zero-downtime reload, graceful drain,
//! and liveness/readiness probes (WAF-43, #44).
//!
//! Request-path operations perform zero blocking I/O and stay strictly independent
//! from UI, PostgreSQL, and audit I/O. All timing depends on caller-provided
//! monotonic timestamps (`now_ms: u64`) for deterministic testing and bounded cost.
const std = @import("std");

const Allocator = std.mem.Allocator;

pub const Timeouts = struct {
    connect_ms: u32 = 3_000,
    header_ms: u32 = 10_000,
    idle_ms: u32 = 60_000,
    request_ms: u32 = 30_000,

    pub fn validate(self: Timeouts) error{InvalidTimeouts}!void {
        if (self.connect_ms == 0 or self.header_ms == 0 or self.idle_ms == 0 or self.request_ms == 0) {
            return error.InvalidTimeouts;
        }
        if (self.connect_ms > self.request_ms or self.header_ms > self.request_ms) {
            return error.InvalidTimeouts;
        }
    }
};

pub const HealthCheckConfig = struct {
    interval_ms: u32 = 5_000,
    timeout_ms: u32 = 2_000,
    unhealthy_threshold: u32 = 3,
    healthy_threshold: u32 = 2,
};

pub const CircuitBreakerConfig = struct {
    failure_threshold: u32 = 5,
    open_duration_ms: u64 = 15_000,
    half_open_max_probes: u32 = 1,
};

pub const RetryBudgetConfig = struct {
    /// Maximum retries as a fraction of recent requests (percent 0..100, default 20%).
    max_retry_percent: u8 = 20,
    /// Minimum retry allowance per window so low-traffic services can still retry.
    min_retries_per_window: u32 = 10,
    /// Sliding window length in milliseconds.
    window_ms: u64 = 10_000,
    /// Maximum attempts per single request (including retries, excluding initial try).
    max_attempts: u8 = 2,
};

pub const BackpressureConfig = struct {
    max_global_inflight: u32 = 4096,
    retry_after_seconds: u32 = 1,
};

pub const UpstreamConfig = struct {
    id: []const u8,
    address: []const u8,
    weight: u32 = 1,
    max_connections: u32 = 256,
};

pub const RouteRule = struct {
    host: ?[]const u8 = null,
    path_prefix: []const u8 = "/",
    pool_name: []const u8,
};

pub const HealthState = enum {
    healthy,
    unhealthy,
};

pub const CircuitState = enum {
    closed,
    open,
    half_open,
};

pub const ProbeStatus = struct {
    http_status: u16,
    ok: bool,
    reason: []const u8,
};

pub const Upstream = struct {
    config: UpstreamConfig,
    health: HealthState = .healthy,
    consecutive_failures: u32 = 0,
    consecutive_successes: u32 = 0,
    active_connections: u32 = 0,
    effective_weight: i64 = 0,

    circuit_state: CircuitState = .closed,
    circuit_failures: u32 = 0,
    circuit_opened_at_ms: u64 = 0,
    half_open_inflight: u32 = 0,

    pub fn isEligible(self: *Upstream, cb: CircuitBreakerConfig, now_ms: u64) bool {
        if (self.health != .healthy) return false;
        if (self.active_connections >= self.config.max_connections) return false;
        switch (self.circuit_state) {
            .closed => return true,
            .open => {
                if (now_ms >= self.circuit_opened_at_ms + cb.open_duration_ms) {
                    self.circuit_state = .half_open;
                    self.half_open_inflight = 0;
                    return cb.half_open_max_probes > 0;
                }
                return false;
            },
            .half_open => return self.half_open_inflight < cb.half_open_max_probes,
        }
    }

    pub fn recordActiveHealthProbe(self: *Upstream, ok: bool, hc: HealthCheckConfig) void {
        if (ok) {
            self.consecutive_failures = 0;
            self.consecutive_successes += 1;
            if (self.health == .unhealthy and self.consecutive_successes >= hc.healthy_threshold) {
                self.health = .healthy;
                self.circuit_state = .closed;
                self.circuit_failures = 0;
            }
        } else {
            self.consecutive_successes = 0;
            self.consecutive_failures += 1;
            if (self.consecutive_failures >= hc.unhealthy_threshold) {
                self.health = .unhealthy;
            }
        }
    }

    pub fn recordOutcome(self: *Upstream, ok: bool, cb: CircuitBreakerConfig, hc: HealthCheckConfig, now_ms: u64) void {
        if (self.circuit_state == .half_open and self.half_open_inflight > 0) {
            self.half_open_inflight -= 1;
        }
        if (ok) {
            self.consecutive_failures = 0;
            self.consecutive_successes += 1;
            self.circuit_failures = 0;
            if (self.circuit_state == .half_open) {
                self.circuit_state = .closed;
            }
        } else {
            self.consecutive_successes = 0;
            self.consecutive_failures += 1;
            self.circuit_failures += 1;
            if (self.circuit_state == .half_open or self.circuit_failures >= cb.failure_threshold) {
                self.circuit_state = .open;
                self.circuit_opened_at_ms = now_ms;
                self.half_open_inflight = 0;
            }
            if (self.consecutive_failures >= hc.unhealthy_threshold) {
                self.health = .unhealthy;
            }
        }
    }
};

pub const RetryBudget = struct {
    config: RetryBudgetConfig,
    window_start_ms: u64 = 0,
    requests_in_window: u64 = 0,
    retries_in_window: u64 = 0,

    fn maybeRoll(self: *RetryBudget, now_ms: u64) void {
        if (self.window_start_ms == 0 or now_ms >= self.window_start_ms + self.config.window_ms) {
            self.window_start_ms = now_ms;
            self.requests_in_window = 0;
            self.retries_in_window = 0;
        }
    }

    pub fn recordRequest(self: *RetryBudget, now_ms: u64) void {
        self.maybeRoll(now_ms);
        self.requests_in_window += 1;
    }

    /// True if an HTTP method is safe/idempotent to retry automatically.
    pub fn isRetryableMethod(method: []const u8) bool {
        return std.ascii.eqlIgnoreCase(method, "GET") or
            std.ascii.eqlIgnoreCase(method, "HEAD") or
            std.ascii.eqlIgnoreCase(method, "OPTIONS") or
            std.ascii.eqlIgnoreCase(method, "PUT") or
            std.ascii.eqlIgnoreCase(method, "DELETE");
    }

    /// True if an upstream HTTP status code is eligible for retry.
    pub fn isRetryableStatus(status: u16) bool {
        return status == 502 or status == 503 or status == 504;
    }

    /// Consume one retry token if method, status, attempt count, and budget allow.
    pub fn tryConsumeRetry(
        self: *RetryBudget,
        method: []const u8,
        status: u16,
        attempt: u8,
        now_ms: u64,
    ) bool {
        if (attempt >= self.config.max_attempts) return false;
        if (!isRetryableMethod(method)) return false;
        if (!isRetryableStatus(status)) return false;
        self.maybeRoll(now_ms);
        const ratio_cap = (self.requests_in_window * self.config.max_retry_percent) / 100;
        const limit = @max(ratio_cap, self.config.min_retries_per_window);
        if (self.retries_in_window >= limit) return false;
        self.retries_in_window += 1;
        return true;
    }
};

pub const UpstreamPool = struct {
    name: []const u8,
    upstreams: []Upstream,
    health_check: HealthCheckConfig = .{},
    circuit_breaker: CircuitBreakerConfig = .{},
    retry_budget: RetryBudget = .{ .config = .{} },

    pub fn healthyCount(self: *const UpstreamPool) usize {
        var count: usize = 0;
        for (self.upstreams) |u| {
            if (u.health == .healthy) count += 1;
        }
        return count;
    }

    /// Select the next eligible upstream using smooth weighted round-robin,
    /// optionally excluding `exclude_index` (used when retrying onto a different peer).
    pub fn selectAndAcquire(
        self: *UpstreamPool,
        exclude_index: ?usize,
        now_ms: u64,
    ) ?usize {
        var total_weight: i64 = 0;
        var best_idx: ?usize = null;
        var best_weight: i64 = std.math.minInt(i64);

        for (self.upstreams, 0..) |*u, i| {
            if (exclude_index) |ex| if (ex == i) continue;
            if (!u.isEligible(self.circuit_breaker, now_ms)) continue;
            const w: i64 = @intCast(@max(u.config.weight, 1));
            u.effective_weight += w;
            total_weight += w;
            if (u.effective_weight > best_weight) {
                best_weight = u.effective_weight;
                best_idx = i;
            }
        }

        const chosen = best_idx orelse return null;
        var target = &self.upstreams[chosen];
        target.effective_weight -= total_weight;
        target.active_connections += 1;
        if (target.circuit_state == .half_open) {
            target.half_open_inflight += 1;
        }
        return chosen;
    }

    pub fn release(self: *UpstreamPool, index: usize, ok: bool, now_ms: u64) void {
        var target = &self.upstreams[index];
        if (target.active_connections > 0) target.active_connections -= 1;
        target.recordOutcome(ok, self.circuit_breaker, self.health_check, now_ms);
    }
};

pub const RouteError = error{
    Draining,
    Backpressure,
    NoRoute,
    NoHealthyUpstream,
};

pub const Lease = struct {
    generation_id: u64,
    pool_index: usize,
    upstream_index: usize,
    upstream_id: []const u8,
    upstream_address: []const u8,
    timeouts: Timeouts,
};

/// Immutable-topology routing generation so zero-downtime reloads let in-flight
/// requests drain cleanly against their acquired generation.
pub const RoutingGeneration = struct {
    gpa: Allocator,
    id: u64,
    routes: []RouteRule,
    pools: []UpstreamPool,
    timeouts: Timeouts,
    in_flight: u32 = 0,
    retired: bool = false,

    pub fn create(
        gpa: Allocator,
        id: u64,
        routes: []const RouteRule,
        pools: []const UpstreamPool,
        timeouts: Timeouts,
    ) !*RoutingGeneration {
        try timeouts.validate();
        const gen = try gpa.create(RoutingGeneration);
        errdefer gpa.destroy(gen);

        const owned_routes = try gpa.dupe(RouteRule, routes);
        errdefer gpa.free(owned_routes);

        const owned_pools = try gpa.alloc(UpstreamPool, pools.len);
        var built: usize = 0;
        errdefer {
            for (owned_pools[0..built]) |p| gpa.free(p.upstreams);
            gpa.free(owned_pools);
        }
        for (pools, 0..) |p, i| {
            owned_pools[i] = p;
            owned_pools[i].upstreams = try gpa.dupe(Upstream, p.upstreams);
            built += 1;
        }

        gen.* = .{
            .gpa = gpa,
            .id = id,
            .routes = owned_routes,
            .pools = owned_pools,
            .timeouts = timeouts,
        };
        return gen;
    }

    pub fn destroy(self: *RoutingGeneration) void {
        for (self.pools) |p| self.gpa.free(p.upstreams);
        self.gpa.free(self.pools);
        self.gpa.free(self.routes);
        self.gpa.destroy(self);
    }

    pub fn matchPool(self: *const RoutingGeneration, host: []const u8, path: []const u8) ?usize {
        var best_pool: ?usize = null;
        var best_prefix_len: usize = 0;
        var matched_any = false;

        for (self.routes) |rule| {
            if (rule.host) |expected_host| {
                if (!std.ascii.eqlIgnoreCase(expected_host, host)) continue;
            }
            if (!std.mem.startsWith(u8, path, rule.path_prefix)) continue;
            if (!matched_any or rule.path_prefix.len > best_prefix_len) {
                for (self.pools, 0..) |pool, idx| {
                    if (std.mem.eql(u8, pool.name, rule.pool_name)) {
                        best_pool = idx;
                        best_prefix_len = rule.path_prefix.len;
                        matched_any = true;
                        break;
                    }
                }
            }
        }
        return best_pool;
    }

    pub fn hasHealthyBackend(self: *const RoutingGeneration) bool {
        for (self.pools) |*p| {
            if (p.healthyCount() > 0) return true;
        }
        return false;
    }
};

/// Proxy router coordinating weighted routing, health checks, circuit breakers,
/// retry budgets, backpressure, zero-downtime generation reload, and graceful drain.
pub const Router = struct {
    gpa: Allocator,
    backpressure: BackpressureConfig,
    active: *RoutingGeneration,
    retired: std.ArrayList(*RoutingGeneration) = .empty,
    next_generation_id: u64 = 1,
    global_inflight: u32 = 0,
    draining: bool = false,
    drain_deadline_ms: u64 = 0,
    backpressure_rejects: u64 = 0,

    pub fn init(
        gpa: Allocator,
        routes: []const RouteRule,
        pools: []const UpstreamPool,
        timeouts: Timeouts,
        backpressure: BackpressureConfig,
    ) !Router {
        const gen = try RoutingGeneration.create(gpa, 1, routes, pools, timeouts);
        return .{
            .gpa = gpa,
            .backpressure = backpressure,
            .active = gen,
            .next_generation_id = 2,
        };
    }

    pub fn deinit(self: *Router) void {
        for (self.retired.items) |g| g.destroy();
        self.retired.deinit(self.gpa);
        self.active.destroy();
    }

    /// Zero-downtime reload: installs a new generation immediately while retiring the
    /// previous generation to drain in-flight leases before destruction.
    pub fn reload(
        self: *Router,
        routes: []const RouteRule,
        pools: []const UpstreamPool,
        timeouts: Timeouts,
    ) !u64 {
        const next_id = self.next_generation_id;
        const next = try RoutingGeneration.create(self.gpa, next_id, routes, pools, timeouts);
        errdefer next.destroy();

        const old = self.active;
        old.retired = true;
        if (old.in_flight == 0) {
            old.destroy();
        } else {
            try self.retired.append(self.gpa, old);
        }
        self.active = next;
        self.next_generation_id += 1;
        return next_id;
    }

    /// Acquire a routing lease for a request, enforcing drain, backpressure,
    /// health, circuit-breaker, and per-upstream connection caps.
    pub fn routeAndAcquire(
        self: *Router,
        host: []const u8,
        path: []const u8,
        exclude_upstream: ?usize,
        now_ms: u64,
    ) RouteError!Lease {
        if (self.draining) return error.Draining;
        if (self.global_inflight >= self.backpressure.max_global_inflight) {
            self.backpressure_rejects += 1;
            return error.Backpressure;
        }

        const gen = self.active;
        const pool_idx = gen.matchPool(host, path) orelse return error.NoRoute;
        var pool = &gen.pools[pool_idx];
        if (exclude_upstream == null) {
            pool.retry_budget.recordRequest(now_ms);
        }
        const up_idx = pool.selectAndAcquire(exclude_upstream, now_ms) orelse return error.NoHealthyUpstream;
        gen.in_flight += 1;
        self.global_inflight += 1;

        const u = &pool.upstreams[up_idx];
        return .{
            .generation_id = gen.id,
            .pool_index = pool_idx,
            .upstream_index = up_idx,
            .upstream_id = u.config.id,
            .upstream_address = u.config.address,
            .timeouts = gen.timeouts,
        };
    }

    /// Release an acquired lease, updating upstream health/circuit state and
    /// reclaiming any retired generation whose in-flight count has reached zero.
    pub fn releaseLease(self: *Router, lease: Lease, ok: bool, now_ms: u64) void {
        if (self.global_inflight > 0) self.global_inflight -= 1;

        if (self.active.id == lease.generation_id) {
            self.active.pools[lease.pool_index].release(lease.upstream_index, ok, now_ms);
            if (self.active.in_flight > 0) self.active.in_flight -= 1;
            return;
        }

        var i: usize = 0;
        while (i < self.retired.items.len) {
            const gen = self.retired.items[i];
            if (gen.id == lease.generation_id) {
                gen.pools[lease.pool_index].release(lease.upstream_index, ok, now_ms);
                if (gen.in_flight > 0) gen.in_flight -= 1;
                if (gen.in_flight == 0) {
                    _ = self.retired.swapRemove(i);
                    gen.destroy();
                }
                return;
            }
            i += 1;
        }
    }

    /// Decide whether a failed attempt may retry onto another peer in the same pool.
    pub fn shouldRetry(
        self: *Router,
        lease: Lease,
        method: []const u8,
        status: u16,
        attempt: u8,
        now_ms: u64,
    ) bool {
        if (self.draining) return false;
        if (self.active.id != lease.generation_id) return false;
        return self.active.pools[lease.pool_index].retry_budget.tryConsumeRetry(method, status, attempt, now_ms);
    }

    /// Begin graceful drain: readiness immediately flips to 503 while in-flight
    /// requests continue until completion or `drain_timeout_ms`.
    pub fn beginDrain(self: *Router, now_ms: u64, drain_timeout_ms: u64) void {
        self.draining = true;
        self.drain_deadline_ms = now_ms + drain_timeout_ms;
    }

    pub fn isDrained(self: *const Router, now_ms: u64) bool {
        if (!self.draining) return false;
        return self.global_inflight == 0 or now_ms >= self.drain_deadline_ms;
    }

    /// `/healthz` liveness probe: process is alive even while draining.
    pub fn liveness(self: *const Router) ProbeStatus {
        _ = self;
        return .{ .http_status = 200, .ok = true, .reason = "alive" };
    }

    /// `/readyz` readiness probe: 200 only when accepting traffic, not saturated,
    /// and at least one upstream backend is healthy.
    pub fn readiness(self: *const Router) ProbeStatus {
        if (self.draining) return .{ .http_status = 503, .ok = false, .reason = "draining" };
        if (self.global_inflight >= self.backpressure.max_global_inflight) {
            return .{ .http_status = 503, .ok = false, .reason = "saturated" };
        }
        if (!self.active.hasHealthyBackend()) {
            return .{ .http_status = 503, .ok = false, .reason = "no healthy upstream" };
        }
        return .{ .http_status = 200, .ok = true, .reason = "ready" };
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "smooth weighted round-robin honors weights and routes longest path prefix" {
    const gpa = std.testing.allocator;
    var api_ups = [_]Upstream{
        .{ .config = .{ .id = "a1", .address = "10.0.0.1:8080", .weight = 3 } },
        .{ .config = .{ .id = "a2", .address = "10.0.0.2:8080", .weight = 1 } },
    };
    var web_ups = [_]Upstream{
        .{ .config = .{ .id = "w1", .address = "10.0.1.1:8080", .weight = 1 } },
    };
    const pools = [_]UpstreamPool{
        .{ .name = "api", .upstreams = &api_ups },
        .{ .name = "web", .upstreams = &web_ups },
    };
    const routes = [_]RouteRule{
        .{ .path_prefix = "/", .pool_name = "web" },
        .{ .path_prefix = "/api/", .pool_name = "api" },
    };

    var router = try Router.init(gpa, &routes, &pools, .{}, .{});
    defer router.deinit();

    var a1_hits: usize = 0;
    var a2_hits: usize = 0;
    for (0..8) |step| {
        const lease = try router.routeAndAcquire("example.invalid", "/api/orders", null, 1000 + step);
        if (std.mem.eql(u8, lease.upstream_id, "a1")) a1_hits += 1 else a2_hits += 1;
        router.releaseLease(lease, true, 1000 + step);
    }
    try std.testing.expectEqual(@as(usize, 6), a1_hits);
    try std.testing.expectEqual(@as(usize, 2), a2_hits);

    const web_lease = try router.routeAndAcquire("example.invalid", "/docs", null, 2000);
    try std.testing.expectEqualStrings("w1", web_lease.upstream_id);
    router.releaseLease(web_lease, true, 2000);
}

test "health checks, circuit breaker half-open recovery, and retry budgets bound failures" {
    const gpa = std.testing.allocator;
    var ups = [_]Upstream{
        .{ .config = .{ .id = "p1", .address = "10.0.0.1:8080", .weight = 1 } },
        .{ .config = .{ .id = "p2", .address = "10.0.0.2:8080", .weight = 1 } },
    };
    const pools = [_]UpstreamPool{
        .{
            .name = "main",
            .upstreams = &ups,
            .health_check = .{ .unhealthy_threshold = 3, .healthy_threshold = 2 },
            .circuit_breaker = .{ .failure_threshold = 2, .open_duration_ms = 5_000, .half_open_max_probes = 1 },
            .retry_budget = .{ .config = .{ .max_retry_percent = 20, .min_retries_per_window = 2, .window_ms = 10_000, .max_attempts = 2 } },
        },
    };
    const routes = [_]RouteRule{.{ .path_prefix = "/", .pool_name = "main" }};

    var router = try Router.init(gpa, &routes, &pools, .{}, .{});
    defer router.deinit();

    // Two failures trip p1's circuit breaker while p2 stays serving.
    const l1 = try router.routeAndAcquire("app.invalid", "/", null, 1_000);
    try std.testing.expectEqualStrings("p1", l1.upstream_id);
    router.releaseLease(l1, false, 1_001);

    // Retry budget allows idempotent GET on 503, refuses non-idempotent POST.
    try std.testing.expect(!router.shouldRetry(l1, "POST", 503, 0, 1_001));
    try std.testing.expect(router.shouldRetry(l1, "GET", 503, 0, 1_001));
    try std.testing.expect(router.shouldRetry(l1, "GET", 502, 1, 1_002));
    // Budget exhausted after min_retries_per_window = 2.
    try std.testing.expect(!router.shouldRetry(l1, "GET", 503, 0, 1_003));

    // Trip p1's circuit breaker with a second failure.
    const l2 = try router.routeAndAcquire("app.invalid", "/", 1, 1_010);
    try std.testing.expectEqualStrings("p1", l2.upstream_id);
    router.releaseLease(l2, false, 1_011);
    try std.testing.expectEqual(CircuitState.open, router.active.pools[0].upstreams[0].circuit_state);

    // During open cooldown, only p2 is selected.
    const l3 = try router.routeAndAcquire("app.invalid", "/", null, 2_000);
    try std.testing.expectEqualStrings("p2", l3.upstream_id);
    router.releaseLease(l3, true, 2_001);

    // After cooldown (1_011 + 5_000), p1 transitions to half-open and recovers on probe success.
    const l4 = try router.routeAndAcquire("app.invalid", "/", 1, 7_000);
    try std.testing.expectEqualStrings("p1", l4.upstream_id);
    try std.testing.expectEqual(CircuitState.half_open, router.active.pools[0].upstreams[0].circuit_state);
    router.releaseLease(l4, true, 7_005);
    try std.testing.expectEqual(CircuitState.closed, router.active.pools[0].upstreams[0].circuit_state);

    // Active health checks mark unhealthy after 3 failures and restore after 2 successes.
    const hc = router.active.pools[0].health_check;
    var p1 = &router.active.pools[0].upstreams[0];
    p1.recordActiveHealthProbe(false, hc);
    p1.recordActiveHealthProbe(false, hc);
    p1.recordActiveHealthProbe(false, hc);
    try std.testing.expectEqual(HealthState.unhealthy, p1.health);
    p1.recordActiveHealthProbe(true, hc);
    try std.testing.expectEqual(HealthState.unhealthy, p1.health);
    p1.recordActiveHealthProbe(true, hc);
    try std.testing.expectEqual(HealthState.healthy, p1.health);
}

test "backpressure, zero-downtime reload, graceful drain, readiness, and liveness" {
    const gpa = std.testing.allocator;
    var v1_ups = [_]Upstream{.{ .config = .{ .id = "v1", .address = "10.0.0.1:8080", .max_connections = 2 } }};
    var v2_ups = [_]Upstream{.{ .config = .{ .id = "v2", .address = "10.0.0.2:8080", .max_connections = 2 } }};
    const pools_v1 = [_]UpstreamPool{.{ .name = "app", .upstreams = &v1_ups }};
    const pools_v2 = [_]UpstreamPool{.{ .name = "app", .upstreams = &v2_ups }};
    const routes = [_]RouteRule{.{ .path_prefix = "/", .pool_name = "app" }};

    var router = try Router.init(gpa, &routes, &pools_v1, .{}, .{ .max_global_inflight = 2 });
    defer router.deinit();

    try std.testing.expect(router.liveness().ok);
    try std.testing.expect(router.readiness().ok);

    const a = try router.routeAndAcquire("app.invalid", "/", null, 100);
    const b = try router.routeAndAcquire("app.invalid", "/", null, 101);
    // Global inflight cap triggers deterministic backpressure and flips readiness to 503.
    try std.testing.expectError(error.Backpressure, router.routeAndAcquire("app.invalid", "/", null, 102));
    try std.testing.expectEqual(@as(u16, 503), router.readiness().http_status);

    // Zero-downtime reload while a & b are in flight on generation 1.
    const gen2_id = try router.reload(&routes, &pools_v2, .{});
    try std.testing.expectEqual(@as(u64, 2), gen2_id);
    try std.testing.expectEqual(@as(usize, 1), router.retired.items.len);

    // Release one gen-1 lease; new traffic immediately routes to v2.
    router.releaseLease(a, true, 103);
    const c = try router.routeAndAcquire("app.invalid", "/", null, 104);
    try std.testing.expectEqualStrings("v2", c.upstream_id);
    try std.testing.expectEqual(@as(u64, 2), c.generation_id);

    // Releasing the last gen-1 lease automatically destroys retired generation 1.
    router.releaseLease(b, true, 105);
    try std.testing.expectEqual(@as(usize, 0), router.retired.items.len);

    // Graceful drain: liveness stays 200, readiness flips to 503, new requests get Draining.
    router.beginDrain(200, 5_000);
    try std.testing.expect(router.liveness().ok);
    try std.testing.expectEqual(@as(u16, 503), router.readiness().http_status);
    try std.testing.expectError(error.Draining, router.routeAndAcquire("app.invalid", "/", null, 201));
    try std.testing.expect(!router.isDrained(201));

    // Completing the last in-flight request finishes the drain cleanly.
    router.releaseLease(c, true, 205);
    try std.testing.expect(router.isDrained(205));
}
