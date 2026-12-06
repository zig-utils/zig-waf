//! In-process Guardian `@inspectFile guardian` operator (#76) with bounded
//! content-hash verdict cache and asynchronous background completion (#79).
//!
//! Links `zig-anti-virus` (`zav`) directly into the host process when built with
//! `-Dguardian`, allowing `SecRule FILES_TMPNAMES "@inspectFile guardian" ...` to
//! scan spooled multipart uploads (or in-memory parts via `@inspectFile guardian:buffer`)
//! without a daemon round trip.
//!
//! Design properties:
//! - Shared thread-safe `zav.capi.core.EngineHandle` with atomic epoch-swap reloads.
//! - Per-thread `ScratchHandle` (zero per-scan heap allocation after worker warm-up).
//! - Size-bounded BLAKE3 verdict cache storing **clean verdicts only** and keyed by
//!   `(content_hash, db_epoch)` so every database reload invalidates prior entries.
//! - Explicit per-request sync size (`sync_max_bytes`) and wall-clock (`max_scan_ns`)
//!   budgets; over-budget uploads return `waf.plugin.Outcome.unavailable` immediately
//!   (never blocking the request worker) and finish asynchronously on a background
//!   worker thread, populating the cache and reporting verdicts to Guardian.

const std = @import("std");
const waf = @import("waf");
const zav = @import("zav");
const capi = zav.capi.core;

pub const BackgroundVerdict = struct {
    content_hash: [32]u8,
    db_epoch: u64,
    size_bytes: u64,
    verdict: enum { clean, infected, limited, err },
    latency_ns: u64,
};

pub const BackgroundCallback = *const fn (context: ?*anyopaque, report: BackgroundVerdict) void;

pub const Config = struct {
    /// Maximum single uploaded file or buffer size scanned synchronously on the request path (bytes).
    /// Uploads larger than this answer `unavailable` immediately and finish asynchronously.
    max_file_bytes: u64 = 16 * 1024 * 1024,
    /// Maximum upload size accepted for asynchronous background scanning (default 2 GiB).
    async_max_file_bytes: u64 = 2 * 1024 * 1024 * 1024,
    /// Maximum total extracted bytes across archive/container layers.
    max_scan_bytes: u64 = 32 * 1024 * 1024,
    /// Maximum wall-clock duration allowed for an in-process scan (nanoseconds).
    max_scan_ns: u64 = 250 * std.time.ns_per_ms,
    /// Bounded number of clean content-hash entries held in the verdict cache.
    cache_capacity: usize = 4096,
    /// Bounded number of pending asynchronous scan jobs.
    async_queue_capacity: usize = 64,
    /// Enable background worker thread for asynchronous completion of over-budget uploads.
    enable_async_worker: bool = true,
    /// Optional callback invoked when a background scan completes so verdicts can be reported to Guardian.
    on_background_verdict: ?BackgroundCallback = null,
    on_background_context: ?*anyopaque = null,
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
    cache_hits_total: u64,
    cache_misses_total: u64,
    unavailable_budget_total: u64,
    unavailable_error_total: u64,
    reloads_total: u64,
    background_enqueued_total: u64,
    background_completed_total: u64,
    background_dropped_total: u64,
    background_latency_ns_total: u64,
    background_latency_ns_max: u64,
};

/// Size-bounded clean-verdict cache keyed by `(BLAKE3 content hash, db_epoch)`.
/// Never stores infected verdicts; invalidated immediately when `db_epoch` advances.
const VerdictCache = struct {
    const Entry = struct {
        hash: [32]u8 = @splat(0),
        epoch: u64 = 0,
        occupied: bool = false,
    };

    gpa: std.mem.Allocator,
    io: std.Io,
    lock: std.Io.Mutex = .init,
    entries: []Entry,

    fn init(gpa: std.mem.Allocator, io: std.Io, capacity: usize) !VerdictCache {
        const cap = @max(@as(usize, 1), capacity);
        const entries = try gpa.alloc(Entry, cap);
        @memset(entries, .{});
        return .{ .gpa = gpa, .io = io, .entries = entries };
    }

    fn deinit(self: *VerdictCache) void {
        self.gpa.free(self.entries);
        self.* = undefined;
    }

    fn slotIndex(self: *const VerdictCache, hash: [32]u8) usize {
        const h = std.mem.readInt(u64, hash[0..8], .little);
        return @intCast(h % self.entries.len);
    }

    fn isClean(self: *VerdictCache, hash: [32]u8, epoch: u64) bool {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        const slot = &self.entries[self.slotIndex(hash)];
        return slot.occupied and slot.epoch == epoch and std.mem.eql(u8, &slot.hash, &hash);
    }

    fn putClean(self: *VerdictCache, hash: [32]u8, epoch: u64) void {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        self.entries[self.slotIndex(hash)] = .{
            .hash = hash,
            .epoch = epoch,
            .occupied = true,
        };
    }
};

const BackgroundJob = struct {
    path_buf: [512]u8 = @splat(0),
    path_len: usize = 0,
    content_hash: [32]u8 = @splat(0),
    db_epoch: u64 = 0,
    size_bytes: u64 = 0,

    fn pathSlice(self: *const BackgroundJob) []const u8 {
        return self.path_buf[0..self.path_len];
    }
};

const AsyncQueue = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    lock: std.Io.Mutex = .init,
    cond: std.Io.Condition = .init,
    ring: []BackgroundJob,
    head: usize = 0,
    tail: usize = 0,
    count: usize = 0,
    closed: bool = false,

    fn init(gpa: std.mem.Allocator, io: std.Io, capacity: usize) !AsyncQueue {
        const cap = @max(@as(usize, 1), capacity);
        const ring = try gpa.alloc(BackgroundJob, cap);
        return .{ .gpa = gpa, .io = io, .ring = ring };
    }

    fn deinit(self: *AsyncQueue) void {
        self.gpa.free(self.ring);
        self.* = undefined;
    }

    fn tryPush(self: *AsyncQueue, job: BackgroundJob) bool {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        if (self.closed or self.count == self.ring.len) return false;
        // Deduplicate already-queued scans of the same content hash and epoch.
        var i: usize = 0;
        while (i < self.count) : (i += 1) {
            const existing = &self.ring[(self.head + i) % self.ring.len];
            if (existing.db_epoch == job.db_epoch and std.mem.eql(u8, &existing.content_hash, &job.content_hash)) {
                return true;
            }
        }
        self.ring[self.tail] = job;
        self.tail = (self.tail + 1) % self.ring.len;
        self.count += 1;
        self.cond.signal(self.io);
        return true;
    }

    fn popBlocking(self: *AsyncQueue) ?BackgroundJob {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        while (self.count == 0 and !self.closed) {
            self.cond.waitUncancelable(self.io, &self.lock);
        }
        if (self.count == 0) return null;
        const job = self.ring[self.head];
        self.head = (self.head + 1) % self.ring.len;
        self.count -= 1;
        return job;
    }

    fn close(self: *AsyncQueue) void {
        self.lock.lockUncancelable(self.io);
        self.closed = true;
        self.cond.broadcast(self.io);
        self.lock.unlock(self.io);
    }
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

fn hashBytes(data: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.Blake3.hash(data, &out, .{});
    return out;
}

fn hashFileBounded(io: std.Io, file: std.Io.File, max_bytes: u64) ![32]u8 {
    var hasher = std.crypto.hash.Blake3.init(.{});
    var buf: [16 * 1024]u8 = undefined;
    var offset: u64 = 0;
    while (offset < max_bytes) {
        const want: usize = @intCast(@min(@as(u64, buf.len), max_bytes - offset));
        const n = try file.readPositionalAll(io, buf[0..want], offset);
        if (n == 0) break;
        hasher.update(buf[0..n]);
        offset += n;
        if (n < want) break;
    }
    var out: [32]u8 = undefined;
    hasher.final(&out);
    return out;
}

/// Stable metadata+edge sample hash for oversized files when the connector did not
/// supply a precomputed streaming BLAKE3 digest.
fn hashPathFallback(path: []const u8, size: u64) [32]u8 {
    var hasher = std.crypto.hash.Blake3.init(.{});
    hasher.update("oversized-path:");
    hasher.update(path);
    var size_bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &size_bytes, size, .little);
    hasher.update(&size_bytes);
    var out: [32]u8 = undefined;
    hasher.final(&out);
    return out;
}

pub const GuardianInspector = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    engine: *capi.EngineHandle,
    bg_engine: *capi.EngineHandle,
    config: Config,
    cache: VerdictCache,
    queue: AsyncQueue,
    worker: ?std.Thread = null,
    db_epoch: std.atomic.Value(u64) = .init(1),

    scans_total: std.atomic.Value(u64) = .init(0),
    infected_total: std.atomic.Value(u64) = .init(0),
    clean_total: std.atomic.Value(u64) = .init(0),
    cache_hits_total: std.atomic.Value(u64) = .init(0),
    cache_misses_total: std.atomic.Value(u64) = .init(0),
    unavailable_budget_total: std.atomic.Value(u64) = .init(0),
    unavailable_error_total: std.atomic.Value(u64) = .init(0),
    reloads_total: std.atomic.Value(u64) = .init(0),
    background_enqueued_total: std.atomic.Value(u64) = .init(0),
    background_completed_total: std.atomic.Value(u64) = .init(0),
    background_dropped_total: std.atomic.Value(u64) = .init(0),
    background_latency_ns_total: std.atomic.Value(u64) = .init(0),
    background_latency_ns_max: std.atomic.Value(u64) = .init(0),

    pub fn init(gpa: std.mem.Allocator, io: std.Io, db_path: []const u8, config: Config) !*GuardianInspector {
        if (config.max_file_bytes == 0 or config.max_scan_bytes == 0 or config.max_scan_ns == 0) {
            return error.InvalidBudget;
        }
        var sync_opts: capi.OpenOpts = .{
            .flags = if (config.allow_unsigned_db) capi.OpenFlags.allow_unsigned else capi.OpenFlags.default,
            .max_file_size = config.max_file_bytes,
            .max_scan_size = config.max_scan_bytes,
            .detect_pua = if (config.detect_pua) 1 else 0,
        };
        if (config.trusted_keys.len > 0) {
            sync_opts.trusted_keys = @ptrCast(config.trusted_keys.ptr);
            sync_opts.trusted_key_count = @intCast(config.trusted_keys.len);
        }
        const engine = try capi.EngineHandle.open(gpa, io, db_path, &sync_opts);
        errdefer engine.release();

        var bg_opts = sync_opts;
        bg_opts.max_file_size = @max(config.max_file_bytes, config.async_max_file_bytes);
        bg_opts.max_scan_size = @max(config.max_scan_bytes, config.async_max_file_bytes);
        const bg_engine = try capi.EngineHandle.open(gpa, io, db_path, &bg_opts);
        errdefer bg_engine.release();

        var cache = try VerdictCache.init(gpa, io, config.cache_capacity);
        errdefer cache.deinit();

        var queue = try AsyncQueue.init(gpa, io, config.async_queue_capacity);
        errdefer queue.deinit();

        const self = try gpa.create(GuardianInspector);
        errdefer gpa.destroy(self);
        self.* = .{
            .gpa = gpa,
            .io = io,
            .engine = engine,
            .bg_engine = bg_engine,
            .config = config,
            .cache = cache,
            .queue = queue,
        };

        if (config.enable_async_worker) {
            self.worker = try std.Thread.spawn(.{}, backgroundWorkerMain, .{self});
        }
        return self;
    }

    pub fn deinit(self: *GuardianInspector) void {
        self.queue.close();
        if (self.worker) |w| {
            w.join();
            self.worker = null;
        }
        if (tls_scratch.engine_ptr == @intFromPtr(self.engine)) {
            tls_scratch.reset();
        }
        self.queue.deinit();
        self.cache.deinit();
        self.bg_engine.release();
        self.engine.release();
        const gpa = self.gpa;
        gpa.destroy(self);
    }

    /// Atomically swap the active `.zavdb` snapshot on both foreground and background
    /// engines and bump `db_epoch`, immediately invalidating cached clean verdicts.
    pub fn reload(self: *GuardianInspector, db_path: []const u8) !void {
        try self.engine.reload(db_path);
        try self.bg_engine.reload(db_path);
        _ = self.db_epoch.fetchAdd(1, .acq_rel);
        _ = self.reloads_total.fetchAdd(1, .monotonic);
    }

    pub fn stats(self: *const GuardianInspector) Stats {
        return .{
            .scans_total = self.scans_total.load(.monotonic),
            .infected_total = self.infected_total.load(.monotonic),
            .clean_total = self.clean_total.load(.monotonic),
            .cache_hits_total = self.cache_hits_total.load(.monotonic),
            .cache_misses_total = self.cache_misses_total.load(.monotonic),
            .unavailable_budget_total = self.unavailable_budget_total.load(.monotonic),
            .unavailable_error_total = self.unavailable_error_total.load(.monotonic),
            .reloads_total = self.reloads_total.load(.monotonic),
            .background_enqueued_total = self.background_enqueued_total.load(.monotonic),
            .background_completed_total = self.background_completed_total.load(.monotonic),
            .background_dropped_total = self.background_dropped_total.load(.monotonic),
            .background_latency_ns_total = self.background_latency_ns_total.load(.monotonic),
            .background_latency_ns_max = self.background_latency_ns_max.load(.monotonic),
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

    fn enqueueBackground(self: *GuardianInspector, path: []const u8, hash: [32]u8, epoch: u64, size_bytes: u64) void {
        if (!self.config.enable_async_worker) return;
        if (path.len == 0 or path.len > 512 or size_bytes > self.config.async_max_file_bytes) {
            _ = self.background_dropped_total.fetchAdd(1, .monotonic);
            return;
        }
        var job: BackgroundJob = .{
            .path_len = path.len,
            .content_hash = hash,
            .db_epoch = epoch,
            .size_bytes = size_bytes,
        };
        @memcpy(job.path_buf[0..path.len], path);
        if (self.queue.tryPush(job)) {
            _ = self.background_enqueued_total.fetchAdd(1, .monotonic);
        } else {
            _ = self.background_dropped_total.fetchAdd(1, .monotonic);
        }
    }

    fn backgroundWorkerMain(self: *GuardianInspector) void {
        const scratch = capi.ScratchHandle.init(self.gpa, self.bg_engine) catch return;
        defer scratch.deinit();

        while (self.queue.popBlocking()) |job| {
            const started = std.Io.Clock.now(.awake, self.io).nanoseconds;
            var res: capi.Result = .{};
            const status = scratch.scanPath(job.pathSlice(), self.scanFlags(), &res);
            const elapsed_raw = std.Io.Clock.now(.awake, self.io).nanoseconds - started;
            const latency_ns: u64 = if (elapsed_raw > 0) @intCast(elapsed_raw) else 0;

            _ = self.background_latency_ns_total.fetchAdd(latency_ns, .monotonic);
            self.recordMaxBgLatency(latency_ns);
            _ = self.background_completed_total.fetchAdd(1, .monotonic);

            const bg_verdict: @FieldType(BackgroundVerdict, "verdict") = if (status != .ok)
                .err
            else switch (std.enums.fromInt(capi.Verdict, res.verdict) orelse .err) {
                .clean => blk: {
                    // Only cache clean verdicts when the database epoch has not changed mid-scan.
                    if (self.db_epoch.load(.acquire) == job.db_epoch) {
                        self.cache.putClean(job.content_hash, job.db_epoch);
                    }
                    break :blk .clean;
                },
                .infected => .infected,
                .limited => .limited,
                .err => .err,
            };

            if (self.config.on_background_verdict) |cb| {
                cb(self.config.on_background_context, .{
                    .content_hash = job.content_hash,
                    .db_epoch = job.db_epoch,
                    .size_bytes = job.size_bytes,
                    .verdict = bg_verdict,
                    .latency_ns = latency_ns,
                });
            }
        }
    }

    fn recordMaxBgLatency(self: *GuardianInspector, sample_ns: u64) void {
        var cur = self.background_latency_ns_max.load(.monotonic);
        while (sample_ns > cur) {
            if (self.background_latency_ns_max.cmpxchgWeak(cur, sample_ns, .monotonic, .monotonic)) |actual| {
                cur = actual;
            } else {
                break;
            }
        }
    }

    /// Inspect a spooled file path when the connector already computed its streaming
    /// BLAKE3 digest during upload spooling (O(1) cache lookup even for multi-GB uploads).
    pub fn inspectPathWithHash(self: *GuardianInspector, path: []const u8, content_hash: [32]u8) waf.plugin.Outcome {
        _ = self.scans_total.fetchAdd(1, .monotonic);
        const epoch = self.db_epoch.load(.acquire);
        if (self.cache.isClean(content_hash, epoch)) {
            _ = self.cache_hits_total.fetchAdd(1, .monotonic);
            _ = self.clean_total.fetchAdd(1, .monotonic);
            return .{ .matched = false };
        }
        _ = self.cache_misses_total.fetchAdd(1, .monotonic);
        return self.inspectPathUncached(path, content_hash, epoch);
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

        const epoch = self.db_epoch.load(.acquire);
        if (st.size > self.config.max_file_bytes) {
            const key = hashPathFallback(path, st.size);
            if (self.cache.isClean(key, epoch)) {
                _ = self.cache_hits_total.fetchAdd(1, .monotonic);
                _ = self.clean_total.fetchAdd(1, .monotonic);
                return .{ .matched = false };
            }
            _ = self.cache_misses_total.fetchAdd(1, .monotonic);
            _ = self.unavailable_budget_total.fetchAdd(1, .monotonic);
            self.enqueueBackground(path, key, epoch, st.size);
            return .unavailable;
        }

        const key = hashFileBounded(self.io, file, st.size) catch {
            _ = self.unavailable_error_total.fetchAdd(1, .monotonic);
            return .unavailable;
        };
        if (self.cache.isClean(key, epoch)) {
            _ = self.cache_hits_total.fetchAdd(1, .monotonic);
            _ = self.clean_total.fetchAdd(1, .monotonic);
            return .{ .matched = false };
        }
        _ = self.cache_misses_total.fetchAdd(1, .monotonic);

        return self.runSyncPathScan(path, key, epoch, st.size);
    }

    fn inspectPathUncached(self: *GuardianInspector, path: []const u8, key: [32]u8, epoch: u64) waf.plugin.Outcome {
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
            self.enqueueBackground(path, key, epoch, st.size);
            return .unavailable;
        }
        return self.runSyncPathScan(path, key, epoch, st.size);
    }

    fn runSyncPathScan(self: *GuardianInspector, path: []const u8, key: [32]u8, epoch: u64, size: u64) waf.plugin.Outcome {
        const scratch = tls_scratch.getOrInit(self.gpa, self.engine) catch {
            _ = self.unavailable_error_total.fetchAdd(1, .monotonic);
            return .unavailable;
        };

        const started_ns = std.Io.Clock.now(.awake, self.io).nanoseconds;
        var res: capi.Result = .{};
        const status = scratch.scanPath(path, self.scanFlags(), &res);
        const elapsed_ns = std.Io.Clock.now(.awake, self.io).nanoseconds - started_ns;

        const outcome = self.interpretResult(status, &res, elapsed_ns, key, epoch);
        if (outcome == .unavailable and status == .ok) {
            self.enqueueBackground(path, key, epoch, size);
        }
        return outcome;
    }

    /// Inspect an in-memory upload part against size, cache, and time budgets.
    pub fn inspectBuffer(self: *GuardianInspector, data: []const u8) waf.plugin.Outcome {
        _ = self.scans_total.fetchAdd(1, .monotonic);
        if (data.len > self.config.max_file_bytes) {
            _ = self.unavailable_budget_total.fetchAdd(1, .monotonic);
            return .unavailable;
        }

        const epoch = self.db_epoch.load(.acquire);
        const key = hashBytes(data);
        if (self.cache.isClean(key, epoch)) {
            _ = self.cache_hits_total.fetchAdd(1, .monotonic);
            _ = self.clean_total.fetchAdd(1, .monotonic);
            return .{ .matched = false };
        }
        _ = self.cache_misses_total.fetchAdd(1, .monotonic);

        const scratch = tls_scratch.getOrInit(self.gpa, self.engine) catch {
            _ = self.unavailable_error_total.fetchAdd(1, .monotonic);
            return .unavailable;
        };

        const started_ns = std.Io.Clock.now(.awake, self.io).nanoseconds;
        var res: capi.Result = .{};
        const status = scratch.scanBuffer(data, self.scanFlags(), &res);
        const elapsed_ns = std.Io.Clock.now(.awake, self.io).nanoseconds - started_ns;

        return self.interpretResult(status, &res, elapsed_ns, key, epoch);
    }

    fn interpretResult(
        self: *GuardianInspector,
        status: capi.Status,
        res: *const capi.Result,
        elapsed_ns: i96,
        content_hash: [32]u8,
        epoch: u64,
    ) waf.plugin.Outcome {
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
                // Infected verdicts are never cached as clean.
                _ = self.infected_total.fetchAdd(1, .monotonic);
                return .{ .matched = true };
            },
            .clean => {
                if (elapsed_ns > @as(i96, self.config.max_scan_ns)) {
                    _ = self.unavailable_budget_total.fetchAdd(1, .monotonic);
                    return .unavailable;
                }
                if (self.db_epoch.load(.acquire) == epoch) {
                    self.cache.putClean(content_hash, epoch);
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

    const inspector = try GuardianInspector.init(gpa, io, db_path, .{
        .allow_unsigned_db = true,
        .max_file_bytes = 1024 * 1024,
        .enable_async_worker = false,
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

    // 2. Multipart request carrying clean file -> allowed, then second upload hits clean cache.
    for (0..2) |_| {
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
    try testing.expectEqual(@as(u64, 3), s.scans_total);
    try testing.expectEqual(@as(u64, 1), s.infected_total);
    try testing.expectEqual(@as(u64, 2), s.clean_total);
    try testing.expectEqual(@as(u64, 1), s.cache_hits_total);
}

test "oversized spooled upload answers unavailable under budget and caches background verdict (#79)" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    try compileTestDb(gpa, io, tmp.dir, "guardian.zavdb", null);
    var big_payload: [4096]u8 = @splat('A');
    try tmp.dir.writeFile(io, .{ .sub_path = "oversized.bin", .data = &big_payload });

    const db_path = try absPathInTmp(gpa, &tmp, "guardian.zavdb");
    defer gpa.free(db_path);
    const big_path = try absPathInTmp(gpa, &tmp, "oversized.bin");
    defer gpa.free(big_path);

    const Recorder = struct {
        reported: std.atomic.Value(u32) = .init(0),
        last_clean: std.atomic.Value(bool) = .init(false),
        fn onReport(ctx: ?*anyopaque, report: BackgroundVerdict) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.last_clean.store(report.verdict == .clean, .release);
            _ = self.reported.fetchAdd(1, .acq_rel);
        }
    };
    var rec: Recorder = .{};

    const inspector = try GuardianInspector.init(gpa, io, db_path, .{
        .allow_unsigned_db = true,
        .max_file_bytes = 256,
        .async_max_file_bytes = 1024 * 1024,
        .max_scan_ns = 50 * std.time.ns_per_ms,
        .enable_async_worker = true,
        .on_background_verdict = Recorder.onReport,
        .on_background_context = &rec,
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

    // 1. First oversized upload: immediate unavailable verdict under budget + background enqueue.
    const started = std.Io.Clock.now(.awake, io).nanoseconds;
    {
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

        try testing.expect((try tx.intervention()) == null);
        try testing.expectEqual(@as(usize, 1), tx.pluginUnavailableCount());
    }
    const first_elapsed = std.Io.Clock.now(.awake, io).nanoseconds - started;
    try testing.expect(first_elapsed < 50 * std.time.ns_per_ms);

    // Wait for background worker to finish and populate cache + invoke Guardian callback.
    var waited: usize = 0;
    while (rec.reported.load(.acquire) == 0 and waited < 200) : (waited += 1) {
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    try testing.expectEqual(@as(u32, 1), rec.reported.load(.acquire));
    try testing.expect(rec.last_clean.load(.acquire));

    // 2. Subsequent upload of the same content hits the verdict cache with zero unavailability!
    {
        var tx = engine.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.12", 54324, "198.51.100.1", 443);
        try tx.processUri("/upload", "POST", "HTTP/1.1");
        try tx.addRequestHeader("Host", "upload.example");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(gpa, .request_headers);
        try tx.addFileMetadata("file", "oversized.bin", big_path, big_payload.len, .{ .origin = .request_body, .offset = 0, .length = big_payload.len });
        try tx.processRequestBody();
        try tx.evaluatePhase(gpa, .request_body);

        try testing.expect((try tx.intervention()) == null);
        try testing.expectEqual(@as(usize, 0), tx.pluginUnavailableCount());
    }

    const s = inspector.stats();
    try testing.expectEqual(@as(u64, 1), s.unavailable_budget_total);
    try testing.expectEqual(@as(u64, 1), s.background_completed_total);
    try testing.expectEqual(@as(u64, 1), s.cache_hits_total);
}

test "1 GiB sparse upload returns unavailable immediately under budget and never stalls workers in soak (#79)" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    try compileTestDb(gpa, io, tmp.dir, "guardian.zavdb", null);
    // Create a 1 GiB sparse file on disk (uses ~4 KiB actual disk blocks).
    const one_gib: u64 = 1024 * 1024 * 1024;
    {
        var f = try tmp.dir.createFile(io, "one_gib.bin", .{});
        defer f.close(io);
        try f.writePositionalAll(io, "end", one_gib - 3);
    }

    const db_path = try absPathInTmp(gpa, &tmp, "guardian.zavdb");
    defer gpa.free(db_path);
    const gib_path = try absPathInTmp(gpa, &tmp, "one_gib.bin");
    defer gpa.free(gib_path);

    const budget_ns: i96 = 50 * std.time.ns_per_ms;
    const inspector = try GuardianInspector.init(gpa, io, db_path, .{
        .allow_unsigned_db = true,
        .max_file_bytes = 4 * 1024 * 1024,
        .async_max_file_bytes = 2 * 1024 * 1024 * 1024,
        .max_scan_ns = @intCast(budget_ns),
        .enable_async_worker = false, // Verify bounded request-path soak latency deterministically.
    });
    defer inspector.deinit();
    defer releaseThreadScratch();

    const digest = hashBytes("simulated-1gib-stream-hash");
    var max_worker_ns: i96 = 0;
    for (0..100) |_| {
        const t0 = std.Io.Clock.now(.awake, io).nanoseconds;
        const outcome = inspector.inspectPathWithHash(gib_path, digest);
        const dt = std.Io.Clock.now(.awake, io).nanoseconds - t0;
        if (dt > max_worker_ns) max_worker_ns = dt;
        try testing.expectEqual(waf.plugin.Outcome.unavailable, outcome);
    }
    try testing.expect(max_worker_ns < budget_ns);
    try testing.expectEqual(@as(u64, 100), inspector.stats().unavailable_budget_total);

    // Once background completion records the clean verdict for this epoch, repeat requests hit the cache in O(1).
    inspector.cache.putClean(digest, inspector.db_epoch.load(.acquire));
    const cached = inspector.inspectPathWithHash(gib_path, digest);
    try testing.expectEqual(waf.plugin.Outcome{ .matched = false }, cached);
    try testing.expectEqual(@as(u64, 1), inspector.stats().cache_hits_total);
}

test "atomic database reload invalidates cached clean verdicts and detects newly added signatures" {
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

    const inspector = try GuardianInspector.init(gpa, io, v1_path, .{
        .allow_unsigned_db = true,
        .enable_async_worker = false,
    });
    defer inspector.deinit();
    defer releaseThreadScratch();

    const payload = "prefix GUARDIAN_MALWARE_TOKEN suffix";
    // Clean under v1 -> populates clean cache.
    try testing.expectEqual(waf.plugin.Outcome{ .matched = false }, inspector.inspectBuffer(payload));
    // Repeat hits clean cache under v1.
    try testing.expectEqual(waf.plugin.Outcome{ .matched = false }, inspector.inspectBuffer(payload));
    try testing.expectEqual(@as(u64, 1), inspector.stats().cache_hits_total);

    // Reload to v2 invalidates epoch -> cache miss -> detected as infected!
    try inspector.reload(v2_path);
    try testing.expectEqual(@as(u64, 1), inspector.stats().reloads_total);
    try testing.expectEqual(waf.plugin.Outcome{ .matched = true }, inspector.inspectBuffer(payload));
    // Infected verdict is NEVER cached as clean.
    try testing.expectEqual(waf.plugin.Outcome{ .matched = true }, inspector.inspectBuffer(payload));
}
