//! ASCII case-insensitive multi-pattern phrase matcher backing `@pm`,
//! `@pmFromFile`, `@pmf`, and `@pmFromDataset`.
//!
//! Thin adapter over `zig-regex`'s shared `literals` engine (`Teddy` SIMD
//! search for small pattern sets and `AhoCorasick` dense/sparse automaton for
//! arbitrary sets and capture iteration) so zig-waf and zig-anti-virus share
//! one optimized multi-literal matcher (#77).

const std = @import("std");
const regex = @import("regex");
const literals = regex.literals;

pub const BuildError = std.mem.Allocator.Error || error{
    TooManyPatterns,
    TooManyStates,
    PatternTooLong,
};

pub const Limits = struct {
    max_patterns: usize = 1 << 20,
    max_pattern_bytes: usize = 64 * 1024,
    max_states: usize = 1 << 24,
};

pub const Match = struct {
    /// Byte offset of the match start in the searched input.
    start: usize,
    /// Byte offset just past the match end in the searched input.
    end: usize,
    /// Zero-based index of the matching pattern from the compiled list.
    pattern_id: u32 = 0,
};

pub const AhoCorasick = struct {
    allocator: std.mem.Allocator,
    /// Shared zig-regex Aho-Corasick automaton (dense DFA or sparse fallback).
    ac: ?literals.AhoCorasick.Owned = null,
    /// Optional SIMD Teddy fast path for boolean `contains` on <= 64 patterns.
    teddy: ?literals.Teddy.Owned = null,
    /// An empty pattern matches at every position, so the automaton always hits.
    always_match: bool = false,

    pub fn deinit(self: *AhoCorasick) void {
        if (self.teddy) |*t| t.deinit(self.allocator);
        if (self.ac) |*a| a.deinit(self.allocator);
        self.* = undefined;
    }

    /// True when any compiled pattern occurs in `input` (ASCII case-insensitively).
    pub fn contains(self: *const AhoCorasick, input: []const u8) bool {
        if (self.always_match) return true;
        if (self.teddy) |*t| return t.view.isMatch(input);
        if (self.ac) |*a| return a.view.isMatch(input);
        return false;
    }

    /// Non-overlapping leftmost-longest match iterator for capture extraction.
    pub const Iterator = struct {
        automaton: *const AhoCorasick,
        input: []const u8,
        pos: usize = 0,

        pub fn next(self: *Iterator) ?Match {
            if (self.automaton.always_match) {
                if (self.pos > self.input.len) return null;
                const at = self.pos;
                self.pos += 1;
                return .{ .start = at, .end = at, .pattern_id = 0 };
            }
            const a = &(self.automaton.ac orelse return null);
            if (self.pos > self.input.len) return null;
            const hit = a.view.findLeftmostLongest(self.input, self.pos) orelse {
                self.pos = self.input.len + 1;
                return null;
            };
            self.pos = hit.end;
            return .{ .start = hit.start, .end = hit.end, .pattern_id = hit.pattern };
        }
    };

    pub fn iterator(self: *const AhoCorasick, input: []const u8) Iterator {
        return .{ .automaton = self, .input = input };
    }
};

/// Compile `patterns` into an immutable, concurrently shareable matcher backed
/// by `zig-regex`'s `literals` module. Empty patterns make the matcher always
/// match, preserving ModSecurity/Coraza `@pm` semantics.
pub fn build(allocator: std.mem.Allocator, patterns: []const []const u8, limits: Limits) BuildError!AhoCorasick {
    if (patterns.len > limits.max_patterns) return error.TooManyPatterns;

    var always_match = false;
    var non_empty: std.ArrayList(literals.Pattern) = .empty;
    defer non_empty.deinit(allocator);
    try non_empty.ensureTotalCapacity(allocator, patterns.len);

    var total_bytes: usize = 0;
    for (patterns, 0..) |pattern, idx| {
        if (pattern.len == 0) {
            always_match = true;
            continue;
        }
        if (pattern.len > limits.max_pattern_bytes) return error.PatternTooLong;
        total_bytes = std.math.add(usize, total_bytes, pattern.len) catch return error.TooManyStates;
        if (total_bytes >= limits.max_states) return error.TooManyStates;
        non_empty.appendAssumeCapacity(.{
            .bytes = pattern,
            .id = @intCast(idx),
        });
    }

    if (always_match or non_empty.items.len == 0) {
        return .{
            .allocator = allocator,
            .ac = null,
            .teddy = null,
            .always_match = always_match,
        };
    }

    const ac = literals.AhoCorasick.build(allocator, non_empty.items, .{
        .ascii_case_insensitive = true,
    }) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.TooLarge => error.TooManyStates,
        error.NoPatterns, error.EmptyPattern => unreachable,
    };
    errdefer {
        var owned_ac = ac;
        owned_ac.deinit(allocator);
    }

    const teddy: ?literals.Teddy.Owned = if (non_empty.items.len <= literals.teddy.max_patterns)
        literals.Teddy.build(allocator, non_empty.items, .{
            .ascii_case_insensitive = true,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => null,
        }
    else
        null;

    return .{
        .allocator = allocator,
        .ac = ac,
        .teddy = teddy,
        .always_match = false,
    };
}

test "aho-corasick reports case-insensitive substring membership" {
    const patterns = [_][]const u8{ "abc", "def", "ghi" };
    var automaton = try build(std.testing.allocator, &patterns, .{});
    defer automaton.deinit();

    try std.testing.expect(automaton.contains("abcdefghi"));
    try std.testing.expect(automaton.contains("XXDEFXX"));
    try std.testing.expect(!automaton.contains(""));
    try std.testing.expect(!automaton.contains("nothing here"));
}

test "aho-corasick empty pattern always matches" {
    const patterns = [_][]const u8{ "", "abc" };
    var automaton = try build(std.testing.allocator, &patterns, .{});
    defer automaton.deinit();
    try std.testing.expect(automaton.contains(""));
    try std.testing.expect(automaton.contains("anything"));
}

test "aho-corasick iterates leftmost-longest non-overlapping matches" {
    const patterns = [_][]const u8{ "he", "hers", "his", "she" };
    var automaton = try build(std.testing.allocator, &patterns, .{});
    defer automaton.deinit();

    var it = automaton.iterator("ushers");
    const first = it.next().?;
    try std.testing.expectEqualStrings("she", "ushers"[first.start..first.end]);
    try std.testing.expectEqual(@as(u32, 3), first.pattern_id);
    try std.testing.expect(it.next() == null);
}

test "aho-corasick reports successive non-overlapping matches" {
    const patterns = [_][]const u8{ "she", "he" };
    var automaton = try build(std.testing.allocator, &patterns, .{});
    defer automaton.deinit();

    const input = "she said he ran";
    var it = automaton.iterator(input);
    const first = it.next().?;
    try std.testing.expectEqualStrings("she", input[first.start..first.end]);
    const second = it.next().?;
    try std.testing.expectEqualStrings("he", input[second.start..second.end]);
    try std.testing.expect(it.next() == null);
}

test "aho-corasick bounds pattern and state counts" {
    const patterns = [_][]const u8{"toolong"};
    try std.testing.expectError(error.PatternTooLong, build(std.testing.allocator, &patterns, .{ .max_pattern_bytes = 3 }));
    try std.testing.expectError(error.TooManyPatterns, build(std.testing.allocator, &patterns, .{ .max_patterns = 0 }));
    try std.testing.expectError(error.TooManyStates, build(std.testing.allocator, &patterns, .{ .max_states = 4 }));
}

test "aho-corasick handles large pattern sets beyond Teddy limit" {
    var list: [80][]const u8 = undefined;
    var bufs: [80][16]u8 = undefined;
    for (0..80) |i| {
        list[i] = std.fmt.bufPrint(&bufs[i], "needle-{d:0>3}", .{i}) catch unreachable;
    }
    var automaton = try build(std.testing.allocator, &list, .{});
    defer automaton.deinit();
    try std.testing.expect(automaton.teddy == null);
    try std.testing.expect(automaton.contains("prefix NEEDLE-079 suffix"));
    try std.testing.expect(!automaton.contains("prefix NEEDLE-999 suffix"));
}
