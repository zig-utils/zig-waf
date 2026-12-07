//! Native operator adapters and the stable scalar operator union.
//!
//! Adapters preserve dependency resource-limit and confidence metadata rather
//! than reducing every detector to a boolean. The scalar operators below are a
//! closed, typed union matching ModSecurity 3.0.16 and Coraza 3.7.0. Names
//! resolve case-insensitively while a ruleset is compiled; request-time
//! evaluation performs no string dispatch, allocation, or blocking I/O.

const std = @import("std");
const injection = @import("injection");
const regex = @import("regex");
const phrase = @import("phrase.zig");
const ip_match = @import("ip_match.zig");

pub const IpMatcher = ip_match.Matcher;

/// `@detectSQLi`: the libinjection SQL injection detector. State is reusable
/// per-worker scratch and holds no cross-request data.
pub const SqlInjection = struct {
    state: injection.sqli.State = .{},

    pub const Match = struct {
        matched: bool,
        fingerprint: [injection.sqli.fingerprint_capacity]u8,
        fingerprint_len: u8,

        pub fn fingerprintBytes(self: *const Match) []const u8 {
            return self.fingerprint[0..self.fingerprint_len];
        }
    };

    /// Inspect one SecLang operator input without allocation.
    pub fn evaluate(self: *SqlInjection, input: []const u8) Match {
        const result = injection.sqli.detect(input, &self.state);
        return .{
            .matched = result.is_sqli,
            .fingerprint = result.fingerprint,
            .fingerprint_len = result.fingerprint_len,
        };
    }
};

/// `@detectXSS`: the libinjection cross-site-scripting detector. Stateless and
/// allocation-free.
pub fn detectXss(input: []const u8) bool {
    return injection.xss.detect(input);
}

/// The observable byte semantics of an operator can differ between the two
/// pinned engines. Numeric parsing is the clearest example: ModSecurity uses a
/// prefix-tolerant `std::stoi`, while Coraza uses Go's whole-string
/// `strconv.Atoi`.
pub const Profile = enum {
    modsecurity,
    coraza,
};

/// Closed union of stable scalar operators owned by WAF-17. Regex operators
/// (`rx`, `rxGlobal`, `rsub`) and injection detectors (`detectSQLi`,
/// `detectXSS`) are compiled and evaluated through dedicated paths and are not
/// part of this allocation-free comparison dispatch.
pub const Kind = enum(u8) {
    eq,
    ge,
    gt,
    le,
    lt,
    begins_with,
    ends_with,
    contains,
    contains_word,
    within,
    str_eq,
    str_match,

    pub fn canonicalName(self: Kind) []const u8 {
        return specs[@backingInt(self)].name;
    }
};

pub const Spec = struct {
    kind: Kind,
    name: []const u8,
};

pub const specs = [_]Spec{
    .{ .kind = .eq, .name = "eq" },
    .{ .kind = .ge, .name = "ge" },
    .{ .kind = .gt, .name = "gt" },
    .{ .kind = .le, .name = "le" },
    .{ .kind = .lt, .name = "lt" },
    .{ .kind = .begins_with, .name = "beginsWith" },
    .{ .kind = .ends_with, .name = "endsWith" },
    .{ .kind = .contains, .name = "contains" },
    .{ .kind = .contains_word, .name = "containsWord" },
    .{ .kind = .within, .name = "within" },
    .{ .kind = .str_eq, .name = "streq" },
    .{ .kind = .str_match, .name = "strmatch" },
};

comptime {
    for (specs, 0..) |spec, index| {
        if (@backingInt(spec.kind) != index) @compileError("operator specs must follow enum order");
    }
}

/// Case-insensitive resolution of a canonical scalar operator name.
pub fn resolve(name: []const u8) ?Kind {
    for (specs) |spec| {
        if (std.ascii.eqlIgnoreCase(name, spec.name)) return spec.kind;
    }
    return null;
}

/// Evaluate one scalar operator against a borrowed input value. `parameter` is
/// the already macro-expanded operator argument and `input` is the transformed
/// variable value. Both are arbitrary byte strings; neither is retained. The
/// result is the raw operator outcome before rule negation.
pub fn evaluate(kind: Kind, profile: Profile, parameter: []const u8, input: []const u8) bool {
    return switch (kind) {
        .eq => parseInt(profile, parameter) == parseInt(profile, input),
        .ge => parseInt(profile, input) >= parseInt(profile, parameter),
        .gt => parseInt(profile, input) > parseInt(profile, parameter),
        .le => parseInt(profile, input) <= parseInt(profile, parameter),
        .lt => parseInt(profile, input) < parseInt(profile, parameter),
        .begins_with => std.mem.startsWith(u8, input, parameter),
        .ends_with => std.mem.endsWith(u8, input, parameter),
        .contains, .str_match => std.mem.indexOf(u8, input, parameter) != null,
        .within => std.mem.indexOf(u8, parameter, input) != null,
        .str_eq => std.mem.eql(u8, parameter, input),
        .contains_word => containsWord(input, parameter),
    };
}

/// Apply SecLang operator negation (`!@op`) to a raw operator outcome.
pub fn evaluateNegated(kind: Kind, profile: Profile, parameter: []const u8, input: []const u8, negated: bool) bool {
    return evaluate(kind, profile, parameter, input) != negated;
}

/// Integer parsing with the pinned per-engine semantics.
fn parseInt(profile: Profile, value: []const u8) i64 {
    return switch (profile) {
        .coraza => parseAtoiStrict(value),
        .modsecurity => parseStoiPrefix(value),
    };
}

/// Go `strconv.Atoi`: the entire string must be an optional sign followed by at
/// least one decimal digit. Any deviation, empty input, or 64-bit overflow
/// yields 0.
fn parseAtoiStrict(value: []const u8) i64 {
    if (value.len == 0) return 0;
    var index: usize = 0;
    var negative = false;
    if (value[0] == '+' or value[0] == '-') {
        negative = value[0] == '-';
        index = 1;
    }
    if (index == value.len) return 0;
    var magnitude: i64 = 0;
    while (index < value.len) : (index += 1) {
        const digit = value[index];
        if (digit < '0' or digit > '9') return 0;
        magnitude = std.math.mul(i64, magnitude, 10) catch return 0;
        magnitude = std.math.add(i64, magnitude, digit - '0') catch return 0;
    }
    return if (negative) -magnitude else magnitude;
}

/// C++ `std::stoi`: skip leading ASCII whitespace, take an optional sign and a
/// leading decimal-digit run, and stop at the first non-digit. No digits or a
/// value outside the 32-bit range yields 0.
fn parseStoiPrefix(value: []const u8) i64 {
    var index: usize = 0;
    while (index < value.len and std.ascii.isWhitespace(value[index])) index += 1;
    var negative = false;
    if (index < value.len and (value[index] == '+' or value[index] == '-')) {
        negative = value[index] == '-';
        index += 1;
    }
    var digits: usize = 0;
    var magnitude: i64 = 0;
    var overflow = false;
    while (index < value.len and value[index] >= '0' and value[index] <= '9') : (index += 1) {
        digits += 1;
        if (!overflow) {
            magnitude = magnitude * 10 + (value[index] - '0');
            const signed = if (negative) -magnitude else magnitude;
            if (signed > std.math.maxInt(i32) or signed < std.math.minInt(i32)) overflow = true;
        }
    }
    if (digits == 0 or overflow) return 0;
    return if (negative) -magnitude else magnitude;
}

/// ModSecurity `@containsWord`: `parameter` must appear delimited by non-letter
/// boundaries (start, end, or any byte outside `A-Za-z`, which notably includes
/// digits and punctuation). An empty parameter always matches; an empty input
/// with a non-empty parameter never matches.
fn containsWord(input: []const u8, parameter: []const u8) bool {
    if (parameter.len == 0) return true;
    if (input.len == 0) return false;
    if (std.mem.eql(u8, input, parameter)) return true;

    var start: usize = 0;
    while (std.mem.indexOfPos(u8, input, start, parameter)) |pos| {
        const end = pos + parameter.len;
        const left_ok = pos == 0 or !isWordByte(input[pos - 1]);
        const right_ok = end == input.len or !isWordByte(input[end]);
        // A start-anchored match still requires a non-letter on the right, and
        // an end-anchored match a non-letter on the left, matching the pinned
        // boundary checks where the out-of-range neighbor is not acceptable.
        if (pos == 0) {
            if (end != input.len and !isWordByte(input[end])) return true;
        } else if (end == input.len) {
            if (!isWordByte(input[pos - 1])) return true;
        } else if (left_ok and right_ok) {
            return true;
        }
        start = pos + 1;
    }
    return false;
}

fn isWordByte(byte: u8) bool {
    return (byte >= 'A' and byte <= 'Z') or (byte >= 'a' and byte <= 'z');
}

/// Compile-time errors for a regex operator. These are distinguishable so a
/// ruleset with an invalid or over-complex pattern is rejected before
/// publication instead of failing silently at request time.
pub const RegexCompileError = error{
    InvalidRegexPattern,
    RegexProgramTooComplex,
    OutOfMemory,
};

/// The largest capture field index ModSecurity and Coraza expose. Field 0 is
/// the full match; fields 1..9 are the first nine parenthesized groups.
pub const max_capture_fields = 10;

/// The outcome of one regex evaluation. A bounded runtime error (match-limit,
/// step-limit, oversized input) is not a match; it is reported through
/// `runtime_error`/`limit_exceeded` exactly as ModSecurity sets
/// `TX.MSC_PCRE_ERROR` and `TX.MSC_PCRE_LIMITS_EXCEEDED` and does not match.
pub const RegexOutcome = struct {
    matched: bool = false,
    runtime_error: bool = false,
    limit_exceeded: bool = false,
    /// Number of populated capture fields (0 when unmatched).
    capture_count: u8 = 0,
    /// Global match count; equals 1 for a plain `rx` match.
    match_count: u32 = 0,
    /// Capture fields borrow the evaluated input and are valid only while it is.
    captures: [max_capture_fields][]const u8 = @splat(""),
    /// Whether each capture field participated in the match; a non-participating
    /// optional group is distinct from one that matched the empty string.
    captures_present: [max_capture_fields]bool = @splat(false),
};

/// A ruleset-owned compiled regex operator (`@rx` / `@rxGlobal`). The compiled
/// program is immutable and may be shared by request workers; create one
/// reusable `Worker` per worker thread so mutable matcher caches are never
/// shared. An empty pattern always matches, mirroring the pinned engines.
pub const RegexOperator = struct {
    compiled: ?regex.Regex,
    /// True when the pattern compiled for spans only (see `compileWithFlags`):
    /// it matches exactly as it would with captures, but only capture field 0,
    /// the whole match, is filled.
    spans_only: bool = false,
    /// The same pattern compiled for spans only, which answers whether an input
    /// matches (#87). Most evaluations do not match, and zig-regex keeps the
    /// lazy DFA of a shared `Regex.isMatch` warm between calls and across
    /// threads (since zig-regex 0.5.2), where a `Matcher` made for one
    /// evaluation starts cold and rebuilds it. On CRS that is most of the
    /// request path: a clean GET went from 6.5 ms to 0.6 ms. The capturing
    /// `compiled` only runs once this says the input matches. Null when
    /// `compiled` is itself span-only, which then answers directly.
    tester: ?regex.Regex = null,

    /// The flags every `@rx` is compiled with: ModSecurity 3.0.16's
    /// `PCRE2_DOTALL | PCRE2_MULTILINE`, without `PCRE2_UTF` (#90). Coraza
    /// prepends `(?sm)` to the same effect. CRS is written against these
    /// semantics: `.` matches a newline, `^` and `$` match at line breaks, and
    /// the pattern and the input are bytes, so escapes such as `\x{ff}` are
    /// byte values and `(?i)` folds ASCII only.
    pub const default_flags: regex.common.CompileFlags = .{ .bytes = true, .dot_all = true, .multiline = true };

    pub fn compile(allocator: std.mem.Allocator, pattern: []const u8) RegexCompileError!RegexOperator {
        return compileWithFlags(allocator, pattern, default_flags);
    }

    /// Compile with capture groups, as `capture` and `TX:1`..`TX:9` need. When
    /// zig-regex refuses that compile as too complex, the pattern is compiled
    /// again for spans only (#89). zig-regex refuses a capturing compile when
    /// the pattern needs its backtracking engine and could backtrack
    /// exponentially there; without captures the same pattern runs on its
    /// linear engine, which matches the same inputs at the same start and
    /// cannot blow up. ModSecurity and Coraza run every such pattern, so
    /// refusing it would silently disable the rule (CRS has 13 of them, among
    /// them most of the Unix command-injection rules, and each reads only
    /// `TX:0`).
    pub fn compileWithFlags(allocator: std.mem.Allocator, pattern: []const u8, flags: regex.common.CompileFlags) RegexCompileError!RegexOperator {
        if (pattern.len == 0) return .{ .compiled = null };
        const compiled = regex.Regex.compileWithFlags(allocator, pattern, flags) catch |err| {
            const mapped = mapCompileError(err);
            if (mapped != error.RegexProgramTooComplex) return mapped;
            const spans = regex.Regex.compileWithoutCaptures(allocator, pattern, flags) catch |spans_err|
                return mapCompileError(spans_err);
            return .{ .compiled = spans, .spans_only = true };
        };
        // A span-only compile of a pattern that compiled with captures cannot be
        // refused as too complex; any other failure leaves `find` to answer, as it
        // did before.
        const tester = regex.Regex.compileWithoutCaptures(allocator, pattern, flags) catch |err| switch (err) {
            error.OutOfMemory => {
                var owned = compiled;
                owned.deinit();
                return error.OutOfMemory;
            },
            else => null,
        };
        return .{ .compiled = compiled, .tester = tester };
    }

    fn mapCompileError(err: anyerror) RegexCompileError {
        return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.TooManyStates,
            error.TooManyCaptures,
            error.TooManyAlternations,
            error.PatternTooComplex,
            error.NestingTooDeep,
            error.StackOverflow,
            => error.RegexProgramTooComplex,
            else => error.InvalidRegexPattern,
        };
    }

    pub fn deinit(self: *RegexOperator) void {
        if (self.compiled) |*compiled| compiled.deinit();
        if (self.tester) |*tester| tester.deinit();
        self.* = undefined;
    }

    pub fn worker(self: *const RegexOperator) Worker {
        const compiled = if (self.compiled) |*value| value else return .{ .matcher = null };
        return .{
            .matcher = compiled.matcher(),
            .tester = if (self.tester) |*tester| tester else if (self.spans_only) compiled else null,
        };
    }

    /// A memoizing worker keeps a bounded per-worker LRU of recent `@rx`
    /// outcomes keyed by exact input bytes. It is optional; the plain `worker`
    /// still amortizes the lazy DFA/NFA construction across evaluations.
    pub fn workerWithMemo(self: *const RegexOperator, allocator: std.mem.Allocator, limits: MemoLimits) Worker {
        var w = self.worker();
        w.memo = Memo{ .allocator = allocator, .limits = limits };
        return w;
    }

    pub const MemoLimits = struct {
        /// Maximum cached distinct inputs before least-recent eviction.
        max_entries: usize = 64,
        /// Inputs longer than this are evaluated without being cached.
        max_input_bytes: usize = 4096,
    };

    pub const MemoStats = struct {
        entries: usize = 0,
        hits: u64 = 0,
        misses: u64 = 0,
        evictions: u64 = 0,
    };

    const MemoEntry = struct {
        input: []u8,
        matched: bool,
        runtime_error: bool,
        limit_exceeded: bool,
        match_count: u32,
        capture_count: u8,
        spans: [max_capture_fields][2]usize,
        present: [max_capture_fields]bool,
        last_used: u64,
    };

    const Memo = struct {
        allocator: std.mem.Allocator,
        limits: MemoLimits,
        entries: std.ArrayList(MemoEntry) = .empty,
        clock: u64 = 0,
        hits: u64 = 0,
        misses: u64 = 0,
        evictions: u64 = 0,

        fn deinit(self: *Memo) void {
            for (self.entries.items) |entry| self.allocator.free(entry.input);
            self.entries.deinit(self.allocator);
        }

        fn find(self: *Memo, input: []const u8) ?*MemoEntry {
            for (self.entries.items) |*entry| {
                if (std.mem.eql(u8, entry.input, input)) return entry;
            }
            return null;
        }
    };

    pub const Worker = struct {
        matcher: ?regex.Regex.Matcher,
        /// The operator's shared span-only `Regex` (see `RegexOperator.tester`).
        /// It is read concurrently by every worker, which zig-regex allows.
        tester: ?*const regex.Regex = null,
        memo: ?Memo = null,

        pub fn deinit(self: *Worker) void {
            if (self.matcher) |*m| m.deinit();
            if (self.memo) |*memo| memo.deinit();
            self.* = undefined;
        }

        pub fn memoStats(self: *const Worker) MemoStats {
            if (self.memo) |memo| return .{
                .entries = memo.entries.items.len,
                .hits = memo.hits,
                .misses = memo.misses,
                .evictions = memo.evictions,
            };
            return .{};
        }

        /// `@rx`: the leftmost match with capture fields 0..9. When a memo is
        /// enabled, an exact repeat input is served from the cache and its
        /// capture fields are rebuilt against the live input.
        pub fn evaluate(self: *Worker, input: []const u8) RegexOutcome {
            if (self.memo != null and input.len <= self.memo.?.limits.max_input_bytes) {
                const memo = &self.memo.?;
                memo.clock += 1;
                if (memo.find(input)) |entry| {
                    memo.hits += 1;
                    entry.last_used = memo.clock;
                    return rebuildFromEntry(entry.*, input);
                }
                memo.misses += 1;
                const outcome = self.evaluateUncached(input);
                storeMemoEntry(memo, input, outcome) catch {};
                return outcome;
            }
            return self.evaluateUncached(input);
        }

        fn evaluateUncached(self: *Worker, input: []const u8) RegexOutcome {
            if (self.matcher == null) return regexAlwaysMatch();
            if (self.rejects(input)) |outcome| return outcome;
            const matcher = &self.matcher.?;
            var match = (matcher.find(input) catch |err| {
                if (self.tester != null) return self.spanMatch(input);
                return regexRuntimeFailure(err);
            }) orelse return self.spanMatch(input);
            defer match.deinit(matcher.re.allocator);
            var outcome = RegexOutcome{ .matched = true, .match_count = 1 };
            regexFillCaptures(&outcome, match);
            return outcome;
        }

        /// `@rxGlobal`: every non-overlapping match. Capture fields keep the
        /// first value per field index, matching ModSecurity `storeOrUpdateFirst`.
        /// Global evaluation is not memoized.
        pub fn evaluateGlobal(self: *Worker, allocator: std.mem.Allocator, input: []const u8) RegexOutcome {
            if (self.matcher == null) return regexAlwaysMatch();
            if (self.rejects(input)) |outcome| return outcome;
            const matcher = &self.matcher.?;
            const matches = matcher.findAll(allocator, input) catch |err| return regexRuntimeFailure(err);
            defer {
                for (matches) |*match| match.deinit(allocator);
                allocator.free(matches);
            }
            if (matches.len == 0) return self.spanMatch(input);
            var outcome = RegexOutcome{ .matched = true, .match_count = @intCast(matches.len) };
            regexFillCaptures(&outcome, matches[0]);
            return outcome;
        }

        /// The capturing search found nothing. With a tester, that tester has
        /// just reported a match, and the two disagree. zig-regex's capturing
        /// backtracker misses some matches its linear engine and PCRE2 find (for
        /// `^(?:[^']*?'[^']*?'[^']*?)*?'` on `a'b'c'`), so the span-only
        /// engine's answer stands, with field 0 from a span-only search, as on
        /// the fallback in `compileWithFlags`.
        fn spanMatch(self: *const Worker, input: []const u8) RegexOutcome {
            const tester = self.tester orelse return .{};
            var span_matcher = tester.matcher();
            defer span_matcher.deinit();
            var match = (span_matcher.find(input) catch |err| return regexRuntimeFailure(err)) orelse return .{};
            defer match.deinit(span_matcher.re.allocator);
            var outcome = RegexOutcome{ .matched = true, .match_count = 1 };
            regexFillCaptures(&outcome, match);
            return outcome;
        }

        /// The outcome when the shared tester settles the evaluation without a
        /// capturing search: no match, or a runtime error. Null when the input
        /// matches, or when there is no tester, and a search must run.
        fn rejects(self: *const Worker, input: []const u8) ?RegexOutcome {
            const tester = self.tester orelse return null;
            const matched = tester.isMatch(input) catch |err| return regexRuntimeFailure(err);
            return if (matched) null else .{};
        }
    };
};

/// Rebuild a memoized outcome's capture fields against the live input using the
/// stored byte offsets. The cached and live inputs are byte-equal on a hit, so
/// the offsets address identical bytes.
fn rebuildFromEntry(entry: RegexOperator.MemoEntry, input: []const u8) RegexOutcome {
    var outcome = RegexOutcome{
        .matched = entry.matched,
        .runtime_error = entry.runtime_error,
        .limit_exceeded = entry.limit_exceeded,
        .match_count = entry.match_count,
        .capture_count = entry.capture_count,
    };
    var field: usize = 0;
    while (field < entry.capture_count) : (field += 1) {
        outcome.captures_present[field] = entry.present[field];
        const span = entry.spans[field];
        outcome.captures[field] = if (span[1] != 0 and span[0] + span[1] <= input.len)
            input[span[0] .. span[0] + span[1]]
        else
            "";
    }
    return outcome;
}

fn storeMemoEntry(memo: *RegexOperator.Memo, input: []const u8, outcome: RegexOutcome) !void {
    // Evict the least-recently-used entry when the bound is reached.
    if (memo.entries.items.len >= memo.limits.max_entries) {
        var victim: usize = 0;
        for (memo.entries.items, 0..) |entry, index| {
            if (entry.last_used < memo.entries.items[victim].last_used) victim = index;
        }
        memo.allocator.free(memo.entries.items[victim].input);
        _ = memo.entries.swapRemove(victim);
        memo.evictions += 1;
    }
    const owned = try memo.allocator.dupe(u8, input);
    errdefer memo.allocator.free(owned);

    var entry = RegexOperator.MemoEntry{
        .input = owned,
        .matched = outcome.matched,
        .runtime_error = outcome.runtime_error,
        .limit_exceeded = outcome.limit_exceeded,
        .match_count = outcome.match_count,
        .capture_count = outcome.capture_count,
        .spans = @splat(.{ 0, 0 }),
        .present = outcome.captures_present,
        .last_used = memo.clock,
    };
    var field: usize = 0;
    while (field < outcome.capture_count) : (field += 1) {
        const capture = outcome.captures[field];
        if (capture.len != 0 and
            @intFromPtr(capture.ptr) >= @intFromPtr(input.ptr) and
            @intFromPtr(capture.ptr) + capture.len <= @intFromPtr(input.ptr) + input.len)
        {
            entry.spans[field] = .{ @intFromPtr(capture.ptr) - @intFromPtr(input.ptr), capture.len };
        }
    }
    try memo.entries.append(memo.allocator, entry);
}

fn regexAlwaysMatch() RegexOutcome {
    var present: [max_capture_fields]bool = @splat(false);
    present[0] = true;
    return .{ .matched = true, .match_count = 1, .capture_count = 1, .captures_present = present };
}

fn regexFillCaptures(outcome: *RegexOutcome, match: regex.Match) void {
    outcome.captures[0] = match.slice;
    outcome.captures_present[0] = true;
    var count: u8 = 1;
    for (match.captures, 0..) |group, index| {
        if (count == max_capture_fields) break;
        outcome.captures[count] = group;
        outcome.captures_present[count] = if (index < match.captures_present.len)
            match.captures_present[index]
        else
            true;
        count += 1;
    }
    outcome.capture_count = count;
}

fn regexRuntimeFailure(err: anyerror) RegexOutcome {
    return switch (err) {
        error.Timeout, error.InputTooLong, error.DfaOverflow => .{ .runtime_error = true, .limit_exceeded = true },
        else => .{ .runtime_error = true },
    };
}

/// ModSecurity 3.0.16 leaves `@rsub` unimplemented: `Rsub::evaluate` is a
/// documented stub that returns true. zig-waf preserves that exact pinned
/// behavior rather than inventing substitution semantics the baseline lacks.
/// Actual regex substitution is out of scope until upstream implements it.
pub fn rsub(_: []const u8, _: []const u8) bool {
    return true;
}

/// A ruleset-owned compiled `@pm` phrase-set operator. Space-separated patterns
/// are compiled into an immutable, shareable Aho-Corasick automaton; matching is
/// ASCII case-insensitive. `@pmFromFile` and `@pmFromDataset` share this type by
/// supplying their patterns from a file or dataset instead of the argument.
pub const PhraseOperator = struct {
    automaton: phrase.AhoCorasick,

    /// Compile the pinned Coraza `@pm` argument form: the space-separated
    /// keyword list. Empty tokens (from repeated spaces) become always-match
    /// patterns, matching the pinned split semantics.
    pub fn compile(allocator: std.mem.Allocator, argument: []const u8, limits: phrase.Limits) phrase.BuildError!PhraseOperator {
        var patterns: std.ArrayList([]const u8) = .empty;
        defer patterns.deinit(allocator);
        var it = std.mem.splitScalar(u8, argument, ' ');
        while (it.next()) |pattern| try patterns.append(allocator, pattern);
        return .{ .automaton = try phrase.build(allocator, patterns.items, limits) };
    }

    /// Compile from an explicit pattern list (`@pmFromDataset`, or any dataset
    /// the engine supplies).
    pub fn compilePatterns(allocator: std.mem.Allocator, patterns: []const []const u8, limits: phrase.Limits) phrase.BuildError!PhraseOperator {
        return .{ .automaton = try phrase.build(allocator, patterns, limits) };
    }

    /// Compile from `@pmFromFile` bytes: one keyword per line, trimmed, with
    /// blank lines and `#` comments ignored.
    pub fn compileFromFileBytes(allocator: std.mem.Allocator, bytes: []const u8, limits: phrase.Limits) phrase.BuildError!PhraseOperator {
        var patterns: std.ArrayList([]const u8) = .empty;
        defer patterns.deinit(allocator);
        var lines = std.mem.splitScalar(u8, bytes, '\n');
        while (lines.next()) |raw| {
            const line = std.mem.trim(u8, raw, " \t\r\n");
            if (line.len == 0 or line[0] == '#') continue;
            try patterns.append(allocator, line);
        }
        return .{ .automaton = try phrase.build(allocator, patterns.items, limits) };
    }

    pub fn deinit(self: *PhraseOperator) void {
        self.automaton.deinit();
    }

    /// Whether any phrase occurs in the input (case-insensitively).
    pub fn matches(self: *const PhraseOperator, input: []const u8) bool {
        return self.automaton.contains(input);
    }

    /// Non-overlapping match iterator for `@pm` capture extraction.
    pub fn iterator(self: *const PhraseOperator, input: []const u8) phrase.AhoCorasick.Iterator {
        return self.automaton.iterator(input);
    }
};

/// Compile the pinned Coraza `@ipMatch` argument: a comma-separated list of
/// IPv4/IPv6 addresses and CIDR subnets. Unparseable tokens are skipped.
pub fn compileIpMatch(allocator: std.mem.Allocator, argument: []const u8, limits: ip_match.Limits) ip_match.BuildError!IpMatcher {
    return IpMatcher.build(allocator, argument, limits);
}

/// Compile `@ipMatchFromFile` bytes into an IP subnet matcher.
pub fn compileIpMatchFromFileBytes(allocator: std.mem.Allocator, bytes: []const u8, limits: ip_match.Limits) ip_match.BuildError!IpMatcher {
    return IpMatcher.buildFromFileBytes(allocator, bytes, limits);
}

/// `@validateUtf8Encoding`: matches when the input is not valid UTF-8, mirroring
/// Coraza `!utf8.ValidString`.
pub fn validateUtf8Encoding(input: []const u8) bool {
    return !std.unicode.utf8ValidateSlice(input);
}

/// `@validateUrlEncoding`: matches when the input contains a `%` that is not
/// followed by two hexadecimal digits, or is truncated. An empty input never
/// matches. Mirrors the pinned Coraza `validateURLEncodingInternal`.
pub fn validateUrlEncoding(input: []const u8) bool {
    if (input.len == 0) return false;
    var i: usize = 0;
    while (i < input.len) {
        if (input[i] == '%') {
            if (i + 2 >= input.len) return true; // not enough bytes
            if (!isHexDigit(input[i + 1]) or !isHexDigit(input[i + 2])) return true; // non-hex
            i += 3;
        } else {
            i += 1;
        }
    }
    return false;
}

fn isHexDigit(byte: u8) bool {
    return (byte >= '0' and byte <= '9') or (byte >= 'a' and byte <= 'f') or (byte >= 'A' and byte <= 'F');
}

/// A ruleset-owned compiled `@validateByteRange` operator. The comma-separated
/// argument lists allowed bytes as `start-end` ranges or single values; the
/// operator matches when the input contains any byte outside the allowed set.
/// An empty argument matches unconditionally, mirroring Coraza.
pub const ByteRangeOperator = struct {
    valid: [256]bool,
    always_match: bool,

    pub const CompileError = error{InvalidByteRange};

    pub fn compile(argument: []const u8) CompileError!ByteRangeOperator {
        if (argument.len == 0) return .{ .valid = @splat(false), .always_match = true };
        var valid: [256]bool = @splat(false);
        var it = std.mem.splitScalar(u8, argument, ',');
        while (it.next()) |token_raw| {
            const token = std.mem.trim(u8, token_raw, " \t\r\n");
            if (std.mem.indexOfScalar(u8, token, '-')) |dash| {
                const start = parseByte(token[0..dash]) orelse return error.InvalidByteRange;
                const end = parseByte(token[dash + 1 ..]) orelse return error.InvalidByteRange;
                var byte: usize = start;
                while (byte <= end) : (byte += 1) valid[byte] = true;
            } else {
                const byte = parseByte(token) orelse return error.InvalidByteRange;
                valid[byte] = true;
            }
        }
        return .{ .valid = valid, .always_match = false };
    }

    /// Whether the input contains a byte outside the allowed set.
    pub fn matches(self: *const ByteRangeOperator, input: []const u8) bool {
        if (self.always_match) return true;
        if (input.len == 0) return false;
        for (input) |byte| {
            if (!self.valid[byte]) return true;
        }
        return false;
    }

    fn parseByte(text: []const u8) ?usize {
        if (text.len == 0) return null;
        var value: usize = 0;
        for (text) |digit| {
            if (digit < '0' or digit > '9') return null;
            value = value * 10 + (digit - '0');
            if (value > 255) return null;
        }
        return value;
    }
};

/// The compiled multi-pattern and IP-set operators. Unlike the scalar `Kind`
/// union these carry a compiled automaton or subnet set, so they resolve to a
/// constructor rather than the allocation-free `evaluate` dispatch.
pub const MatcherKind = enum {
    pm,
    pm_from_file,
    pm_from_dataset,
    ip_match,
    ip_match_from_file,
    ip_match_from_dataset,
};

const MatcherSpec = struct {
    kind: MatcherKind,
    name: []const u8,
    aliases: []const []const u8 = &.{},
};

pub const matcher_specs = [_]MatcherSpec{
    .{ .kind = .pm, .name = "pm" },
    .{ .kind = .pm_from_file, .name = "pmFromFile", .aliases = &.{"pmf"} },
    .{ .kind = .pm_from_dataset, .name = "pmFromDataset" },
    .{ .kind = .ip_match, .name = "ipMatch" },
    .{ .kind = .ip_match_from_file, .name = "ipMatchFromFile", .aliases = &.{"ipMatchF"} },
    .{ .kind = .ip_match_from_dataset, .name = "ipMatchFromDataset" },
};

/// Case-insensitive resolution of a matcher operator name, including the pinned
/// `pmf`/`ipMatchF` shorthand aliases.
pub fn resolveMatcher(name: []const u8) ?MatcherKind {
    for (matcher_specs) |spec| {
        if (std.ascii.eqlIgnoreCase(name, spec.name)) return spec.kind;
        for (spec.aliases) |alias| {
            if (std.ascii.eqlIgnoreCase(name, alias)) return spec.kind;
        }
    }
    return null;
}

/// The stable validation operators. `validate_byte_range` compiles an allowed
/// byte set; the other two are stateless byte-string checks.
pub const ValidationKind = enum {
    validate_byte_range,
    validate_utf8_encoding,
    validate_url_encoding,
};

const ValidationSpec = struct { kind: ValidationKind, name: []const u8 };

pub const validation_specs = [_]ValidationSpec{
    .{ .kind = .validate_byte_range, .name = "validateByteRange" },
    .{ .kind = .validate_utf8_encoding, .name = "validateUtf8Encoding" },
    .{ .kind = .validate_url_encoding, .name = "validateUrlEncoding" },
};

/// The national-identifier and card operators (`@verifyCC`, `@verifyCPF`,
/// `@verifySSN`) share one shape: a regex parameter finds candidate digit runs, and
/// each candidate is accepted only if it also passes a checksum or structural rule.
/// The regex alone would match any digit string of the right shape, which is why
/// upstream pairs it with a verifier — a rule that only ran the regex would report
/// every 16-digit order number as a credit card.
///
/// Upstream (ModSecurity 3.0.16 `verify_cc.cc`) restarts the match at every byte
/// offset and stops at the first candidate that verifies, so overlapping candidates
/// are all considered. `findAll` supplies the same set of match start positions.
/// Coraza 3.7.0 dropped these operators, so ModSecurity is the only baseline.
pub const IdentityKind = enum {
    /// Luhn mod-10 (ISO 2894 / ANSI 4.13).
    credit_card,
    /// Brazilian CPF: two mod-11 check digits.
    cpf,
    /// US Social Security number: structurally impossible ranges.
    ssn,

    pub fn verify(self: IdentityKind, candidate: []const u8) bool {
        return switch (self) {
            .credit_card => luhnValid(candidate),
            .cpf => cpfValid(candidate),
            .ssn => ssnValid(candidate),
        };
    }
};

/// Resolve an identity operator name, or null if it is not one.
pub fn resolveIdentity(name: []const u8) ?IdentityKind {
    if (std.ascii.eqlIgnoreCase(name, "verifyCC")) return .credit_card;
    if (std.ascii.eqlIgnoreCase(name, "verifyCPF")) return .cpf;
    if (std.ascii.eqlIgnoreCase(name, "verifySSN")) return .ssn;
    return null;
}

/// The result of an identity check: whether any candidate verified, and which one,
/// so a capturing rule can store it in TX.0 as upstream does.
pub const IdentityOutcome = struct {
    matched: bool = false,
    /// Borrows the input; valid only while it is.
    candidate: []const u8 = "",
};

/// Luhn mod-10 over the digits of `value`, ignoring any non-digit bytes (a card
/// number written with spaces or dashes still verifies, matching upstream, which
/// weights only digits). A candidate with no digits never verifies.
pub fn luhnValid(value: []const u8) bool {
    // Precomputed doubling table: i*2, minus 9 when that exceeds 9.
    const weighted = [10]u8{ 0, 2, 4, 6, 8, 1, 3, 5, 7, 9 };
    var sums = [2]u32{ 0, 0 };
    var odd: usize = 0;
    var digits: usize = 0;
    for (value) |byte| {
        if (!std.ascii.isDigit(byte)) continue;
        const digit = byte - '0';
        sums[0] += if (odd == 0) weighted[digit] else digit;
        sums[1] += if (odd == 1) weighted[digit] else digit;
        odd = 1 - odd;
        digits += 1;
    }
    if (digits == 0) return false;
    // Which sum applies depends on the parity of the digit count, which is what
    // `odd` holds after the loop — the same trick upstream uses to avoid a second
    // pass over the digits.
    return sums[odd] % 10 == 0;
}

/// Brazilian CPF: eleven digits whose last two are mod-11 check digits over the
/// preceding nine and ten. A run of one repeated digit (`111.111.111-11`) satisfies
/// the arithmetic but is not a real CPF, and every issuer rejects it, so it is
/// rejected here too.
pub fn cpfValid(value: []const u8) bool {
    var digits: [11]u8 = undefined;
    var count: usize = 0;
    for (value) |byte| {
        if (!std.ascii.isDigit(byte)) continue;
        if (count == digits.len) return false; // too many digits to be a CPF
        digits[count] = byte - '0';
        count += 1;
    }
    if (count != digits.len) return false;

    var uniform = true;
    for (digits[1..]) |digit| if (digit != digits[0]) {
        uniform = false;
        break;
    };
    if (uniform) return false;

    inline for (.{ 9, 10 }) |position| {
        var sum: u32 = 0;
        for (digits[0..position], 0..) |digit, index| {
            sum += @as(u32, digit) * @as(u32, @intCast(position + 1 - index));
        }
        const remainder = (sum * 10) % 11;
        const expected: u8 = if (remainder == 10) 0 else @intCast(remainder);
        if (digits[position] != expected) return false;
    }
    return true;
}

/// US Social Security number: nine digits, excluding the ranges the Social Security
/// Administration has never issued — area 000, 666, and 900-999; group 00; serial
/// 0000. There is no checksum, so these structural rules are the whole test, and
/// omitting them would make the operator match any nine digits.
pub fn ssnValid(value: []const u8) bool {
    var digits: [9]u8 = undefined;
    var count: usize = 0;
    for (value) |byte| {
        if (!std.ascii.isDigit(byte)) continue;
        if (count == digits.len) return false;
        digits[count] = byte - '0';
        count += 1;
    }
    if (count != digits.len) return false;

    const area = @as(u16, digits[0]) * 100 + @as(u16, digits[1]) * 10 + digits[2];
    if (area == 0 or area == 666 or area >= 900) return false;
    const group = @as(u16, digits[3]) * 10 + digits[4];
    if (group == 0) return false;
    const serial = @as(u16, digits[5]) * 1000 + @as(u16, digits[6]) * 100 + @as(u16, digits[7]) * 10 + digits[8];
    if (serial == 0) return false;
    return true;
}

/// A ruleset-owned `@verifyCC` / `@verifyCPF` / `@verifySSN` operator: the compiled
/// candidate-finding regex plus the verifier that decides which candidates count.
pub const IdentityOperator = struct {
    kind: IdentityKind,
    regex: RegexOperator,

    pub fn compile(allocator: std.mem.Allocator, kind: IdentityKind, pattern: []const u8) RegexCompileError!IdentityOperator {
        return .{ .kind = kind, .regex = try RegexOperator.compile(allocator, pattern) };
    }

    pub fn deinit(self: *IdentityOperator) void {
        self.regex.deinit();
        self.* = undefined;
    }

    /// The first candidate in `input` that both matches the pattern and verifies.
    /// Every candidate is considered, not just the first match: a benign digit run
    /// earlier in the value must not shadow a real card number after it.
    pub fn evaluate(self: *const IdentityOperator, allocator: std.mem.Allocator, input: []const u8) IdentityOutcome {
        const compiled = self.regex.compiled orelse
            // An empty pattern matches everywhere upstream, so the whole value is
            // the only candidate.
            return .{ .matched = self.kind.verify(input), .candidate = input };
        var matcher = compiled.matcher();
        defer matcher.deinit();
        const matches = matcher.findAll(allocator, input) catch return .{};
        defer {
            // The captures came from `allocator`, so they go back to it. Freeing them
            // through the regex's own allocator only worked while that was an arena.
            for (matches) |*match| match.deinit(allocator);
            allocator.free(matches);
        }
        for (matches) |match| {
            if (self.kind.verify(match.slice)) return .{ .matched = true, .candidate = match.slice };
        }
        return .{};
    }
};

/// Case-insensitive resolution of a validation operator name.
pub fn resolveValidation(name: []const u8) ?ValidationKind {
    for (validation_specs) |spec| {
        if (std.ascii.eqlIgnoreCase(name, spec.name)) return spec.kind;
    }
    return null;
}

test "SQL injection adapter reports the libinjection fingerprint" {
    var operator: SqlInjection = .{};
    const result = operator.evaluate("1 UNION SELECT password FROM users");
    try std.testing.expect(result.matched);
    try std.testing.expect(result.fingerprint_len > 0);
}

test "SQL injection adapter remains reusable for benign input" {
    var operator: SqlInjection = .{};
    _ = operator.evaluate("1 OR 1=1");
    const benign = operator.evaluate("alice@example.com");
    try std.testing.expect(!benign.matched);
}

test "XSS detector flags script payloads and passes ordinary text" {
    try std.testing.expect(detectXss("<script>alert(1)</script>"));
    try std.testing.expect(detectXss("<a href=\"javascript:alert(1)\">x</a>"));
    try std.testing.expect(!detectXss("a normal comment about <3 and > signs"));
    try std.testing.expect(!detectXss("hello world"));
}

test "scalar operator union resolves canonically and case-insensitively" {
    try std.testing.expectEqual(@as(usize, 12), specs.len);
    for (specs) |spec| {
        try std.testing.expectEqual(spec.kind, resolve(spec.name).?);
        const upper = try std.ascii.allocUpperString(std.testing.allocator, spec.name);
        defer std.testing.allocator.free(upper);
        try std.testing.expectEqual(spec.kind, resolve(upper).?);
        try std.testing.expectEqualStrings(spec.name, spec.kind.canonicalName());
    }
    try std.testing.expect(resolve("notAnOperator") == null);
}

test "numeric operators match pinned Coraza strconv.Atoi semantics" {
    const p = Profile.coraza;
    // Both non-numeric inputs collapse to 0 and compare equal.
    try std.testing.expect(evaluate(.eq, p, "0", ""));
    try std.testing.expect(!evaluate(.eq, p, "5", ""));
    try std.testing.expect(evaluate(.eq, p, "xxx", "0"));
    try std.testing.expect(!evaluate(.eq, p, "xxx", "5"));
    try std.testing.expect(evaluate(.eq, p, "5", "5"));
    // Leading whitespace is not a valid Go integer, so it parses to 0.
    try std.testing.expect(evaluate(.eq, p, "0", " 5"));
    try std.testing.expect(evaluate(.ge, p, "5", "10"));
    try std.testing.expect(evaluate(.gt, p, "5", "10"));
    try std.testing.expect(!evaluate(.gt, p, "10", "5"));
    try std.testing.expect(evaluate(.le, p, "5", "5"));
    try std.testing.expect(evaluate(.lt, p, "5", "-1"));
}

test "numeric operators match pinned ModSecurity std::stoi prefix semantics" {
    const p = Profile.modsecurity;
    // std::stoi skips leading whitespace and parses a digit prefix.
    try std.testing.expect(evaluate(.eq, p, "5", " 5"));
    try std.testing.expect(evaluate(.eq, p, "5", "5abc"));
    try std.testing.expect(evaluate(.eq, p, "0", "abc"));
    try std.testing.expect(evaluate(.gt, p, "5", "10x"));
}

test "string operators match pinned substring and prefix semantics" {
    const p = Profile.coraza;
    try std.testing.expect(evaluate(.begins_with, p, "abc", "abcdef"));
    try std.testing.expect(!evaluate(.begins_with, p, "bcd", "abcdef"));
    try std.testing.expect(evaluate(.ends_with, p, "def", "abcdef"));
    try std.testing.expect(evaluate(.contains, p, "cd", "abcdef"));
    try std.testing.expect(evaluate(.str_match, p, "cd", "abcdef"));
    try std.testing.expect(evaluate(.within, p, "abcdef", "cd"));
    try std.testing.expect(!evaluate(.within, p, "cd", "abcdef"));
    try std.testing.expect(evaluate(.str_eq, p, "abc", "abc"));
    try std.testing.expect(!evaluate(.str_eq, p, "abc", "abcd"));
    // Empty parameter is a prefix, suffix, and substring of everything.
    try std.testing.expect(evaluate(.begins_with, p, "", "abc"));
    try std.testing.expect(evaluate(.contains, p, "", "abc"));
}

test "containsWord requires non-letter word boundaries" {
    const p = Profile.modsecurity;
    // Empty parameter always matches; empty input with a parameter never does.
    try std.testing.expect(evaluate(.contains_word, p, "", ""));
    try std.testing.expect(evaluate(.contains_word, p, "", "TestCase"));
    try std.testing.expect(!evaluate(.contains_word, p, "TestCase", ""));
    // Substrings bounded by letters are not words.
    try std.testing.expect(!evaluate(.contains_word, p, "abc", "abcdefghi"));
    try std.testing.expect(!evaluate(.contains_word, p, "def", "abcdefghi"));
    // Exact match and non-letter boundaries are words.
    try std.testing.expect(evaluate(.contains_word, p, "abc", "abc"));
    try std.testing.expect(evaluate(.contains_word, p, "abc", "abc def"));
    try std.testing.expect(evaluate(.contains_word, p, "def", "abc def ghi"));
    try std.testing.expect(evaluate(.contains_word, p, "ghi", "abc ghi"));
    // Digits are boundaries, not word bytes.
    try std.testing.expect(evaluate(.contains_word, p, "abc", "abc123"));
}

test "operator negation flips the raw outcome" {
    const p = Profile.coraza;
    try std.testing.expect(!evaluateNegated(.str_eq, p, "abc", "abc", true));
    try std.testing.expect(evaluateNegated(.str_eq, p, "abc", "xyz", true));
    try std.testing.expect(evaluateNegated(.str_eq, p, "abc", "abc", false));
}

test "rx operator matches and extracts capture fields 0..9" {
    var operator = try RegexOperator.compile(std.testing.allocator, "id=([0-9]+)&name=([a-z]+)");
    defer operator.deinit();
    var worker = operator.worker();
    defer worker.deinit();

    const hit = worker.evaluate("path?id=42&name=alice#frag");
    try std.testing.expect(hit.matched);
    try std.testing.expect(!hit.runtime_error);
    try std.testing.expectEqual(@as(u32, 1), hit.match_count);
    try std.testing.expectEqual(@as(u8, 3), hit.capture_count);
    try std.testing.expectEqualStrings("id=42&name=alice", hit.captures[0]);
    try std.testing.expectEqualStrings("42", hit.captures[1]);
    try std.testing.expectEqualStrings("alice", hit.captures[2]);
    try std.testing.expect(hit.captures_present[0]);
    try std.testing.expect(hit.captures_present[1]);

    const miss = worker.evaluate("no identifiers here");
    try std.testing.expect(!miss.matched);
    try std.testing.expectEqual(@as(u8, 0), miss.capture_count);
}

test "rx capture fields borrow the evaluated input" {
    var operator = try RegexOperator.compile(std.testing.allocator, "(a+)(b+)");
    defer operator.deinit();
    var worker = operator.worker();
    defer worker.deinit();

    const input = "xxaaabbyy";
    const outcome = worker.evaluate(input);
    try std.testing.expect(outcome.matched);
    // Full match and each group are slices into the original input.
    try std.testing.expectEqualStrings("aaabb", outcome.captures[0]);
    try std.testing.expect(outcome.captures[0].ptr == input.ptr + 2);
    try std.testing.expectEqualStrings("aaa", outcome.captures[1]);
    try std.testing.expectEqualStrings("bb", outcome.captures[2]);
}

test "empty rx pattern always matches like the pinned engines" {
    var operator = try RegexOperator.compile(std.testing.allocator, "");
    defer operator.deinit();
    var worker = operator.worker();
    defer worker.deinit();

    const outcome = worker.evaluate("anything at all");
    try std.testing.expect(outcome.matched);
    try std.testing.expectEqual(@as(u8, 1), outcome.capture_count);
    try std.testing.expect(outcome.captures_present[0]);
}

test "invalid rx pattern is a distinguishable compile error" {
    try std.testing.expectError(error.InvalidRegexPattern, RegexOperator.compile(std.testing.allocator, "(unterminated"));
}

test "rx matches across lines like ModSecurity's PCRE2_DOTALL | PCRE2_MULTILINE" {
    // CRS 942230's `select.*?having` must see a payload split by a newline (#90).
    var dotall = try RegexOperator.compile(std.testing.allocator, "select.*?having");
    defer dotall.deinit();
    var worker = dotall.worker();
    defer worker.deinit();
    try std.testing.expect(worker.evaluate("1 select password from users\nhaving 1=1--").matched);

    // `^` and `$` match at line breaks.
    var anchored = try RegexOperator.compile(std.testing.allocator, "^admin$");
    defer anchored.deinit();
    var anchored_worker = anchored.worker();
    defer anchored_worker.deinit();
    try std.testing.expect(anchored_worker.evaluate("user=guest\nadmin\n").matched);
}

test "rx patterns and inputs are bytes, as in non-UTF PCRE2" {
    // CRS 941310 and 933180 write bytes as `\x{be}`; a UTF-8 compile rejected
    // them and disabled the rule (#89).
    var operator = try RegexOperator.compile(std.testing.allocator, "\\x{bc}[^>\\x{be}]*[>\\x{be}]");
    defer operator.deinit();
    var worker = operator.worker();
    defer worker.deinit();
    try std.testing.expect(worker.evaluate("a\xbcscript\xbe").matched);
    try std.testing.expect(!worker.evaluate("<script>").matched);
}

test "rx tests with a shared span-only regex and captures only on a match" {
    var operator = try RegexOperator.compile(std.testing.allocator, "id=([0-9]+)");
    defer operator.deinit();
    try std.testing.expect(operator.tester != null);
    // Workers, one per thread in the engine, share the one tester.
    var first = operator.worker();
    defer first.deinit();
    var second = operator.worker();
    defer second.deinit();
    try std.testing.expect(!first.evaluate("name=x").matched);
    const hit = second.evaluate("a&id=42&b");
    try std.testing.expect(hit.matched);
    try std.testing.expectEqualStrings("id=42", hit.captures[0]);
    try std.testing.expectEqualStrings("42", hit.captures[1]);
    try std.testing.expectEqual(@as(u32, 2), first.evaluateGlobal(std.testing.allocator, "id=1 id=2").match_count);
    try std.testing.expect(!first.evaluateGlobal(std.testing.allocator, "none").matched);
}

test "rx decides a match the way the span-only engine and PCRE2 do" {
    // Lazy quantifiers, alternation order, captures in alternations and inline
    // modifiers send the capturing compile to zig-regex's backtracker while the
    // test runs on its linear engine. Whether a match exists must not depend on
    // which one answers.
    const patterns = [_][]const u8{
        "(?i)select.*?from",
        "(a|ab)(c|bcd)(d*)",
        "(?i)(?:on|in)(?:load|error)\\s*=",
        "^(?:[^']*?'[^']*?'[^']*?)*?'",
        "(?i:UNION)\\s+all",
        "\\bcat\\b.*?/etc/",
        "x{2,4}?y",
    };
    const inputs = [_][]const u8{
        "",       "select 1 from t", "SELECT\nfrom", "abcd",       "abcdd",           " onload =",   "INERROR=1",
        "a'b'c'", "it's",            "union ALL",    "Union  all", "cat /etc/passwd", "concat /etc", "xxy",
        "xy",     "xxxxxy",
    };
    for (patterns) |pattern| {
        var operator = try RegexOperator.compile(std.testing.allocator, pattern);
        defer operator.deinit();
        const tester = &(operator.tester orelse continue);
        var worker = operator.worker();
        defer worker.deinit();
        for (inputs) |input| {
            try std.testing.expectEqual(try tester.isMatch(input), worker.evaluate(input).matched);
        }
    }

    // PCRE2 10.47 (PCRE2_DOTALL | PCRE2_MULTILINE) matches [0,6) and [0,9) here,
    // and nothing in `a'b'`; zig-regex 0.5.2's capturing backtracker finds no
    // match in any of them.
    var quotes = try RegexOperator.compile(std.testing.allocator, "^(?:[^']*?'[^']*?'[^']*?)*?'");
    defer quotes.deinit();
    var worker = quotes.worker();
    defer worker.deinit();
    const odd = worker.evaluate("a'b'c'");
    try std.testing.expect(odd.matched);
    try std.testing.expectEqualStrings("a'b'c'", odd.captures[0]);
    try std.testing.expect(worker.evaluate("1' or 'a'='a").matched);
    try std.testing.expect(!worker.evaluate("a'b'").matched);
}

test "rx falls back to spans when a capturing compile is too complex" {
    // With captures, zig-regex refuses this as exponential on its backtracker;
    // ModSecurity runs it, so refusing would disable the rule (#89). For spans
    // it runs on the linear engine.
    var operator = try RegexOperator.compile(std.testing.allocator, "(x+x+)+y");
    defer operator.deinit();
    try std.testing.expect(operator.spans_only);
    // The span-only compile is its own tester.
    try std.testing.expect(operator.tester == null);
    var worker = operator.worker();
    defer worker.deinit();
    try std.testing.expect(worker.tester != null);
    const hit = worker.evaluate("--xxxxy--");
    try std.testing.expect(hit.matched);
    try std.testing.expectEqual(@as(u8, 1), hit.capture_count);
    try std.testing.expectEqualStrings("xxxxy", hit.captures[0]);
    // The input that makes a backtracker exponential stays linear.
    const no_y: [4096]u8 = @splat('x');
    try std.testing.expect(!worker.evaluate(&no_y).matched);

    // A pattern whose capturing compile succeeds keeps its groups.
    var groups = try RegexOperator.compile(std.testing.allocator, "(a+)(b+)");
    defer groups.deinit();
    try std.testing.expect(!groups.spans_only);
}

test "rxGlobal counts every non-overlapping match and keeps first captures" {
    var operator = try RegexOperator.compile(std.testing.allocator, "([0-9]+)");
    defer operator.deinit();
    var worker = operator.worker();
    defer worker.deinit();

    const outcome = worker.evaluateGlobal(std.testing.allocator, "a1bb22ccc333");
    try std.testing.expect(outcome.matched);
    try std.testing.expectEqual(@as(u32, 3), outcome.match_count);
    // First-wins per field index, matching ModSecurity storeOrUpdateFirst.
    try std.testing.expectEqualStrings("1", outcome.captures[0]);
    try std.testing.expectEqualStrings("1", outcome.captures[1]);

    const miss = worker.evaluateGlobal(std.testing.allocator, "no digits");
    try std.testing.expect(!miss.matched);
    try std.testing.expectEqual(@as(u32, 0), miss.match_count);
}

test "rsub preserves the pinned ModSecurity 3.0.16 always-true stub" {
    try std.testing.expect(rsub("s/foo/bar/", "any input"));
    try std.testing.expect(rsub("", ""));
}

test "pm operator matches case-insensitively across the phrase set" {
    var operator = try PhraseOperator.compile(std.testing.allocator, "WebZIP WebCopier Webster", .{});
    defer operator.deinit();
    try std.testing.expect(operator.matches("agent: webcopier/1.0"));
    try std.testing.expect(operator.matches("WEBSTER"));
    try std.testing.expect(!operator.matches("Mozilla/5.0"));
}

test "pmFromFile ignores comments and blank lines" {
    const file =
        "# denylist\n" ++
        "WebZIP\n" ++
        "\n" ++
        "  WebCopier  \n" ++
        "# another comment\n";
    var operator = try PhraseOperator.compileFromFileBytes(std.testing.allocator, file, .{});
    defer operator.deinit();
    try std.testing.expect(operator.matches("x webcopier y"));
    try std.testing.expect(operator.matches("webzip"));
    try std.testing.expect(!operator.matches("# denylist"));
}

test "ipMatchFromFile parses one subnet per line" {
    const file =
        "# blocked networks\n" ++
        "10.0.0.0/8\n" ++
        "\n" ++
        "2001:db8::/32\n";
    var matcher = try compileIpMatchFromFileBytes(std.testing.allocator, file, .{});
    defer matcher.deinit();
    try std.testing.expectEqual(@as(usize, 2), matcher.subnets.len);
    try std.testing.expect(matcher.matches("10.1.2.3"));
    try std.testing.expect(matcher.matches("2001:db8::1"));
    try std.testing.expect(!matcher.matches("192.168.1.1"));
}

test "validateUtf8Encoding matches only invalid UTF-8" {
    try std.testing.expect(!validateUtf8Encoding("valid ascii"));
    try std.testing.expect(!validateUtf8Encoding("caf\xc3\xa9"));
    try std.testing.expect(!validateUtf8Encoding(""));
    try std.testing.expect(validateUtf8Encoding("\xff"));
    try std.testing.expect(validateUtf8Encoding("bad\xc3end"));
}

test "validateUrlEncoding matches malformed percent sequences" {
    try std.testing.expect(!validateUrlEncoding(""));
    try std.testing.expect(!validateUrlEncoding("no percent here"));
    try std.testing.expect(!validateUrlEncoding("valid%20space%2Fslash"));
    try std.testing.expect(validateUrlEncoding("bad%zz"));
    try std.testing.expect(validateUrlEncoding("truncated%4"));
    try std.testing.expect(validateUrlEncoding("end%"));
}

test "validateByteRange flags bytes outside the allowed set" {
    var full = try ByteRangeOperator.compile("0-255");
    try std.testing.expect(!full.matches("abcdefghi"));
    try std.testing.expect(!full.matches(""));

    var ascii = try ByteRangeOperator.compile("32-126");
    try std.testing.expect(!ascii.matches("Hello World"));
    try std.testing.expect(ascii.matches("tab\there"));
    try std.testing.expect(ascii.matches("high\xff"));

    var singles = try ByteRangeOperator.compile("65,66,67");
    try std.testing.expect(!singles.matches("ABC"));
    try std.testing.expect(singles.matches("ABCD"));

    // An empty argument matches unconditionally.
    var empty = try ByteRangeOperator.compile("");
    try std.testing.expect(empty.matches("anything"));
    try std.testing.expect(empty.matches(""));

    try std.testing.expectError(error.InvalidByteRange, ByteRangeOperator.compile("300"));
    try std.testing.expectError(error.InvalidByteRange, ByteRangeOperator.compile("a-z"));
}

test "matcher operator names and aliases resolve case-insensitively" {
    try std.testing.expectEqual(MatcherKind.pm, resolveMatcher("PM").?);
    try std.testing.expectEqual(MatcherKind.pm_from_file, resolveMatcher("pmFromFile").?);
    try std.testing.expectEqual(MatcherKind.pm_from_file, resolveMatcher("pmf").?);
    try std.testing.expectEqual(MatcherKind.ip_match, resolveMatcher("ipmatch").?);
    try std.testing.expectEqual(MatcherKind.ip_match_from_file, resolveMatcher("ipMatchF").?);
    try std.testing.expectEqual(MatcherKind.ip_match_from_dataset, resolveMatcher("ipMatchFromDataset").?);
    try std.testing.expect(resolveMatcher("notAMatcher") == null);
}

test "validation operator names resolve case-insensitively" {
    try std.testing.expectEqual(ValidationKind.validate_byte_range, resolveValidation("validateByteRange").?);
    try std.testing.expectEqual(ValidationKind.validate_utf8_encoding, resolveValidation("VALIDATEUTF8ENCODING").?);
    try std.testing.expectEqual(ValidationKind.validate_url_encoding, resolveValidation("validateUrlEncoding").?);
    try std.testing.expect(resolveValidation("validateSchema") == null);
}

test "case-insensitive rx flag folds ASCII case" {
    var operator = try RegexOperator.compileWithFlags(std.testing.allocator, "select", .{ .case_insensitive = true });
    defer operator.deinit();
    var worker = operator.worker();
    defer worker.deinit();
    try std.testing.expect(worker.evaluate("UNION SELECT 1").matched);
    try std.testing.expect(!worker.evaluate("no keyword").matched);
}

test "rx memoization serves repeat inputs and rebuilds captures from the live input" {
    var operator = try RegexOperator.compile(std.testing.allocator, "id=([0-9]+)");
    defer operator.deinit();
    var worker = operator.workerWithMemo(std.testing.allocator, .{});
    defer worker.deinit();

    const first = worker.evaluate("id=42");
    try std.testing.expect(first.matched);
    try std.testing.expectEqualStrings("42", first.captures[1]);
    try std.testing.expectEqual(@as(u64, 0), worker.memoStats().hits);
    try std.testing.expectEqual(@as(u64, 1), worker.memoStats().misses);

    // A distinct buffer with identical bytes must hit the cache and rebuild the
    // capture field to point into this new buffer, not the cached copy.
    var live = [_]u8{ 'i', 'd', '=', '4', '2' };
    const second = worker.evaluate(&live);
    try std.testing.expect(second.matched);
    try std.testing.expectEqualStrings("42", second.captures[1]);
    try std.testing.expect(second.captures[1].ptr == live[3..].ptr);
    try std.testing.expectEqual(@as(u64, 1), worker.memoStats().hits);

    const miss = worker.evaluate("no match here");
    try std.testing.expect(!miss.matched);
    try std.testing.expectEqual(@as(u64, 2), worker.memoStats().misses);
}

test "rx memoization bounds entries with least-recently-used eviction" {
    var operator = try RegexOperator.compile(std.testing.allocator, "[a-z]+");
    defer operator.deinit();
    var worker = operator.workerWithMemo(std.testing.allocator, .{ .max_entries = 2 });
    defer worker.deinit();

    _ = worker.evaluate("alpha");
    _ = worker.evaluate("bravo");
    try std.testing.expectEqual(@as(usize, 2), worker.memoStats().entries);
    // A third distinct input evicts the least-recently-used entry.
    _ = worker.evaluate("charlie");
    try std.testing.expectEqual(@as(usize, 2), worker.memoStats().entries);
    try std.testing.expectEqual(@as(u64, 1), worker.memoStats().evictions);
}

test "Luhn accepts published test numbers and rejects near misses" {
    // The card-network test numbers, which are the standard published vectors.
    for ([_][]const u8{
        "4111111111111111", // Visa
        "5500005555555559", // Mastercard
        "340000000000009", // American Express
        "6011000000000004", // Discover
        "3530111333300000", // JCB
    }) |number| try std.testing.expect(luhnValid(number));

    // Separators are ignored, as upstream weights only digits.
    try std.testing.expect(luhnValid("4111 1111 1111 1111"));
    try std.testing.expect(luhnValid("4111-1111-1111-1111"));

    // A single altered digit fails, which is the entire point of the check.
    try std.testing.expect(!luhnValid("4111111111111112"));
    try std.testing.expect(!luhnValid("4111111111111121"));
    // Digit strings that merely look like cards do not verify.
    try std.testing.expect(!luhnValid("1234567890123456"));
    try std.testing.expect(!luhnValid(""));
    try std.testing.expect(!luhnValid("no digits here"));
}

test "CPF verifies both check digits and rejects repeated-digit strings" {
    // Valid CPFs, formatted and bare.
    try std.testing.expect(cpfValid("529.982.247-25"));
    try std.testing.expect(cpfValid("52998224725"));
    try std.testing.expect(cpfValid("111.444.777-35"));

    // Either check digit being wrong fails.
    try std.testing.expect(!cpfValid("52998224726"));
    try std.testing.expect(!cpfValid("52998224715"));

    // A run of one repeated digit satisfies the arithmetic but is not a real CPF,
    // and no issuer accepts one.
    try std.testing.expect(!cpfValid("111.111.111-11"));
    try std.testing.expect(!cpfValid("00000000000"));

    // Wrong length either way.
    try std.testing.expect(!cpfValid("5299822472"));
    try std.testing.expect(!cpfValid("529982247251"));
}

test "SSN rejects the ranges that were never issued" {
    try std.testing.expect(ssnValid("123-45-6789"));
    try std.testing.expect(ssnValid("123456789"));

    // Area 000, 666, and 900-999 have never been issued.
    try std.testing.expect(!ssnValid("000-45-6789"));
    try std.testing.expect(!ssnValid("666-45-6789"));
    try std.testing.expect(!ssnValid("900-45-6789"));
    try std.testing.expect(!ssnValid("999-45-6789"));
    // Nor is a zero group or serial.
    try std.testing.expect(!ssnValid("123-00-6789"));
    try std.testing.expect(!ssnValid("123-45-0000"));
    // Wrong length.
    try std.testing.expect(!ssnValid("12345678"));
    try std.testing.expect(!ssnValid("1234567890"));
}

test "an identity operator finds a verifying candidate anywhere in the value" {
    var operator = try IdentityOperator.compile(std.testing.allocator, .credit_card, "[0-9]{13,16}");
    defer operator.deinit();

    // A real card number is found and reported, so a capturing rule can store it.
    {
        const outcome = operator.evaluate(std.testing.allocator, "card=4111111111111111&x=1");
        try std.testing.expect(outcome.matched);
        try std.testing.expectEqualStrings("4111111111111111", outcome.candidate);
    }

    // A digit run of the right shape that fails Luhn is not a card. This is the
    // case the regex alone cannot decide, and the reason upstream pairs the two.
    {
        const outcome = operator.evaluate(std.testing.allocator, "order=1234567890123456");
        try std.testing.expect(!outcome.matched);
    }

    // A benign digit run before a real card must not shadow it: every candidate is
    // considered, not just the first match.
    {
        const outcome = operator.evaluate(std.testing.allocator, "ref=1234567890123456;card=4111111111111111");
        try std.testing.expect(outcome.matched);
        try std.testing.expectEqualStrings("4111111111111111", outcome.candidate);
    }

    // Nothing that looks like a candidate at all.
    {
        const outcome = operator.evaluate(std.testing.allocator, "name=alice");
        try std.testing.expect(!outcome.matched);
    }
}
