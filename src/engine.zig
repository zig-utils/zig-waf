//! Core WAF ownership and transaction lifecycle contracts.

const std = @import("std");
const action_config = @import("action_config.zig");
const collections = @import("collections.zig");
const compiled_plan = @import("plan.zig");
const debug_log = @import("debug_log.zig");
const trace = @import("trace.zig");
const directives = @import("directives.zig");
const plugin = @import("plugin.zig");
const metrics_mod = @import("metrics.zig");
const waf_metrics = metrics_mod;
const macros = @import("macros.zig");
const persistent = @import("persistent.zig");
const rule_config = @import("rule_config.zig");
const request = @import("request.zig");
const request_buffer = @import("request_buffer.zig");
const multipart = @import("multipart.zig");
const operators = @import("operators.zig");
const runtime_operator = @import("runtime_operator.zig");
const audit = @import("audit.zig");
const xml = @import("xml");
const waf_options = @import("waf_options");
const multipart_zigmime = if (waf_options.use_zigmime_multipart) @import("multipart_zigmime.zig") else struct {};
const selectors = @import("selectors.zig");
const seclang = @import("seclang/root.zig");
const transformations = @import("transformations.zig");
const variables = @import("variables.zig");

pub const Mode = enum {
    enabled,
    detection_only,
};

pub const Feature = enum(u6) {
    transaction_lifecycle,
    bounded_streaming_bodies,
    detection_only,
    native_sqli,
    scalar_variables,
    collection_variables,
    runtime_macros,
    persistent_collections,
    atomic_hot_reload,
    compiled_execution_plan,
    transformation_execution,
    /// Host-provided operators (`plugin.Registry`), registrable through the C ABI.
    plugin_operators,
};

pub const FeatureSet = struct {
    bits: u64,

    pub fn allCompiled() FeatureSet {
        var bits: u64 = 0;
        inline for (std.meta.tags(Feature)) |feature| bits |= bit(feature);
        return .{ .bits = bits };
    }

    pub fn has(self: FeatureSet, feature: Feature) bool {
        return self.bits & bit(feature) != 0;
    }

    fn bit(feature: Feature) u64 {
        return @as(u64, 1) << @backingInt(feature);
    }
};

pub const Phase = enum(u8) {
    request_headers = 1,
    request_body = 2,
    response_headers = 3,
    response_body = 4,
    logging = 5,
};

pub const Limits = struct {
    max_request_target_bytes: usize = 16 * 1024,
    max_header_count: usize = 256,
    max_header_bytes: usize = 64 * 1024,
    max_request_body_bytes: usize = 16 * 1024 * 1024,
    /// How deeply a JSON body may nest before it is refused (#27). Flattening
    /// descends one frame per level, so an unbounded body is a stack overflow —
    /// a crash any client can cause with a few kilobytes of `[`. Coraza's default
    /// (1024) is used, and `SecRequestBodyJsonDepthLimit` overrides it.
    max_json_depth: usize = 1024,
    max_response_body_bytes: usize = 16 * 1024 * 1024,
    max_scalar_value_bytes: usize = 32 * 1024,
    max_scalar_storage_bytes: usize = 256 * 1024,
    max_match_name_bytes: usize = 4096,
    max_match_value_bytes: usize = 1024 * 1024,
    max_captures: usize = 10,
    max_match_intents: usize = 1024,
    max_match_intent_bytes: usize = 4 * 1024 * 1024,
    max_runtime_exclusions: usize = 4096,
    max_runtime_exclusion_bytes: usize = 1024 * 1024,
    collection_limits: collections.Limits = .{},

    fn validate(self: Limits) ConfigError!void {
        if (self.max_request_target_bytes == 0 or
            self.max_header_count == 0 or
            self.max_header_bytes == 0 or
            self.max_request_body_bytes == 0 or
            self.max_response_body_bytes == 0 or
            self.max_scalar_value_bytes == 0 or
            self.max_scalar_storage_bytes < self.max_scalar_value_bytes or
            self.max_match_name_bytes == 0 or
            self.max_match_value_bytes == 0 or
            self.max_captures == 0 or
            self.max_captures > 10 or
            self.max_match_intents == 0 or
            self.max_match_intents > std.math.maxInt(u32) or
            self.max_match_intent_bytes == 0 or
            self.max_runtime_exclusions == 0 or
            self.max_runtime_exclusions > std.math.maxInt(u32) or
            self.max_runtime_exclusion_bytes == 0)
        {
            return error.InvalidLimit;
        }
        self.collection_limits.validate() catch return error.InvalidLimit;
    }
};

pub const Config = struct {
    mode: Mode = .enabled,
    limits: Limits = .{},
    macro_missing_policy: macros.MissingPolicy = .empty,
    persistent_backend: ?persistent.Backend = null,
    /// Host-provided operators (#23); borrowed, never owned.
    plugins: ?*const plugin.Registry = null,
    persistent_limits: persistent.Limits = .{},
    persistent_failure_policy: persistent.FailurePolicy = .fail_closed,
    persistent_required_features: persistent.BackendFeatureSet = persistent.BackendFeatureSet.core(),
    intervention_capabilities: InterventionCapabilities = .{},
    transformation_limits: transformations.Limits = .{},
    transformation_profile: transformations.Profile = .modsecurity,
    transformation_unicode_map: ?transformations.UnicodeMap = null,
    transformation_cache_enabled: ?bool = null,
    /// Where to record what the engine did (#32); borrowed, never owned, and null by
    /// default so a build that wants no diagnostics pays nothing for them.
    ///
    /// The recorder is not thread-safe, so a host sharing one across concurrent
    /// transactions must guard it. Per-transaction is the simpler arrangement and the
    /// one the tests use.
    debug_log: ?*debug_log.Recorder = null,
    /// Whether to measure how long each rule takes. Off by default: reading the clock
    /// twice per rule is a real cost on a hot path, and a number nobody looks at is
    /// not worth paying for on every request.
    rule_timing: bool = false,
    /// Mirrors `SecParseXmlIntoArgs`: when enabled, XML element text/CDATA values are
    /// also projected into `ARGS_POST` under the element's local name.
    parse_xml_into_args: bool = false,
    /// Mirrors `SecXmlExternalEntity`: always defaults to false (external entities
    /// and DTD fetches refused).
    xml_external_entity: bool = false,
};

pub const InterventionCapabilities = struct {
    proxy: bool = false,
    pause: bool = false,
};

pub const ClockSample = struct {
    unix_nanoseconds: i96,
    awake_nanoseconds: i96,
};

/// Optional deterministic clock provider for embedders and tests. The callback
/// must be nonblocking and thread-safe, and its context must outlive the WAF.
pub const ClockSource = struct {
    context: *anyopaque,
    nowFn: *const fn (context: *anyopaque) ClockSample,

    pub fn now(self: ClockSource) ClockSample {
        return self.nowFn(self.context);
    }
};

pub const ConfigError = error{
    InvalidLimit,
    MissingPersistentBackendFeature,
    InvalidDirectiveConfiguration,
    InvalidExecutionPlan,
    MissingRuleReference,
    /// A rule's operator parameter does not compile: an `@rx` pattern zig-regex
    /// rejects, an `@ipMatch` list that does not parse. ModSecurity and Coraza
    /// refuse such a rule set at load, and so does zig-waf (#89): accepting it
    /// would publish a WAF with that rule silently switched off. The rule is named
    /// in the debug log at level `err`.
    InvalidOperatorParameter,
};
pub const DeinitError = error{TransactionsActive};

pub const Intervention = struct {
    action: Action,
    status: u16,
    rule_id: ?u32 = null,
    destination: ?[]const u8 = null,
    enforced: bool,

    pub const Action = enum(u8) {
        deny,
        redirect,
        drop,
        pause,
        proxy,
    };
};

/// Builder for a validated immutable `Waf`.
///
/// Ruleset compilation will be added behind this type. Publishing only occurs
/// after complete validation, so callers never observe a partially compiled
/// ruleset.
pub const Builder = struct {
    allocator: std.mem.Allocator,
    config: Config = .{},
    io: std.Io,
    clock_source: ?ClockSource = null,
    retained_plan: ?*const compiled_plan.Plan = null,
    directive_capabilities: directives.CapabilitySet = .full(),
    missing_rule_policy: rule_config.MissingRulePolicy = .strict,

    pub fn init(allocator: std.mem.Allocator) Builder {
        return .{
            .allocator = allocator,
            .io = std.Io.Threaded.global_single_threaded.io(),
        };
    }

    /// Override the clock backend. The application owns the backend and must
    /// keep it alive until the WAF and all of its transactions are destroyed.
    pub fn setIo(self: *Builder, io: std.Io) void {
        self.io = io;
    }

    pub fn setClockSource(self: *Builder, source: ClockSource) void {
        self.clock_source = source;
    }

    pub fn setMode(self: *Builder, mode: Mode) void {
        self.config.mode = mode;
    }

    pub fn setLimits(self: *Builder, limits: Limits) void {
        self.config.limits = limits;
    }

    /// Attach a debug-log sink (#32). Borrowed: the caller keeps it alive for as long
    /// as the WAF and its transactions, and guards it if transactions run
    /// concurrently, since a recorder is not thread-safe.
    pub fn setDebugLog(self: *Builder, recorder: *debug_log.Recorder) void {
        self.config.debug_log = recorder;
    }

    /// Measure how long each rule takes. Off by default because it reads the clock
    /// twice per rule, which is a cost worth paying only when someone is looking.
    pub fn setRuleTiming(self: *Builder, enabled: bool) void {
        self.config.rule_timing = enabled;
    }

    pub fn setMacroMissingPolicy(self: *Builder, policy: macros.MissingPolicy) void {
        self.config.macro_missing_policy = policy;
    }

    pub fn setPersistentBackend(self: *Builder, backend: persistent.Backend) void {
        self.config.persistent_backend = backend;
    }

    /// Register host-provided operators (#23). The registry is borrowed, so the
    /// caller keeps it alive for as long as the WAF and its transactions.
    pub fn setPluginRegistry(self: *Builder, registry: *const plugin.Registry) void {
        self.config.plugins = registry;
    }

    pub fn setPersistentLimits(self: *Builder, limits: persistent.Limits) void {
        self.config.persistent_limits = limits;
    }

    pub fn setPersistentFailurePolicy(self: *Builder, policy: persistent.FailurePolicy) void {
        self.config.persistent_failure_policy = policy;
    }

    pub fn setPersistentRequiredFeatures(self: *Builder, required: persistent.BackendFeatureSet) void {
        self.config.persistent_required_features = required;
    }

    pub fn setInterventionCapabilities(self: *Builder, capabilities: InterventionCapabilities) void {
        self.config.intervention_capabilities = capabilities;
    }

    pub fn setTransformationLimits(self: *Builder, limits: transformations.Limits) void {
        self.config.transformation_limits = limits;
    }

    pub fn setTransformationProfile(self: *Builder, profile: transformations.Profile) void {
        self.config.transformation_profile = profile;
    }

    /// The immutable Unicode map remains owned by the caller and must outlive
    /// the WAF and all child transactions.
    pub fn setTransformationUnicodeMap(self: *Builder, unicode_map: transformations.UnicodeMap) void {
        self.config.transformation_unicode_map = unicode_map;
    }

    /// Override SecCacheTransformations for embedders. Null configuration uses
    /// the effective ruleset directive and otherwise defaults to disabled.
    pub fn setTransformationCacheEnabled(self: *Builder, enabled: bool) void {
        self.config.transformation_cache_enabled = enabled;
    }

    /// Select the directive capabilities compiled into this WAF build. A plan
    /// using an omitted capability is rejected before publication.
    pub fn setDirectiveCapabilities(self: *Builder, capabilities: directives.CapabilitySet) void {
        self.directive_capabilities = capabilities;
    }

    pub fn setMissingRulePolicy(self: *Builder, policy: rule_config.MissingRulePolicy) void {
        self.missing_rule_policy = policy;
    }

    /// Retain the plan when `build` succeeds. The caller keeps ownership of its
    /// handle and only needs to keep it alive until `build` returns.
    pub fn setRetainedPlan(self: *Builder, value: *const compiled_plan.Plan) void {
        self.retained_plan = value;
    }

    /// Return the stable source-anchored diagnostic used by `build` without
    /// publishing or taking ownership of the plan.
    pub fn validateCompiledPlan(self: *const Builder, value: *const compiled_plan.Plan) directives.ValidationOutcome {
        return directives.validatePlan(value, self.directive_capabilities);
    }

    pub fn validateExecutionPlan(self: *const Builder, value: *const compiled_plan.Plan) compiled_plan.ExecutionValidation {
        _ = self;
        return value.validateExecutionPlan();
    }

    pub fn build(self: *const Builder) (ConfigError || std.mem.Allocator.Error)!*Waf {
        try self.validate(self.retained_plan);
        const retained = if (self.retained_plan) |value| try value.retain(self.allocator) else null;
        errdefer if (retained) |value| value.deinit();
        return self.allocate(retained);
    }

    /// Transfer `value` to the new WAF only on success. On error, ownership
    /// remains with the caller.
    pub fn buildTransferringPlan(self: *const Builder, value: *compiled_plan.Plan) (ConfigError || std.mem.Allocator.Error)!*Waf {
        try self.validate(value);
        return self.allocate(value);
    }

    fn validate(self: *const Builder, candidate: ?*const compiled_plan.Plan) ConfigError!void {
        try self.config.limits.validate();
        self.config.transformation_limits.validate() catch return error.InvalidLimit;
        self.config.persistent_limits.validate() catch return error.InvalidLimit;
        if (self.config.persistent_backend) |backend| {
            if (!backend.features.containsAll(self.config.persistent_required_features)) return error.MissingPersistentBackendFeature;
        }
        if (candidate) |value| switch (self.validateCompiledPlan(value)) {
            .valid => {},
            .diagnostic => return error.InvalidDirectiveConfiguration,
        };
        if (candidate) |value| switch (self.validateExecutionPlan(value)) {
            .valid => {},
            .diagnostic => return error.InvalidExecutionPlan,
        };
        if (candidate) |value| if (self.missing_rule_policy == .strict and value.missing_rule_references.len != 0)
            return error.MissingRuleReference;
    }

    fn allocate(self: *const Builder, owned_plan: ?*compiled_plan.Plan) (error{InvalidOperatorParameter} || std.mem.Allocator.Error)!*Waf {
        const waf = try self.allocator.create(Waf);
        errdefer self.allocator.destroy(waf);
        const compiled_operators = if (owned_plan) |value|
            try compileOperators(self.allocator, value, self.config.plugins, self.config.debug_log)
        else
            @as([]CachedOperator, &.{});
        errdefer deinitOperators(self.allocator, compiled_operators);
        const directive_configuration = if (owned_plan) |value| switch (directives.Configuration.init(value, self.directive_capabilities)) {
            .configuration => |configuration| configuration,
            .diagnostic => unreachable,
        } else null;
        const json_depth_limit = blk: {
            const configuration = if (directive_configuration) |*value| value else break :blk self.config.limits.max_json_depth;
            const directive = configuration.latest(.sec_request_body_json_depth_limit) orelse
                break :blk self.config.limits.max_json_depth;
            var values = directive.values();
            const decoded = values.next() orelse break :blk self.config.limits.max_json_depth;
            break :blk switch (decoded.value) {
                .unsigned => |limit| if (limit == 0) self.config.limits.max_json_depth else @as(usize, @intCast(limit)),
                else => self.config.limits.max_json_depth,
            };
        };
        const transformation_cache_enabled = self.config.transformation_cache_enabled orelse blk: {
            const configuration = if (directive_configuration) |*value| value else break :blk false;
            const directive = configuration.latest(.sec_cache_transformations) orelse break :blk false;
            var values = directive.values();
            const decoded = values.next() orelse break :blk false;
            break :blk switch (decoded.value) {
                .toggle => |enabled| enabled,
                else => unreachable,
            };
        };
        waf.* = .{
            .plugins = self.config.plugins,
            .operators = compiled_operators,
            .json_depth_limit = json_depth_limit,
            .allocator = self.allocator,
            .config = self.config,
            .io = self.io,
            .clock_source = self.clock_source,
            .plan = owned_plan,
            .directive_configuration = directive_configuration,
            .transformation_cache_enabled = transformation_cache_enabled,
            .active_transactions = std.atomic.Value(usize).init(0),
            .transaction_sequence = std.atomic.Value(u64).init(0),
        };
        return waf;
    }

    pub fn buildRuntime(self: *const Builder) (ConfigError || RuntimeInitError)!*Runtime {
        const waf = try self.build();
        errdefer waf.deinit() catch unreachable;
        return Runtime.init(self.allocator, waf);
    }
};

/// One rule's operator as the WAF holds it for its whole lifetime (#83).
///
/// Compiling an operator is the expensive part of evaluating a rule: an `@rx`
/// pattern goes through the regex parser, optimizer and compiler, and an `@pm`
/// list builds an Aho-Corasick automaton. Doing that on every evaluation made full
/// CRS cost milliseconds per request before a single value was inspected, so a rule
/// whose parameter is literal compiles once here, and every transaction of this
/// generation matches against the same operator. Matching only reads it: a regex
/// match runs in a per-call worker (the compiled `Regex` is documented as
/// immutable and concurrently shareable), and the phrase and IP matchers keep their
/// state in the call. The regex worker allocates its lazy DFA through the
/// allocator that compiled the pattern, which is the WAF's, and that is already
/// required to be thread-safe because transactions allocate through it.
///
/// Patterns on zig-regex's backtracking engine are shared too. Before zig-regex
/// 0.5.1 that engine wrote its input, captures and step count into the compiled
/// `Regex` on every match, so two transactions matching one rule on different
/// threads corrupted each other's match and missed attacks. Since 0.5.1 each
/// search runs on its own copy of that state (zig-utils/zig-regex#54), and the
/// concurrency test below fails if a dependency change brings the race back.
const CachedOperator = union(enum) {
    /// Nothing compiled ahead of time: an unconditional rule, an operator a host
    /// plugin provides, or a parameter that needs a transaction's macro
    /// expansion. The last two are compiled per evaluation, once a target has
    /// produced a value.
    none,
    compiled: runtime_operator.RuntimeOperator,
};

/// Compile every rule's literal operator parameter, or refuse the rule set when
/// one does not compile (see `ConfigError.InvalidOperatorParameter`).
fn compileOperators(
    allocator: std.mem.Allocator,
    plan: *const compiled_plan.Plan,
    plugins: ?*const plugin.Registry,
    log: ?*debug_log.Recorder,
) (error{InvalidOperatorParameter} || std.mem.Allocator.Error)![]CachedOperator {
    const compiled = try allocator.alloc(CachedOperator, plan.rules.len);
    @memset(compiled, .none);
    errdefer deinitOperators(allocator, compiled);
    for (plan.rules, compiled) |rule, *slot| {
        if (rule.unconditional or rule.operator.macro != null) continue;
        const name = plan.string(rule.operator.name) orelse continue;
        if (plugins) |registry| if (registry.findOperator(name) != null) continue;
        const parameter = plan.string(rule.operator.parameter) orelse continue;
        // Name and parameter are borrowed from the plan's string table, which this
        // WAF owns for as long as it owns the operators.
        const operator = runtime_operator.RuntimeOperator.compile(allocator, name, parameter) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                if (log) |recorder| {
                    const rule_id: ?u32 = if (rule.external_id) |id| std.math.cast(u32, id) else null;
                    recorder.print(.err, std.math.cast(u3, rule.phase), rule_id, "@{s} does not compile: {t}", .{ name, err });
                }
                return error.InvalidOperatorParameter;
            },
        };
        slot.* = .{ .compiled = operator };
    }
    return compiled;
}

fn deinitOperators(allocator: std.mem.Allocator, compiled: []CachedOperator) void {
    if (compiled.len == 0) return;
    for (compiled) |*slot| switch (slot.*) {
        .compiled => |*operator| operator.deinit(),
        .none => {},
    };
    allocator.free(compiled);
}

/// Immutable, thread-safe compiled WAF state.
///
/// Keep the pointer stable until every child transaction is deinitialized.
/// `deinit` rejects an early destroy instead of allowing a dangling request.
pub const Waf = struct {
    allocator: std.mem.Allocator,
    config: Config,
    io: std.Io,
    clock_source: ?ClockSource,
    plan: ?*compiled_plan.Plan,
    directive_configuration: ?directives.Configuration,
    transformation_cache_enabled: bool,
    /// The resolved JSON nesting ceiling: `SecRequestBodyJsonDepthLimit` when the
    /// configuration sets one, otherwise the build-time limit.
    json_depth_limit: usize,
    /// Host-provided operators (#23), borrowed for this WAF's lifetime.
    plugins: ?*const plugin.Registry,
    /// Every rule's operator, compiled once for this generation and indexed like
    /// `plan.rules` (#83). Empty without a plan.
    operators: []CachedOperator = &.{},
    active_transactions: std.atomic.Value(usize),
    transaction_sequence: std.atomic.Value(u64),
    /// Request-path counters (#32), incremented as transactions retire so a scrape
    /// never has to walk live transactions.
    rule_matches: std.atomic.Value(u64) = .init(0),
    interventions: std.atomic.Value(u64) = .init(0),
    plugin_unavailable: std.atomic.Value(u64) = .init(0),
    body_processor_errors: std.atomic.Value(u64) = .init(0),

    pub const Builder = @import("engine.zig").Builder;

    pub fn newTransaction(self: *const Waf) Transaction {
        _ = @constCast(&self.active_transactions).fetchAdd(1, .monotonic);
        const started = self.now();
        return .{
            .waf = self,
            .scalar_variables = variables.Store.init(self.allocator),
            .collection_variables = collections.Store.init(self.allocator, self.config.limits.collection_limits),
            .persistent_session = if (self.config.persistent_backend) |backend|
                persistent.Session.init(self.allocator, backend, self.config.persistent_limits) catch unreachable
            else
                null,
            .transformation_executor = transformations.Executor.initWithOptions(self.allocator, self.config.transformation_limits, .{
                .profile = self.config.transformation_profile,
                .unicode_map = self.config.transformation_unicode_map,
                .cache_enabled = self.transformation_cache_enabled,
            }) catch unreachable,
            .control_state = .{
                .rule_engine = if (self.config.mode == .enabled) .on else .detection_only,
                .request_body_limit = self.config.limits.max_request_body_bytes,
            },
            .started_real_nanoseconds = started.unix_nanoseconds,
            .started_awake_nanoseconds = started.awake_nanoseconds,
            .sequence = @constCast(&self.transaction_sequence).fetchAdd(1, .monotonic),
        };
    }

    pub fn activeTransactionCount(self: *const Waf) usize {
        return self.active_transactions.load(.acquire);
    }

    pub fn features(_: *const Waf) FeatureSet {
        return FeatureSet.allCompiled();
    }

    pub fn compiledPlan(self: *const Waf) ?*const compiled_plan.Plan {
        return self.plan;
    }

    /// A coherent snapshot of the engine's request-path counters (#32), for a
    /// Prometheus scrape. Reading is lock-free and allocation-free, so exposing
    /// metrics never interferes with request handling.
    pub fn metrics(self: *const Waf) metrics_mod.Snapshot {
        const mutable = @constCast(self);
        return .{
            .transactions_total = mutable.transaction_sequence.load(.monotonic),
            .transactions_active = mutable.active_transactions.load(.monotonic),
            .rule_matches_total = mutable.rule_matches.load(.monotonic),
            .interventions_total = mutable.interventions.load(.monotonic),
            .plugin_unavailable_total = mutable.plugin_unavailable.load(.monotonic),
            .body_processor_errors_total = mutable.body_processor_errors.load(.monotonic),
        };
    }

    pub fn directiveConfiguration(self: *const Waf) ?*const directives.Configuration {
        return if (self.directive_configuration) |*configuration| configuration else null;
    }

    fn now(self: *const Waf) ClockSample {
        if (self.clock_source) |source| return source.now();
        return .{
            .unix_nanoseconds = std.Io.Clock.now(.real, self.io).nanoseconds,
            .awake_nanoseconds = std.Io.Clock.now(.awake, self.io).nanoseconds,
        };
    }

    pub fn deinit(self: *Waf) DeinitError!void {
        if (self.active_transactions.load(.acquire) != 0) return error.TransactionsActive;
        const allocator = self.allocator;
        deinitOperators(allocator, self.operators);
        if (self.plan) |value| value.deinit();
        allocator.destroy(self);
    }
};

pub const RuntimeError = error{
    ShuttingDown,
    SameGeneration,
    GenerationInUse,
};

pub const RuntimeInitError = std.mem.Allocator.Error || error{GenerationInUse};

pub const RuntimeDeinitError = error{TransactionsActive};

/// Stable owner for atomically published immutable WAF generations.
///
/// The mutex protects only generation pointer acquisition and replacement.
/// Once returned, a transaction executes without touching the runtime lock and
/// remains pinned to the generation from which it was created.
pub const Runtime = struct {
    allocator: std.mem.Allocator,
    mutex: std.atomic.Mutex = .unlocked,
    active: ?*Waf,

    pub fn init(allocator: std.mem.Allocator, initial: *Waf) RuntimeInitError!*Runtime {
        if (initial.activeTransactionCount() != 0) return error.GenerationInUse;
        const runtime = try allocator.create(Runtime);
        runtime.* = .{ .allocator = allocator, .active = initial };
        return runtime;
    }

    pub fn newTransaction(self: *Runtime) RuntimeError!Transaction {
        lock(&self.mutex);
        defer self.mutex.unlock();
        return (self.active orelse return error.ShuttingDown).newTransaction();
    }

    /// Publish `replacement` and transfer ownership of the prior generation to
    /// the returned retirement handle. A replacement with existing requests is
    /// rejected because its ownership is not exclusive.
    pub fn reload(self: *Runtime, replacement: *Waf) RuntimeError!RetiredGeneration {
        if (replacement.activeTransactionCount() != 0) return error.GenerationInUse;
        lock(&self.mutex);
        defer self.mutex.unlock();
        const current = self.active orelse return error.ShuttingDown;
        if (current == replacement) return error.SameGeneration;
        self.active = replacement;
        return .{ .waf = current };
    }

    pub fn activeTransactionCount(self: *Runtime) RuntimeError!usize {
        lock(&self.mutex);
        defer self.mutex.unlock();
        return (self.active orelse return error.ShuttingDown).activeTransactionCount();
    }

    pub fn metricsSnapshot(self: *Runtime) RuntimeError!metrics_mod.Snapshot {
        lock(&self.mutex);
        defer self.mutex.unlock();
        return (self.active orelse return error.ShuttingDown).metrics();
    }

    /// Destroy the runtime and its active generation. Callers must first stop
    /// creating transactions and separately reclaim every retired generation.
    pub fn deinit(self: *Runtime) RuntimeDeinitError!void {
        lock(&self.mutex);
        const active = self.active orelse unreachable;
        if (active.activeTransactionCount() != 0) {
            self.mutex.unlock();
            return error.TransactionsActive;
        }
        self.active = null;
        self.mutex.unlock();

        active.deinit() catch unreachable;
        const allocator = self.allocator;
        allocator.destroy(self);
    }
};

pub const RetiredGeneration = struct {
    waf: ?*Waf,

    pub fn activeTransactionCount(self: *const RetiredGeneration) usize {
        return (self.waf orelse return 0).activeTransactionCount();
    }

    pub fn tryReclaim(self: *RetiredGeneration) DeinitError!void {
        const waf = self.waf orelse return;
        try waf.deinit();
        self.waf = null;
    }

    pub fn isReclaimed(self: *const RetiredGeneration) bool {
        return self.waf == null;
    }
};

pub const TransactionError = error{
    InvalidLifecycle,
    /// No secure random source, so no trace identifier can be generated. Reported
    /// rather than substituted with something predictable, which would let one
    /// request's trace be attributed to another.
    RandomUnavailable,
    Deinitialized,
    InvalidConnectionAddress,
    InvalidMethod,
    InvalidProtocol,
    RequestTargetTooLarge,
    InvalidHeader,
    TooManyHeaders,
    HeadersTooLarge,
    RequestBodyLimitExceeded,
    ResponseBodyLimitExceeded,
    InvalidInterventionStatus,
    InterventionAlreadyRecorded,
    TransactionTerminated,
    ClockBeforeUnixEpoch,
    MacroOutputTooLarge,
    MissingCompiledPlan,
    InvalidRuleReference,
    InvalidRuleChain,
    InvalidMatchContext,
    TooManyCaptures,
    InvalidEnvironmentName,
    InvalidActionValue,
    TooManyMatchIntents,
    MatchIntentStorageLimitExceeded,
    CollectionSizeOverflow,
    PersistentBackendNotConfigured,
    PersistentTimestampOverflow,
    ControlTooLate,
    UnsupportedRuntimeControl,
    UnsupportedIntervention,
} || variables.StoreError || collections.StoreError || collections.SelectorError || persistent.SessionError || transformations.ApplyError;

const Lifecycle = enum {
    created,
    connection,
    uri,
    request_headers,
    request_body_writing,
    request_body,
    response_headers,
    response_body_writing,
    response_body,
    logging,
    deinitialized,
};

pub const ArgumentOrigin = enum { query, body, path };
pub const PersistentInitialization = enum { loaded, already_initialized, failed_open };

pub const CaptureRange = struct {
    start: usize,
    end: usize,
};

/// Borrowed operator-match evidence. Capture indexes correspond directly to
/// TX.0 through TX.9; null entries represent unmatched optional groups.
pub const MatchContext = struct {
    name: []const u8,
    value: []const u8,
    source: collections.Source,
    captures: []const ?CaptureRange = &.{},
    /// Capture text an operator *derived* rather than sliced out of the matched
    /// value, so it has no byte range in it: `@detectSQLi` with `capture` stores
    /// libinjection's fingerprint in TX.0, and a fingerprint (`s&1c`) is a summary
    /// of the input, not a part of it. Borrowed for the duration of the commit.
    derived_captures: []const []const u8 = &.{},
};

/// Borrowed transformed value and staged multi-match checkpoints. Executor
/// storage remains valid until the transaction runs another transformation
/// pipeline or is deinitialized. Source metadata continues to describe the
/// original collection value rather than fabricated transformed offsets.
pub const TransformedValue = struct {
    name: []const u8,
    value: []const u8,
    source: collections.Source,
    changed: bool,
    storage: transformations.Storage,
    checkpoints: []const transformations.Checkpoint,
    steps_executed: u32,
    cumulative_bytes: usize,
};

pub const MatchedRule = struct {
    rule: compiled_plan.RuleId,
    context: MatchContext,
};

pub const RuleProjection = struct {
    rule: compiled_plan.RuleId,
    chain_head: compiled_plan.RuleId,
    external_id: ?u64,
    severity: ?u8,
    tags_count: u32,
};

pub const MatchIntentId = enum(u32) { _ };

pub const MatchIntent = struct {
    rule: compiled_plan.RuleId,
    chain_head: compiled_plan.RuleId,
    external_id: ?u64,
    severity: ?u3,
    message: ?[]const u8,
    log_data: ?[]const u8,
    tags: []const []const u8,
    matched_name: []const u8,
    matched_value: []const u8,
    matched_source: collections.Source,
    log: bool,
    audit_log: bool,
    effects_applied: usize,
    captures_written: usize,
    pending_persistent_effects: usize,
    disruptive: compiled_plan.DisruptiveKind,
    disruptive_status: u16,
    disruptive_destination: ?[]const u8,
    allow_scope: action_config.AllowScope,
    decision_enforced: bool,
    skip: u32,
    skip_after_action: ?u32,
    skip_after_active: bool,
    skip_after_resume: ?compiled_plan.RuleId,
    multi_match: bool,
    controls_applied: usize,
};

pub const LocalEffectOutcome = struct {
    intent: MatchIntentId,
    projection: RuleProjection,
    effects_applied: usize,
    captures_written: usize,
    log: bool,
    audit_log: bool,
    pending_persistent_effects: usize,
    disruptive: compiled_plan.DisruptiveKind,
    disruptive_status: u16,
    allow_scope: action_config.AllowScope,
    decision_enforced: bool,
    skip: u32,
    skip_after_action: ?u32,
    skip_after_active: bool,
    skip_after_resume: ?compiled_plan.RuleId,
    multi_match: bool,
    controls_applied: usize,
};

pub const FlowState = struct {
    skip: u32 = 0,
    skip_after_action: ?u32 = null,
    skip_after_active: bool = false,
    skip_after_resume: ?compiled_plan.RuleId = null,
    allow_scope: ?action_config.AllowScope = null,
    phase: ?Phase = null,
};

pub const ControlState = struct {
    rule_engine: action_config.EngineMode,
    audit_engine: action_config.AuditEngine = .relevant_only,
    audit_parts: action_config.AuditParts = .{},
    force_request_body_variable: bool = false,
    request_body_access: bool = true,
    request_body_limit: usize,
    request_body_processor: ?action_config.BodyProcessor = null,
    /// A host-provided processor named by `ctl:requestBodyProcessor` (#23). Held as
    /// a name because the set of plugin processors is not known at compile time.
    request_body_processor_plugin: ?[]const u8 = null,
    response_body_access: bool = true,
    response_body_processor: ?action_config.BodyProcessor = null,
};

pub const RuleExclusion = union(enum) {
    id: action_config.IdRange,
    tag: []const u8,
};

pub const TargetExclusion = struct {
    selector: RuleExclusion,
    target: []const u8,
};

pub const RegexTargetExclusion = struct {
    selector: RuleExclusion,
    collection: []const u8,
    compiled: *selectors.RegexSelector,
    worker: selectors.RegexSelector.Worker,
};

fn freeRuleExclusion(allocator: std.mem.Allocator, exclusion: RuleExclusion) void {
    switch (exclusion) {
        .id => {},
        .tag => |value| allocator.free(value),
    }
}

fn deinitRuleExclusions(allocator: std.mem.Allocator, exclusions: *std.ArrayList(RuleExclusion)) void {
    for (exclusions.items) |exclusion| freeRuleExclusion(allocator, exclusion);
    exclusions.deinit(allocator);
}

fn deinitTargetExclusions(allocator: std.mem.Allocator, exclusions: *std.ArrayList(TargetExclusion)) void {
    for (exclusions.items) |exclusion| {
        freeRuleExclusion(allocator, exclusion.selector);
        allocator.free(exclusion.target);
    }
    exclusions.deinit(allocator);
}

fn deinitRegexTargetExclusions(allocator: std.mem.Allocator, exclusions: *std.ArrayList(RegexTargetExclusion)) void {
    for (exclusions.items) |*exclusion| {
        exclusion.worker.deinit();
        exclusion.compiled.deinit();
        allocator.destroy(exclusion.compiled);
        freeRuleExclusion(allocator, exclusion.selector);
        allocator.free(exclusion.collection);
    }
    exclusions.deinit(allocator);
}

pub const PersistentFailure = enum {
    unavailable,
    timeout,
    conflict_exhausted,
    corrupt_data,
    capacity_exceeded,
};

const capture_keys = [_][]const u8{ "0", "1", "2", "3", "4", "5", "6", "7", "8", "9" };

fn appendProjectedValue(
    values: *[8]collections.Value,
    count: *usize,
    key: []const u8,
    value: []const u8,
    source: collections.Source,
) void {
    values[count.*] = .{ .collection = .rule, .key = key, .value = value, .source = source };
    count.* += 1;
}

const ShadowLookup = union(enum) { missing, removed, value: []const u8 };

const ShadowMutation = struct {
    collection: collections.Name,
    key: []u8,
    value: ?[]u8,
    source: collections.Source,
};

const ShadowBatch = struct {
    allocator: std.mem.Allocator,
    items: std.ArrayList(ShadowMutation) = .empty,

    fn deinit(self: *ShadowBatch) void {
        for (self.items.items) |item| {
            self.allocator.free(item.key);
            if (item.value) |value| self.allocator.free(value);
        }
        self.items.deinit(self.allocator);
    }

    fn putOwned(
        self: *ShadowBatch,
        collection: collections.Name,
        key: []u8,
        value: ?[]u8,
        source: collections.Source,
    ) !void {
        for (self.items.items) |*item| {
            if (item.collection != collection or !collection.keysEqual(item.key, key)) continue;
            self.allocator.free(item.key);
            if (item.value) |prior| self.allocator.free(prior);
            item.* = .{ .collection = collection, .key = key, .value = value, .source = source };
            return;
        }
        try self.items.append(self.allocator, .{ .collection = collection, .key = key, .value = value, .source = source });
    }

    fn putCopy(
        self: *ShadowBatch,
        collection: collections.Name,
        key: []const u8,
        value: ?[]const u8,
        source: collections.Source,
    ) !void {
        const owned_key = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(owned_key);
        const owned_value = if (value) |bytes| try self.allocator.dupe(u8, bytes) else null;
        errdefer if (owned_value) |bytes| self.allocator.free(bytes);
        try self.putOwned(collection, owned_key, owned_value, source);
    }

    fn lookup(self: *const ShadowBatch, collection: collections.Name, key: []const u8) ShadowLookup {
        for (self.items.items) |item| {
            if (item.collection != collection or !collection.keysEqual(item.key, key)) continue;
            return if (item.value) |value| .{ .value = value } else .removed;
        }
        return .missing;
    }

    fn first(self: *const ShadowBatch, collection: collections.Name) ?[]const u8 {
        for (self.items.items) |item| if (item.collection == collection) {
            if (item.value) |value| return value;
        };
        return null;
    }
};

const ScalarShadowMutation = struct {
    name: variables.Name,
    value: []u8,
    origin: variables.Origin,
    available_from: variables.Availability,
};

const ScalarShadowBatch = struct {
    allocator: std.mem.Allocator,
    items: std.ArrayList(ScalarShadowMutation) = .empty,

    fn deinit(self: *ScalarShadowBatch) void {
        for (self.items.items) |item| self.allocator.free(item.value);
        self.items.deinit(self.allocator);
    }

    fn putOwned(
        self: *ScalarShadowBatch,
        name: variables.Name,
        value: []u8,
        origin: variables.Origin,
        available_from: variables.Availability,
    ) !void {
        for (self.items.items) |*item| {
            if (item.name != name) continue;
            self.allocator.free(item.value);
            item.* = .{ .name = name, .value = value, .origin = origin, .available_from = available_from };
            return;
        }
        try self.items.append(self.allocator, .{
            .name = name,
            .value = value,
            .origin = origin,
            .available_from = available_from,
        });
    }

    fn putCopy(
        self: *ScalarShadowBatch,
        name: variables.Name,
        value: []const u8,
        origin: variables.Origin,
        available_from: variables.Availability,
    ) !void {
        const owned = try self.allocator.dupe(u8, value);
        self.putOwned(name, owned, origin, available_from) catch |err| {
            self.allocator.free(owned);
            return err;
        };
    }

    fn get(self: *const ScalarShadowBatch, name: variables.Name) ?[]const u8 {
        for (self.items.items) |item| if (item.name == name) return item.value;
        return null;
    }
};

const PreparedMatchIntent = struct {
    allocator: std.mem.Allocator,
    value: MatchIntent,
    owned_bytes: usize,

    fn deinit(self: *PreparedMatchIntent) void {
        deinitMatchIntent(self.allocator, &self.value);
        self.* = undefined;
    }
};

fn deinitMatchIntent(allocator: std.mem.Allocator, intent: *MatchIntent) void {
    if (intent.message) |value| allocator.free(value);
    if (intent.log_data) |value| allocator.free(value);
    for (intent.tags) |value| allocator.free(value);
    allocator.free(intent.tags);
    allocator.free(intent.matched_name);
    allocator.free(intent.matched_value);
    if (intent.disruptive_destination) |value| allocator.free(value);
}

fn effectiveDisruptiveStatus(decision: compiled_plan.DisruptiveDecision) u16 {
    return switch (decision.kind) {
        .redirect => switch (decision.status) {
            301, 302, 303, 307 => decision.status,
            else => 302,
        },
        .proxy => if (decision.status_explicit) decision.status else 200,
        else => decision.status,
    };
}

/// Isolated per-request mutable state.
///
/// The initial implementation records only bounded metadata and body byte
/// counts. Connector-controlled buffering and spooling are layered on this
/// contract; `write*Body` never implies unbounded in-memory retention.
pub const Transaction = struct {
    waf: *const Waf,
    lifecycle: Lifecycle = .created,
    request_header_count: usize = 0,
    /// Times a host plugin could not answer this transaction's operators (#23).
    plugin_unavailable_count: usize = 0,
    /// Bodies this transaction's processors refused (#32).
    body_processor_error_count: usize = 0,
    request_header_bytes: usize = 0,
    response_header_count: usize = 0,
    response_header_bytes: usize = 0,
    request_body_bytes: usize = 0,
    response_body_bytes: usize = 0,
    /// Lazily initialized on the first body chunk; buffers the request body in
    /// memory up to the request-body limit and exposes it as REQUEST_BODY.
    request_body_buffer: ?request_buffer.Buffer = null,
    /// The response-body counterpart, exposed as RESPONSE_BODY.
    response_body_buffer: ?request_buffer.Buffer = null,
    pending_intervention: ?Intervention = null,
    scalar_variables: variables.Store,
    collection_variables: collections.Store,
    persistent_session: ?persistent.Session,
    transformation_executor: transformations.Executor,
    last_persistent_failure: ?PersistentFailure = null,
    persistent_failed_open: u8 = 0,
    match_intents: std.ArrayList(MatchIntent) = .empty,
    match_intent_bytes: usize = 0,
    /// Header names whose values are masked in the audit log (ModSecurity
    /// sanitiseRequestHeader / sanitiseResponseHeader). Names are owned copies.
    sanitise_request_headers: std.ArrayList([]const u8) = .empty,
    sanitise_response_headers: std.ArrayList([]const u8) = .empty,
    /// Argument names whose values are masked in the audited request body
    /// (ModSecurity sanitiseArg). Owned copies.
    sanitise_args: std.ArrayList([]const u8) = .empty,
    flow_state: FlowState = .{},
    control_state: ControlState,
    rule_exclusions: std.ArrayList(RuleExclusion) = .empty,
    target_exclusions: std.ArrayList(TargetExclusion) = .empty,
    regex_target_exclusions: std.ArrayList(RegexTargetExclusion) = .empty,
    rule_exclusion_bytes: usize = 0,
    phase_interrupted: bool = false,
    transaction_terminated: bool = false,
    started_real_nanoseconds: i96,
    started_awake_nanoseconds: i96,
    /// Time spent inside rule evaluation, when `rule_timing` is on. Zero otherwise,
    /// which is distinguishable from "measured as zero" because the flag says which.
    rule_time_nanoseconds: u64 = 0,
    /// The single slowest rule and its cost. One rule is usually responsible for a
    /// latency regression, and a total tells an operator that something is slow while
    /// this tells them what to look at.
    slowest_rule_nanoseconds: u64 = 0,
    slowest_rule_id: ?u32 = null,
    /// Cached on first request so one transaction reports one span. Null until asked,
    /// so a deployment that never traces generates no identifiers.
    trace_resolution: ?trace.Resolution = null,
    sequence: u64,
    highest_severity: u8 = 255,
    args_combined_size: usize = 0,
    files_combined_size: u64 = 0,

    pub fn compiledPlan(self: *const Transaction) ?*const compiled_plan.Plan {
        return self.waf.compiledPlan();
    }

    /// Execute the selected rule member's immutable transformation pipeline.
    /// No match, capture, action, or intervention state is changed here; a
    /// failure therefore exposes no partial operator-visible state.
    pub fn transformRuleValue(self: *Transaction, rule_id: compiled_plan.RuleId, context: MatchContext) TransactionError!TransformedValue {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        try self.validateMatchContext(context);
        const plan = self.compiledPlan() orelse return error.MissingCompiledPlan;
        const rule_index: usize = @backingInt(rule_id);
        if (rule_index >= plan.rules.len) return error.InvalidRuleReference;
        const selected = plan.rules[rule_index];
        const start: usize = selected.transformations_start;
        const count: usize = selected.transformations_count;
        if (start > plan.transformations.len or count > plan.transformations.len - start)
            return error.InvalidRuleReference;
        const head_index: usize = @backingInt(selected.chain_head);
        if (head_index >= plan.rules.len) return error.InvalidRuleReference;
        const result = try self.transformation_executor.applyPipeline(
            plan.transformations[start..][0..count],
            context.value,
            plan.rules[head_index].flow.multi_match,
        );
        return .{
            .name = context.name,
            .value = result.bytes,
            .source = context.source,
            .changed = result.changed,
            .storage = result.storage,
            .checkpoints = result.checkpoints,
            .steps_executed = result.steps_executed,
            .cumulative_bytes = result.cumulative_bytes,
        };
    }

    pub fn transformationCacheStats(self: *const Transaction) transformations.CacheStats {
        return self.transformation_executor.cacheStats();
    }

    /// Atomically replace the transaction-local RULE projection with typed
    /// metadata from the chain head. Macro-bearing text remains in its
    /// compiled source form here so subsequent effects can resolve RULE.*
    /// before final event expansion.
    pub fn projectRuleMetadata(self: *Transaction, rule_id: compiled_plan.RuleId) TransactionError!RuleProjection {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        const plan = self.compiledPlan() orelse return error.MissingCompiledPlan;
        const rule_index: usize = @backingInt(rule_id);
        if (rule_index >= plan.rules.len) return error.InvalidRuleReference;
        const selected = plan.rules[rule_index];
        const head_index: usize = @backingInt(selected.chain_head);
        if (head_index >= plan.rules.len) return error.InvalidRuleReference;
        const head = plan.rules[head_index];
        const metadata = head.metadata;
        var values: [8]collections.Value = undefined;
        var count: usize = 0;
        var id_buffer: [24]u8 = undefined;
        var severity_buffer: [3]u8 = undefined;
        var maturity_buffer: [3]u8 = undefined;
        var accuracy_buffer: [3]u8 = undefined;
        const source: collections.Source = .{ .origin = .rule, .offset = 0, .length = 0 };
        if (head.external_id) |external_id| {
            const value = std.fmt.bufPrint(&id_buffer, "{d}", .{external_id}) catch unreachable;
            appendProjectedValue(&values, &count, "id", value, source);
        }
        if (metadata.revision) |text| appendProjectedValue(&values, &count, "rev", plan.string(text.value).?, source);
        if (metadata.message) |text| appendProjectedValue(&values, &count, "msg", plan.string(text.value).?, source);
        if (metadata.log_data) |text| appendProjectedValue(&values, &count, "logdata", plan.string(text.value).?, source);
        if (metadata.severity) |severity| {
            const value = std.fmt.bufPrint(&severity_buffer, "{d}", .{@backingInt(severity)}) catch unreachable;
            appendProjectedValue(&values, &count, "severity", value, source);
        }
        if (metadata.maturity) |maturity| {
            const value = std.fmt.bufPrint(&maturity_buffer, "{d}", .{maturity}) catch unreachable;
            appendProjectedValue(&values, &count, "maturity", value, source);
        }
        if (metadata.accuracy) |accuracy| {
            const value = std.fmt.bufPrint(&accuracy_buffer, "{d}", .{accuracy}) catch unreachable;
            appendProjectedValue(&values, &count, "accuracy", value, source);
        }
        if (metadata.version) |text| appendProjectedValue(&values, &count, "ver", plan.string(text.value).?, source);
        try self.collection_variables.replaceCollection(.rule, values[0..count]);
        return .{
            .rule = rule_id,
            .chain_head = selected.chain_head,
            .external_id = head.external_id,
            .severity = if (metadata.severity) |severity| @backingInt(severity) else null,
            .tags_count = metadata.tags_count,
        };
    }

    /// Validate all borrowed ranges first, then atomically replace TX.0–TX.9.
    /// Unmatched and omitted groups clear stale capture state.
    pub fn replaceCaptures(self: *Transaction, context: MatchContext) TransactionError!usize {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        if (context.name.len == 0 or context.name.len > self.waf.config.limits.max_match_name_bytes or
            context.value.len > self.waf.config.limits.max_match_value_bytes)
        {
            return error.InvalidMatchContext;
        }
        if (context.captures.len > self.waf.config.limits.max_captures) return error.TooManyCaptures;
        if (context.derived_captures.len > self.waf.config.limits.max_captures) return error.TooManyCaptures;
        var values: [10]collections.Value = undefined;
        var count: usize = 0;
        // A derived capture describes the match rather than quoting it, so its
        // source stays the matched value's — there is no offset within the value
        // that would be truthful.
        for (context.derived_captures) |derived| {
            if (derived.len > self.waf.config.limits.max_match_value_bytes) return error.InvalidMatchContext;
            values[count] = .{
                .collection = .tx,
                .key = capture_keys[count],
                .value = derived,
                .source = context.source,
            };
            count += 1;
        }
        for (context.captures, 0..) |maybe_range, capture_index| {
            const range = maybe_range orelse continue;
            if (range.start > range.end or range.end > context.value.len) return error.InvalidMatchContext;
            const offset = std.math.add(usize, context.source.offset, range.start) catch return error.InvalidMatchContext;
            const length = range.end - range.start;
            _ = std.math.add(usize, offset, length) catch return error.InvalidMatchContext;
            values[count] = .{
                .collection = .tx,
                .key = capture_keys[capture_index],
                .value = context.value[range.start..range.end],
                .source = .{ .origin = context.source.origin, .offset = offset, .length = length },
            };
            count += 1;
        }
        try self.collection_variables.replaceKeys(.tx, &capture_keys, values[0..count]);
        return count;
    }

    /// Preflight and atomically commit RULE metadata, captures, ENV writes,
    /// and TX setvar effects for one matched rule/member. Persistent effects
    /// are counted for the persistence commit stage and never substituted by
    /// local storage.
    pub fn applyLocalMatchedRule(
        self: *Transaction,
        rule_id: compiled_plan.RuleId,
        context: MatchContext,
    ) TransactionError!LocalEffectOutcome {
        return self.applyMatchedRuleMode(rule_id, context, false);
    }

    /// Apply local and configured persistent non-disruptive effects. Backend
    /// mutations remain staged in the request session until the lifecycle
    /// flush boundary; all transaction-local projections commit together.
    pub fn applyMatchedRule(
        self: *Transaction,
        rule_id: compiled_plan.RuleId,
        context: MatchContext,
    ) TransactionError!LocalEffectOutcome {
        return self.applyMatchedRuleMode(rule_id, context, true);
    }

    /// Apply a fully matched chain as one ordered, atomic effect batch. The
    /// first entry must be the chain head and every compiled `chain_next`
    /// member must appear exactly once in order.
    pub fn applyLocalMatchedChain(
        self: *Transaction,
        matches: []const MatchedRule,
    ) TransactionError!LocalEffectOutcome {
        return self.applyMatchedRules(matches, false);
    }

    pub fn applyMatchedChain(
        self: *Transaction,
        matches: []const MatchedRule,
    ) TransactionError!LocalEffectOutcome {
        return self.applyMatchedRules(matches, true);
    }

    fn applyMatchedRuleMode(
        self: *Transaction,
        rule_id: compiled_plan.RuleId,
        context: MatchContext,
        include_persistent: bool,
    ) TransactionError!LocalEffectOutcome {
        const matches = [_]MatchedRule{.{ .rule = rule_id, .context = context }};
        return self.applyMatchedRules(&matches, include_persistent);
    }

    fn applyMatchedRules(
        self: *Transaction,
        matches: []const MatchedRule,
        include_persistent: bool,
    ) TransactionError!LocalEffectOutcome {
        return self.applyMatchedRulesInternal(matches, include_persistent, false);
    }

    fn applyMatchedRulesInternal(
        self: *Transaction,
        matches: []const MatchedRule,
        include_persistent: bool,
        intermediate_applied: bool,
    ) TransactionError!LocalEffectOutcome {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        const plan = self.compiledPlan() orelse return error.MissingCompiledPlan;
        try self.validateMatchedChain(plan, matches);
        const rule_id = matches[0].rule;
        const context = matches[matches.len - 1].context;
        const rule_index: usize = @backingInt(rule_id);
        const selected = plan.rules[rule_index];
        const head_index: usize = @backingInt(selected.chain_head);
        const head = plan.rules[head_index];
        if (head.disruptive.kind == .proxy and !self.waf.config.intervention_capabilities.proxy)
            return error.UnsupportedIntervention;
        var batch: ShadowBatch = .{ .allocator = self.waf.allocator };
        defer batch.deinit();
        var scalar_batch: ScalarShadowBatch = .{ .allocator = self.waf.allocator };
        defer scalar_batch.deinit();
        try self.stageDuration(&scalar_batch);
        const persistence_checkpoint = if (include_persistent)
            if (self.persistent_session) |*session| session.checkpoint() else null
        else
            null;
        errdefer if (persistence_checkpoint) |checkpoint_value| {
            self.persistent_session.?.rollback(checkpoint_value);
        };
        const projection = try self.stageRuleProjection(&batch, rule_id, selected, head, plan);
        const source: collections.Source = .{ .origin = .rule, .offset = 0, .length = 0 };
        if (context.name.len != 0) {
            try scalar_batch.putCopy(.matched_var_name, context.name, .rule, .request_headers);
            try scalar_batch.putCopy(.matched_var, context.value, .rule, .request_headers);
            if (!intermediate_applied) {
                try batch.putCopy(.matched_vars, context.name, context.value, source);
                try batch.putCopy(.matched_vars_names, context.name, context.name, source);
            }
        }
        if (self.match_intents.items.len == self.waf.config.limits.max_match_intents)
            return error.TooManyMatchIntents;
        const intent_id: MatchIntentId = @fromBackingInt(@as(u32, @intCast(self.match_intents.items.len)));
        var result: LocalEffectOutcome = .{
            .intent = intent_id,
            .projection = projection,
            .effects_applied = 0,
            .captures_written = 0,
            .log = false,
            .audit_log = false,
            .pending_persistent_effects = 0,
            .disruptive = head.disruptive.kind,
            .disruptive_status = effectiveDisruptiveStatus(head.disruptive),
            .allow_scope = head.disruptive.allow_scope,
            .decision_enforced = self.waf.config.mode == .enabled,
            .skip = head.flow.skip,
            .skip_after_action = head.flow.skip_after_action,
            .skip_after_active = false,
            .skip_after_resume = null,
            .multi_match = head.flow.multi_match,
            .controls_applied = 0,
        };
        for (matches, 0..) |matched, match_idx| {
            const member = plan.rules[@backingInt(matched.rule)];
            const already_ran_intermediate = intermediate_applied and (match_idx + 1 < matches.len);
            if (member.effects_start + member.effects_count > plan.nondisruptive_effects.len)
                return error.InvalidRuleReference;
            for (plan.nondisruptive_effects[member.effects_start..][0..member.effects_count]) |effect| {
                switch (effect.kind) {
                    .capture => {
                        if (!already_ran_intermediate) {
                            result.captures_written = try self.stageCaptures(&batch, matched.context);
                        }
                        result.effects_applied += 1;
                    },
                    .log => {
                        result.log = true;
                        result.effects_applied += 1;
                    },
                    .nolog => {
                        result.log = false;
                        result.effects_applied += 1;
                    },
                    .auditlog => {
                        result.audit_log = true;
                        result.effects_applied += 1;
                    },
                    .noauditlog => {
                        result.audit_log = false;
                        result.effects_applied += 1;
                    },
                    .setenv => {
                        const name = try self.expandEffectTextStaged(effect.name orelse return error.InvalidRuleReference, &batch, &scalar_batch, plan);
                        errdefer self.waf.allocator.free(name);
                        if (!validEnvironmentName(name)) return error.InvalidEnvironmentName;
                        const value = try self.expandEffectTextStaged(effect.value orelse return error.InvalidRuleReference, &batch, &scalar_batch, plan);
                        errdefer self.waf.allocator.free(value);
                        try batch.putOwned(.env, name, value, source);
                        result.effects_applied += 1;
                    },
                    .setvar => {
                        if (already_ran_intermediate) {
                            result.effects_applied += 1;
                            continue;
                        }
                        const configured_collection = effect.collection orelse return error.InvalidRuleReference;
                        if (configured_collection.persistent() and !include_persistent) {
                            result.pending_persistent_effects += 1;
                            continue;
                        }
                        const collection_name = effectCollectionName(configured_collection);
                        const name = try self.expandEffectTextStaged(effect.name orelse return error.InvalidRuleReference, &batch, &scalar_batch, plan);
                        errdefer self.waf.allocator.free(name);
                        if (name.len == 0) return error.InvalidActionValue;
                        const operation = effect.operation orelse return error.InvalidRuleReference;
                        const expanded_operand = if (effect.value) |value|
                            try self.expandEffectTextStaged(value, &batch, &scalar_batch, plan)
                        else
                            null;
                        defer if (expanded_operand) |value| self.waf.allocator.free(value);
                        const next = try self.evaluateSetVar(&batch, collection_name, name, operation, expanded_operand);
                        errdefer if (next) |value| self.waf.allocator.free(value);
                        if (configured_collection.persistent()) {
                            const namespace = persistentNamespace(configured_collection).?;
                            if (!self.persistentNamespaceFailedOpen(namespace)) {
                                try self.stagePersistentSetVar(namespace, name, operation, expanded_operand);
                                try batch.putOwned(collection_name, name, next, source);
                            } else {
                                self.waf.allocator.free(name);
                                if (next) |value| self.waf.allocator.free(value);
                            }
                        } else {
                            try batch.putOwned(.tx, name, next, source);
                        }
                        result.effects_applied += 1;
                    },
                    .initcol => {
                        if (!include_persistent) {
                            result.pending_persistent_effects += 1;
                            continue;
                        }
                        const namespace = persistentNamespace(effect.collection orelse return error.InvalidRuleReference) orelse
                            return error.InvalidRuleReference;
                        const key = try self.expandEffectTextStaged(effect.value orelse return error.InvalidRuleReference, &batch, &scalar_batch, plan);
                        defer self.waf.allocator.free(key);
                        if (key.len == 0) return error.InvalidActionValue;
                        _ = try self.initializePersistentStaged(&batch, namespace, key);
                        result.effects_applied += 1;
                    },
                    .setuid, .setsid, .setrsc => {
                        if (!include_persistent) {
                            result.pending_persistent_effects += 1;
                            continue;
                        }
                        const namespace = persistentNamespace(effect.collection orelse return error.InvalidRuleReference) orelse
                            return error.InvalidRuleReference;
                        const key = try self.expandEffectTextStaged(effect.value orelse return error.InvalidRuleReference, &batch, &scalar_batch, plan);
                        errdefer self.waf.allocator.free(key);
                        if (key.len == 0) return error.InvalidActionValue;
                        _ = try self.initializePersistentStaged(&batch, namespace, key);
                        try scalar_batch.putOwned(bindingScalar(namespace), key, .rule, .request_headers);
                        result.effects_applied += 1;
                    },
                    .sanitize_request_header, .sanitize_response_header, .sanitize_arg => {
                        const target = try self.expandEffectTextStaged(effect.name orelse return error.InvalidRuleReference, &batch, &scalar_batch, plan);
                        errdefer self.waf.allocator.free(target);
                        if (target.len == 0) return error.InvalidActionValue;
                        // Sanitisation registration is fail-safe: it only ever
                        // masks more, never leaks, so registering directly (not
                        // staged) is safe even if a later effect rolls back.
                        const list = switch (effect.kind) {
                            .sanitize_request_header => &self.sanitise_request_headers,
                            .sanitize_response_header => &self.sanitise_response_headers,
                            else => &self.sanitise_args,
                        };
                        try self.registerSanitiseTarget(list, target);
                        result.effects_applied += 1;
                    },
                    .sanitize_matched => {
                        // Mask the variable this rule matched, reusing the
                        // by-name masking: the matched target is "COLLECTION:key".
                        if (self.sanitiseListForMatched(matched.context.name)) |dispatch| {
                            const owned = try self.waf.allocator.dupe(u8, dispatch.key);
                            try self.registerSanitiseTarget(dispatch.list, owned);
                        }
                        result.effects_applied += 1;
                    },
                    .expirevar => {
                        if (!include_persistent) {
                            result.pending_persistent_effects += 1;
                            continue;
                        }
                        const namespace = persistentNamespace(effect.collection orelse return error.InvalidRuleReference) orelse
                            return error.InvalidRuleReference;
                        if (self.persistentNamespaceFailedOpen(namespace)) {
                            result.effects_applied += 1;
                            continue;
                        }
                        const name = try self.expandEffectTextStaged(effect.name orelse return error.InvalidRuleReference, &batch, &scalar_batch, plan);
                        defer self.waf.allocator.free(name);
                        const seconds_text = try self.expandEffectTextStaged(effect.value orelse return error.InvalidRuleReference, &batch, &scalar_batch, plan);
                        defer self.waf.allocator.free(seconds_text);
                        const seconds = action_config.parsePositiveU32(seconds_text) catch return error.InvalidActionValue;
                        try self.stagePersistentExpiry(namespace, name, seconds);
                        result.effects_applied += 1;
                    },
                    .deprecatevar => {
                        if (!include_persistent) {
                            result.pending_persistent_effects += 1;
                            continue;
                        }
                        const configured_collection = effect.collection orelse return error.InvalidRuleReference;
                        const namespace = persistentNamespace(configured_collection) orelse return error.InvalidRuleReference;
                        if (self.persistentNamespaceFailedOpen(namespace)) {
                            result.effects_applied += 1;
                            continue;
                        }
                        const collection_name = effectCollectionName(configured_collection);
                        const name = try self.expandEffectTextStaged(effect.name orelse return error.InvalidRuleReference, &batch, &scalar_batch, plan);
                        errdefer self.waf.allocator.free(name);
                        if (name.len == 0) return error.InvalidActionValue;
                        const amount_text = try self.expandEffectTextStaged(effect.value orelse return error.InvalidRuleReference, &batch, &scalar_batch, plan);
                        defer self.waf.allocator.free(amount_text);
                        const period_text = try self.expandEffectTextStaged(effect.auxiliary orelse return error.InvalidRuleReference, &batch, &scalar_batch, plan);
                        defer self.waf.allocator.free(period_text);
                        const amount = action_config.parsePositiveU32(amount_text) catch return error.InvalidActionValue;
                        const period_seconds = action_config.parsePositiveU32(period_text) catch return error.InvalidActionValue;
                        const current_text: ?[]const u8 = switch (batch.lookup(collection_name, name)) {
                            .value => |value| value,
                            .removed => null,
                            .missing => if (self.collection_variables.first(collection_name, name)) |value| value.value else null,
                        };
                        const period_ns = std.math.mul(i64, @as(i64, period_seconds), std.time.ns_per_s) catch
                            return error.PersistentTimestampOverflow;
                        const session = &(self.persistent_session orelse return error.PersistentBackendNotConfigured);
                        const deprecation = try session.deprecate(
                            namespace,
                            name,
                            if (current_text) |value| persistent.parseNumericOrZero(value) else null,
                            amount,
                            period_ns,
                            try self.persistentNow(),
                        );
                        if (deprecation) |applied| {
                            const next = try std.fmt.allocPrint(self.waf.allocator, "{d}", .{applied.value});
                            errdefer self.waf.allocator.free(next);
                            try batch.putOwned(collection_name, name, next, source);
                        } else {
                            self.waf.allocator.free(name);
                        }
                        result.effects_applied += 1;
                    },
                }
            }
        }

        var staged_controls = self.control_state;
        var staged_exclusions: std.ArrayList(RuleExclusion) = .empty;
        defer deinitRuleExclusions(self.waf.allocator, &staged_exclusions);
        var staged_target_exclusions: std.ArrayList(TargetExclusion) = .empty;
        defer deinitTargetExclusions(self.waf.allocator, &staged_target_exclusions);
        var staged_regex_target_exclusions: std.ArrayList(RegexTargetExclusion) = .empty;
        defer deinitRegexTargetExclusions(self.waf.allocator, &staged_regex_target_exclusions);
        var staged_exclusion_bytes: usize = 0;
        result.controls_applied = try self.stageRuntimeControls(
            matches,
            &staged_controls,
            &staged_exclusions,
            &staged_target_exclusions,
            &staged_regex_target_exclusions,
            &staged_exclusion_bytes,
            &batch,
            &scalar_batch,
            plan,
        );
        result.decision_enforced = staged_controls.rule_engine == .on;
        const has_enforced_intervention = result.decision_enforced and switch (head.disruptive.kind) {
            .deny, .drop, .proxy, .redirect => true,
            .pass, .allow => false,
        };
        if (has_enforced_intervention and self.pending_intervention != null)
            return error.InterventionAlreadyRecorded;
        const skip_after = try self.resolveSkipAfter(selected.chain_head, head, &batch, &scalar_batch, plan);
        result.skip_after_active = skip_after.active;
        result.skip_after_resume = skip_after.resume_rule;
        var prepared_intent = try self.prepareMatchIntent(rule_id, selected, head, context, result, &batch, &scalar_batch, plan);
        var intent_committed = false;
        defer if (!intent_committed) prepared_intent.deinit();
        if (prepared_intent.owned_bytes > self.waf.config.limits.max_match_intent_bytes -| self.match_intent_bytes)
            return error.MatchIntentStorageLimitExceeded;
        try self.match_intents.ensureUnusedCapacity(self.waf.allocator, 1);
        try self.rule_exclusions.ensureUnusedCapacity(self.waf.allocator, staged_exclusions.items.len);
        try self.target_exclusions.ensureUnusedCapacity(self.waf.allocator, staged_target_exclusions.items.len);
        try self.regex_target_exclusions.ensureUnusedCapacity(self.waf.allocator, staged_regex_target_exclusions.items.len);

        const keys = try self.waf.allocator.alloc(collections.Key, batch.items.items.len);
        defer self.waf.allocator.free(keys);
        var value_count: usize = 0;
        for (batch.items.items, keys) |item, *key| {
            key.* = .{ .collection = item.collection, .key = item.key };
            value_count += @intFromBool(item.value != null);
        }
        const values = try self.waf.allocator.alloc(collections.Value, value_count);
        defer self.waf.allocator.free(values);
        var value_index: usize = 0;
        for (batch.items.items) |item| if (item.value) |value| {
            values[value_index] = .{ .collection = item.collection, .key = item.key, .value = value, .source = item.source };
            value_index += 1;
        };
        const scalar_values = try self.waf.allocator.alloc(variables.SetValue, scalar_batch.items.items.len);
        defer self.waf.allocator.free(scalar_values);
        for (scalar_batch.items.items, scalar_values) |item, *value| value.* = .{
            .name = item.name,
            .value = item.value,
            .origin = item.origin,
            .available_from = item.available_from,
        };
        var prepared_scalars = try self.scalar_variables.prepareBatch(
            scalar_values,
            self.waf.config.limits.max_scalar_value_bytes,
            self.waf.config.limits.max_scalar_storage_bytes,
        );
        defer prepared_scalars.deinit();
        try self.collection_variables.replaceKeyGroups(keys, values);
        self.scalar_variables.commitPreparedBatch(&prepared_scalars);
        self.match_intents.appendAssumeCapacity(prepared_intent.value);
        self.match_intent_bytes += prepared_intent.owned_bytes;
        intent_committed = true;
        self.control_state = staged_controls;
        self.rule_exclusions.appendSliceAssumeCapacity(staged_exclusions.items);
        self.target_exclusions.appendSliceAssumeCapacity(staged_target_exclusions.items);
        self.regex_target_exclusions.appendSliceAssumeCapacity(staged_regex_target_exclusions.items);
        self.rule_exclusion_bytes += staged_exclusion_bytes;
        staged_exclusions.clearRetainingCapacity();
        staged_target_exclusions.clearRetainingCapacity();
        staged_regex_target_exclusions.clearRetainingCapacity();
        const committed_intent = &self.match_intents.items[self.match_intents.items.len - 1];
        self.commitDecision(head, committed_intent);
        return result;
    }

    const SkipAfterResolution = struct {
        active: bool = false,
        resume_rule: ?compiled_plan.RuleId = null,
    };

    fn stageRuntimeControls(
        self: *Transaction,
        matches: []const MatchedRule,
        staged: *ControlState,
        staged_exclusions: *std.ArrayList(RuleExclusion),
        staged_target_exclusions: *std.ArrayList(TargetExclusion),
        staged_regex_target_exclusions: *std.ArrayList(RegexTargetExclusion),
        staged_exclusion_bytes: *usize,
        batch: *const ShadowBatch,
        scalar_batch: *const ScalarShadowBatch,
        plan: *const compiled_plan.Plan,
    ) TransactionError!usize {
        var count: usize = 0;
        for (matches) |matched| {
            const rule = plan.rules[@backingInt(matched.rule)];
            if (rule.controls_start + rule.controls_count > plan.runtime_controls.len)
                return error.InvalidRuleReference;
            for (plan.runtime_controls[rule.controls_start..][0..rule.controls_count]) |control| {
                const expanded = try self.expandEffectTextStaged(control.value, batch, scalar_batch, plan);
                defer self.waf.allocator.free(expanded);
                switch (control.kind) {
                    .rule_engine => staged.rule_engine = action_config.parseEngineMode(expanded) catch
                        return error.InvalidActionValue,
                    .audit_engine => staged.audit_engine = action_config.parseAuditEngine(expanded) catch
                        return error.InvalidActionValue,
                    .force_request_body_variable => {
                        if (self.currentPhase() != .request_headers) return error.ControlTooLate;
                        staged.force_request_body_variable = action_config.parseBoolean(expanded) catch
                            return error.InvalidActionValue;
                    },
                    .request_body_access => {
                        if (self.currentPhase() != .request_headers) return error.ControlTooLate;
                        staged.request_body_access = action_config.parseBoolean(expanded) catch
                            return error.InvalidActionValue;
                    },
                    .request_body_limit => {
                        if (self.currentPhase() != .request_headers) return error.ControlTooLate;
                        staged.request_body_limit = action_config.parsePositiveUsize(expanded) catch
                            return error.InvalidActionValue;
                    },
                    .request_body_processor => {
                        if (self.currentPhase() != .request_headers) return error.ControlTooLate;
                        staged.request_body_processor = action_config.parseBodyProcessor(expanded) catch plugin_processor: {
                            // A name the built-ins do not know may still be a host
                            // processor; anything else is a configuration error.
                            if (self.waf.plugins) |registry| {
                                if (registry.findBodyProcessor(expanded)) |provider| {
                                    staged.request_body_processor_plugin = provider.name;
                                    break :plugin_processor null;
                                }
                            }
                            return error.InvalidActionValue;
                        };
                    },
                    .response_body_access => {
                        const phase = self.currentPhase() orelse return error.InvalidLifecycle;
                        if (@backingInt(phase) > @backingInt(Phase.response_headers)) return error.ControlTooLate;
                        staged.response_body_access = action_config.parseBoolean(expanded) catch
                            return error.InvalidActionValue;
                    },
                    .response_body_processor => {
                        const phase = self.currentPhase() orelse return error.InvalidLifecycle;
                        if (@backingInt(phase) > @backingInt(Phase.response_headers)) return error.ControlTooLate;
                        staged.response_body_processor = action_config.parseBodyProcessor(expanded) catch
                            return error.InvalidActionValue;
                    },
                    .rule_remove_by_id => {
                        if (self.rule_exclusions.items.len + self.target_exclusions.items.len + self.regex_target_exclusions.items.len +
                            staged_exclusions.items.len + staged_target_exclusions.items.len + staged_regex_target_exclusions.items.len ==
                            self.waf.config.limits.max_runtime_exclusions)
                        {
                            return error.CapacityExceeded;
                        }
                        try staged_exclusions.append(self.waf.allocator, .{
                            .id = action_config.parseIdRange(expanded) catch return error.InvalidActionValue,
                        });
                    },
                    .rule_remove_by_tag => {
                        if (expanded.len == 0) return error.InvalidActionValue;
                        if (self.rule_exclusions.items.len + self.target_exclusions.items.len + self.regex_target_exclusions.items.len +
                            staged_exclusions.items.len + staged_target_exclusions.items.len + staged_regex_target_exclusions.items.len ==
                            self.waf.config.limits.max_runtime_exclusions or
                            expanded.len > self.waf.config.limits.max_runtime_exclusion_bytes -| self.rule_exclusion_bytes -| staged_exclusion_bytes.*)
                        {
                            return error.CapacityExceeded;
                        }
                        const owned = try self.waf.allocator.dupe(u8, expanded);
                        staged_exclusions.append(self.waf.allocator, .{ .tag = owned }) catch |err| {
                            self.waf.allocator.free(owned);
                            return err;
                        };
                        staged_exclusion_bytes.* += owned.len;
                    },
                    .rule_remove_target_by_id, .rule_remove_target_by_tag => {
                        const parsed = action_config.parseTargetControl(expanded) catch return error.InvalidActionValue;
                        const runtime_target = action_config.parseRuntimeTarget(parsed.target) catch return error.InvalidActionValue;
                        const selector_bytes = if (control.kind == .rule_remove_target_by_tag) parsed.selector.len else 0;
                        const target_bytes = switch (runtime_target) {
                            .exact => |value| value.len,
                            .regex => |value| std.math.add(usize, value.collection.len, value.pattern.len) catch return error.CapacityExceeded,
                        };
                        const added_bytes = std.math.add(usize, selector_bytes, target_bytes) catch return error.CapacityExceeded;
                        if (self.rule_exclusions.items.len + self.target_exclusions.items.len + self.regex_target_exclusions.items.len +
                            staged_exclusions.items.len + staged_target_exclusions.items.len + staged_regex_target_exclusions.items.len ==
                            self.waf.config.limits.max_runtime_exclusions or
                            added_bytes > self.waf.config.limits.max_runtime_exclusion_bytes -| self.rule_exclusion_bytes -| staged_exclusion_bytes.*)
                        {
                            return error.CapacityExceeded;
                        }
                        const id_range = if (control.kind == .rule_remove_target_by_id)
                            action_config.parseIdRange(parsed.selector) catch return error.InvalidActionValue
                        else
                            null;
                        const selector: RuleExclusion = if (control.kind == .rule_remove_target_by_id)
                            .{ .id = id_range.? }
                        else blk: {
                            const owned_tag = try self.waf.allocator.dupe(u8, parsed.selector);
                            break :blk .{ .tag = owned_tag };
                        };
                        switch (runtime_target) {
                            .exact => |target| {
                                const owned_target = self.waf.allocator.dupe(u8, target) catch |err| {
                                    freeRuleExclusion(self.waf.allocator, selector);
                                    return err;
                                };
                                staged_target_exclusions.append(self.waf.allocator, .{
                                    .selector = selector,
                                    .target = owned_target,
                                }) catch |err| {
                                    freeRuleExclusion(self.waf.allocator, selector);
                                    self.waf.allocator.free(owned_target);
                                    return err;
                                };
                            },
                            .regex => |target| {
                                const owned_collection = self.waf.allocator.dupe(u8, target.collection) catch |err| {
                                    freeRuleExclusion(self.waf.allocator, selector);
                                    return err;
                                };
                                const compiled = self.waf.allocator.create(selectors.RegexSelector) catch |err| {
                                    freeRuleExclusion(self.waf.allocator, selector);
                                    self.waf.allocator.free(owned_collection);
                                    return err;
                                };
                                compiled.* = selectors.RegexSelector.compile(self.waf.allocator, target.pattern) catch |err| {
                                    self.waf.allocator.destroy(compiled);
                                    freeRuleExclusion(self.waf.allocator, selector);
                                    self.waf.allocator.free(owned_collection);
                                    return switch (err) {
                                        error.OutOfMemory => error.OutOfMemory,
                                        else => error.InvalidActionValue,
                                    };
                                };
                                var worker = compiled.worker();
                                staged_regex_target_exclusions.append(self.waf.allocator, .{
                                    .selector = selector,
                                    .collection = owned_collection,
                                    .compiled = compiled,
                                    .worker = worker,
                                }) catch |err| {
                                    worker.deinit();
                                    compiled.deinit();
                                    self.waf.allocator.destroy(compiled);
                                    freeRuleExclusion(self.waf.allocator, selector);
                                    self.waf.allocator.free(owned_collection);
                                    return err;
                                };
                            },
                        }
                        staged_exclusion_bytes.* += added_bytes;
                    },
                    .audit_log_parts => staged.audit_parts = action_config.applyAuditParts(staged.audit_parts, expanded) catch
                        return error.InvalidActionValue,
                }
                count += 1;
            }
        }
        return count;
    }

    fn resolveSkipAfter(
        self: *Transaction,
        rule_id: compiled_plan.RuleId,
        head: compiled_plan.Rule,
        batch: *const ShadowBatch,
        scalar_batch: *const ScalarShadowBatch,
        plan: *const compiled_plan.Plan,
    ) TransactionError!SkipAfterResolution {
        const target_index = head.flow.skip_after_target orelse return .{};
        if (target_index >= plan.skip_after_targets.len) return error.InvalidRuleReference;
        const target = plan.skip_after_targets[target_index];
        if (target.rule != rule_id or target.action_index != head.flow.skip_after_action)
            return error.InvalidRuleReference;
        if (!target.dynamic) return .{ .active = true, .resume_rule = target.resume_rule };
        const value = head.flow.skip_after_value orelse return error.InvalidRuleReference;
        const expanded = try self.expandEffectTextStaged(value, batch, scalar_batch, plan);
        defer self.waf.allocator.free(expanded);
        const resolved = plan.resolveMarkerAfter(rule_id, expanded) orelse return .{};
        return .{ .active = true, .resume_rule = resolved.resume_rule };
    }

    fn commitDecision(self: *Transaction, head: compiled_plan.Rule, intent: *const MatchIntent) void {
        self.flow_state.phase = self.currentPhase();
        self.flow_state.skip = if (!intent.skip_after_active) head.flow.skip else 0;
        self.flow_state.skip_after_action = head.flow.skip_after_action;
        self.flow_state.skip_after_active = intent.skip_after_active;
        self.flow_state.skip_after_resume = intent.skip_after_resume;
        if (head.disruptive.kind == .allow) {
            if (intent.decision_enforced) {
                self.flow_state.allow_scope = head.disruptive.allow_scope;
                self.phase_interrupted = true;
            }
            return;
        }
        const action: Intervention.Action = switch (head.disruptive.kind) {
            .deny => .deny,
            .drop => .drop,
            .redirect => .redirect,
            .proxy => .proxy,
            .pass, .allow => return,
        };
        if (self.pending_intervention == null) self.pending_intervention = .{
            .action = action,
            .status = intent.disruptive_status,
            .rule_id = if (head.external_id) |value| if (value <= std.math.maxInt(u32)) @intCast(value) else null else null,
            .destination = intent.disruptive_destination,
            .enforced = intent.decision_enforced,
        };
        if (intent.decision_enforced) {
            self.phase_interrupted = true;
            self.transaction_terminated = action == .drop;
        }
    }

    pub fn processConnection(
        self: *Transaction,
        client_address: []const u8,
        client_port: u16,
        server_address: []const u8,
        server_port: u16,
    ) TransactionError!void {
        try self.require(.created);
        if (!validAddress(client_address) or !validAddress(server_address) or client_port == 0 or server_port == 0) {
            return error.InvalidConnectionAddress;
        }
        try self.setScalar(.remote_addr, client_address, .connection, .connection);
        try self.setScalarUnsigned(.remote_port, client_port, .connection, .connection);
        try self.setScalar(.server_addr, server_address, .connection, .connection);
        try self.setScalarUnsigned(.server_port, server_port, .connection, .connection);
        try self.initializeCompatibilityScalars();
        self.lifecycle = .connection;
    }

    pub fn processUri(
        self: *Transaction,
        uri: []const u8,
        method: []const u8,
        protocol: []const u8,
    ) TransactionError!void {
        try self.require(.connection);
        if (uri.len == 0 or uri.len > self.waf.config.limits.max_request_target_bytes) {
            return error.RequestTargetTooLarge;
        }
        if (!validToken(method)) return error.InvalidMethod;
        if (!validProtocol(protocol)) return error.InvalidProtocol;
        try self.setScalar(.request_uri_raw, uri, .request_target, .request_headers);
        try self.setScalar(.request_uri, uri, .request_target, .request_headers);
        const query_start = std.mem.indexOfScalar(u8, uri, '?');
        const raw_filename = if (query_start) |index| uri[0..index] else uri;
        const query = if (query_start) |index| uri[index + 1 ..] else "";
        const decoded_filename_buf = try self.waf.allocator.alloc(u8, raw_filename.len);
        defer self.waf.allocator.free(decoded_filename_buf);
        const filename = percentDecodePath(decoded_filename_buf, raw_filename);
        try self.setScalar(.request_filename, filename, .request_target, .request_headers);
        try self.setScalar(.path_info, filename, .request_target, .request_headers);
        const slash = std.mem.lastIndexOfAny(u8, filename, "/\\");
        const basename = if (slash) |index| filename[index + 1 ..] else filename;
        try self.setScalar(.request_basename, basename, .request_target, .request_headers);
        try self.setScalar(.query_string, query, .request_target, .request_headers);
        try self.setScalar(.request_method, method, .request_target, .request_headers);
        try self.setScalar(.request_protocol, protocol, .request_target, .request_headers);
        const request_line = try std.fmt.allocPrint(self.waf.allocator, "{s} {s} {s}", .{ method, uri, protocol });
        defer self.waf.allocator.free(request_line);
        try self.setScalar(.request_line, request_line, .request_target, .request_headers);
        try self.parseQueryArguments(uri, query);
        self.lifecycle = .uri;
    }

    fn hexNibble(byte: u8) ?u8 {
        return switch (byte) {
            '0'...'9' => byte - '0',
            'a'...'f' => byte - 'a' + 10,
            'A'...'F' => byte - 'A' + 10,
            else => null,
        };
    }

    fn percentDecodePath(dst: []u8, src: []const u8) []const u8 {
        var i: usize = 0;
        var out: usize = 0;
        while (i < src.len) {
            if (src[i] == '%' and i + 2 < src.len) {
                if (hexNibble(src[i + 1])) |hi| {
                    if (hexNibble(src[i + 2])) |lo| {
                        dst[out] = (hi << 4) | lo;
                        out += 1;
                        i += 3;
                        continue;
                    }
                }
            }
            dst[out] = src[i];
            out += 1;
            i += 1;
        }
        return dst[0..out];
    }

    /// The configured `SecArgumentSeparator`, defaulting to `&`.
    fn argumentSeparator(self: *const Transaction) u8 {
        if (self.waf.directiveConfiguration()) |configuration| {
            if (configuration.latest(.sec_argument_separator)) |directive| {
                var values = directive.values();
                if (values.next()) |decoded| switch (decoded.value) {
                    .byte_separator => |byte| return byte,
                    else => {},
                };
            }
        }
        return request.default_separator;
    }

    /// Populate ARGS_GET from the raw query string with the pinned Coraza
    /// x-www-form-urlencoded decoding. Decoded key and value share one scratch
    /// buffer bounded by the query length.
    /// Raise URLENCODED_ERROR. It is a latch: once an argument decoded badly the
    /// request contained a malformed escape, and a later well-formed argument does
    /// not undo that.
    fn flagUrlEncodedError(self: *Transaction) TransactionError!void {
        try self.setScalar(.urlencoded_error, "1", .parser, .request_headers);
    }

    fn parseQueryArguments(self: *Transaction, uri: []const u8, query: []const u8) TransactionError!void {
        if (query.len == 0) return;
        const scratch = try self.waf.allocator.alloc(u8, query.len);
        defer self.waf.allocator.free(scratch);
        var it = request.parseQuery(query, self.argumentSeparator());
        while (it.next()) |pair| {
            const decoded_key = request.queryUnescapeCounting(scratch, pair.key);
            const key = decoded_key.value;
            const decoded_value = request.queryUnescapeCounting(scratch[key.len..], pair.value);
            const value = decoded_value.value;
            // A malformed escape anywhere in the query raises URLENCODED_ERROR, as
            // upstream does, so a rule can act on an encoding trick aimed at
            // whatever is behind the WAF.
            if (decoded_key.invalid or decoded_value.invalid) try self.flagUrlEncodedError();
            const source: collections.Source = .{
                .origin = .request_target,
                .offset = @intFromPtr(pair.key.ptr) - @intFromPtr(uri.ptr),
                .length = pair.key.len + 1 + pair.value.len,
            };
            try self.addArgument(.query, key, value, source);
        }
    }

    pub fn addRequestHeader(self: *Transaction, name: []const u8, value: []const u8) TransactionError!void {
        try self.require(.uri);
        const added = try self.validateHeader(name, value, self.request_header_count, self.request_header_bytes);
        const name_source: collections.Source = .{
            .origin = .request_header,
            .offset = self.request_header_bytes,
            .length = name.len,
        };
        const value_source: collections.Source = .{
            .origin = .request_header,
            .offset = self.request_header_bytes + name.len + 2,
            .length = value.len,
        };
        try self.collection_variables.addPair(
            .{ .collection = .request_headers, .key = name, .value = value, .source = value_source },
            .{ .collection = .request_headers_names, .key = name, .value = name, .source = name_source },
        );
        if (std.ascii.eqlIgnoreCase(name, "content-type")) {
            if (startsWithIgnoreCase(value, "multipart/form-data")) {
                try self.setScalar(.reqbody_processor, "MULTIPART", .request_header, .request_headers);
            } else if (startsWithIgnoreCase(value, "application/x-www-form-urlencoded")) {
                try self.setScalar(.reqbody_processor, "URLENCODED", .request_header, .request_headers);
            } else if (startsWithIgnoreCase(value, "application/json")) {
                try self.setScalar(.reqbody_processor, "JSON", .request_header, .request_headers);
            } else if (startsWithIgnoreCase(value, "application/xml") or startsWithIgnoreCase(value, "text/xml")) {
                try self.setScalar(.reqbody_processor, "XML", .request_header, .request_headers);
            }
        } else if (std.ascii.eqlIgnoreCase(name, "authorization")) {
            const end = std.mem.indexOfScalar(u8, value, ' ') orelse value.len;
            if (end != 0) try self.setScalar(.auth_type, value[0..end], .request_header, .request_headers);
        } else if (std.ascii.eqlIgnoreCase(name, "host")) {
            const host = hostWithoutPort(value);
            if (host.len != 0) try self.setScalar(.server_name, host, .request_header, .request_headers);
        } else if (std.ascii.eqlIgnoreCase(name, "cookie")) {
            var cookies = request.parseCookies(value);
            while (cookies.next()) |pair| {
                const source: collections.Source = .{
                    .origin = .request_header,
                    .offset = value_source.offset + (@intFromPtr(pair.key.ptr) - @intFromPtr(value.ptr)),
                    .length = pair.key.len + 1 + pair.value.len,
                };
                try self.addRequestCookie(pair.key, pair.value, source);
            }
        }
        self.request_header_count += 1;
        self.request_header_bytes += added;
    }

    pub fn processRequestHeaders(self: *Transaction) TransactionError!void {
        try self.require(.uri);
        if (self.scalar_variables.get(.reqbody_processor, .request_headers) == null) {
            try self.setScalar(.reqbody_processor, "", .parser, .request_headers);
        }
        self.phase_interrupted = false;
        self.lifecycle = .request_headers;
    }

    pub fn writeRequestBody(self: *Transaction, chunk: []const u8) TransactionError!void {
        try self.requireAny(&.{ .request_headers, .request_body_writing });
        if (chunk.len > self.control_state.request_body_limit -| self.request_body_bytes) {
            return error.RequestBodyLimitExceeded;
        }
        // Buffer the body in memory (bounded by the request-body limit) so
        // REQUEST_BODY and the body processors can inspect it.
        if (self.control_state.request_body_access) {
            if (self.request_body_buffer == null) {
                self.request_body_buffer = request_buffer.Buffer.init(self.waf.allocator, .{
                    .in_memory_limit = self.control_state.request_body_limit,
                    .total_limit = self.control_state.request_body_limit,
                }, .reject, null) catch return error.RequestBodyLimitExceeded;
            }
            self.request_body_buffer.?.write(chunk) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.RequestBodyLimitExceeded,
            };
        }
        const next_body_bytes = self.request_body_bytes + chunk.len;
        try self.setScalarUnsigned(.request_body_length, next_body_bytes, .request_body, .request_body);
        self.request_body_bytes = next_body_bytes;
        self.lifecycle = .request_body_writing;
    }

    pub fn processRequestBody(self: *Transaction) TransactionError!void {
        try self.requireAny(&.{ .request_headers, .request_body_writing });
        if (self.scalar_variables.get(.request_body_length, .request_body) == null) {
            try self.setScalarUnsigned(.request_body_length, 0, .request_body, .request_body);
        }
        try self.setFlagIfMissing(.reqbody_error, false, .request_body, .request_body);
        try self.setFlagIfMissing(.reqbody_processor_error, false, .request_body, .request_body);
        try self.setFlagIfMissing(.inbound_data_error, false, .request_body, .request_body);
        if (self.request_body_buffer) |*buffer| {
            const body = buffer.inMemory();
            // ctl:requestBodyProcessor overrides the Content-Type-derived
            // processor; otherwise REQBODY_PROCESSOR (set from Content-Type in
            // addRequestHeader) selects it.
            const processor: ?[]const u8 = blk: {
                if (self.control_state.request_body_processor) |bp| {
                    const name = bp.canonicalName();
                    try self.setScalar(.reqbody_processor, name, .parser, .request_body);
                    break :blk name;
                }
                if (self.scalar_variables.get(.reqbody_processor, .request_body)) |existing| break :blk existing.value;
                break :blk null;
            };
            // Match ModSecurity 3 / Coraza semantics: REQUEST_BODY is populated
            // for URLENCODED bodies, when no structured processor applies, or when
            // ctl:forceRequestBodyVariable=On is set (not for XML/JSON/MULTIPART
            // unless forced, so raw XML tags/attribute names do not false-positive).
            const expose_raw_body = self.control_state.force_request_body_variable or
                processor == null or
                processor.?.len == 0 or
                std.mem.eql(u8, processor.?, "URLENCODED");
            if (expose_raw_body) {
                try self.setScalar(.request_body, body, .parser, .request_body);
            }
            // A host processor selected by ctl runs instead of the built-ins, and
            // publishes what it extracts through the same argument path.
            if (self.control_state.request_body_processor_plugin) |plugin_name| {
                try self.runPluginBodyProcessor(plugin_name, body);
            } else if (processor) |name| {
                if (std.mem.eql(u8, name, "URLENCODED")) {
                    try self.parseBodyArguments(body);
                } else if (std.mem.eql(u8, name, "JSON")) {
                    try self.parseJsonBody(.request, body);
                } else if (std.mem.eql(u8, name, "MULTIPART")) {
                    try self.parseMultipartBody(body);
                } else if (std.mem.eql(u8, name, "XML")) {
                    try self.parseXmlBody(body);
                }
            }
        }
        self.phase_interrupted = false;
        self.lifecycle = .request_body;
    }

    /// Run a host-provided body processor (#23), publishing what it extracts as
    /// request-body arguments. A processor that reports the body malformed raises
    /// REQBODY_PROCESSOR_ERROR, exactly as a built-in one does — a body a processor
    /// declined to read is a body no rule inspected, so it must not pass silently.
    fn runPluginBodyProcessor(self: *Transaction, name: []const u8, body: []const u8) TransactionError!void {
        const registry = self.waf.plugins orelse return;
        const provider = registry.findBodyProcessor(name) orelse return;
        try self.setScalar(.reqbody_processor, provider.name, .parser, .request_body);
        var sink_state = PluginArgumentSink{ .transaction = self };
        const result = provider.process(body, .{ .context = &sink_state, .addFn = PluginArgumentSink.add });
        if (sink_state.failed) return error.CollectionStorageLimitExceeded;
        switch (result) {
            .processed => {},
            .malformed => try self.setScalar(.reqbody_processor_error, "1", .parser, .request_body),
        }
    }

    /// Adapts a plugin's argument callback onto the transaction's argument store.
    const PluginArgumentSink = struct {
        transaction: *Transaction,
        failed: bool = false,

        fn add(context: *anyopaque, name: []const u8, value: []const u8) error{SinkRejected}!void {
            const self: *PluginArgumentSink = @ptrCast(@alignCast(context));
            self.transaction.addArgument(.body, name, value, .{
                .origin = .request_body,
                .offset = 0,
                .length = value.len,
            }) catch {
                // The transaction's own limits still bound a plugin: it cannot
                // publish more arguments than the configuration allows.
                self.failed = true;
                return error.SinkRejected;
            };
        }
    };

    /// Populate ARGS_POST from a urlencoded request body, reusing the pinned
    /// query decoding and the configured SecArgumentSeparator.
    fn parseBodyArguments(self: *Transaction, body: []const u8) TransactionError!void {
        if (body.len == 0) return;
        const scratch = try self.waf.allocator.alloc(u8, body.len);
        defer self.waf.allocator.free(scratch);
        var it = request.parseQuery(body, self.argumentSeparator());
        while (it.next()) |pair| {
            const decoded_key = request.queryUnescapeCounting(scratch, pair.key);
            const key = decoded_key.value;
            const decoded_value = request.queryUnescapeCounting(scratch[key.len..], pair.value);
            const value = decoded_value.value;
            if (decoded_key.invalid or decoded_value.invalid) try self.flagUrlEncodedError();
            const source: collections.Source = .{
                .origin = .request_body,
                .offset = @intFromPtr(pair.key.ptr) - @intFromPtr(body.ptr),
                .length = pair.key.len + 1 + pair.value.len,
            };
            try self.addArgument(.body, key, value, source);
        }
    }

    /// Parse a JSON request body into ARGS_POST, flattening it into dotted keys
    /// rooted at `json` with array indices and per-array length entries,
    /// matching the pinned Coraza JSON body processor. Invalid JSON sets the
    /// request-body processor error flag.
    /// Which body's collections a JSON flatten populates: ARGS_POST for the
    /// request, RESPONSE_ARGS for the response, matching the pinned Coraza JSON
    /// body processor's request/response split.
    const BodyTarget = enum { request, response };

    /// Flatten a JSON body into arguments, streaming it rather than materializing a
    /// value tree (#27).
    ///
    /// Streaming is what makes the two policies below expressible at all, and both
    /// of them are security properties rather than preferences:
    ///
    ///   * **Duplicate keys publish every value.** `{"u":"guest","u":"admin"}` is
    ///     accepted by every JSON parser and they disagree about which value wins,
    ///     so the WAF must see both — inspecting only one leaves the other
    ///     unfiltered for whatever the application picks. Refusing such a body
    ///     outright would be worse still: no argument would be inspected at all,
    ///     which is a bypass with a single repeated key.
    ///   * **Depth is bounded.** Nesting costs a frame here and in every consumer,
    ///     so an unbounded body is a crash any client can cause.
    fn parseJsonBody(self: *Transaction, target: BodyTarget, body: []const u8) TransactionError!void {
        const gpa = self.waf.allocator;
        var scanner = std.json.Scanner.initCompleteInput(gpa, body);
        defer scanner.deinit();

        // The dotted key being built, e.g. "json.user.roles.0".
        var key: std.ArrayList(u8) = .empty;
        defer key.deinit(gpa);
        try key.appendSlice(gpa, "json");

        var frames: std.ArrayList(JsonFrame) = .empty;
        defer frames.deinit(gpa);
        // Outside any container the next token is the document's own value.
        var expect_key = false;

        while (true) {
            const token = scanner.nextAlloc(gpa, .alloc_if_needed) catch {
                return self.flagBodyProcessorError(target);
            };
            switch (token) {
                .end_of_document => break,
                .object_end, .array_end => {
                    const frame = frames.pop() orelse return self.flagBodyProcessorError(target);
                    key.shrinkRetainingCapacity(frame.path_len);
                    // Coraza publishes an array's length under the array's own key.
                    if (frame.kind == .array and frame.count > 0) {
                        var buffer: [24]u8 = undefined;
                        try self.addJsonArg(target, key.items, std.fmt.bufPrint(&buffer, "{d}", .{frame.count}) catch unreachable);
                    }
                    expect_key = frames.items.len != 0 and frames.items[frames.items.len - 1].kind == .object;
                    if (frames.items.len != 0 and frames.items[frames.items.len - 1].kind == .array) {
                        frames.items[frames.items.len - 1].count += 1;
                    }
                },
                .object_begin, .array_begin => {
                    if (frames.items.len >= self.waf.json_depth_limit) return self.flagBodyProcessorError(target);
                    try frames.append(gpa, .{
                        .kind = if (token == .object_begin) .object else .array,
                        .path_len = key.items.len,
                    });
                    expect_key = token == .object_begin;
                    if (token == .array_begin) try self.pushJsonIndex(&key, 0);
                },
                else => {
                    const text = jsonTokenText(token) orelse return self.flagBodyProcessorError(target);
                    defer if (token == .allocated_string or token == .allocated_number) gpa.free(text);
                    const top = if (frames.items.len != 0) &frames.items[frames.items.len - 1] else null;
                    if (expect_key) {
                        // An object key: replace the previous sibling's segment, so
                        // a duplicated key produces a second value under the same
                        // path rather than replacing the first.
                        key.shrinkRetainingCapacity(top.?.path_len);
                        try key.append(gpa, '.');
                        try key.appendSlice(gpa, text);
                        expect_key = false;
                        continue;
                    }
                    try self.addJsonArg(target, key.items, text);
                    if (top) |frame| switch (frame.kind) {
                        .object => expect_key = true,
                        .array => {
                            frame.count += 1;
                            key.shrinkRetainingCapacity(frame.path_len);
                            try self.pushJsonIndex(&key, frame.count);
                        },
                    };
                },
            }
        }
        // A truncated body leaves containers open; its arguments were published as
        // they were read, and the error says the rest is missing.
        if (frames.items.len != 0) return self.flagBodyProcessorError(target);
    }

    const JsonFrame = struct {
        kind: enum { object, array },
        /// The key length to restore when this container closes.
        path_len: usize,
        /// Elements seen so far, which is both the next index and the length.
        count: usize = 0,
    };

    fn pushJsonIndex(self: *Transaction, key: *std.ArrayList(u8), index: usize) TransactionError!void {
        var buffer: [24]u8 = undefined;
        try key.append(self.waf.allocator, '.');
        try key.appendSlice(self.waf.allocator, std.fmt.bufPrint(&buffer, "{d}", .{index}) catch unreachable);
    }

    fn flagBodyProcessorError(self: *Transaction, target: BodyTarget) TransactionError!void {
        self.body_processor_error_count += 1;
        switch (target) {
            .request => try self.setScalar(.reqbody_processor_error, "1", .parser, .request_body),
            .response => try self.setScalar(.res_body_processor_error, "1", .parser, .response_body),
        }
    }

    fn addJsonArg(self: *Transaction, target: BodyTarget, name: []const u8, value: []const u8) TransactionError!void {
        switch (target) {
            .request => try self.addArgument(.body, name, value, .{ .origin = .request_body, .offset = 0, .length = value.len }),
            // RESPONSE_ARGS is a plain map keyed by flattened path (no ARGS
            // aggregate), matching Coraza's ResponseArgs().SetIndex.
            .response => try self.collection_variables.set(.response_args, name, value, .{ .origin = .response, .offset = 0, .length = value.len }),
        }
    }

    /// Publish the MULTIPART_* anomaly flags, and MULTIPART_STRICT_ERROR when any
    /// of them fired. Each is written only when true, so a rule reading one sees a
    /// flag that means "this happened" rather than a default it has to distinguish
    /// from an unparsed body.
    fn publishMultipartAnomalies(self: *Transaction, anomalies: multipart.Anomalies) TransactionError!void {
        const flags = [_]struct { set: bool, name: variables.Name }{
            .{ .set = anomalies.boundary_quoted, .name = .multipart_boundary_quoted },
            .{ .set = anomalies.boundary_whitespace, .name = .multipart_boundary_whitespace },
            .{ .set = anomalies.lf_line, .name = .multipart_lf_line },
            .{ .set = anomalies.crlf_lf_lines, .name = .multipart_crlf_lf_lines },
            .{ .set = anomalies.invalid_header_folding, .name = .multipart_invalid_header_folding },
            .{ .set = anomalies.invalid_quoting, .name = .multipart_invalid_quoting },
            .{ .set = anomalies.invalid_part, .name = .multipart_invalid_part },
            .{ .set = anomalies.unmatched_boundary, .name = .multipart_unmatched_boundary },
        };
        for (flags) |flag| {
            if (flag.set) try self.setScalar(flag.name, "1", .parser, .request_body);
        }
        if (anomalies.any()) try self.setScalar(.multipart_strict_error, "1", .parser, .request_body);
    }

    /// Parse a multipart/form-data body, pinned to ModSecurity's multipart
    /// processor: fields populate ARGS_POST; file parts populate FILES,
    /// FILES_NAMES, FILES_SIZES and the FILES_COMBINED_SIZE running total;
    /// every part's raw header lines go to MULTIPART_PART_HEADERS keyed by the
    /// part name; and Content-Disposition name/filename params are mirrored into
    /// MULTIPART_NAME/MULTIPART_FILENAME. Parts without a name are skipped for
    /// ARGS/FILES. A missing boundary or an unterminated part raises
    /// MULTIPART_STRICT_ERROR.
    fn parseMultipartBody(self: *Transaction, body: []const u8) TransactionError!void {
        if (comptime waf_options.use_zigmime_multipart) {
            return self.parseMultipartBodyZigMime(body);
        }
        var anomalies: multipart.Anomalies = .{};
        const content_type = self.collection_variables.first(.request_headers, "content-type") orelse {
            try self.setScalar(.multipart_strict_error, "1", .parser, .request_body);
            return;
        };
        const boundary = multipart.boundaryWithAnomalies(content_type.value, &anomalies) orelse {
            try self.publishMultipartAnomalies(anomalies);
            try self.setScalar(.multipart_strict_error, "1", .parser, .request_body);
            return;
        };
        multipart.scanAnomalies(body, boundary, &anomalies);
        var reader = multipart.Reader.init(self.waf.allocator, body, boundary) catch {
            try self.publishMultipartAnomalies(anomalies);
            try self.setScalar(.multipart_strict_error, "1", .parser, .request_body);
            return;
        };
        defer reader.deinit();

        const source: collections.Source = .{ .origin = .request_body, .offset = 0, .length = 0 };
        var combined_size: u64 = 0;
        while (reader.next()) |part| {
            if (part.incomplete) anomalies.invalid_part = true;
            if (multipart.headersUseFolding(part.header_block)) anomalies.invalid_header_folding = true;
            const part_name = part.name();

            // MULTIPART_NAME / MULTIPART_FILENAME mirror the disposition params.
            if (part_name) |value| try self.collection_variables.set(.multipart_name, value, value, source);
            if (part.filename()) |value| try self.collection_variables.set(.multipart_filename, value, value, source);

            // MULTIPART_PART_HEADERS records every raw header line, keyed by the
            // part name (empty when the part has no Content-Disposition name).
            const header_key = part_name orelse "";
            var lines = part.rawHeaderLines();
            while (lines.next()) |line| {
                try self.collection_variables.add(.multipart_part_headers, header_key, line, source);
            }

            // ModSecurity skips parts without a Content-Disposition name for the
            // ARGS/FILES collections.
            const name = part_name orelse continue;
            if (part.filename()) |filename| {
                const size = part.body.len;
                combined_size += size;
                try self.collection_variables.add(.files, name, filename, source);
                try self.collection_variables.add(.files_names, name, name, source);
                var size_buffer: [24]u8 = undefined;
                const size_text = std.fmt.bufPrint(&size_buffer, "{d}", .{size}) catch unreachable;
                try self.collection_variables.add(.files_sizes, name, size_text, source);
                try self.setScalarUnsigned(.files_combined_size, combined_size, .parser, .request_body);
            } else {
                try self.addArgument(.body, name, part.body, source);
            }
        }
        // Published after every part, so a flag raised by the last one still lands.
        try self.publishMultipartAnomalies(anomalies);
    }

    fn parseMultipartBodyZigMime(self: *Transaction, body: []const u8) TransactionError!void {
        if (comptime !waf_options.use_zigmime_multipart) unreachable;
        const content_type = self.collection_variables.first(.request_headers, "content-type") orelse {
            try self.setScalar(.multipart_strict_error, "1", .parser, .request_body);
            return;
        };
        var parsed = multipart_zigmime.parse(self.waf.allocator, content_type.value, body) catch {
            try self.setScalar(.multipart_strict_error, "1", .parser, .request_body);
            return;
        };
        defer parsed.deinit();

        const source: collections.Source = .{ .origin = .request_body, .offset = 0, .length = 0 };
        var combined_size: u64 = 0;
        for (parsed.parts.items) |part| {
            if (part.name) |value| try self.collection_variables.set(.multipart_name, value, value, source);
            if (part.filename) |value| try self.collection_variables.set(.multipart_filename, value, value, source);

            const header_key = part.name orelse "";
            var line_it = std.mem.splitScalar(u8, part.header_block, '\n');
            while (line_it.next()) |raw_line| {
                const line = std.mem.trimEnd(u8, raw_line, "\r");
                if (line.len == 0) continue;
                try self.collection_variables.add(.multipart_part_headers, header_key, line, source);
            }

            const name = part.name orelse continue;
            if (part.filename) |filename| {
                const size = part.body.len;
                combined_size += size;
                try self.collection_variables.add(.files, name, filename, source);
                try self.collection_variables.add(.files_names, name, name, source);
                var size_buffer: [24]u8 = undefined;
                const size_text = std.fmt.bufPrint(&size_buffer, "{d}", .{size}) catch unreachable;
                try self.collection_variables.add(.files_sizes, name, size_text, source);
                try self.setScalarUnsigned(.files_combined_size, combined_size, .parser, .request_body);
            } else {
                try self.addArgument(.body, name, part.body, source);
            }
        }
        try self.publishMultipartAnomalies(parsed.anomalies);
        if (parsed.strict_error) try self.setScalar(.multipart_strict_error, "1", .parser, .request_body);
    }

    /// Parse an XML body with the lenient zig-xml tokenizer, pinned to Coraza's
    /// XML body processor: every attribute value is collected under the XML
    /// collection key `//@*` and every non-blank text/CDATA run under `/*`
    /// (the two selectors OWASP CRS inspects). Character references are decoded.
    fn parseXmlBody(self: *Transaction, body: []const u8) TransactionError!void {
        const source: collections.Source = .{ .origin = .request_body, .offset = 0, .length = 0 };
        var reader = xml.Reader.init(self.waf.allocator, body);
        defer reader.deinit();
        var scratch: std.ArrayList(u8) = .empty;
        defer scratch.deinit(self.waf.allocator);
        var current_element: []const u8 = "";
        while (try reader.next()) |event| {
            switch (event) {
                .open => |element| {
                    current_element = xmlLocalName(element.name);
                    for (element.attributes) |attr| {
                        scratch.clearRetainingCapacity();
                        try xml.decodeInto(&scratch, self.waf.allocator, attr.value);
                        try self.collection_variables.add(.xml, "//@*", scratch.items, source);
                    }
                },
                .self_closing => |element| {
                    for (element.attributes) |attr| {
                        scratch.clearRetainingCapacity();
                        try xml.decodeInto(&scratch, self.waf.allocator, attr.value);
                        try self.collection_variables.add(.xml, "//@*", scratch.items, source);
                    }
                },
                .close => {
                    current_element = "";
                },
                .text => |raw| {
                    scratch.clearRetainingCapacity();
                    try xml.decodeInto(&scratch, self.waf.allocator, raw);
                    const trimmed = std.mem.trim(u8, scratch.items, " \t\r\n");
                    if (trimmed.len != 0) {
                        try self.collection_variables.add(.xml, "/*", trimmed, source);
                        if (self.waf.config.parse_xml_into_args and current_element.len != 0) {
                            try self.addArgument(.body, current_element, trimmed, source);
                        }
                    }
                },
                .cdata => |raw| {
                    // CDATA is literal — no entity decoding, matching Go's decoder.
                    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
                    if (trimmed.len != 0) {
                        try self.collection_variables.add(.xml, "/*", trimmed, source);
                        if (self.waf.config.parse_xml_into_args and current_element.len != 0) {
                            try self.addArgument(.body, current_element, trimmed, source);
                        }
                    }
                },
                else => {},
            }
        }
    }

    fn xmlLocalName(name: []const u8) []const u8 {
        if (std.mem.lastIndexOfScalar(u8, name, ':')) |colon| {
            if (colon + 1 < name.len) return name[colon + 1 ..];
        }
        return name;
    }

    pub fn addResponseHeader(self: *Transaction, name: []const u8, value: []const u8) TransactionError!void {
        try self.requireAny(&.{ .request_headers, .request_body });
        const added = try self.validateHeader(name, value, self.response_header_count, self.response_header_bytes);
        const name_source: collections.Source = .{
            .origin = .response_header,
            .offset = self.response_header_bytes,
            .length = name.len,
        };
        const value_source: collections.Source = .{
            .origin = .response_header,
            .offset = self.response_header_bytes + name.len + 2,
            .length = value.len,
        };
        try self.collection_variables.addPair(
            .{ .collection = .response_headers, .key = name, .value = value, .source = value_source },
            .{ .collection = .response_headers_names, .key = name, .value = name, .source = name_source },
        );
        if (std.ascii.eqlIgnoreCase(name, "content-type")) {
            try self.setScalar(.response_content_type, value, .response_header, .response_headers);
        }
        self.response_header_count += 1;
        self.response_header_bytes += added;
    }

    pub fn processResponseHeaders(self: *Transaction, status: u16, protocol: []const u8) TransactionError!void {
        try self.requireAny(&.{ .request_headers, .request_body });
        if (status < 100 or status > 599) return error.InvalidInterventionStatus;
        if (!validProtocol(protocol)) return error.InvalidProtocol;
        try self.setScalarUnsigned(.response_status, status, .response, .response_headers);
        try self.setScalarUnsigned(.status, status, .compatibility, .response_headers);
        try self.setScalar(.response_protocol, protocol, .response, .response_headers);
        const status_line = try std.fmt.allocPrint(self.waf.allocator, "{s} {d}", .{ protocol, status });
        defer self.waf.allocator.free(status_line);
        try self.setScalar(.status_line, status_line, .compatibility, .response_headers);
        self.phase_interrupted = false;
        self.lifecycle = .response_headers;
    }

    pub fn writeResponseBody(self: *Transaction, chunk: []const u8) TransactionError!void {
        try self.requireAny(&.{ .response_headers, .response_body_writing });
        if (chunk.len > self.waf.config.limits.max_response_body_bytes - self.response_body_bytes) {
            return error.ResponseBodyLimitExceeded;
        }
        if (self.control_state.response_body_access) {
            if (self.response_body_buffer == null) {
                self.response_body_buffer = request_buffer.Buffer.init(self.waf.allocator, .{
                    .in_memory_limit = self.waf.config.limits.max_response_body_bytes,
                    .total_limit = self.waf.config.limits.max_response_body_bytes,
                }, .reject, null) catch return error.ResponseBodyLimitExceeded;
            }
            self.response_body_buffer.?.write(chunk) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.ResponseBodyLimitExceeded,
            };
        }
        const next_body_bytes = self.response_body_bytes + chunk.len;
        try self.setScalarUnsigned(.response_content_length, next_body_bytes, .response, .response_body);
        self.response_body_bytes = next_body_bytes;
        self.lifecycle = .response_body_writing;
    }

    pub fn processResponseBody(self: *Transaction) TransactionError!void {
        try self.requireAny(&.{ .response_headers, .response_body_writing });
        if (self.scalar_variables.get(.response_content_length, .response_body) == null) {
            try self.setScalarUnsigned(.response_content_length, 0, .response, .response_body);
        }
        try self.setFlagIfMissing(.outbound_data_error, false, .response, .response_body);
        try self.setFlagIfMissing(.res_body_error, false, .response, .response_body);
        try self.setFlagIfMissing(.res_body_processor_error, false, .response, .response_body);
        if (self.response_body_buffer) |*buffer| {
            const body = buffer.inMemory();
            try self.setScalar(.response_body, body, .parser, .response_body);
            // The response body processor is opt-in via ctl:responseBodyProcessor
            // (no Content-Type auto-detection, matching Coraza). Prefer the ctl
            // override; a connector may instead publish RES_BODY_PROCESSOR
            // directly. JSON flattens into RESPONSE_ARGS with the same dotted
            // keys as the request side.
            const processor: ?[]const u8 = blk: {
                if (self.control_state.response_body_processor) |bp| {
                    // canonicalName is a static literal, so publishing it does not
                    // alias the scalar store being written.
                    const name = bp.canonicalName();
                    try self.setScalar(.res_body_processor, name, .parser, .response_body);
                    break :blk name;
                }
                // A connector may have published RES_BODY_PROCESSOR directly; use
                // it as-is without rewriting (that would alias its own storage).
                if (self.scalar_variables.get(.res_body_processor, .response_body)) |existing| break :blk existing.value;
                break :blk null;
            };
            if (processor) |name| {
                if (std.mem.eql(u8, name, "JSON")) {
                    try self.parseJsonBody(.response, body);
                }
            }
        }
        self.phase_interrupted = false;
        self.lifecycle = .response_body;
    }

    pub fn processLogging(self: *Transaction) TransactionError!void {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        if (self.lifecycle == .created or self.lifecycle == .connection or self.lifecycle == .logging) {
            return error.InvalidLifecycle;
        }
        _ = try self.flushPersistentCollections();
        self.phase_interrupted = false;
        self.lifecycle = .logging;
    }

    /// The audit-log format selected by `SecAuditLogFormat`, or the ModSecurity
    /// default (the native serial format) when the directive is absent. Lets a
    /// connector honor the configured format instead of hard-coding one.
    pub fn configuredAuditFormat(self: *const Transaction) audit.Format {
        const configuration = if (self.waf.directive_configuration) |*value| value else return .serial;
        const directive = configuration.latest(.sec_audit_log_format) orelse return .serial;
        var values = directive.values();
        const decoded = values.next() orelse return .serial;
        return switch (decoded.value) {
            .audit_log_format => |format| switch (format) {
                .native => .serial,
                .json => .json,
                .legacy_json => .legacy_json,
                .ocsf => .ocsf,
            },
            else => .serial,
        };
    }

    /// Serialize the audit record in the `SecAuditLogFormat`-configured format.
    pub fn serializeConfiguredAuditLog(self: *Transaction, allocator: std.mem.Allocator) TransactionError![]u8 {
        return self.serializeAuditLog(allocator, self.configuredAuditFormat());
    }

    /// Serialize this transaction's audit record in `format`, honoring the
    /// active SecAuditLogParts selection. The returned bytes are owned by the
    /// caller (freed with `allocator`); all intermediate snapshot state lives in
    /// a temporary arena.
    pub fn serializeAuditLog(self: *Transaction, allocator: std.mem.Allocator, format: audit.Format) TransactionError![]u8 {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const record = try self.buildAuditRecord(scratch);
        const parts: audit.Parts = .{ .bits = self.control_state.audit_parts.bits };
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        audit.write(&out, allocator, record, parts, format) catch return error.OutOfMemory;
        return out.toOwnedSlice(allocator);
    }

    /// Snapshot the audit-relevant facts into an AuditRecord, borrowing scalar
    /// and collection bytes (stable for the transaction's lifetime) and
    /// allocating the header and message slices into `arena`.
    fn buildAuditRecord(self: *Transaction, arena: std.mem.Allocator) TransactionError!audit.AuditRecord {
        const epoch_seconds: i64 = @intCast(@divTrunc(self.waf.now().unix_nanoseconds, std.time.ns_per_s));
        const unique_id = self.auditScalar(.unique_id) orelse "";
        return .{
            .boundary = if (unique_id.len != 0) unique_id else "zigwaf",
            .timestamp = epoch_seconds,
            .unique_id = unique_id,
            .client_ip = self.auditScalar(.remote_addr) orelse "",
            .client_port = self.auditNumber(u16, .remote_port),
            .server_ip = self.auditScalar(.server_addr) orelse "",
            .server_port = self.auditNumber(u16, .server_port),
            .method = self.auditScalar(.request_method) orelse "",
            .uri = self.auditScalar(.request_uri) orelse "",
            .http_version = self.auditHttpVersion(),
            .request_headers = try self.collectHeaders(arena, .request_headers, self.sanitise_request_headers.items),
            .request_body = try self.maskedRequestBody(arena),
            .response_status = self.auditNumber(u16, .response_status),
            .response_headers = try self.collectHeaders(arena, .response_headers, self.sanitise_response_headers.items),
            .response_body = self.auditScalar(.response_body),
            .messages = try self.collectAuditMessages(arena, unique_id),
            .is_interrupted = self.pending_intervention != null,
            .rule_engine = @tagName(self.control_state.rule_engine),
        };
    }

    /// Register a request header whose value is masked in the audit log,
    /// implementing ModSecurity's sanitiseRequestHeader.
    pub fn sanitiseRequestHeader(self: *Transaction, name: []const u8) TransactionError!void {
        try self.appendSanitiseTarget(&self.sanitise_request_headers, name);
    }

    /// Register a response header whose value is masked in the audit log,
    /// implementing ModSecurity's sanitiseResponseHeader.
    pub fn sanitiseResponseHeader(self: *Transaction, name: []const u8) TransactionError!void {
        try self.appendSanitiseTarget(&self.sanitise_response_headers, name);
    }

    /// Register an argument whose value is masked in the audited request body,
    /// implementing ModSecurity's sanitiseArg.
    pub fn sanitiseArg(self: *Transaction, name: []const u8) TransactionError!void {
        try self.appendSanitiseTarget(&self.sanitise_args, name);
    }

    fn appendSanitiseTarget(self: *Transaction, list: *std.ArrayList([]const u8), name: []const u8) TransactionError!void {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        const owned = try self.waf.allocator.dupe(u8, name);
        // registerSanitiseTarget takes ownership and frees on failure.
        try self.registerSanitiseTarget(list, owned);
    }

    /// Resolve a matched target name ("COLLECTION:key") to the sanitise list and
    /// key for sanitizeMatched. Returns null for collections that are not masked
    /// by name (only ARGS and request/response headers are supported).
    fn sanitiseListForMatched(self: *Transaction, matched_name: []const u8) ?struct { list: *std.ArrayList([]const u8), key: []const u8 } {
        const colon = std.mem.indexOfScalar(u8, matched_name, ':') orelse return null;
        const collection_name = matched_name[0..colon];
        const key = matched_name[colon + 1 ..];
        if (key.len == 0) return null;
        if (std.ascii.eqlIgnoreCase(collection_name, "REQUEST_HEADERS")) {
            return .{ .list = &self.sanitise_request_headers, .key = key };
        }
        if (std.ascii.eqlIgnoreCase(collection_name, "RESPONSE_HEADERS")) {
            return .{ .list = &self.sanitise_response_headers, .key = key };
        }
        if (std.ascii.eqlIgnoreCase(collection_name, "ARGS") or
            std.ascii.eqlIgnoreCase(collection_name, "ARGS_POST") or
            std.ascii.eqlIgnoreCase(collection_name, "ARGS_GET"))
        {
            return .{ .list = &self.sanitise_args, .key = key };
        }
        return null;
    }

    /// Append an already-owned header name to a sanitise list, taking ownership
    /// (freeing it if the bound is exceeded).
    fn registerSanitiseTarget(self: *Transaction, list: *std.ArrayList([]const u8), owned_name: []const u8) TransactionError!void {
        if (list.items.len >= self.waf.config.limits.max_header_count) {
            self.waf.allocator.free(owned_name);
            return error.CapacityExceeded;
        }
        list.append(self.waf.allocator, owned_name) catch |err| {
            self.waf.allocator.free(owned_name);
            return err;
        };
    }

    fn auditScalar(self: *Transaction, name: variables.Name) ?[]const u8 {
        const view = (self.scalar(name) catch return null) orelse return null;
        return view.value;
    }

    fn auditNumber(self: *Transaction, comptime T: type, name: variables.Name) T {
        const value = self.auditScalar(name) orelse return 0;
        return std.fmt.parseInt(T, value, 10) catch 0;
    }

    /// The HTTP version without the "HTTP/" prefix (ModSecurity's m_httpVersion).
    fn auditHttpVersion(self: *Transaction) []const u8 {
        const protocol = self.auditScalar(.request_protocol) orelse return "1.1";
        return if (std.mem.startsWith(u8, protocol, "HTTP/")) protocol["HTTP/".len..] else protocol;
    }

    fn collectHeaders(
        self: *Transaction,
        arena: std.mem.Allocator,
        name: collections.Name,
        sanitise: []const []const u8,
    ) TransactionError![]audit.Header {
        var list: std.ArrayList(audit.Header) = .empty;
        var iterator = (self.collection(name, .all) catch return &.{}) orelse return &.{};
        while (iterator.next() catch return list.toOwnedSlice(arena)) |view| {
            // Mask the value with same-length '*' when the header is sanitised,
            // matching ModSecurity's sanitise* actions.
            const value = if (sanitiseMatches(sanitise, view.key))
                try maskAudit(arena, view.value)
            else
                view.value;
            try list.append(arena, .{ .name = view.key, .value = value });
        }
        return list.toOwnedSlice(arena);
    }

    /// The request body with each sanitiseArg value masked. Each masked argument
    /// carries a request-body Source spanning its raw `key=value` segment; the
    /// value (everything after the first `=` in the segment) is overwritten with
    /// '*' in a copy, matching ModSecurity's sanitiseArg. Returns the borrowed
    /// body unchanged when nothing is sanitised.
    fn maskedRequestBody(self: *Transaction, arena: std.mem.Allocator) TransactionError!?[]const u8 {
        const body = self.auditScalar(.request_body) orelse return null;
        if (self.sanitise_args.items.len == 0 or body.len == 0) return body;
        const copy = try arena.dupe(u8, body);
        var iterator = (self.collection(.args_post, .all) catch return copy) orelse return copy;
        while (iterator.next() catch return copy) |view| {
            // ARGS names are case-sensitive.
            var matched = false;
            for (self.sanitise_args.items) |target| {
                if (std.mem.eql(u8, target, view.key)) {
                    matched = true;
                    break;
                }
            }
            if (!matched or view.source.origin != .request_body) continue;
            const start = view.source.offset;
            const end = start + view.source.length;
            if (end > copy.len or start > end) continue;
            const segment = copy[start..end];
            if (std.mem.indexOfScalar(u8, segment, '=')) |eq| {
                @memset(copy[start + eq + 1 .. end], '*');
            }
        }
        return copy;
    }

    /// Format one audit message per matched rule flagged for audit logging,
    /// pinned to ModSecurity's RuleMessage::log layout.
    fn collectAuditMessages(self: *Transaction, arena: std.mem.Allocator, unique_id: []const u8) TransactionError![][]const u8 {
        var list: std.ArrayList([]const u8) = .empty;
        for (self.match_intents.items) |intent| {
            if (!intent.audit_log) continue;
            var message: std.ArrayList(u8) = .empty;
            const disruptive = intent.disruptive != .pass and intent.disruptive != .allow;
            if (disruptive) {
                try auditAppend(&message, arena, "ModSecurity: Access denied with code {d}. ", .{intent.disruptive_status});
            } else {
                try message.appendSlice(arena, "ModSecurity: Warning. ");
            }
            if (intent.external_id) |id| try auditAppend(&message, arena, "[id \"{d}\"] ", .{id});
            if (intent.message) |text| try auditAppend(&message, arena, "[msg \"{s}\"] ", .{text});
            if (intent.log_data) |data| try auditAppend(&message, arena, "[data \"{s}\"] ", .{data});
            if (intent.severity) |severity| try auditAppend(&message, arena, "[severity \"{d}\"] ", .{severity});
            for (intent.tags) |tag| try auditAppend(&message, arena, "[tag \"{s}\"] ", .{tag});
            try auditAppend(&message, arena, "[unique_id \"{s}\"]", .{unique_id});
            try list.append(arena, try message.toOwnedSlice(arena));
        }
        return list.toOwnedSlice(arena);
    }

    /// How long rule evaluation took, and which rule was worst (#32).
    ///
    /// `measured` is false when `rule_timing` was off, so a caller can tell "nothing
    /// was slow" from "nobody was timing" — reporting an unmeasured zero as a
    /// measurement is how a dashboard comes to show a WAF that costs nothing.
    pub const RuleTiming = struct {
        measured: bool,
        total_nanoseconds: u64,
        slowest_nanoseconds: u64,
        slowest_rule_id: ?u32,
    };

    pub fn ruleTiming(self: *const Transaction) RuleTiming {
        return .{
            .measured = self.waf.config.rule_timing,
            .total_nanoseconds = self.rule_time_nanoseconds,
            .slowest_nanoseconds = self.slowest_rule_nanoseconds,
            .slowest_rule_id = self.slowest_rule_id,
        };
    }

    pub fn intervention(self: *const Transaction) TransactionError!?Intervention {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        return self.pending_intervention;
    }

    /// Execution-engine hook. Detection-only mode preserves the decision while
    /// marking it non-enforcing for connector policy.
    pub fn recordIntervention(
        self: *Transaction,
        action: Intervention.Action,
        status: u16,
        rule_id: ?u32,
    ) TransactionError!void {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        if (self.currentPhase() == null) return error.InvalidLifecycle;
        if (self.pending_intervention != null) return error.InterventionAlreadyRecorded;
        if (status < 100 or status > 599) return error.InvalidInterventionStatus;
        self.pending_intervention = .{
            .action = action,
            .status = status,
            .rule_id = rule_id,
            .enforced = self.control_state.rule_engine == .on,
        };
        if (self.control_state.rule_engine == .on) {
            self.phase_interrupted = true;
            self.transaction_terminated = action == .drop;
        }
    }

    pub fn currentPhase(self: *const Transaction) ?Phase {
        return switch (self.lifecycle) {
            .created, .connection, .deinitialized => null,
            .uri, .request_headers => .request_headers,
            .request_body_writing, .request_body => .request_body,
            .response_headers => .response_headers,
            .response_body_writing, .response_body => .response_body,
            .logging => .logging,
        };
    }

    pub fn isPhaseInterrupted(self: *const Transaction) bool {
        return self.phase_interrupted;
    }

    pub fn isTerminated(self: *const Transaction) bool {
        return self.transaction_terminated;
    }

    pub fn isLoggingFinalized(self: *const Transaction) bool {
        return self.lifecycle == .logging;
    }

    pub fn scalar(self: *Transaction, name: variables.Name) TransactionError!?variables.View {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        if (name == .duration) try self.updateDuration();
        const availability = self.currentAvailability() orelse return null;
        return self.scalar_variables.get(name, availability);
    }

    pub fn scalarBySecLangName(self: *Transaction, name: []const u8) TransactionError!?variables.View {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        if (variables.Name.parse(name)) |parsed| if (parsed == .duration) try self.updateDuration();
        const availability = self.currentAvailability() orelse return null;
        return self.scalar_variables.getBySecLangName(name, availability);
    }

    pub fn collection(self: *const Transaction, name: collections.Name, selector: collections.Selector) TransactionError!?collections.Iterator {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        const availability = self.currentAvailability() orelse return null;
        if (@backingInt(availability) < @backingInt(name.minimumAvailability())) return null;
        return self.collection_variables.select(name, selector);
    }

    /// The trace this transaction belongs to (#32): the incoming W3C trace context
    /// continued with a span of the WAF's own, or a fresh trace when the request
    /// carries no usable one.
    ///
    /// Resolved on demand rather than at transaction start, because most deployments
    /// do not trace and generating identifiers nobody reads is per-request work for
    /// nothing. The result is cached, so asking twice gives the same span — a WAF that
    /// reported two different spans for one decision would correlate to neither.
    ///
    /// The header comes from the client, so it is parsed strictly and discarded when
    /// malformed; `inherited` says which happened, since a span whose parent was
    /// discarded is a root span and must not claim a parent that will never arrive.
    pub fn traceContext(self: *Transaction) TransactionError!trace.Resolution {
        if (self.trace_resolution) |cached| return cached;
        const header = if (try self.collectionFirst(.request_headers, "traceparent")) |view| view.value else null;
        const resolved = trace.resolve(header, self.waf.io) catch |err| switch (err) {
            // Without a random source there are no identifiers to correlate by. That
            // is worth reporting rather than inventing a predictable id, which would
            // let one request's trace be attributed to another.
            error.RandomFailed => return error.RandomUnavailable,
            error.MalformedTraceparent => unreachable, // `resolve` never surfaces this
        };
        self.trace_resolution = resolved;
        return resolved;
    }

    pub fn collectionFirst(self: *const Transaction, name: collections.Name, key: []const u8) TransactionError!?collections.View {
        var iterator = (try self.collection(name, .{ .key = key })) orelse return null;
        return try iterator.next();
    }

    /// One resolved rule-target value: the concrete variable name it came from
    /// (e.g. an ARGS key) and its current value, both borrowed from the store.
    pub const ResolvedValue = struct {
        name: []const u8,
        value: []const u8,
    };

    /// Resolve a rule target — a SecLang variable name plus an optional key
    /// selector — to the values a rule operator runs against, allocating the
    /// result (and any count string) in `arena`. A scalar variable yields at
    /// most one value; a collection yields each matching entry. The count form
    /// (`&VAR`) yields a single decimal cardinality. Unknown variables and regex
    /// key selectors (not yet handled here) yield nothing. This is the
    /// target-resolution layer of the rule-execution engine.
    pub fn resolveTarget(
        self: *Transaction,
        arena: std.mem.Allocator,
        variable_name: []const u8,
        selector: ?[]const u8,
        count: bool,
    ) TransactionError![]ResolvedValue {
        var values: std.ArrayList(ResolvedValue) = .empty;

        if (variables.Name.parse(variable_name)) |scalar_name| {
            const view = try self.scalar(scalar_name);
            if (count) {
                try values.append(arena, .{ .name = variable_name, .value = if (view != null) "1" else "0" });
            } else if (view) |present| {
                try values.append(arena, .{ .name = variable_name, .value = present.value });
            }
            return values.toOwnedSlice(arena);
        }

        if (collections.Name.parse(variable_name)) |collection_name| {
            // A `/pattern/` selector is a regex over keys; a plain string is an
            // exact key; absent selects the whole collection.
            var compiled_selector: ?selectors.RegexSelector = null;
            defer if (compiled_selector) |*value| value.deinit();
            var selector_worker: ?selectors.RegexSelector.Worker = null;
            defer if (selector_worker) |*value| value.deinit();

            const chosen: collections.Selector = choose: {
                const sel = selector orelse break :choose .all;
                if (sel.len >= 2 and sel[0] == '/' and sel[sel.len - 1] == '/') {
                    compiled_selector = selectors.RegexSelector.compileWithCaseInsensitive(
                        self.waf.allocator,
                        sel[1 .. sel.len - 1],
                        collection_name.keyPolicy() == .ascii_insensitive,
                    ) catch break :choose .all;
                    selector_worker = compiled_selector.?.worker();
                    break :choose .{ .key_matcher = selector_worker.?.matcher() };
                }
                break :choose .{ .key = sel };
            };

            var matched: usize = 0;
            if (try self.collection(collection_name, chosen)) |initial| {
                var iterator = initial;
                while (try iterator.next()) |view| {
                    matched += 1;
                    if (!count) {
                        const qualified_name = if (collection_name == .matched_vars or collection_name == .matched_vars_names)
                            view.key
                        else
                            try std.fmt.allocPrint(arena, "{s}:{s}", .{ collection_name.secLangName(), view.key });
                        try values.append(arena, .{ .name = qualified_name, .value = view.value });
                    }
                }
            }
            if (count) {
                const text = try std.fmt.allocPrint(arena, "{d}", .{matched});
                try values.append(arena, .{ .name = variable_name, .value = text });
            }
            return values.toOwnedSlice(arena);
        }

        return values.toOwnedSlice(arena); // unknown variable
    }

    /// Evaluate every executable rule in `phase` against the current transaction
    /// state and apply the ones that match — the autonomous rule-execution loop
    /// a connector runs each phase. For each executable head the cursor yields,
    /// the whole chain is evaluated (all members must match); a fully-matched
    /// chain is applied as one atomic effect batch, and an enforced disruptive
    /// decision halts the phase. Per-rule scratch (compiled operators, resolved
    /// values) lives in an arena reset between rules to bound memory.
    pub fn evaluatePhase(self: *Transaction, allocator: std.mem.Allocator, phase: Phase) TransactionError!void {
        const plan = self.compiledPlan() orelse return;
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();

        const phase_number: u3 = @intCast(@backingInt(phase));
        self.debugPrint(.info, phase_number, null, "phase {d} evaluating {d} rule(s)", .{
            phase_number,
            plan.phase_rules[phase_number - 1].len,
        });

        var cursor = try PhaseCursor.init(self, phase);
        while (try cursor.next()) |head_id| {
            _ = arena.reset(.retain_capacity);
            const scratch = arena.allocator();
            const head_rule = plan.rules[@backingInt(head_id)];

            if (head_rule.chain_next == null) {
                const collect_all = !head_rule.unconditional and
                    head_rule.disruptive.kind == .pass and
                    head_rule.effects_count > 0;
                const started = self.timingStart();
                const hits = try self.evaluateRuleMatches(scratch, head_id, collect_all);
                self.recordRuleTiming(head_id, phase_number, started, hits.len != 0);
                for (hits) |ctx| {
                    if (self.match_intents.items.len >= self.waf.config.limits.max_match_intents) break;
                    const one = [_]MatchedRule{.{ .rule = head_id, .context = ctx }};
                    const outcome = try self.applyMatchedRulesInternal(&one, true, false);
                    if (self.isPhaseInterrupted() or outcome.skip_after_active or outcome.skip != 0) {
                        if (self.isPhaseInterrupted()) {
                            self.debugPrint(.notice, phase_number, self.externalRuleId(head_id), "phase {d} interrupted", .{phase_number});
                        }
                        break;
                    }
                }
                if (self.isPhaseInterrupted()) break;
                continue;
            }

            // Chained rule: clear MATCHED_VARS / MATCHED_VARS_NAMES, collect all
            // matching targets of the head rule, populate MATCHED_VARS, and for each
            // hit apply intermediate capture/setvar effects before evaluating chain_next.
            _ = self.collection_variables.remove(.matched_vars, .all) catch 0;
            _ = self.collection_variables.remove(.matched_vars_names, .all) catch 0;

            const started = self.timingStart();
            const head_hits = try self.evaluateRuleMatches(scratch, head_id, true);
            self.recordRuleTiming(head_id, phase_number, started, head_hits.len != 0);
            if (head_hits.len == 0) continue;

            const rule_source: collections.Source = .{ .origin = .rule, .offset = 0, .length = 0 };
            for (head_hits) |hctx| {
                if (hctx.name.len != 0) {
                    self.collection_variables.addPair(
                        .{ .collection = .matched_vars, .key = hctx.name, .value = hctx.value, .source = rule_source },
                        .{ .collection = .matched_vars_names, .key = hctx.name, .value = hctx.name, .source = rule_source },
                    ) catch {};
                }
            }

            var matches: std.ArrayList(MatchedRule) = .empty;
            for (head_hits) |head_ctx| {
                matches.clearRetainingCapacity();
                try matches.append(scratch, .{ .rule = head_id, .context = head_ctx });
                try self.applyIntermediateChainMember(head_id, head_ctx, plan);

                var member: ?compiled_plan.RuleId = head_rule.chain_next;
                var chain_matched = true;
                while (member) |rule_id| {
                    const m_started = self.timingStart();
                    const context = try self.evaluateRule(scratch, rule_id);
                    self.recordRuleTiming(rule_id, phase_number, m_started, context != null);
                    if (context == null) {
                        chain_matched = false;
                        break;
                    }
                    const m_ctx = context.?;
                    try matches.append(scratch, .{ .rule = rule_id, .context = m_ctx });
                    const m_rule = plan.rules[@backingInt(rule_id)];
                    if (m_rule.chain_next != null) {
                        try self.applyIntermediateChainMember(rule_id, m_ctx, plan);
                    }
                    member = m_rule.chain_next;
                }

                if (chain_matched and matches.items.len != 0) {
                    _ = try self.applyMatchedRulesInternal(matches.items, true, true);
                    if (self.isPhaseInterrupted()) {
                        self.debugPrint(.notice, phase_number, self.externalRuleId(head_id), "phase {d} interrupted", .{phase_number});
                    }
                    break;
                }
            }
            if (self.isPhaseInterrupted()) break;
        }
    }

    fn applyIntermediateChainMember(
        self: *Transaction,
        rule_id: compiled_plan.RuleId,
        context: MatchContext,
        plan: *const compiled_plan.Plan,
    ) TransactionError!void {
        const member = plan.rules[@backingInt(rule_id)];
        var batch: ShadowBatch = .{ .allocator = self.waf.allocator };
        defer batch.deinit();
        var scalar_batch: ScalarShadowBatch = .{ .allocator = self.waf.allocator };
        defer scalar_batch.deinit();
        const source: collections.Source = .{ .origin = .rule, .offset = 0, .length = 0 };

        if (context.name.len != 0) {
            try scalar_batch.putCopy(.matched_var_name, context.name, .rule, .request_headers);
            try scalar_batch.putCopy(.matched_var, context.value, .rule, .request_headers);
        }

        if (member.effects_start + member.effects_count <= plan.nondisruptive_effects.len) {
            for (plan.nondisruptive_effects[member.effects_start..][0..member.effects_count]) |effect| {
                switch (effect.kind) {
                    .capture => {
                        _ = try self.stageCaptures(&batch, context);
                    },
                    .setvar => {
                        const configured_collection = effect.collection orelse continue;
                        if (configured_collection.persistent()) continue;
                        const name = self.expandEffectTextStaged(effect.name orelse continue, &batch, &scalar_batch, plan) catch continue;
                        errdefer self.waf.allocator.free(name);
                        if (name.len == 0) {
                            self.waf.allocator.free(name);
                            continue;
                        }
                        const operation = effect.operation orelse {
                            self.waf.allocator.free(name);
                            continue;
                        };
                        const expanded_operand = if (effect.value) |value|
                            self.expandEffectTextStaged(value, &batch, &scalar_batch, plan) catch {
                                self.waf.allocator.free(name);
                                continue;
                            }
                        else
                            null;
                        defer if (expanded_operand) |value| self.waf.allocator.free(value);
                        const next = self.evaluateSetVar(&batch, .tx, name, operation, expanded_operand) catch {
                            self.waf.allocator.free(name);
                            continue;
                        };
                        errdefer if (next) |value| self.waf.allocator.free(value);
                        try batch.putOwned(.tx, name, next, source);
                    },
                    else => {},
                }
            }
        }

        if (batch.items.items.len != 0) {
            const keys = try self.waf.allocator.alloc(collections.Key, batch.items.items.len);
            defer self.waf.allocator.free(keys);
            var value_count: usize = 0;
            for (batch.items.items, keys) |item, *key| {
                key.* = .{ .collection = item.collection, .key = item.key };
                value_count += @intFromBool(item.value != null);
            }
            const values = try self.waf.allocator.alloc(collections.Value, value_count);
            defer self.waf.allocator.free(values);
            var vi: usize = 0;
            for (batch.items.items) |item| if (item.value) |val| {
                values[vi] = .{ .collection = item.collection, .key = item.key, .value = val, .source = item.source };
                vi += 1;
            };
            try self.collection_variables.replaceKeyGroups(keys, values);
        }
        if (scalar_batch.items.items.len != 0) {
            const scalar_values = try self.waf.allocator.alloc(variables.SetValue, scalar_batch.items.items.len);
            defer self.waf.allocator.free(scalar_values);
            for (scalar_batch.items.items, scalar_values) |item, *sv| sv.* = .{
                .name = item.name,
                .value = item.value,
                .origin = item.origin,
                .available_from = item.available_from,
            };
            var prepared = try self.scalar_variables.prepareBatch(
                scalar_values,
                self.waf.config.limits.max_scalar_value_bytes,
                self.waf.config.limits.max_scalar_storage_bytes,
            );
            defer prepared.deinit();
            self.scalar_variables.commitPreparedBatch(&prepared);
        }
    }

    /// The rule's `id:` as configured, for a diagnostic that an operator can match
    /// against their rule file. The internal index would be meaningless to them.
    fn externalRuleId(self: *const Transaction, rule_id: compiled_plan.RuleId) ?u32 {
        const plan = self.compiledPlan() orelse return null;
        const index: usize = @backingInt(rule_id);
        if (index >= plan.rules.len) return null;
        const external = plan.rules[index].external_id orelse return null;
        return std.math.cast(u32, external);
    }

    /// Read the clock only when someone asked for timings. Two clock reads per rule is
    /// a measurable cost across a full rule set, and paying it to compute a number no
    /// one consumes is the kind of overhead a WAF cannot justify.
    fn timingStart(self: *const Transaction) ?i96 {
        if (!self.waf.config.rule_timing) return null;
        return std.Io.Clock.now(.awake, self.waf.io).nanoseconds;
    }

    fn recordRuleTiming(
        self: *Transaction,
        rule_id: compiled_plan.RuleId,
        phase_number: u3,
        started: ?i96,
        matched: bool,
    ) void {
        const start = started orelse {
            // Timing is off, but a matched rule is still worth a record at detail: it
            // is the single most useful line in a debug log — which rules fired.
            if (matched) self.debugPrint(.detail, phase_number, self.externalRuleId(rule_id), "matched", .{});
            return;
        };
        const elapsed = std.Io.Clock.now(.awake, self.waf.io).nanoseconds - start;
        const nanoseconds: u64 = if (elapsed < 0) 0 else @intCast(elapsed);
        self.rule_time_nanoseconds += nanoseconds;
        if (nanoseconds > self.slowest_rule_nanoseconds) {
            self.slowest_rule_nanoseconds = nanoseconds;
            self.slowest_rule_id = self.externalRuleId(rule_id);
        }
        self.debugPrint(
            .detail,
            phase_number,
            self.externalRuleId(rule_id),
            "{s} in {d}ns",
            .{ if (matched) "matched" else "no match", nanoseconds },
        );
    }

    /// Record a formatted debug message, if a recorder is configured and its level
    /// permits it. Cheap when it is not: a null check and a comparison.
    fn debugPrint(
        self: *const Transaction,
        level: debug_log.Level,
        phase: ?u3,
        rule_id: ?u32,
        comptime format: []const u8,
        arguments: anytype,
    ) void {
        const recorder = self.waf.config.debug_log orelse return;
        recorder.print(level, phase, rule_id, format, arguments);
    }

    /// Evaluate one rule against the current transaction state, returning a
    /// MatchContext for the first matching (target-value × operator) or null.
    /// Ties the execution layers together: resolve each target to values, apply
    /// the rule's transformation pipeline, compile and run the operator (with
    /// `!@op` negation). The integration seam for a phase-evaluation loop and a
    /// connector's inspection hook. Chains, multiMatch checkpoints,
    /// macro-expanded operator arguments, and regex key selectors are handled by
    /// later slices; a negated target (exclusion form) is skipped here.
    pub fn evaluateRule(self: *Transaction, arena: std.mem.Allocator, rule_id: compiled_plan.RuleId) TransactionError!?MatchContext {
        const hits = try self.evaluateRuleMatches(arena, rule_id, false);
        return if (hits.len != 0) hits[0] else null;
    }

    fn isRuleTargetExcluded(
        self: *Transaction,
        rule_id: compiled_plan.RuleId,
        targets: []const compiled_plan.Target,
        plan: *const compiled_plan.Plan,
        variable_name: []const u8,
        resolved_name: []const u8,
    ) TransactionError!bool {
        const colon = std.mem.indexOfScalar(u8, resolved_name, ':');
        const res_col = if (colon) |c| resolved_name[0..c] else resolved_name;
        const res_key: ?[]const u8 = if (colon) |c| resolved_name[c + 1 ..] else null;
        const col_enum = collections.Name.parse(res_col) orelse collections.Name.parse(variable_name);
        const ci = if (col_enum) |ce| ce.keyPolicy() == .ascii_insensitive else true;

        for (targets) |neg| {
            if (neg.modifier != .negated) continue;
            const neg_col = plan.string(neg.collection) orelse continue;
            const col_matches = std.ascii.eqlIgnoreCase(neg_col, res_col) or
                std.ascii.eqlIgnoreCase(neg_col, variable_name);
            if (!col_matches) continue;
            const neg_sel = if (neg.selector) |sid| plan.string(sid) else null;
            if (neg_sel == null) return true;
            const key = res_key orelse continue;
            const sel = neg_sel.?;
            if (sel.len >= 2 and sel[0] == '/' and sel[sel.len - 1] == '/') {
                var compiled_sel = selectors.RegexSelector.compileWithCaseInsensitive(self.waf.allocator, sel[1 .. sel.len - 1], ci) catch continue;
                defer compiled_sel.deinit();
                var w = compiled_sel.worker();
                defer w.deinit();
                if (w.matcher().matches(key) catch false) return true;
            } else if (ci) {
                if (std.ascii.eqlIgnoreCase(sel, key)) return true;
            } else {
                if (std.mem.eql(u8, sel, key)) return true;
            }
        }
        if (self.target_exclusions.items.len != 0 or self.regex_target_exclusions.items.len != 0) {
            if (try self.targetExcluded(rule_id, resolved_name)) return true;
            if (try self.targetExcluded(rule_id, variable_name)) return true;
        }
        return false;
    }

    fn evaluateRuleMatches(
        self: *Transaction,
        arena: std.mem.Allocator,
        rule_id: compiled_plan.RuleId,
        collect_all: bool,
    ) TransactionError![]MatchContext {
        const plan = self.compiledPlan() orelse return &.{};
        const rule_index: usize = @backingInt(rule_id);
        if (rule_index >= plan.rules.len) return &.{};
        const rule = plan.rules[rule_index];

        var results: std.ArrayList(MatchContext) = .empty;

        // `SecAction` (and any operator-less rule) always matches: it carries no
        // target/operator, just actions to apply. Return an empty match context
        // so the effect machinery runs its setvar/ctl/disruptive/flow actions.
        if (rule.unconditional) {
            try results.append(arena, .{
                .name = "",
                .value = "",
                .source = .{ .origin = .rule, .offset = 0, .length = 0 },
                .captures = &.{},
            });
            return results.toOwnedSlice(arena);
        }

        const op_name = plan.string(rule.operator.name) orelse return &.{};
        const shared: ?*const runtime_operator.RuntimeOperator = if (rule_index < self.waf.operators.len)
            switch (self.waf.operators[rule_index]) {
                .compiled => |*operator| operator,
                .none => null,
            }
        else
            null;
        const op_param = if (shared != null) "" else self.expandEffectText(
            .{ .value = rule.operator.parameter, .macro = rule.operator.macro },
            arena,
        ) catch return &.{};
        const plugin_operator = if (self.waf.plugins) |registry| registry.findOperator(op_name) else null;
        var per_evaluation: ?runtime_operator.RuntimeOperator = null;
        defer if (per_evaluation) |*operator| operator.deinit();

        const transforms = plan.transformations[rule.transformations_start..][0..rule.transformations_count];
        const targets = plan.targets[rule.targets_start..][0..rule.targets_count];
        const negated = rule.operator.negated;
        const multi = rule.flow.multi_match;
        var has_negated_targets = false;
        for (targets) |t| {
            if (t.modifier == .negated) {
                has_negated_targets = true;
                break;
            }
        }
        const check_exclusions = has_negated_targets or
            self.target_exclusions.items.len != 0 or
            self.regex_target_exclusions.items.len != 0;

        for (targets) |target| {
            if (target.modifier == .negated) continue; // exclusion form
            const variable_name = plan.string(target.collection) orelse continue;
            const selector = if (target.selector) |sid| plan.string(sid) else null;
            const count = target.modifier == .count;
            const values = try self.resolveTarget(arena, variable_name, selector, count);
            for (values) |resolved| {
                if (!count and check_exclusions) {
                    if (try self.isRuleTargetExcluded(rule_id, targets, plan, variable_name, resolved.name)) continue;
                }
                if (transforms.len != 0 and multi) {
                    const operator = operatorFor(shared, &per_evaluation, arena, op_name, op_param) orelse return results.toOwnedSlice(arena);
                    const result = self.transformation_executor.applyPipeline(transforms, resolved.value, true) catch {
                        const hit = operator.match(resolved.value, .modsecurity);
                        if (hit.matched != negated) {
                            try results.append(arena, try matchContext(arena, resolved.name, resolved.value, hit.regex, hit.sqli, hit.identity));
                            if (!collect_all) return results.toOwnedSlice(arena);
                        }
                        continue;
                    };
                    var matched_this = false;
                    for (result.checkpoints) |checkpoint| {
                        const hit = operator.match(checkpoint.bytes, .modsecurity);
                        if (hit.matched != negated) {
                            try results.append(arena, try matchContext(arena, resolved.name, checkpoint.bytes, hit.regex, hit.sqli, hit.identity));
                            matched_this = true;
                            if (!collect_all) return results.toOwnedSlice(arena);
                            break;
                        }
                    }
                    if (!matched_this) {
                        const hit = operator.match(result.bytes, .modsecurity);
                        if (hit.matched != negated) {
                            try results.append(arena, try matchContext(arena, resolved.name, result.bytes, hit.regex, hit.sqli, hit.identity));
                            if (!collect_all) return results.toOwnedSlice(arena);
                        }
                    }
                } else {
                    const transformed = if (transforms.len == 0)
                        resolved.value
                    else transformed: {
                        const result = self.transformation_executor.applyPipeline(transforms, resolved.value, false) catch
                            break :transformed resolved.value;
                        break :transformed result.bytes;
                    };
                    const hit = if (plugin_operator) |provider|
                        self.matchThroughPlugin(provider, op_param, transformed)
                    else
                        (operatorFor(shared, &per_evaluation, arena, op_name, op_param) orelse return results.toOwnedSlice(arena))
                            .match(transformed, .modsecurity);
                    if (hit.matched != negated) {
                        try results.append(arena, try matchContext(arena, resolved.name, transformed, hit.regex, hit.sqli, hit.identity));
                        if (!collect_all) return results.toOwnedSlice(arena);
                    }
                }
            }
        }
        return results.toOwnedSlice(arena);
    }

    /// The operator a rule matches with: the WAF's shared one, or one compiled into
    /// the rule's scratch on first use. Null when the parameter does not compile,
    /// which leaves the rule unmatched.
    fn operatorFor(
        shared: ?*const runtime_operator.RuntimeOperator,
        per_evaluation: *?runtime_operator.RuntimeOperator,
        arena: std.mem.Allocator,
        name: []const u8,
        parameter: []const u8,
    ) ?*const runtime_operator.RuntimeOperator {
        if (shared) |operator| return operator;
        if (per_evaluation.* == null)
            per_evaluation.* = runtime_operator.RuntimeOperator.compile(arena, name, parameter) catch return null;
        return &per_evaluation.*.?;
    }

    /// Evaluate a host-provided operator, counting the times it could not answer.
    ///
    /// An unavailable plugin does not match, but it is not the same as a clean
    /// request: a GeoIP database that failed to load would otherwise show up as
    /// every request being from nowhere in particular. The count makes the
    /// unanswered question visible to the connector.
    fn matchThroughPlugin(
        self: *Transaction,
        provider: *const plugin.Operator,
        parameter: []const u8,
        input: []const u8,
    ) runtime_operator.RuntimeOperator.Match {
        return switch (provider.evaluate(parameter, input)) {
            .matched => |value| .{ .matched = value },
            .unavailable => blk: {
                self.plugin_unavailable_count += 1;
                break :blk .{ .matched = false };
            },
        };
    }

    /// How many times a plugin operator could not answer during this transaction.
    pub fn pluginUnavailableCount(self: *const Transaction) usize {
        return self.plugin_unavailable_count;
    }

    pub fn collectionTarget(self: *const Transaction, target: collections.Target, exclusions: []const collections.Target) TransactionError!?collections.TargetIterator {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        const availability = self.currentAvailability() orelse return null;
        if (@backingInt(availability) < @backingInt(target.collection.minimumAvailability())) return null;
        return self.collection_variables.selectTarget(target, exclusions);
    }

    pub fn collectionCount(self: *const Transaction, target: collections.Target, exclusions: []const collections.Target) TransactionError!?usize {
        if ((try self.collectionTarget(target, exclusions)) == null) return null;
        return try self.collection_variables.countTarget(target, exclusions);
    }

    pub fn addCollectionValue(
        self: *Transaction,
        name: collections.Name,
        key: []const u8,
        value: []const u8,
        source: collections.Source,
    ) TransactionError!void {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        try self.collection_variables.add(name, key, value, source);
    }

    pub fn addArgument(
        self: *Transaction,
        argument_origin: ArgumentOrigin,
        key: []const u8,
        value: []const u8,
        source: collections.Source,
    ) TransactionError!void {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        const mapping: struct {
            specific: collections.Name,
            names: collections.Name,
            availability: variables.Availability,
        } = switch (argument_origin) {
            .query => .{ .specific = .args_get, .names = .args_get_names, .availability = .request_headers },
            .body => .{ .specific = .args_post, .names = .args_post_names, .availability = .request_body },
            .path => .{ .specific = .args_path, .names = .args_names, .availability = .request_headers },
        };
        const values = [_]collections.Value{
            .{ .collection = mapping.specific, .key = key, .value = value, .source = source },
            .{ .collection = mapping.names, .key = key, .value = key, .source = source },
            .{ .collection = .args, .key = key, .value = value, .source = source },
            .{ .collection = .args_names, .key = key, .value = key, .source = source },
        };
        const added = std.math.add(usize, key.len, value.len) catch return error.CollectionSizeOverflow;
        const next_combined_size = std.math.add(usize, self.args_combined_size, added) catch return error.CollectionSizeOverflow;
        try self.collection_variables.addBatch(&values);
        self.args_combined_size = next_combined_size;
        try self.setScalarUnsigned(.args_combined_size, self.args_combined_size, .parser, mapping.availability);
    }

    pub fn addRequestCookie(self: *Transaction, key: []const u8, value: []const u8, source: collections.Source) TransactionError!void {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        try self.collection_variables.addPair(
            .{ .collection = .request_cookies, .key = key, .value = value, .source = source },
            .{ .collection = .request_cookies_names, .key = key, .value = key, .source = source },
        );
    }

    pub fn addFileMetadata(
        self: *Transaction,
        field: []const u8,
        original_name: []const u8,
        temporary_name: []const u8,
        size: u64,
        source: collections.Source,
    ) TransactionError!void {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        var size_buffer: [32]u8 = undefined;
        const size_text = std.fmt.bufPrint(&size_buffer, "{d}", .{size}) catch unreachable;
        const values = [_]collections.Value{
            .{ .collection = .files, .key = field, .value = temporary_name, .source = source },
            .{ .collection = .files_names, .key = field, .value = original_name, .source = source },
            .{ .collection = .files_sizes, .key = field, .value = size_text, .source = source },
            .{ .collection = .files_tmp_names, .key = field, .value = temporary_name, .source = source },
        };
        const next_combined_size = std.math.add(u64, self.files_combined_size, size) catch return error.CollectionSizeOverflow;
        try self.collection_variables.addBatch(&values);
        self.files_combined_size = next_combined_size;
        try self.setScalarUnsigned(.files_combined_size, self.files_combined_size, .parser, .request_body);
    }

    pub fn setCollectionValue(
        self: *Transaction,
        name: collections.Name,
        key: []const u8,
        value: []const u8,
        source: collections.Source,
    ) TransactionError!void {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        try self.collection_variables.set(name, key, value, source);
    }

    pub fn addTransactionCollectionValue(self: *Transaction, name: []const u8, delta: i64) TransactionError!void {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        const current = if (self.collection_variables.first(.tx, name)) |value|
            persistent.parseNumericOrZero(value.value)
        else
            0;
        const next = std.math.add(i64, current, delta) catch return error.CapacityExceeded;
        var value_buffer: [24]u8 = undefined;
        const value = std.fmt.bufPrint(&value_buffer, "{d}", .{next}) catch unreachable;
        try self.collection_variables.set(
            .tx,
            name,
            value,
            .{ .origin = .rule, .offset = 0, .length = value.len },
        );
    }

    pub fn initializePersistentCollection(
        self: *Transaction,
        namespace: persistent.Namespace,
        collection_key: []const u8,
    ) TransactionError!PersistentInitialization {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        const availability = self.currentAvailability() orelse return error.InvalidLifecycle;
        if (@backingInt(availability) < @backingInt(variables.Availability.request_headers)) return error.InvalidLifecycle;
        const session = &(self.persistent_session orelse return error.PersistentBackendNotConfigured);
        var snapshot = (session.initialize(namespace, collection_key, try self.persistentNow()) catch |err| {
            if (try self.handlePersistentFailure(err)) {
                self.markPersistentNamespaceFailedOpen(namespace);
                return .failed_open;
            }
            return err;
        }) orelse return .already_initialized;
        defer snapshot.deinit();
        errdefer session.cancelInitialization(namespace);

        var batch: std.ArrayList(collections.Value) = .empty;
        defer batch.deinit(self.waf.allocator);
        try batch.ensureTotalCapacity(self.waf.allocator, snapshot.values.items.len);
        for (snapshot.values.items) |value| batch.appendAssumeCapacity(.{
            .collection = namespace.collectionName(),
            .key = value.name,
            .value = value.value,
            .source = .{ .origin = .persistent, .offset = 0, .length = value.value.len },
        });
        try self.collection_variables.addBatch(batch.items);
        return .loaded;
    }

    pub fn setSessionCollection(self: *Transaction, session_id: []const u8) TransactionError!PersistentInitialization {
        const result = try self.initializePersistentCollection(.session, session_id);
        try self.setScalar(.session_id, session_id, .rule, .request_headers);
        return result;
    }

    pub fn setUserCollection(self: *Transaction, user_id: []const u8) TransactionError!PersistentInitialization {
        const result = try self.initializePersistentCollection(.user, user_id);
        try self.setScalar(.user_id, user_id, .rule, .request_headers);
        return result;
    }

    pub fn setResourceCollection(self: *Transaction, resource_id: []const u8) TransactionError!PersistentInitialization {
        const result = try self.initializePersistentCollection(.resource, resource_id);
        try self.setScalar(.resource, resource_id, .rule, .request_headers);
        return result;
    }

    pub fn setPersistentCollectionValue(
        self: *Transaction,
        namespace: persistent.Namespace,
        name: []const u8,
        value: []const u8,
    ) TransactionError!void {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        const session = &(self.persistent_session orelse return error.PersistentBackendNotConfigured);
        try session.set(namespace, name, value, null);
        self.collection_variables.set(
            namespace.collectionName(),
            name,
            value,
            .{ .origin = .rule, .offset = 0, .length = value.len },
        ) catch |err| {
            session.discardLastMutation(namespace);
            return err;
        };
    }

    pub fn addPersistentCollectionValue(
        self: *Transaction,
        namespace: persistent.Namespace,
        name: []const u8,
        delta: i64,
    ) TransactionError!void {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        const session = &(self.persistent_session orelse return error.PersistentBackendNotConfigured);
        const current = if (self.collection_variables.first(namespace.collectionName(), name)) |value|
            persistent.parseNumericOrZero(value.value)
        else
            0;
        const next = std.math.add(i64, current, delta) catch return error.CapacityExceeded;
        var value_buffer: [24]u8 = undefined;
        const value = std.fmt.bufPrint(&value_buffer, "{d}", .{next}) catch unreachable;
        try session.add(namespace, name, delta);
        self.collection_variables.set(
            namespace.collectionName(),
            name,
            value,
            .{ .origin = .rule, .offset = 0, .length = value.len },
        ) catch |err| {
            session.discardLastMutation(namespace);
            return err;
        };
    }

    pub fn removePersistentCollectionValue(self: *Transaction, namespace: persistent.Namespace, name: []const u8) TransactionError!void {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        const session = &(self.persistent_session orelse return error.PersistentBackendNotConfigured);
        try session.remove(namespace, name);
        _ = try self.collection_variables.remove(namespace.collectionName(), .{ .key = name });
    }

    pub fn expirePersistentCollectionValue(
        self: *Transaction,
        namespace: persistent.Namespace,
        name: []const u8,
        ttl_seconds: u32,
    ) TransactionError!void {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        const session = &(self.persistent_session orelse return error.PersistentBackendNotConfigured);
        const ttl_ns = std.math.mul(i64, @as(i64, ttl_seconds), std.time.ns_per_s) catch return error.PersistentTimestampOverflow;
        const expires_at_ns = std.math.add(i64, try self.persistentNow(), ttl_ns) catch return error.PersistentTimestampOverflow;
        try session.expire(namespace, name, expires_at_ns);
    }

    pub fn flushPersistentCollections(self: *Transaction) TransactionError!usize {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        const session = &(self.persistent_session orelse return 0);
        return session.flush(try self.persistentNow()) catch |err| {
            if (try self.handlePersistentFailure(err)) return 0;
            return err;
        };
    }

    pub fn lastPersistentFailure(self: *const Transaction) ?PersistentFailure {
        return self.last_persistent_failure;
    }

    pub fn matchIntentCount(self: *const Transaction) usize {
        return self.match_intents.items.len;
    }

    pub fn matchIntent(self: *const Transaction, id: MatchIntentId) ?MatchIntent {
        const index: usize = @backingInt(id);
        if (index >= self.match_intents.items.len) return null;
        return self.match_intents.items[index];
    }

    pub fn flowState(self: *const Transaction) FlowState {
        return self.flow_state;
    }

    pub fn controlState(self: *const Transaction) ControlState {
        return self.control_state;
    }

    pub fn ruleExcluded(self: *const Transaction, rule_id: compiled_plan.RuleId) bool {
        const plan = self.compiledPlan() orelse return false;
        const index: usize = @backingInt(rule_id);
        if (index >= plan.rules.len) return false;
        return self.ruleExcludedCompiled(plan, plan.rules[index]);
    }

    fn ruleExcludedCompiled(self: *const Transaction, plan: *const compiled_plan.Plan, rule: compiled_plan.Rule) bool {
        for (self.rule_exclusions.items) |exclusion| if (exclusionMatchesRule(plan, rule, exclusion)) return true;
        return false;
    }

    pub fn targetExcluded(self: *Transaction, rule_id: compiled_plan.RuleId, target: []const u8) TransactionError!bool {
        const plan = self.compiledPlan() orelse return false;
        const index: usize = @backingInt(rule_id);
        if (index >= plan.rules.len) return false;
        const rule = plan.rules[index];
        for (self.target_exclusions.items) |exclusion| {
            if (!std.ascii.eqlIgnoreCase(exclusion.target, target)) continue;
            if (exclusionMatchesRule(plan, rule, exclusion.selector)) return true;
        }
        const colon = std.mem.indexOfScalar(u8, target, ':') orelse return false;
        if (colon == 0 or colon + 1 == target.len) return false;
        const target_collection = target[0..colon];
        const key = target[colon + 1 ..];
        for (self.regex_target_exclusions.items) |*exclusion| {
            if (!std.ascii.eqlIgnoreCase(exclusion.collection, target_collection)) continue;
            if (!exclusionMatchesRule(plan, rule, exclusion.selector)) continue;
            if (try exclusion.worker.matcher().matches(key)) return true;
        }
        return false;
    }

    fn exclusionMatchesRule(plan: *const compiled_plan.Plan, rule: compiled_plan.Rule, exclusion: RuleExclusion) bool {
        return switch (exclusion) {
            .id => |range| if (rule.external_id) |external_id| {
                return range.contains(external_id);
            } else false,
            .tag => |excluded_tag| {
                if (rule.metadata.tags_start + rule.metadata.tags_count > plan.metadata_tags.len) return false;
                for (plan.metadata_tags[rule.metadata.tags_start..][0..rule.metadata.tags_count]) |tag| {
                    if (std.mem.eql(u8, plan.string(tag.value) orelse continue, excluded_tag)) return true;
                }
                return false;
            },
        };
    }

    pub fn removeCollectionValues(self: *Transaction, name: collections.Name, selector: collections.Selector) TransactionError!usize {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        return try self.collection_variables.remove(name, selector);
    }

    pub fn expandMacro(
        self: *Transaction,
        compiled: *const macros.Compiled,
        allocator: std.mem.Allocator,
    ) TransactionError![]u8 {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        try self.updateDuration();
        return compiled.expand(allocator, .{
            .context = self,
            .scalarFn = resolveMacroScalar,
            .collectionFn = resolveMacroCollection,
        }, self.waf.config.macro_missing_policy) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.MacroOutputTooLarge => return error.MacroOutputTooLarge,
        };
    }

    /// Expand a compiler-owned action subexpression without reparsing macro
    /// names on the request path. The caller owns the returned bytes.
    pub fn expandEffectText(
        self: *Transaction,
        text: compiled_plan.EffectText,
        allocator: std.mem.Allocator,
    ) TransactionError![]u8 {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        const plan = self.compiledPlan() orelse return error.MissingCompiledPlan;
        const source = plan.string(text.value) orelse return error.InvalidRuleReference;
        const program_id = text.macro orelse return allocator.dupe(u8, source);
        const program_index: usize = @backingInt(program_id);
        if (program_index >= plan.macro_programs.len) return error.InvalidRuleReference;
        const program = plan.macro_programs[program_index];
        if (program.tokens_start + program.tokens_count > plan.macro_tokens.len)
            return error.InvalidRuleReference;
        var output: std.ArrayList(u8) = .empty;
        errdefer output.deinit(allocator);
        for (plan.macro_tokens[program.tokens_start..][0..program.tokens_count]) |token| {
            if (token.source_start + token.source_length > source.len) return error.InvalidRuleReference;
            const raw = source[token.source_start..][0..token.source_length];
            const value = switch (token.kind) {
                .literal => raw,
                .scalar => if (token.scalar) |name|
                    resolveMacroScalar(self, name) orelse missingPlanMacro(raw, self.waf.config.macro_missing_policy)
                else
                    missingPlanMacro(raw, self.waf.config.macro_missing_policy),
                .collection => if (token.collection) |name|
                    resolveMacroCollection(self, name, if (token.key) |key| plan.string(key) else null) orelse
                        missingPlanMacro(raw, self.waf.config.macro_missing_policy)
                else
                    missingPlanMacro(raw, self.waf.config.macro_missing_policy),
            };
            if (value.len > self.waf.config.limits.max_scalar_value_bytes -| output.items.len)
                return error.MacroOutputTooLarge;
            try output.appendSlice(allocator, value);
        }
        return output.toOwnedSlice(allocator);
    }

    pub fn setIdentity(self: *Transaction, remote_user: []const u8, user_id: []const u8) TransactionError!void {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        try self.setScalar(.remote_user, remote_user, .connector, .request_headers);
        try self.setScalar(.user_id, user_id, .connector, .request_headers);
    }

    pub fn setServerName(self: *Transaction, server_name: []const u8) TransactionError!void {
        try self.requireBeforeRequestHeaders();
        try self.setScalar(.server_name, server_name, .connector, .request_headers);
    }

    pub fn setCompatibilityIdentity(
        self: *Transaction,
        session_id: []const u8,
        webapp_id: []const u8,
    ) TransactionError!void {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        try self.setScalar(.session_id, session_id, .connector, .request_headers);
        try self.setScalar(.webapp_id, webapp_id, .connector, .request_headers);
    }

    pub fn recordRequestBodyError(self: *Transaction, processor: []const u8, message: []const u8) TransactionError!void {
        try self.requireAny(&.{ .request_headers, .request_body_writing });
        if (processor.len != 0) try self.setScalar(.reqbody_processor, processor, .parser, .request_body);
        try self.setScalar(.reqbody_error, "1", .parser, .request_body);
        try self.setScalar(.reqbody_error_msg, message, .parser, .request_body);
        try self.setScalar(.reqbody_processor_error, "1", .parser, .request_body);
        try self.setScalar(.reqbody_processor_error_msg, message, .parser, .request_body);
    }

    pub fn recordResponseBodyError(self: *Transaction, processor: []const u8, message: []const u8) TransactionError!void {
        try self.requireAny(&.{ .response_headers, .response_body_writing });
        if (processor.len != 0) try self.setScalar(.res_body_processor, processor, .parser, .response_body);
        try self.setScalar(.res_body_error, "1", .parser, .response_body);
        try self.setScalar(.res_body_error_msg, message, .parser, .response_body);
        try self.setScalar(.res_body_processor_error, "1", .parser, .response_body);
        try self.setScalar(.res_body_processor_error_msg, message, .parser, .response_body);
    }

    pub fn recordRegexError(self: *Transaction, limits_exceeded: bool) TransactionError!void {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        try self.setScalar(.msc_pcre_error, "1", .compatibility, .request_headers);
        if (limits_exceeded) try self.setScalar(.msc_pcre_limits_exceeded, "1", .compatibility, .request_headers);
    }

    pub fn recordMatch(self: *Transaction, name: []const u8, value: []const u8, severity: u8) TransactionError!void {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        try self.collection_variables.addPair(
            .{ .collection = .matched_vars, .key = name, .value = value, .source = .{ .origin = .rule, .offset = 0, .length = value.len } },
            .{ .collection = .matched_vars_names, .key = name, .value = name, .source = .{ .origin = .rule, .offset = 0, .length = name.len } },
        );
        try self.setScalar(.matched_var_name, name, .rule, .request_headers);
        try self.setScalar(.matched_var, value, .rule, .request_headers);
        if (severity < self.highest_severity) {
            self.highest_severity = severity;
            try self.setScalarUnsigned(.highest_severity, severity, .rule, .request_headers);
        }
    }

    fn validateMatchContext(self: *const Transaction, context: MatchContext) TransactionError!void {
        // The empty context is the `SecAction`/unconditional-rule sentinel: no
        // matched variable, no captures — nothing to validate.
        if (context.name.len == 0 and context.value.len == 0 and context.captures.len == 0) return;
        if (context.name.len == 0 or context.name.len > self.waf.config.limits.max_match_name_bytes or
            context.value.len > self.waf.config.limits.max_match_value_bytes)
        {
            return error.InvalidMatchContext;
        }
        if (context.captures.len > self.waf.config.limits.max_captures) return error.TooManyCaptures;
        if (context.derived_captures.len > self.waf.config.limits.max_captures) return error.TooManyCaptures;
        // A derived capture is bounded like a matched value, since it is stored as
        // one and an operator is not a trusted source of unbounded text.
        for (context.derived_captures) |derived| {
            if (derived.len > self.waf.config.limits.max_match_value_bytes) return error.InvalidMatchContext;
        }
        _ = std.math.add(usize, context.source.offset, context.source.length) catch return error.InvalidMatchContext;
        for (context.captures) |maybe_range| if (maybe_range) |range| {
            if (range.start > range.end or range.end > context.value.len) return error.InvalidMatchContext;
            const offset = std.math.add(usize, context.source.offset, range.start) catch return error.InvalidMatchContext;
            _ = std.math.add(usize, offset, range.end - range.start) catch return error.InvalidMatchContext;
        };
    }

    fn validateMatchedChain(
        self: *const Transaction,
        plan: *const compiled_plan.Plan,
        matches: []const MatchedRule,
    ) TransactionError!void {
        if (matches.len == 0 or matches.len > plan.rules.len) return error.InvalidRuleChain;
        const head_id = matches[0].rule;
        const head_index: usize = @backingInt(head_id);
        if (head_index >= plan.rules.len) return error.InvalidRuleReference;
        if (plan.rules[head_index].chain_head != head_id) return error.InvalidRuleChain;

        var expected: ?compiled_plan.RuleId = head_id;
        for (matches) |matched| {
            if (expected == null or matched.rule != expected.?) return error.InvalidRuleChain;
            const index: usize = @backingInt(matched.rule);
            if (index >= plan.rules.len) return error.InvalidRuleReference;
            const rule = plan.rules[index];
            if (rule.chain_head != head_id) return error.InvalidRuleChain;
            try self.validateMatchContext(matched.context);
            expected = rule.chain_next;
        }
        if (expected != null) return error.InvalidRuleChain;
    }

    fn stageRuleProjection(
        self: *Transaction,
        batch: *ShadowBatch,
        rule_id: compiled_plan.RuleId,
        selected: compiled_plan.Rule,
        head: compiled_plan.Rule,
        plan: *const compiled_plan.Plan,
    ) TransactionError!RuleProjection {
        _ = self;
        const source: collections.Source = .{ .origin = .rule, .offset = 0, .length = 0 };
        const rule_keys = [_][]const u8{ "id", "rev", "msg", "logdata", "severity", "maturity", "accuracy", "ver" };
        for (rule_keys) |key| try batch.putCopy(.rule, key, null, source);
        var id_buffer: [24]u8 = undefined;
        var severity_buffer: [3]u8 = undefined;
        var maturity_buffer: [3]u8 = undefined;
        var accuracy_buffer: [3]u8 = undefined;
        if (head.external_id) |external_id| {
            const value = std.fmt.bufPrint(&id_buffer, "{d}", .{external_id}) catch unreachable;
            try batch.putCopy(.rule, "id", value, source);
        }
        const metadata = head.metadata;
        if (metadata.revision) |text| try batch.putCopy(.rule, "rev", plan.string(text.value).?, source);
        if (metadata.message) |text| try batch.putCopy(.rule, "msg", plan.string(text.value).?, source);
        if (metadata.log_data) |text| try batch.putCopy(.rule, "logdata", plan.string(text.value).?, source);
        if (metadata.severity) |severity| {
            const value = std.fmt.bufPrint(&severity_buffer, "{d}", .{@backingInt(severity)}) catch unreachable;
            try batch.putCopy(.rule, "severity", value, source);
        }
        if (metadata.maturity) |maturity| {
            const value = std.fmt.bufPrint(&maturity_buffer, "{d}", .{maturity}) catch unreachable;
            try batch.putCopy(.rule, "maturity", value, source);
        }
        if (metadata.accuracy) |accuracy| {
            const value = std.fmt.bufPrint(&accuracy_buffer, "{d}", .{accuracy}) catch unreachable;
            try batch.putCopy(.rule, "accuracy", value, source);
        }
        if (metadata.version) |text| try batch.putCopy(.rule, "ver", plan.string(text.value).?, source);
        return .{
            .rule = rule_id,
            .chain_head = selected.chain_head,
            .external_id = head.external_id,
            .severity = if (metadata.severity) |severity| @backingInt(severity) else null,
            .tags_count = metadata.tags_count,
        };
    }

    fn stageCaptures(self: *Transaction, batch: *ShadowBatch, context: MatchContext) TransactionError!usize {
        try self.validateMatchContext(context);
        const empty_source: collections.Source = .{ .origin = context.source.origin, .offset = context.source.offset, .length = 0 };
        for (capture_keys) |key| try batch.putCopy(.tx, key, null, empty_source);
        var count: usize = 0;
        // A derived capture (a `@detectSQLi` fingerprint) summarizes the match
        // rather than quoting it, so it has no range within the value and keeps the
        // matched value's source.
        for (context.derived_captures) |derived| {
            if (count == capture_keys.len) break;
            try batch.putCopy(.tx, capture_keys[count], derived, context.source);
            count += 1;
        }
        for (context.captures, 0..) |maybe_range, capture_index| {
            const range = maybe_range orelse continue;
            const offset = context.source.offset + range.start;
            const length = range.end - range.start;
            try batch.putCopy(
                .tx,
                capture_keys[capture_index],
                context.value[range.start..range.end],
                .{ .origin = context.source.origin, .offset = offset, .length = length },
            );
            count += 1;
        }
        return count;
    }

    fn prepareMatchIntent(
        self: *Transaction,
        rule_id: compiled_plan.RuleId,
        selected: compiled_plan.Rule,
        head: compiled_plan.Rule,
        context: MatchContext,
        outcome: LocalEffectOutcome,
        batch: *const ShadowBatch,
        scalar_batch: *const ScalarShadowBatch,
        plan: *const compiled_plan.Plan,
    ) TransactionError!PreparedMatchIntent {
        const metadata = head.metadata;
        if (metadata.tags_start + metadata.tags_count > plan.metadata_tags.len)
            return error.InvalidRuleReference;
        const limit = self.waf.config.limits.max_match_intent_bytes;
        var owned_bytes: usize = @sizeOf(MatchIntent);
        const tag_table_bytes = std.math.mul(usize, metadata.tags_count, @sizeOf([]const u8)) catch
            return error.MatchIntentStorageLimitExceeded;
        if (tag_table_bytes > limit -| owned_bytes) return error.MatchIntentStorageLimitExceeded;
        owned_bytes += tag_table_bytes;

        const message = if (metadata.message) |text|
            try self.expandEffectTextStaged(text, batch, scalar_batch, plan)
        else
            null;
        errdefer if (message) |value| self.waf.allocator.free(value);
        if (message) |value| {
            if (value.len > limit -| owned_bytes) return error.MatchIntentStorageLimitExceeded;
            owned_bytes += value.len;
        }
        const log_data = if (metadata.log_data) |text|
            try self.expandEffectTextStaged(text, batch, scalar_batch, plan)
        else
            null;
        errdefer if (log_data) |value| self.waf.allocator.free(value);
        if (log_data) |value| {
            if (value.len > limit -| owned_bytes) return error.MatchIntentStorageLimitExceeded;
            owned_bytes += value.len;
        }
        const disruptive_destination = if (head.disruptive.destination) |text|
            try self.expandEffectTextStaged(text, batch, scalar_batch, plan)
        else
            null;
        errdefer if (disruptive_destination) |value| self.waf.allocator.free(value);
        if (disruptive_destination) |value| {
            if (value.len == 0) return error.InvalidActionValue;
            if (value.len > limit -| owned_bytes) return error.MatchIntentStorageLimitExceeded;
            owned_bytes += value.len;
        }

        const tags = try self.waf.allocator.alloc([]const u8, metadata.tags_count);
        var initialized_tags: usize = 0;
        errdefer {
            for (tags[0..initialized_tags]) |value| self.waf.allocator.free(value);
            self.waf.allocator.free(tags);
        }
        for (plan.metadata_tags[metadata.tags_start..][0..metadata.tags_count], tags) |text, *destination| {
            const expanded = try self.expandEffectTextStaged(text, batch, scalar_batch, plan);
            errdefer self.waf.allocator.free(expanded);
            if (expanded.len > limit -| owned_bytes) return error.MatchIntentStorageLimitExceeded;
            owned_bytes += expanded.len;
            destination.* = expanded;
            initialized_tags += 1;
        }

        const matched_name = try self.waf.allocator.dupe(u8, context.name);
        errdefer self.waf.allocator.free(matched_name);
        if (matched_name.len > limit -| owned_bytes) return error.MatchIntentStorageLimitExceeded;
        owned_bytes += matched_name.len;
        const matched_value = try self.waf.allocator.dupe(u8, context.value);
        errdefer self.waf.allocator.free(matched_value);
        if (matched_value.len > limit -| owned_bytes) return error.MatchIntentStorageLimitExceeded;
        owned_bytes += matched_value.len;

        return .{
            .allocator = self.waf.allocator,
            .owned_bytes = owned_bytes,
            .value = .{
                .rule = rule_id,
                .chain_head = selected.chain_head,
                .external_id = head.external_id,
                .severity = if (metadata.severity) |severity| @backingInt(severity) else null,
                .message = message,
                .log_data = log_data,
                .tags = tags,
                .matched_name = matched_name,
                .matched_value = matched_value,
                .matched_source = context.source,
                .log = outcome.log,
                .audit_log = outcome.audit_log,
                .effects_applied = outcome.effects_applied,
                .captures_written = outcome.captures_written,
                .pending_persistent_effects = outcome.pending_persistent_effects,
                .disruptive = outcome.disruptive,
                .disruptive_status = outcome.disruptive_status,
                .disruptive_destination = disruptive_destination,
                .allow_scope = outcome.allow_scope,
                .decision_enforced = outcome.decision_enforced,
                .skip = outcome.skip,
                .skip_after_action = outcome.skip_after_action,
                .skip_after_active = outcome.skip_after_active,
                .skip_after_resume = outcome.skip_after_resume,
                .multi_match = outcome.multi_match,
                .controls_applied = outcome.controls_applied,
            },
        };
    }

    fn stageDuration(self: *Transaction, scalar_batch: *ScalarShadowBatch) TransactionError!void {
        const now = self.waf.now();
        const elapsed = @max(@as(i96, 0), now.awake_nanoseconds - self.started_awake_nanoseconds);
        const rendered = try std.fmt.allocPrint(self.waf.allocator, "{d}", .{@divTrunc(elapsed, std.time.ns_per_ms)});
        errdefer self.waf.allocator.free(rendered);
        try scalar_batch.putOwned(.duration, rendered, .timing, .request_headers);
    }

    fn expandEffectTextStaged(
        self: *Transaction,
        text: anytype,
        batch: *const ShadowBatch,
        scalar_batch: *const ScalarShadowBatch,
        plan: *const compiled_plan.Plan,
    ) TransactionError![]u8 {
        const source = plan.string(text.value) orelse return error.InvalidRuleReference;
        const program_id = text.macro orelse return self.waf.allocator.dupe(u8, source);
        const program_index: usize = @backingInt(program_id);
        if (program_index >= plan.macro_programs.len) return error.InvalidRuleReference;
        const program = plan.macro_programs[program_index];
        if (program.tokens_start + program.tokens_count > plan.macro_tokens.len) return error.InvalidRuleReference;
        try self.updateDuration();
        var output: std.ArrayList(u8) = .empty;
        errdefer output.deinit(self.waf.allocator);
        for (plan.macro_tokens[program.tokens_start..][0..program.tokens_count]) |token| {
            if (token.source_start + token.source_length > source.len) return error.InvalidRuleReference;
            const raw = source[token.source_start..][0..token.source_length];
            const value = switch (token.kind) {
                .literal => raw,
                .scalar => if (token.scalar) |name|
                    scalar_batch.get(name) orelse resolveMacroScalar(self, name) orelse
                        missingPlanMacro(raw, self.waf.config.macro_missing_policy)
                else
                    missingPlanMacro(raw, self.waf.config.macro_missing_policy),
                .collection => if (token.collection) |name| blk: {
                    const key = if (token.key) |key_id| plan.string(key_id) else null;
                    if (key) |selected_key| switch (batch.lookup(name, selected_key)) {
                        .value => |staged| break :blk staged,
                        .removed => break :blk missingPlanMacro(raw, self.waf.config.macro_missing_policy),
                        .missing => {},
                    } else if (batch.first(name)) |staged| break :blk staged;
                    break :blk resolveMacroCollection(self, name, key) orelse
                        missingPlanMacro(raw, self.waf.config.macro_missing_policy);
                } else missingPlanMacro(raw, self.waf.config.macro_missing_policy),
            };
            if (value.len > self.waf.config.limits.max_scalar_value_bytes -| output.items.len)
                return error.MacroOutputTooLarge;
            try output.appendSlice(self.waf.allocator, value);
        }
        return output.toOwnedSlice(self.waf.allocator);
    }

    fn initializePersistentStaged(
        self: *Transaction,
        batch: *ShadowBatch,
        namespace: persistent.Namespace,
        collection_key: []const u8,
    ) TransactionError!PersistentInitialization {
        if (self.persistentNamespaceFailedOpen(namespace)) return .failed_open;
        const session = &(self.persistent_session orelse return error.PersistentBackendNotConfigured);
        var snapshot = (session.initialize(namespace, collection_key, try self.persistentNow()) catch |err| {
            if (try self.handlePersistentFailure(err)) {
                self.markPersistentNamespaceFailedOpen(namespace);
                return .failed_open;
            }
            return err;
        }) orelse return .already_initialized;
        defer snapshot.deinit();

        const collection_name = namespace.collectionName();
        var existing = self.collection_variables.select(collection_name, .all);
        while (try existing.next()) |value| {
            try batch.putCopy(collection_name, value.key, null, value.source);
        }
        for (snapshot.values.items) |value| {
            try batch.putCopy(
                collection_name,
                value.name,
                value.value,
                .{ .origin = .persistent, .offset = 0, .length = value.value.len },
            );
        }
        return .loaded;
    }

    fn stagePersistentSetVar(
        self: *Transaction,
        namespace: persistent.Namespace,
        name: []const u8,
        operation: action_config.SetVarOperation,
        operand: ?[]const u8,
    ) TransactionError!void {
        const session = &(self.persistent_session orelse return error.PersistentBackendNotConfigured);
        switch (operation) {
            .set_one => try session.set(namespace, name, "1", null),
            .set => try session.set(namespace, name, operand orelse "", null),
            .remove => try session.remove(namespace, name),
            .add => try session.add(namespace, name, persistent.parseNumericOrZero(operand orelse "")),
            .subtract => try session.subtract(namespace, name, persistent.parseNumericOrZero(operand orelse "")),
        }
    }

    fn stagePersistentExpiry(
        self: *Transaction,
        namespace: persistent.Namespace,
        name: []const u8,
        ttl_seconds: u32,
    ) TransactionError!void {
        const session = &(self.persistent_session orelse return error.PersistentBackendNotConfigured);
        const ttl_ns = std.math.mul(i64, @as(i64, ttl_seconds), std.time.ns_per_s) catch
            return error.PersistentTimestampOverflow;
        const expires_at_ns = std.math.add(i64, try self.persistentNow(), ttl_ns) catch
            return error.PersistentTimestampOverflow;
        try session.expire(namespace, name, expires_at_ns);
    }

    fn persistentNamespaceFailedOpen(self: *const Transaction, namespace: persistent.Namespace) bool {
        const bit = @as(u8, 1) << @as(u3, @intCast(@backingInt(namespace)));
        return self.persistent_failed_open & bit != 0;
    }

    fn markPersistentNamespaceFailedOpen(self: *Transaction, namespace: persistent.Namespace) void {
        self.persistent_failed_open |= @as(u8, 1) << @as(u3, @intCast(@backingInt(namespace)));
    }

    fn evaluateSetVar(
        self: *Transaction,
        batch: *const ShadowBatch,
        collection_name: collections.Name,
        name: []const u8,
        operation: action_config.SetVarOperation,
        operand: ?[]const u8,
    ) TransactionError!?[]u8 {
        return switch (operation) {
            .set_one => try self.waf.allocator.dupe(u8, "1"),
            .set => try self.waf.allocator.dupe(u8, operand orelse ""),
            .remove => null,
            .add, .subtract => blk: {
                const current_text = switch (batch.lookup(collection_name, name)) {
                    .value => |value| value,
                    .removed => "",
                    .missing => if (self.collection_variables.first(collection_name, name)) |value| value.value else "",
                };
                const current = persistent.parseNumericOrZero(current_text);
                const delta = persistent.parseNumericOrZero(operand orelse "");
                const next = if (operation == .add)
                    std.math.add(i64, current, delta) catch return error.CapacityExceeded
                else
                    std.math.sub(i64, current, delta) catch return error.CapacityExceeded;
                break :blk try std.fmt.allocPrint(self.waf.allocator, "{d}", .{next});
            },
        };
    }

    pub fn deinit(self: *Transaction) void {
        if (self.lifecycle == .deinitialized) return;
        // Read the counters before anything is torn down: the lists they come from
        // are freed below, and reading them afterwards is reading freed memory.
        const retiring: metrics_mod.Snapshot = .{
            .rule_matches_total = self.match_intents.items.len,
            .interventions_total = if (self.pending_intervention != null) 1 else 0,
            .plugin_unavailable_total = self.plugin_unavailable_count,
            .body_processor_errors_total = self.body_processor_error_count,
        };
        if (self.persistent_session) |*session| session.deinit();
        for (self.match_intents.items) |*intent| deinitMatchIntent(self.waf.allocator, intent);
        self.match_intents.deinit(self.waf.allocator);
        self.match_intent_bytes = 0;
        deinitRuleExclusions(self.waf.allocator, &self.rule_exclusions);
        deinitTargetExclusions(self.waf.allocator, &self.target_exclusions);
        deinitRegexTargetExclusions(self.waf.allocator, &self.regex_target_exclusions);
        self.rule_exclusion_bytes = 0;
        deinitSanitiseTargets(self.waf.allocator, &self.sanitise_request_headers);
        deinitSanitiseTargets(self.waf.allocator, &self.sanitise_response_headers);
        deinitSanitiseTargets(self.waf.allocator, &self.sanitise_args);
        self.transformation_executor.deinit();
        if (self.request_body_buffer) |*buffer| buffer.deinit();
        if (self.response_body_buffer) |*buffer| buffer.deinit();
        self.scalar_variables.deinit();
        self.collection_variables.deinit();
        self.lifecycle = .deinitialized;
        // Roll this transaction's counters into the engine's totals as it retires,
        // so a scrape reads finished work and never has to walk live transactions.
        const waf = @constCast(self.waf);
        _ = waf.rule_matches.fetchAdd(retiring.rule_matches_total, .monotonic);
        _ = waf.interventions.fetchAdd(retiring.interventions_total, .monotonic);
        _ = waf.plugin_unavailable.fetchAdd(retiring.plugin_unavailable_total, .monotonic);
        _ = waf.body_processor_errors.fetchAdd(retiring.body_processor_errors_total, .monotonic);
        _ = waf.active_transactions.fetchSub(1, .release);
    }

    fn validateHeader(
        self: *Transaction,
        name: []const u8,
        value: []const u8,
        count: usize,
        bytes: usize,
    ) TransactionError!usize {
        if (!validToken(name) or containsLineBreak(value)) return error.InvalidHeader;
        if (count == self.waf.config.limits.max_header_count) return error.TooManyHeaders;
        const added = name.len + value.len;
        if (added > self.waf.config.limits.max_header_bytes - bytes) return error.HeadersTooLarge;
        return added;
    }

    fn require(self: *const Transaction, expected: Lifecycle) TransactionError!void {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        if (self.transaction_terminated) return error.TransactionTerminated;
        if (self.lifecycle != expected) return error.InvalidLifecycle;
    }

    fn requireAny(self: *const Transaction, expected: []const Lifecycle) TransactionError!void {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        if (self.transaction_terminated) return error.TransactionTerminated;
        for (expected) |candidate| if (self.lifecycle == candidate) return;
        return error.InvalidLifecycle;
    }

    fn currentAvailability(self: *const Transaction) ?variables.Availability {
        return switch (self.lifecycle) {
            .created, .deinitialized => null,
            .connection => .connection,
            .uri, .request_headers => .request_headers,
            .request_body_writing, .request_body => .request_body,
            .response_headers => .response_headers,
            .response_body_writing, .response_body => .response_body,
            .logging => .logging,
        };
    }

    fn initializeCompatibilityScalars(self: *Transaction) TransactionError!void {
        if (self.started_real_nanoseconds < 0) return error.ClockBeforeUnixEpoch;
        try self.setScalar(.remote_host, (self.scalar_variables.get(.remote_addr, .connection) orelse unreachable).value, .compatibility, .connection);
        try self.setScalar(.modsec_build, "zig-waf/0.0.0-dev", .compatibility, .request_headers);
        try self.setScalar(.msc_pcre_error, "0", .compatibility, .request_headers);
        try self.setScalar(.msc_pcre_limits_exceeded, "0", .compatibility, .request_headers);
        try self.setScalar(.urlencoded_error, "0", .parser, .request_headers);
        try self.setScalar(.highest_severity, "255", .rule, .request_headers);
        try self.setScalar(.duration, "0", .timing, .request_headers);

        var id_buffer: [64]u8 = undefined;
        const id = std.fmt.bufPrint(&id_buffer, "zigwaf-{x}-{x}", .{ self.started_real_nanoseconds, self.sequence }) catch unreachable;
        try self.setScalar(.unique_id, id, .engine, .request_headers);
        try self.setTimeScalars();
    }

    fn setTimeScalars(self: *Transaction) TransactionError!void {
        const seconds: u64 = @intCast(@divFloor(self.started_real_nanoseconds, std.time.ns_per_s));
        const epoch_seconds: std.time.epoch.EpochSeconds = .{ .secs = seconds };
        const day_seconds = epoch_seconds.getDaySeconds();
        const year_day = epoch_seconds.getEpochDay().calculateYearDay();
        const month_day = year_day.calculateMonthDay();
        const hour = day_seconds.getHoursIntoDay();
        const minute = day_seconds.getMinutesIntoHour();
        const second = day_seconds.getSecondsIntoMinute();
        var time_buffer: [8]u8 = undefined;
        const formatted_time = std.fmt.bufPrint(&time_buffer, "{d:0>2}:{d:0>2}:{d:0>2}", .{ hour, minute, second }) catch unreachable;
        try self.setScalar(.time, formatted_time, .timing, .request_headers);
        try self.setScalarUnsigned(.time_day, @as(u8, month_day.day_index) + 1, .timing, .request_headers);
        try self.setScalarUnsigned(.time_epoch, seconds, .timing, .request_headers);
        try self.setScalarUnsigned(.time_hour, hour, .timing, .request_headers);
        try self.setScalarUnsigned(.time_min, minute, .timing, .request_headers);
        try self.setScalarUnsigned(.time_mon, month_day.month.numeric(), .timing, .request_headers);
        try self.setScalarUnsigned(.time_sec, second, .timing, .request_headers);
        // POSIX/Go convention: Sunday=0. 1970-01-01 was Thursday (4).
        try self.setScalarUnsigned(.time_wday, (epoch_seconds.getEpochDay().day + 4) % 7, .timing, .request_headers);
        try self.setScalarUnsigned(.time_year, year_day.year, .timing, .request_headers);
    }

    fn updateDuration(self: *Transaction) TransactionError!void {
        const now = self.waf.now();
        const elapsed = @max(@as(i96, 0), now.awake_nanoseconds - self.started_awake_nanoseconds);
        try self.setScalarUnsigned(.duration, @divTrunc(elapsed, std.time.ns_per_ms), .timing, .request_headers);
    }

    fn persistentNow(self: *const Transaction) TransactionError!i64 {
        const now = self.waf.now().unix_nanoseconds;
        if (now < 0 or now > std.math.maxInt(i64)) return error.PersistentTimestampOverflow;
        return @intCast(now);
    }

    fn handlePersistentFailure(self: *Transaction, err: persistent.SessionError) TransactionError!bool {
        const failure: PersistentFailure = switch (err) {
            error.Unavailable => .unavailable,
            error.Timeout => .timeout,
            error.RetryLimitExceeded, error.Conflict => .conflict_exhausted,
            error.CorruptData => .corrupt_data,
            error.CapacityExceeded => .capacity_exceeded,
            else => return err,
        };
        self.last_persistent_failure = failure;
        return self.waf.config.persistent_failure_policy == .fail_open;
    }

    fn setFlagIfMissing(
        self: *Transaction,
        name: variables.Name,
        value: bool,
        origin: variables.Origin,
        available_from: variables.Availability,
    ) TransactionError!void {
        if (self.scalar_variables.get(name, available_from) == null) {
            try self.setScalar(name, if (value) "1" else "0", origin, available_from);
        }
    }

    fn requireBeforeRequestHeaders(self: *const Transaction) TransactionError!void {
        if (self.lifecycle == .deinitialized) return error.Deinitialized;
        if (self.lifecycle != .created and self.lifecycle != .connection and self.lifecycle != .uri) return error.InvalidLifecycle;
    }

    fn setScalar(
        self: *Transaction,
        name: variables.Name,
        value: []const u8,
        origin: variables.Origin,
        available_from: variables.Availability,
    ) TransactionError!void {
        try self.scalar_variables.set(
            name,
            value,
            origin,
            available_from,
            self.waf.config.limits.max_scalar_value_bytes,
            self.waf.config.limits.max_scalar_storage_bytes,
        );
    }

    fn setScalarUnsigned(
        self: *Transaction,
        name: variables.Name,
        value: anytype,
        origin: variables.Origin,
        available_from: variables.Availability,
    ) TransactionError!void {
        try self.scalar_variables.setUnsigned(
            name,
            value,
            origin,
            available_from,
            self.waf.config.limits.max_scalar_value_bytes,
            self.waf.config.limits.max_scalar_storage_bytes,
        );
    }
};

/// Allocation-free traversal of immutable chain heads for one active phase.
/// Flow state is read from the transaction after each matched rule commits, so
/// callers do not need to copy or mutate the compiled plan.
pub const PhaseCursor = struct {
    transaction: *Transaction,
    phase: Phase,
    index: usize = 0,

    pub fn init(transaction: *Transaction, phase: Phase) TransactionError!PhaseCursor {
        if (transaction.lifecycle == .deinitialized) return error.Deinitialized;
        if (transaction.currentPhase() != phase) return error.InvalidLifecycle;
        if (transaction.compiledPlan() == null) return error.MissingCompiledPlan;
        return .{ .transaction = transaction, .phase = phase };
    }

    pub fn next(self: *PhaseCursor) TransactionError!?compiled_plan.RuleId {
        if (self.transaction.lifecycle == .deinitialized) return error.Deinitialized;
        if (self.transaction.currentPhase() != self.phase) return error.InvalidLifecycle;
        if (self.phase != .logging and
            (self.transaction.control_state.rule_engine == .off or
                self.transaction.transaction_terminated or
                self.transaction.phase_interrupted or
                self.allowSuppressesPhase()))
        {
            return null;
        }
        const plan = self.transaction.compiledPlan() orelse return error.MissingCompiledPlan;
        const rules = plan.phaseRules(@backingInt(self.phase));
        if (self.transaction.flow_state.phase == self.phase and self.transaction.flow_state.skip_after_active) {
            const resume_rule = self.transaction.flow_state.skip_after_resume;
            self.transaction.flow_state.skip_after_active = false;
            self.transaction.flow_state.skip_after_resume = null;
            if (resume_rule) |rule_id| {
                var found = false;
                while (self.index < rules.len) : (self.index += 1) {
                    if (rules[self.index] != rule_id) continue;
                    found = true;
                    break;
                }
                if (!found) return error.InvalidRuleReference;
            } else {
                self.index = rules.len;
            }
        }
        if (self.transaction.flow_state.phase == self.phase and self.transaction.flow_state.skip != 0) {
            var remaining = self.transaction.flow_state.skip;
            self.transaction.flow_state.skip = 0;
            while (self.index < rules.len and remaining != 0) {
                const candidate = plan.rules[@backingInt(rules[self.index])];
                self.index += 1;
                if (candidate.removed_by == null and !self.transaction.ruleExcludedCompiled(plan, candidate)) remaining -= 1;
            }
        }
        while (self.index < rules.len) {
            const rule_id = rules[self.index];
            self.index += 1;
            const candidate = plan.rules[@backingInt(rule_id)];
            if (candidate.removed_by != null or self.transaction.ruleExcludedCompiled(plan, candidate)) continue;
            return rule_id;
        }
        return null;
    }

    fn allowSuppressesPhase(self: *const PhaseCursor) bool {
        const flow = self.transaction.flow_state;
        const scope = flow.allow_scope orelse return false;
        return switch (scope) {
            .transaction => true,
            .request => self.phase == .request_headers or self.phase == .request_body,
            .phase => flow.phase == self.phase,
        };
    }
};

fn lock(mutex: *std.atomic.Mutex) void {
    while (!mutex.tryLock()) std.atomic.spinLoopHint();
}

fn validAddress(address: []const u8) bool {
    if (address.len == 0 or address.len > 255) return false;
    return !containsLineBreak(address) and std.mem.indexOfScalar(u8, address, 0) == null;
}

/// Build a MatchContext, copying the matched value into `arena` so it survives
/// the transformation executor's buffer being reused, and translating any regex
/// capture strings into byte ranges over that value (so a `capture` rule can
/// stage TX.0..TX.N). Capture strings borrow `value`; ranges are computed
/// against it and remain valid over the identical `arena` copy.
fn matchContext(
    arena: std.mem.Allocator,
    name: []const u8,
    value: []const u8,
    regex: ?operators.RegexOutcome,
    sqli: ?operators.SqlInjection.Match,
    identity: ?[]const u8,
) std.mem.Allocator.Error!MatchContext {
    const owned = try arena.dupe(u8, value);
    var derived: []const []const u8 = &.{};
    // `@verifyCC` and friends store the verified candidate in TX.0 for a capturing
    // rule (ModSecurity 3.0.16 src/operators/verify_cc.cc). It is a substring of the
    // value, but which substring is decided by the operator, so it travels the same
    // derived-capture path rather than a range the caller would have to recompute.
    if (identity) |candidate| {
        const owned_candidate = try arena.dupe(u8, candidate);
        const slots = try arena.alloc([]const u8, 1);
        slots[0] = owned_candidate;
        derived = slots;
    }
    // ModSecurity 3.0.16 stores libinjection's fingerprint in TX.0 for a capturing
    // `@detectSQLi` (src/operators/detect_sqli.cc). The bytes are copied into the
    // arena because the detector's result is held by value on the caller's stack.
    if (sqli) |detected| if (detected.matched and detected.fingerprint_len != 0) {
        const fingerprint = try arena.dupe(u8, detected.fingerprintBytes());
        const slots = try arena.alloc([]const u8, 1);
        slots[0] = fingerprint;
        derived = slots;
    };
    var captures: []const ?CaptureRange = &.{};
    if (regex) |outcome| if (outcome.capture_count != 0) {
        const ranges = try arena.alloc(?CaptureRange, outcome.capture_count);
        const base = @intFromPtr(value.ptr);
        for (0..outcome.capture_count) |index| {
            ranges[index] = null;
            if (!outcome.captures_present[index]) continue;
            const capture = outcome.captures[index];
            const capture_addr = @intFromPtr(capture.ptr);
            // Only a capture that borrows `value` maps to a byte range in it.
            if (capture_addr >= base and capture_addr + capture.len <= base + value.len) {
                const start = capture_addr - base;
                ranges[index] = .{ .start = start, .end = start + capture.len };
            }
        }
        captures = ranges;
    };
    return .{
        .name = name,
        .value = owned,
        .source = .{ .origin = .rule, .offset = 0, .length = owned.len },
        .captures = captures,
        .derived_captures = derived,
    };
}

/// Append a formatted fragment to an audit-message buffer using `arena`.
/// The text a scalar JSON token carries. Literals render as they do in the value
/// tree (`null` as the empty string, booleans as their words) so streaming and the
/// previous tree-based flattening publish identical arguments.
fn jsonTokenText(token: std.json.Token) ?[]const u8 {
    return switch (token) {
        .string, .allocated_string => |text| text,
        .number, .allocated_number => |text| text,
        .true => "true",
        .false => "false",
        .null => "",
        else => null,
    };
}

fn auditAppend(list: *std.ArrayList(u8), arena: std.mem.Allocator, comptime fmt: []const u8, args: anytype) std.mem.Allocator.Error!void {
    const rendered = try std.fmt.allocPrint(arena, fmt, args);
    try list.appendSlice(arena, rendered);
}

fn deinitSanitiseTargets(allocator: std.mem.Allocator, list: *std.ArrayList([]const u8)) void {
    for (list.items) |name| allocator.free(name);
    list.deinit(allocator);
}

fn sanitiseMatches(sanitise: []const []const u8, name: []const u8) bool {
    for (sanitise) |target| {
        if (std.ascii.eqlIgnoreCase(target, name)) return true;
    }
    return false;
}

/// A same-length run of '*', ModSecurity's audit sanitisation mask.
fn maskAudit(arena: std.mem.Allocator, value: []const u8) std.mem.Allocator.Error![]const u8 {
    const masked = try arena.alloc(u8, value.len);
    @memset(masked, '*');
    return masked;
}

fn validProtocol(protocol: []const u8) bool {
    return std.mem.eql(u8, protocol, "HTTP/1.0") or
        std.mem.eql(u8, protocol, "HTTP/1.1") or
        std.mem.eql(u8, protocol, "HTTP/2") or
        std.mem.eql(u8, protocol, "HTTP/2.0");
}

fn validToken(token: []const u8) bool {
    if (token.len == 0) return false;
    for (token) |byte| {
        if (byte <= 0x20 or byte >= 0x7f or switch (byte) {
            '(', ')', '<', '>', '@', ',', ';', ':', '\\', '"', '/', '[', ']', '?', '=', '{', '}' => true,
            else => false,
        }) return false;
    }
    return true;
}

fn validEnvironmentName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |byte| {
        if (byte == 0 or byte == '=' or byte == '\r' or byte == '\n') return false;
    }
    return true;
}

fn effectCollectionName(name: action_config.Collection) collections.Name {
    return switch (name) {
        .tx => .tx,
        .ip => .ip,
        .session => .session,
        .user => .user,
        .global => .global,
        .resource => .resource,
    };
}

fn persistentNamespace(name: action_config.Collection) ?persistent.Namespace {
    return switch (name) {
        .tx => null,
        .ip => .ip,
        .session => .session,
        .user => .user,
        .global => .global,
        .resource => .resource,
    };
}

fn bindingScalar(namespace: persistent.Namespace) variables.Name {
    return switch (namespace) {
        .session => .session_id,
        .user => .user_id,
        .resource => .resource,
        .ip, .global => unreachable,
    };
}

fn containsLineBreak(value: []const u8) bool {
    return std.mem.indexOfAny(u8, value, "\r\n\x00") != null;
}

fn startsWithIgnoreCase(value: []const u8, prefix: []const u8) bool {
    return value.len >= prefix.len and std.ascii.eqlIgnoreCase(value[0..prefix.len], prefix);
}

fn hostWithoutPort(value: []const u8) []const u8 {
    if (value.len == 0) return value;
    if (value[0] == '[') {
        const close = std.mem.indexOfScalar(u8, value, ']') orelse return value;
        return value[1..close];
    }
    const first_colon = std.mem.indexOfScalar(u8, value, ':') orelse return value;
    if (std.mem.indexOfScalarPos(u8, value, first_colon + 1, ':') != null) return value;
    return value[0..first_colon];
}

fn resolveMacroScalar(context: *anyopaque, name: variables.Name) ?[]const u8 {
    const transaction: *Transaction = @ptrCast(@alignCast(context));
    const availability = transaction.currentAvailability() orelse return null;
    return (transaction.scalar_variables.get(name, availability) orelse return null).value;
}

fn resolveMacroCollection(context: *anyopaque, name: collections.Name, key: ?[]const u8) ?[]const u8 {
    const transaction: *Transaction = @ptrCast(@alignCast(context));
    const availability = transaction.currentAvailability() orelse return null;
    if (@backingInt(availability) < @backingInt(name.minimumAvailability())) return null;
    const found = if (key) |selected_key|
        transaction.collection_variables.first(name, selected_key)
    else
        transaction.collection_variables.firstAny(name);
    return (found orelse return null).value;
}

fn missingPlanMacro(raw: []const u8, policy: macros.MissingPolicy) []const u8 {
    return switch (policy) {
        .empty => "",
        .expression => if (raw.len >= 3 and std.mem.startsWith(u8, raw, "%{") and raw[raw.len - 1] == '}')
            raw[2 .. raw.len - 1]
        else
            raw,
    };
}

const ReloadWorker = struct {
    runtime: *Runtime,
    pinned: *std.atomic.Value(usize),
    release: *std.atomic.Value(bool),
    failures: *std.atomic.Value(usize),

    fn run(self: *ReloadWorker) void {
        var pinned_tx = self.runtime.newTransaction() catch {
            _ = self.failures.fetchAdd(1, .monotonic);
            return;
        };
        _ = self.pinned.fetchAdd(1, .release);
        while (!self.release.load(.acquire)) std.atomic.spinLoopHint();
        pinned_tx.deinit();

        for (0..500) |_| {
            var tx = self.runtime.newTransaction() catch {
                _ = self.failures.fetchAdd(1, .monotonic);
                return;
            };
            tx.deinit();
        }
    }
};

const TestClock = struct {
    unix_nanoseconds: i96,
    awake_nanoseconds: i96,

    fn now(context: *anyopaque) ClockSample {
        const self: *TestClock = @ptrCast(@alignCast(context));
        return .{
            .unix_nanoseconds = self.unix_nanoseconds,
            .awake_nanoseconds = self.awake_nanoseconds,
        };
    }
};

const UnavailablePersistence = struct {
    context: u8 = 0,

    fn backend(self: *UnavailablePersistence) persistent.Backend {
        return .{
            .context = &self.context,
            .loadFn = load,
            .commitFn = commit,
            .cleanupFn = cleanup,
        };
    }

    fn load(
        _: *anyopaque,
        _: std.mem.Allocator,
        _: persistent.Namespace,
        _: []const u8,
        _: i64,
        _: persistent.Limits,
    ) persistent.BackendError!persistent.Snapshot {
        return error.Unavailable;
    }

    fn commit(_: *anyopaque, _: persistent.CommitRequest) persistent.BackendError!u64 {
        return error.Unavailable;
    }

    fn cleanup(_: *anyopaque, _: i64, _: persistent.CleanupBudget) persistent.BackendError!persistent.CleanupResult {
        return error.Unavailable;
    }
};

test "executes the complete connector lifecycle" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();

    var tx = waf.newTransaction();
    try tx.processConnection("127.0.0.1", 12345, "127.0.0.1", 443);
    try std.testing.expect(tx.currentPhase() == null);
    try tx.processUri("/login", "POST", "HTTP/1.1");
    try std.testing.expectEqual(Phase.request_headers, tx.currentPhase().?);
    try tx.addRequestHeader("content-type", "application/json");
    try tx.processRequestHeaders();
    try tx.writeRequestBody("{\"user\":");
    try tx.writeRequestBody("\"alice\"}");
    try tx.processRequestBody();
    try tx.addResponseHeader("content-type", "application/json");
    try tx.processResponseHeaders(200, "HTTP/1.1");
    try tx.writeResponseBody("{\"ok\":true}");
    try tx.processResponseBody();
    try tx.processLogging();
    try std.testing.expectEqual(Phase.logging, tx.currentPhase().?);
    tx.deinit();
    try waf.deinit();
}

test "uses the five stable SecLang phase numbers" {
    try std.testing.expectEqual(@as(u8, 1), @backingInt(Phase.request_headers));
    try std.testing.expectEqual(@as(u8, 2), @backingInt(Phase.request_body));
    try std.testing.expectEqual(@as(u8, 3), @backingInt(Phase.response_headers));
    try std.testing.expectEqual(@as(u8, 4), @backingInt(Phase.response_body));
    try std.testing.expectEqual(@as(u8, 5), @backingInt(Phase.logging));
}

test "rejects invalid phase order and use after deinit" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    var tx = waf.newTransaction();
    try std.testing.expectError(error.InvalidLifecycle, tx.processRequestHeaders());
    tx.deinit();
    try std.testing.expectError(error.Deinitialized, tx.intervention());
    try waf.deinit();
}

test "enforces header and body limits before counters overflow" {
    var builder = Builder.init(std.testing.allocator);
    builder.setLimits(.{
        .max_header_count = 1,
        .max_header_bytes = 8,
        .max_request_body_bytes = 4,
        .max_response_body_bytes = 4,
    });
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();

    try tx.processConnection("::1", 1234, "::1", 8080);
    try tx.processUri("/", "POST", "HTTP/2");
    try tx.addRequestHeader("x", "1234567");
    try std.testing.expectError(error.TooManyHeaders, tx.addRequestHeader("y", "1"));
    try tx.processRequestHeaders();
    try tx.writeRequestBody("1234");
    try std.testing.expectError(error.RequestBodyLimitExceeded, tx.writeRequestBody("5"));
}

test "prevents WAF destruction while transactions are active" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    var first = waf.newTransaction();
    var second = waf.newTransaction();
    try std.testing.expectEqual(@as(usize, 2), waf.activeTransactionCount());
    try std.testing.expectError(error.TransactionsActive, waf.deinit());
    first.deinit();
    second.deinit();
    try waf.deinit();
}

test "detection-only interventions are visible but not enforced" {
    var builder = Builder.init(std.testing.allocator);
    builder.setMode(.detection_only);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();

    try tx.processConnection("127.0.0.1", 12345, "127.0.0.1", 443);
    try tx.processUri("/", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    try tx.recordIntervention(.deny, 403, 941100);
    const pending = (try tx.intervention()).?;
    try std.testing.expectEqual(Intervention.Action.deny, pending.action);
    try std.testing.expect(!pending.enforced);
    try std.testing.expect(!tx.isPhaseInterrupted());
    try std.testing.expect(!tx.isTerminated());
}

test "enabled interventions interrupt a phase and logging finalizes once" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();

    try tx.processConnection("127.0.0.1", 12345, "127.0.0.1", 443);
    try tx.processUri("/", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    try tx.recordIntervention(.deny, 403, 1001);
    try std.testing.expect(tx.isPhaseInterrupted());
    try std.testing.expect(!tx.isTerminated());
    try std.testing.expectError(error.InterventionAlreadyRecorded, tx.recordIntervention(.deny, 404, 1002));

    try tx.processResponseHeaders(403, "HTTP/1.1");
    try std.testing.expect(!tx.isPhaseInterrupted());
    try tx.processLogging();
    try std.testing.expect(tx.isLoggingFinalized());
    try std.testing.expectError(error.InvalidLifecycle, tx.processLogging());
}

test "drop terminates inspection but still permits logging finalization" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();

    try tx.processConnection("127.0.0.1", 12345, "127.0.0.1", 443);
    try tx.processUri("/", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    try tx.recordIntervention(.drop, 403, 1001);
    try std.testing.expect(tx.isTerminated());
    try std.testing.expectError(error.TransactionTerminated, tx.processResponseHeaders(403, "HTTP/1.1"));
    try tx.processLogging();
    try std.testing.expect(tx.isLoggingFinalized());
}

test "owns scalar variables and exposes them only in valid phases" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();

    var client = [_]u8{ '1', '9', '2', '.', '0', '.', '2', '.', '1' };
    try tx.processConnection(&client, 54321, "198.51.100.10", 443);
    client[0] = '9';
    try std.testing.expectEqualStrings("192.0.2.1", (try tx.scalar(.remote_addr)).?.value);
    try std.testing.expect((try tx.scalar(.request_method)) == null);

    try tx.processUri("/search?q=zig", "GET", "HTTP/2");
    try std.testing.expectEqualStrings("q=zig", (try tx.scalarBySecLangName("QUERY_STRING")).?.value);
    try std.testing.expectEqualStrings("/search", (try tx.scalar(.request_filename)).?.value);
    try std.testing.expect((try tx.scalar(.response_status)) == null);
    try tx.processRequestHeaders();
    try tx.processResponseHeaders(403, "HTTP/2");
    try std.testing.expectEqualStrings("403", (try tx.scalar(.response_status)).?.value);
}

test "populates timing and compatibility scalars from an injectable clock" {
    var clock: TestClock = .{ .unix_nanoseconds = 0, .awake_nanoseconds = 1_000_000 };
    var builder = Builder.init(std.testing.allocator);
    builder.setClockSource(.{ .context = &clock, .nowFn = TestClock.now });
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();

    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try std.testing.expect((try tx.scalar(.time_epoch)) == null);
    try tx.processUri("/", "GET", "HTTP/1.1");
    try std.testing.expectEqualStrings("0", (try tx.scalar(.time_epoch)).?.value);
    try std.testing.expectEqualStrings("00:00:00", (try tx.scalar(.time)).?.value);
    try std.testing.expectEqualStrings("1", (try tx.scalar(.time_day)).?.value);
    try std.testing.expectEqualStrings("1", (try tx.scalar(.time_mon)).?.value);
    try std.testing.expectEqualStrings("1970", (try tx.scalar(.time_year)).?.value);
    try std.testing.expectEqualStrings("4", (try tx.scalar(.time_wday)).?.value);
    try std.testing.expectEqualStrings("255", (try tx.scalar(.highest_severity)).?.value);
    try std.testing.expectEqualStrings("0", (try tx.scalar(.msc_pcre_error)).?.value);
    try std.testing.expect(std.mem.startsWith(u8, (try tx.scalar(.unique_id)).?.value, "zigwaf-"));

    clock.awake_nanoseconds += 12 * std.time.ns_per_ms + 999;
    try std.testing.expectEqualStrings("12", (try tx.scalar(.duration)).?.value);
}

test "derives header, identity, match, body error, and response scalars" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();

    try tx.processConnection("192.0.2.1", 1234, "2001:db8::1", 443);
    try tx.processUri("/submit?q=1", "POST", "HTTP/1.1");
    try tx.setIdentity("alice", "user-7");
    try tx.setCompatibilityIdentity("session-8", "shop");
    try tx.addRequestHeader("Host", "[2001:db8::2]:8443");
    try tx.addRequestHeader("Authorization", "Bearer token");
    try tx.addRequestHeader("Content-Type", "application/json; charset=utf-8");
    try tx.processRequestHeaders();
    try std.testing.expectEqualStrings("2001:db8::2", (try tx.scalar(.server_name)).?.value);
    try std.testing.expectEqualStrings("Bearer", (try tx.scalar(.auth_type)).?.value);
    try std.testing.expectEqualStrings("JSON", (try tx.scalar(.reqbody_processor)).?.value);
    try std.testing.expectEqualStrings("alice", (try tx.scalar(.remote_user)).?.value);
    try std.testing.expectEqualStrings("session-8", (try tx.scalar(.session_id)).?.value);

    try tx.recordMatch("ARGS:q", "attack", 4);
    try tx.recordMatch("REQUEST_URI", "/submit", 7);
    try std.testing.expectEqualStrings("4", (try tx.scalar(.highest_severity)).?.value);
    try tx.recordMatch("REQUEST_URI", "/submit", 1);
    try std.testing.expectEqualStrings("1", (try tx.scalar(.highest_severity)).?.value);
    try std.testing.expectEqualStrings("REQUEST_URI", (try tx.scalar(.matched_var_name)).?.value);

    try tx.writeRequestBody("invalid");
    try tx.recordRequestBodyError("JSON", "unexpected token");
    try tx.processRequestBody();
    try std.testing.expectEqualStrings("1", (try tx.scalar(.reqbody_error)).?.value);
    try std.testing.expectEqualStrings("unexpected token", (try tx.scalar(.reqbody_processor_error_msg)).?.value);
    try std.testing.expectEqualStrings("0", (try tx.scalar(.inbound_data_error)).?.value);

    try tx.addResponseHeader("Content-Type", "application/problem+json");
    try tx.processResponseHeaders(422, "HTTP/1.1");
    try std.testing.expectEqualStrings("application/problem+json", (try tx.scalar(.response_content_type)).?.value);
    try std.testing.expectEqualStrings("HTTP/1.1 422", (try tx.scalar(.status_line)).?.value);
    try tx.writeResponseBody("problem");
    try tx.recordResponseBodyError("JSON", "invalid response");
    try tx.processResponseBody();
    try std.testing.expectEqualStrings("7", (try tx.scalar(.response_content_length)).?.value);
    try std.testing.expectEqualStrings("1", (try tx.scalar(.res_body_error)).?.value);
    try std.testing.expectEqualStrings("0", (try tx.scalar(.outbound_data_error)).?.value);
}

test "publishes repeated header collections with phase gates and origins" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();

    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/", "GET", "HTTP/1.1");
    var first_value = [_]u8{ 'o', 'n', 'e' };
    try tx.addRequestHeader("X-Test", &first_value);
    first_value[0] = 'x';
    try tx.addRequestHeader("x-test", "two");
    var headers = (try tx.collection(.request_headers, .{ .key = "X-TEST" })).?;
    const first = (try headers.next()).?;
    try std.testing.expectEqualStrings("one", first.value);
    try std.testing.expectEqual(variables.Origin.request_header, first.source.origin);
    try std.testing.expectEqualStrings("two", (try headers.next()).?.value);
    try std.testing.expect(try headers.next() == null);
    try std.testing.expect((try tx.collection(.response_headers, .all)) == null);

    var names = (try tx.collection(.request_headers_names, .all)).?;
    try std.testing.expectEqualStrings("X-Test", (try names.next()).?.value);
    try std.testing.expectEqualStrings("x-test", (try names.next()).?.value);

    try tx.processRequestHeaders();
    try tx.addResponseHeader("Content-Type", "text/plain");
    try std.testing.expect((try tx.collection(.response_headers, .all)) == null);
    try tx.processResponseHeaders(200, "HTTP/1.1");
    try std.testing.expectEqualStrings("text/plain", (try tx.collectionFirst(.response_headers, "content-type")).?.value);
}

test "transaction macros resolve current scalar and collection state" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();

    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/orders", "GET", "HTTP/1.1");
    try tx.addCollectionValue(.tx, "tenant", "north", .{ .origin = .rule, .offset = 0, .length = 5 });
    var compiled = try macros.Compiled.compile(std.testing.allocator, "%{REQUEST_METHOD} %{TX.tenant} %{RESPONSE_STATUS}", .{});
    defer compiled.deinit();
    const expanded = try tx.expandMacro(&compiled, std.testing.allocator);
    defer std.testing.allocator.free(expanded);
    try std.testing.expectEqualStrings("GET north ", expanded);
}

test "transaction collection targets apply exclusions, counts, replacement, and removal" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/", "GET", "HTTP/1.1");
    try tx.addRequestHeader("X-One", "1");
    try tx.addRequestHeader("Authorization", "secret");

    const target: collections.Target = .{ .collection = .request_headers, .count_only = true };
    const exclusions = [_]collections.Target{.{ .collection = .request_headers, .selector = .{ .key = "authorization" } }};
    try std.testing.expectEqual(@as(usize, 1), (try tx.collectionCount(target, &exclusions)).?);

    const source: collections.Source = .{ .origin = .rule, .offset = 0, .length = 1 };
    try tx.setCollectionValue(.tx, "score", "1", source);
    try tx.setCollectionValue(.tx, "SCORE", "2", source);
    try std.testing.expectEqualStrings("2", (try tx.collectionFirst(.tx, "score")).?.value);
    try std.testing.expectEqual(@as(usize, 1), try tx.removeCollectionValues(.tx, .{ .key = "score" }));
    try std.testing.expect((try tx.collectionFirst(.tx, "score")) == null);
}

test "WAF configuration selects macro missing-value compatibility" {
    var builder = Builder.init(std.testing.allocator);
    builder.setMacroMissingPolicy(.expression);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/", "GET", "HTTP/1.1");
    var compiled = try macros.Compiled.compile(std.testing.allocator, "x=%{TX.missing}", .{});
    defer compiled.deinit();
    const expanded = try tx.expandMacro(&compiled, std.testing.allocator);
    defer std.testing.allocator.free(expanded);
    try std.testing.expectEqualStrings("x=TX.missing", expanded);
}

test "argument cookie and file producers maintain derived collections and sizes" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/", "POST", "HTTP/1.1");

    const query_source: collections.Source = .{ .origin = .request_target, .offset = 3, .length = 5 };
    try tx.addArgument(.query, "q", "zig", query_source);
    try tx.addRequestCookie("Session", "abc", .{ .origin = .request_header, .offset = 20, .length = 3 });
    try std.testing.expectEqualStrings("zig", (try tx.collectionFirst(.args_get, "q")).?.value);
    try std.testing.expectEqualStrings("zig", (try tx.collectionFirst(.args, "q")).?.value);
    try std.testing.expectEqualStrings("q", (try tx.collectionFirst(.args_names, "q")).?.value);
    try std.testing.expectEqualStrings("4", (try tx.scalar(.args_combined_size)).?.value);
    try std.testing.expect((try tx.collectionFirst(.request_cookies, "session")) == null);
    try std.testing.expectEqualStrings("abc", (try tx.collectionFirst(.request_cookies, "Session")).?.value);

    try tx.processRequestHeaders();
    try tx.addArgument(.body, "name", "alice", .{ .origin = .request_body, .offset = 0, .length = 5 });
    try tx.addFileMetadata("avatar", "me.png", "/tmp/upload-1", 42, .{ .origin = .request_body, .offset = 10, .length = 42 });
    try tx.processRequestBody();
    try std.testing.expectEqualStrings("alice", (try tx.collectionFirst(.args_post, "name")).?.value);
    try std.testing.expectEqualStrings("13", (try tx.scalar(.args_combined_size)).?.value);
    try std.testing.expectEqualStrings("42", (try tx.scalar(.files_combined_size)).?.value);
    try std.testing.expectEqualStrings("me.png", (try tx.collectionFirst(.files_names, "avatar")).?.value);
    try std.testing.expectEqualStrings("/tmp/upload-1", (try tx.collectionFirst(.files_tmp_names, "avatar")).?.value);
}

test "request body is buffered and exposed as REQUEST_BODY" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/submit", "POST", "HTTP/1.1");
    try tx.addRequestHeader("content-type", "application/x-www-form-urlencoded");
    try tx.processRequestHeaders();
    try tx.writeRequestBody("name=alice");
    try tx.writeRequestBody("&city=paris");
    try tx.processRequestBody();

    try std.testing.expectEqualStrings("name=alice&city=paris", (try tx.scalar(.request_body)).?.value);
    try std.testing.expectEqualStrings("21", (try tx.scalar(.request_body_length)).?.value);
    // The urlencoded body processor populates ARGS_POST from the buffered body.
    try std.testing.expectEqualStrings("alice", (try tx.collectionFirst(.args_post, "name")).?.value);
    try std.testing.expectEqualStrings("paris", (try tx.collectionFirst(.args_post, "city")).?.value);
    try std.testing.expectEqualStrings("paris", (try tx.collectionFirst(.args, "city")).?.value);
}

test "response body is buffered and exposed as RESPONSE_BODY" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    try tx.processRequestBody();
    try tx.addResponseHeader("content-type", "text/html");
    try tx.processResponseHeaders(200, "HTTP/1.1");
    try tx.writeResponseBody("<html>");
    try tx.writeResponseBody("<body>ok</body></html>");
    try tx.processResponseBody();

    try std.testing.expectEqualStrings("<html><body>ok</body></html>", (try tx.scalar(.response_body)).?.value);
}

test "JSON request body flattens into ARGS_POST" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/api", "POST", "HTTP/1.1");
    try tx.addRequestHeader("content-type", "application/json");
    try tx.processRequestHeaders();
    try tx.writeRequestBody(
        \\{"name":"alice","tags":["a","b"],"age":30,"admin":true}
    );
    try tx.processRequestBody();

    try std.testing.expectEqualStrings("alice", (try tx.collectionFirst(.args_post, "json.name")).?.value);
    try std.testing.expectEqualStrings("a", (try tx.collectionFirst(.args_post, "json.tags.0")).?.value);
    try std.testing.expectEqualStrings("b", (try tx.collectionFirst(.args_post, "json.tags.1")).?.value);
    // The array's own key carries its length.
    try std.testing.expectEqualStrings("2", (try tx.collectionFirst(.args_post, "json.tags")).?.value);
    try std.testing.expectEqualStrings("30", (try tx.collectionFirst(.args_post, "json.age")).?.value);
    try std.testing.expectEqualStrings("true", (try tx.collectionFirst(.args_post, "json.admin")).?.value);
}

test "ctl:responseBodyProcessor flattens a JSON response body into RESPONSE_ARGS" {
    // The response body processor is opt-in via ctl at the response-headers
    // phase (Coraza has no Content-Type auto-detection for responses).
    const input =
        \\SecRule RESPONSE_HEADERS:Content-Type "@rx json" "id:1,phase:3,ctl:responseBodyProcessor=JSON,pass,nolog"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "response-json.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/api", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    try tx.processRequestBody();
    try tx.addResponseHeader("content-type", "application/json");
    try tx.processResponseHeaders(200, "HTTP/1.1");

    var cursor = try PhaseCursor.init(&tx, .response_headers);
    try std.testing.expectEqual(@as(compiled_plan.RuleId, @fromBackingInt(0)), (try cursor.next()).?);
    _ = try tx.applyMatchedRule(@fromBackingInt(0), .{
        .name = "RESPONSE_HEADERS:Content-Type",
        .value = "application/json",
        .source = .{ .origin = .response_header, .offset = 0, .length = 16 },
    });
    try std.testing.expectEqual(action_config.BodyProcessor.json, tx.controlState().response_body_processor.?);

    try tx.writeResponseBody(
        \\{"name":"alice","tags":["a","b"],"age":30,"admin":true}
    );
    try tx.processResponseBody();

    try std.testing.expectEqualStrings("JSON", (try tx.scalar(.res_body_processor)).?.value);
    try std.testing.expectEqualStrings("alice", (try tx.collectionFirst(.response_args, "json.name")).?.value);
    try std.testing.expectEqualStrings("a", (try tx.collectionFirst(.response_args, "json.tags.0")).?.value);
    try std.testing.expectEqualStrings("b", (try tx.collectionFirst(.response_args, "json.tags.1")).?.value);
    // The array's own key carries its length, matching the request side.
    try std.testing.expectEqualStrings("2", (try tx.collectionFirst(.response_args, "json.tags")).?.value);
    try std.testing.expectEqualStrings("30", (try tx.collectionFirst(.response_args, "json.age")).?.value);
    try std.testing.expectEqualStrings("true", (try tx.collectionFirst(.response_args, "json.admin")).?.value);
    // RESPONSE_ARGS is a plain map — ARGS_POST is untouched by the response body.
    try std.testing.expect((try tx.collectionFirst(.args_post, "json.name")) == null);
}

test "an invalid JSON response body raises RES_BODY_PROCESSOR_ERROR" {
    const input =
        \\SecRule RESPONSE_HEADERS:Content-Type "@rx json" "id:1,phase:3,ctl:responseBodyProcessor=JSON,pass,nolog"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "response-json-bad.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/api", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    try tx.processRequestBody();
    try tx.addResponseHeader("content-type", "application/json");
    try tx.processResponseHeaders(200, "HTTP/1.1");

    var cursor = try PhaseCursor.init(&tx, .response_headers);
    _ = (try cursor.next()).?;
    _ = try tx.applyMatchedRule(@fromBackingInt(0), .{
        .name = "RESPONSE_HEADERS:Content-Type",
        .value = "application/json",
        .source = .{ .origin = .response_header, .offset = 0, .length = 16 },
    });

    try tx.writeResponseBody("{not valid json");
    try tx.processResponseBody();

    try std.testing.expectEqualStrings("1", (try tx.scalar(.res_body_processor_error)).?.value);
}

test "ctl:requestBodyProcessor overrides the Content-Type-derived processor" {
    // A text/plain body would not auto-select a processor; the ctl forces JSON.
    const input =
        \\SecRule REQUEST_HEADERS:Host "@rx ." "id:1,phase:1,ctl:requestBodyProcessor=JSON,pass,nolog"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "request-json-ctl.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/api", "POST", "HTTP/1.1");
    try tx.addRequestHeader("host", "example.com");
    try tx.addRequestHeader("content-type", "text/plain");
    try tx.processRequestHeaders();

    var cursor = try PhaseCursor.init(&tx, .request_headers);
    try std.testing.expectEqual(@as(compiled_plan.RuleId, @fromBackingInt(0)), (try cursor.next()).?);
    _ = try tx.applyMatchedRule(@fromBackingInt(0), .{
        .name = "REQUEST_HEADERS:Host",
        .value = "example.com",
        .source = .{ .origin = .request_header, .offset = 0, .length = 11 },
    });
    try std.testing.expectEqual(action_config.BodyProcessor.json, tx.controlState().request_body_processor.?);

    try tx.writeRequestBody(
        \\{"name":"alice","tags":["a","b"]}
    );
    try tx.processRequestBody();

    try std.testing.expectEqualStrings("JSON", (try tx.scalar(.reqbody_processor)).?.value);
    try std.testing.expectEqualStrings("alice", (try tx.collectionFirst(.args_post, "json.name")).?.value);
    try std.testing.expectEqualStrings("2", (try tx.collectionFirst(.args_post, "json.tags")).?.value);
}

test "a multipart body populates ARGS_POST and the FILES collections" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/upload", "POST", "HTTP/1.1");
    try tx.addRequestHeader("content-type", "multipart/form-data; boundary=X");
    try tx.processRequestHeaders();
    const body =
        "--X\r\n" ++
        "Content-Disposition: form-data; name=\"field\"\r\n\r\n" ++
        "hello\r\n" ++
        "--X\r\n" ++
        "Content-Disposition: form-data; name=\"upload\"; filename=\"a.txt\"\r\n" ++
        "Content-Type: text/plain\r\n\r\n" ++
        "file-body\r\n" ++
        "--X--\r\n";
    try tx.writeRequestBody(body);
    try tx.processRequestBody();

    try std.testing.expectEqualStrings("MULTIPART", (try tx.scalar(.reqbody_processor)).?.value);
    // A field becomes an ARGS_POST argument.
    try std.testing.expectEqualStrings("hello", (try tx.collectionFirst(.args_post, "field")).?.value);
    // A file part fills FILES (client filename), FILES_NAMES (field), and sizes.
    try std.testing.expectEqualStrings("a.txt", (try tx.collectionFirst(.files, "upload")).?.value);
    try std.testing.expectEqualStrings("upload", (try tx.collectionFirst(.files_names, "upload")).?.value);
    try std.testing.expectEqualStrings("9", (try tx.collectionFirst(.files_sizes, "upload")).?.value);
    try std.testing.expectEqualStrings("9", (try tx.scalar(.files_combined_size)).?.value);
    // MULTIPART_NAME / MULTIPART_FILENAME mirror the disposition parameters.
    try std.testing.expectEqualStrings("upload", (try tx.collectionFirst(.multipart_name, "upload")).?.value);
    try std.testing.expectEqualStrings("a.txt", (try tx.collectionFirst(.multipart_filename, "a.txt")).?.value);
    // Raw part header lines are recorded verbatim, keyed by the part name.
    try std.testing.expectEqualStrings(
        "Content-Disposition: form-data; name=\"field\"",
        (try tx.collectionFirst(.multipart_part_headers, "field")).?.value,
    );
}

test "an XML body populates XML://@* and XML:/* with decoded content" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/api", "POST", "HTTP/1.1");
    try tx.addRequestHeader("content-type", "application/xml");
    try tx.processRequestHeaders();
    try tx.writeRequestBody(
        \\<order id="42" ref="a&amp;b"><item>widget</item><note><![CDATA[<raw>]]></note></order>
    );
    try tx.processRequestBody();

    try std.testing.expectEqualStrings("XML", (try tx.scalar(.reqbody_processor)).?.value);
    // Attribute values (entity-decoded) land under //@*.
    try std.testing.expectEqualStrings("42", (try tx.collectionFirst(.xml, "//@*")).?.value);
    // Text and CDATA runs land under /*.
    try std.testing.expectEqualStrings("widget", (try tx.collectionFirst(.xml, "/*")).?.value);

    // The second attribute decoded its entity; the CDATA text is literal.
    var saw_amp = false;
    var saw_cdata = false;
    var it = (try tx.collection(.xml, .{ .key = "//@*" })).?;
    while (try it.next()) |view| {
        if (std.mem.eql(u8, view.value, "a&b")) saw_amp = true;
    }
    var it2 = (try tx.collection(.xml, .{ .key = "/*" })).?;
    while (try it2.next()) |view| {
        if (std.mem.eql(u8, view.value, "<raw>")) saw_cdata = true;
    }
    try std.testing.expect(saw_amp);
    try std.testing.expect(saw_cdata);
}

test "parse_xml_into_args projects namespaced XML element text into ARGS_POST" {
    const input =
        \\SecRule REQUEST_HEADERS:Content-Type "@contains xml" "id:101,phase:1,pass,nolog,ctl:requestBodyProcessor=XML"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "xml-args.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();

    var builder = Builder.init(std.testing.allocator);
    builder.config.parse_xml_into_args = true;
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/soap", "POST", "HTTP/1.1");
    try tx.addRequestHeader("Content-Type", "application/xml");
    try tx.processRequestHeaders();
    try tx.writeRequestBody(
        \\<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><app:cmd>select 1</app:cmd></soap:Body></soap:Envelope>
    );
    try tx.processRequestBody();

    try std.testing.expectEqualStrings("select 1", (try tx.collectionFirst(.args_post, "cmd")).?.value);
    try std.testing.expect(!waf.config.xml_external_entity);
}

test "serializeAuditLog snapshots the transaction into the serial and JSON formats" {
    const input =
        \\SecRule REQUEST_METHOD "@streq NONE" "id:942100,phase:1,msg:'SQLi detected',logdata:'evidence here',severity:2,auditlog,ctl:auditLogParts=ABFHZ,deny,status:403"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "audit.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var clock: TestClock = .{ .unix_nanoseconds = 1626354855 * std.time.ns_per_s, .awake_nanoseconds = 0 };
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    builder.setClockSource(.{ .context = &clock, .nowFn = TestClock.now });
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.10", 44321, "198.51.100.5", 443);
    try tx.processUri("/login", "POST", "HTTP/1.1");
    try tx.addRequestHeader("host", "example.com");
    try tx.processRequestHeaders();

    var cursor = try PhaseCursor.init(&tx, .request_headers);
    try std.testing.expectEqual(@as(compiled_plan.RuleId, @fromBackingInt(0)), (try cursor.next()).?);
    _ = try tx.applyMatchedRule(@fromBackingInt(0), .{
        .name = "REQUEST_METHOD",
        .value = "POST",
        .source = .{ .origin = .request_header, .offset = 0, .length = 4 },
    });
    try tx.addResponseHeader("content-type", "text/html");
    try tx.processResponseHeaders(403, "HTTP/1.1");
    try tx.processLogging();

    const serial = try tx.serializeAuditLog(std.testing.allocator, .serial);
    defer std.testing.allocator.free(serial);
    try std.testing.expect(std.mem.indexOf(u8, serial, "-A--\n[15/Jul/2021:13:14:15 +0000] zigwaf-") != null);
    try std.testing.expect(std.mem.indexOf(u8, serial, "192.0.2.10 44321 198.51.100.5 443") != null);
    try std.testing.expect(std.mem.indexOf(u8, serial, "POST /login HTTP/1.1") != null);
    // Headers keep the casing the connector supplied.
    try std.testing.expect(std.mem.indexOf(u8, serial, "host: example.com") != null);
    try std.testing.expect(std.mem.indexOf(u8, serial, "content-type: text/html") != null);
    try std.testing.expect(std.mem.indexOf(u8, serial, "ModSecurity: Access denied with code 403. [id \"942100\"] [msg \"SQLi detected\"] [data \"evidence here\"] [severity \"2\"]") != null);
    try std.testing.expect(std.mem.endsWith(u8, serial, "-Z--\n\n"));

    const json = try tx.serializeAuditLog(std.testing.allocator, .json);
    defer std.testing.allocator.free(json);
    const doc = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, json, .{});
    defer doc.deinit();
    const tx_obj = doc.value.object.get("transaction").?.object;
    try std.testing.expectEqual(@as(i64, 44321), tx_obj.get("client_port").?.integer);
    try std.testing.expect(tx_obj.get("is_interrupted").?.bool);
    try std.testing.expectEqual(@as(i64, 403), tx_obj.get("response").?.object.get("status").?.integer);
    const messages = doc.value.object.get("messages").?.array;
    try std.testing.expect(std.mem.indexOf(u8, messages.items[0].object.get("message").?.string, "942100") != null);
}

test "SecAuditLogFormat selects the configured audit format" {
    const cases = [_]struct { directive: []const u8, expected: audit.Format }{
        .{ .directive = "SecAuditLogFormat Native", .expected = .serial },
        .{ .directive = "SecAuditLogFormat JSON", .expected = .json },
        .{ .directive = "SecAuditLogFormat LegacyJSON", .expected = .legacy_json },
        .{ .directive = "SecAuditLogFormat OCSF", .expected = .ocsf },
        .{ .directive = "SecAction \"id:1,pass,nolog\"", .expected = .serial }, // no directive → native default
    };
    for (cases) |case| {
        var parsed = try seclang.parser.parseBytes(std.testing.allocator, "fmt.conf", case.directive, .{}, .{});
        defer parsed.deinit();
        var documents = [_]seclang.parser.Document{parsed.document};
        const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
        defer plan.deinit();
        var builder = Builder.init(std.testing.allocator);
        builder.setRetainedPlan(plan);
        const waf = try builder.build();
        defer waf.deinit() catch unreachable;
        var tx = waf.newTransaction();
        defer tx.deinit();
        try std.testing.expectEqual(case.expected, tx.configuredAuditFormat());
    }
}

test "sanitiseRequestHeader and sanitiseResponseHeader mask values in the audit log" {
    const input =
        \\SecRule REQUEST_METHOD "@streq NONE" "id:1,phase:1,ctl:auditLogParts=ABFHZ,pass,nolog"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "sanitise.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.10", 44321, "198.51.100.5", 443);
    try tx.processUri("/", "GET", "HTTP/1.1");
    try tx.addRequestHeader("authorization", "Bearer secret-token");
    try tx.addRequestHeader("accept", "text/html");
    try tx.processRequestHeaders();
    var cursor = try PhaseCursor.init(&tx, .request_headers);
    _ = (try cursor.next()).?;
    _ = try tx.applyMatchedRule(@fromBackingInt(0), .{
        .name = "REQUEST_METHOD",
        .value = "GET",
        .source = .{ .origin = .request_header, .offset = 0, .length = 3 },
    });
    try tx.sanitiseRequestHeader("Authorization");
    try tx.addResponseHeader("set-cookie", "session=abc123");
    try tx.processResponseHeaders(200, "HTTP/1.1");
    try tx.sanitiseResponseHeader("Set-Cookie");
    try tx.processLogging();

    const serial = try tx.serializeAuditLog(std.testing.allocator, .serial);
    defer std.testing.allocator.free(serial);
    // The sanitised values are masked with same-length '*'; secrets never leak.
    try std.testing.expect(std.mem.indexOf(u8, serial, "authorization: *******************") != null);
    try std.testing.expect(std.mem.indexOf(u8, serial, "secret-token") == null);
    try std.testing.expect(std.mem.indexOf(u8, serial, "set-cookie: **************") != null);
    try std.testing.expect(std.mem.indexOf(u8, serial, "session=abc123") == null);
    // A non-sanitised header is untouched.
    try std.testing.expect(std.mem.indexOf(u8, serial, "accept: text/html") != null);
}

test "the sanitizeRequestHeader and sanitizeResponseHeader actions mask via seclang" {
    const input =
        \\SecRule REQUEST_METHOD "@streq NONE" "id:1,phase:1,ctl:auditLogParts=ABFHZ,sanitizeRequestHeader:Authorization,sanitizeResponseHeader:Set-Cookie,pass,nolog"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "sanitize-actions.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.10", 44321, "198.51.100.5", 443);
    try tx.processUri("/", "GET", "HTTP/1.1");
    try tx.addRequestHeader("authorization", "Bearer topsecret");
    try tx.processRequestHeaders();
    var cursor = try PhaseCursor.init(&tx, .request_headers);
    _ = (try cursor.next()).?;
    _ = try tx.applyMatchedRule(@fromBackingInt(0), .{
        .name = "REQUEST_METHOD",
        .value = "GET",
        .source = .{ .origin = .request_header, .offset = 0, .length = 3 },
    });
    try tx.addResponseHeader("set-cookie", "sid=xyz");
    try tx.processResponseHeaders(200, "HTTP/1.1");
    try tx.processLogging();

    const serial = try tx.serializeAuditLog(std.testing.allocator, .serial);
    defer std.testing.allocator.free(serial);
    try std.testing.expect(std.mem.indexOf(u8, serial, "authorization: *") != null);
    try std.testing.expect(std.mem.indexOf(u8, serial, "topsecret") == null);
    try std.testing.expect(std.mem.indexOf(u8, serial, "set-cookie: *") != null);
    try std.testing.expect(std.mem.indexOf(u8, serial, "sid=xyz") == null);
}

test "the sanitizeArg action masks an argument value in the audited body" {
    const input =
        \\SecRule REQUEST_METHOD "@streq NONE" "id:1,phase:2,ctl:auditLogParts=ABCHZ,sanitizeArg:password,pass,nolog"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "sanitize-arg.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.10", 44321, "198.51.100.5", 443);
    try tx.processUri("/login", "POST", "HTTP/1.1");
    try tx.addRequestHeader("content-type", "application/x-www-form-urlencoded");
    try tx.processRequestHeaders();
    try tx.writeRequestBody("user=alice&password=hunter2&remember=1");
    try tx.processRequestBody();
    var cursor = try PhaseCursor.init(&tx, .request_body);
    _ = (try cursor.next()).?;
    _ = try tx.applyMatchedRule(@fromBackingInt(0), .{
        .name = "REQUEST_METHOD",
        .value = "POST",
        .source = .{ .origin = .request_body, .offset = 0, .length = 4 },
    });
    try tx.processLogging();

    const serial = try tx.serializeAuditLog(std.testing.allocator, .serial);
    defer std.testing.allocator.free(serial);
    // The password value is masked; the other args and the key are intact.
    try std.testing.expect(std.mem.indexOf(u8, serial, "user=alice&password=*******&remember=1") != null);
    try std.testing.expect(std.mem.indexOf(u8, serial, "hunter2") == null);
}

test "the sanitizeMatched action masks the matched variable" {
    const input =
        \\SecRule ARGS:password "@rx ." "id:1,phase:2,ctl:auditLogParts=ABCHZ,sanitizeMatched,pass,nolog"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "sanitize-matched.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.10", 44321, "198.51.100.5", 443);
    try tx.processUri("/login", "POST", "HTTP/1.1");
    try tx.addRequestHeader("content-type", "application/x-www-form-urlencoded");
    try tx.processRequestHeaders();
    try tx.writeRequestBody("user=alice&password=hunter2");
    try tx.processRequestBody();
    var cursor = try PhaseCursor.init(&tx, .request_body);
    _ = (try cursor.next()).?;
    _ = try tx.applyMatchedRule(@fromBackingInt(0), .{
        .name = "ARGS:password",
        .value = "hunter2",
        .source = .{ .origin = .request_body, .offset = 0, .length = 7 },
    });
    try tx.processLogging();

    const serial = try tx.serializeAuditLog(std.testing.allocator, .serial);
    defer std.testing.allocator.free(serial);
    // sanitizeMatched resolved ARGS:password and masked its body value.
    try std.testing.expect(std.mem.indexOf(u8, serial, "password=*******") != null);
    try std.testing.expect(std.mem.indexOf(u8, serial, "hunter2") == null);
}

test "evaluatePhase survives fuzzed request queries without crashing" {
    const input =
        \\SecRule ARGS "@rx (?i)(select|union|drop)\s" "id:1,phase:1,t:lowercase,capture,deny,status:403"
        \\SecRule ARGS "@detectSQLi" "id:2,phase:1,deny,status:403"
        \\SecRule ARGS "@pm attack probe malware" "id:3,phase:1,pass,nolog,setvar:'tx.score=+1'"
        \\SecRule TX:score "@ge 3" "id:100,phase:1,deny,status:403"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "fuzz.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    // A query-string charset that always survives request-target validation.
    const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789&=%+.-_/'\"()[]";
    var prng = std.Random.DefaultPrng.init(0xE7A1_C0DE_9F3B);
    const random = prng.random();
    var uri_buf: [320]u8 = undefined;
    var iteration: usize = 0;
    while (iteration < 3000) : (iteration += 1) {
        const prefix = "/x?";
        @memcpy(uri_buf[0..prefix.len], prefix);
        const query_len = random.uintLessThan(usize, uri_buf.len - prefix.len);
        for (uri_buf[prefix.len..][0..query_len]) |*byte| {
            byte.* = charset[random.uintLessThan(usize, charset.len)];
        }
        const uri = uri_buf[0 .. prefix.len + query_len];

        var tx = waf.newTransaction();
        defer tx.deinit();
        tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443) catch continue;
        tx.processUri(uri, "GET", "HTTP/1.1") catch continue;
        tx.processRequestHeaders() catch continue;
        // The whole execution path — target resolution, transforms, operators,
        // captures, setvar, chains, disruptive apply — must never crash.
        tx.evaluatePhase(std.testing.allocator, .request_headers) catch continue;
        _ = tx.intervention() catch {};
    }
}

test "processRequestBody survives fuzzed bodies across content types without crashing" {
    // Drive random bytes through each request-body processor (URL-encoded, JSON,
    // XML, multipart) via the real engine path, so malformed bodies can never
    // crash or leak — the parsers only reach the buffer via processRequestBody.
    const input =
        \\SecRule ARGS "@detectSQLi" "id:1,phase:2,deny,status:403"
        \\SecRule REQUEST_BODY "@rx attack" "id:2,phase:2,pass,nolog"
        \\SecRule ARGS_NAMES "@rx x" "id:3,phase:2,pass,nolog"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "bodyfuzz.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    const content_types = [_][]const u8{
        "application/x-www-form-urlencoded",
        "application/json",
        "application/xml",
        "multipart/form-data; boundary=fuzzbdy",
    };
    var prng = std.Random.DefaultPrng.init(0xB0D1_F0FF_5E7A);
    const random = prng.random();
    var body_buf: [512]u8 = undefined;
    var iteration: usize = 0;
    while (iteration < 4000) : (iteration += 1) {
        const content_type = content_types[random.uintLessThan(usize, content_types.len)];
        const body_len = random.uintLessThan(usize, body_buf.len + 1);
        for (body_buf[0..body_len]) |*byte| {
            // Bias toward structural bytes of each body grammar so the parsers
            // are exercised, with raw bytes mixed in.
            byte.* = switch (random.uintLessThan(u8, 16)) {
                0 => '{',
                1 => '}',
                2 => '[',
                3 => ']',
                4 => '"',
                5 => ':',
                6 => ',',
                7 => '=',
                8 => '&',
                9 => '<',
                10 => '>',
                11 => '\n',
                12 => '-',
                13 => '/',
                else => random.int(u8),
            };
        }
        const body = body_buf[0..body_len];

        var tx = waf.newTransaction();
        defer tx.deinit();
        tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443) catch continue;
        tx.processUri("/x", "POST", "HTTP/1.1") catch continue;
        tx.addRequestHeader("Content-Type", content_type) catch continue;
        tx.processRequestHeaders() catch continue;
        tx.evaluatePhase(std.testing.allocator, .request_headers) catch continue;
        if ((tx.intervention() catch null) != null) continue;
        tx.writeRequestBody(body) catch continue;
        tx.processRequestBody() catch continue;
        tx.evaluatePhase(std.testing.allocator, .request_body) catch {};
        _ = tx.intervention() catch {};
    }
}

test "evaluatePhase drives CRS-style anomaly scoring across rules" {
    // A detection rule adds to tx.score; a later rule blocks once the threshold
    // is crossed — the core CRS anomaly-scoring pattern, all inside one phase.
    const input =
        \\SecRule ARGS "@rx attack" "id:1,phase:1,pass,nolog,setvar:'tx.score=+5'"
        \\SecRule ARGS "@rx probe" "id:2,phase:1,pass,nolog,setvar:'tx.score=+3'"
        \\SecRule TX:score "@ge 5" "id:100,phase:1,deny,status:403,msg:'anomaly threshold'"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "scoring.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    // Two hits (attack + probe) accumulate score 8 >= 5 → blocked.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/x?a=attack&b=probe", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        try std.testing.expectEqualStrings("8", (try tx.collectionFirst(.tx, "score")).?.value);
        try std.testing.expectEqual(Intervention.Action.deny, (try tx.intervention()).?.action);
    }

    // One low-score hit (probe = 3 < 5) stays under the threshold → allowed.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/x?b=probe", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        try std.testing.expectEqualStrings("3", (try tx.collectionFirst(.tx, "score")).?.value);
        try std.testing.expect((try tx.intervention()) == null);
    }
}

test "SecAction applies its setvar effects unconditionally, as CRS init relies on" {
    // The exact CRS shape: an unconditional `SecAction` seeds `tx.*` scoring
    // constants, a detection rule increments a score by a macro that references
    // one of those constants, and a blocking rule trips on the accumulated
    // total. If `SecAction` did not run, the macro would expand to empty, the
    // increment would add zero, and nothing would block — which is exactly the
    // real-CRS false-negative this exercises.
    const input =
        \\SecAction "id:900,phase:1,pass,nolog,setvar:tx.critical_score=5,setvar:tx.anomaly=0"
        \\SecRule ARGS "@detectSQLi" "id:942,phase:1,pass,nolog,capture,t:none,setvar:'tx.anomaly=+%{tx.critical_score}'"
        \\SecRule TX:anomaly "@ge 5" "id:949,phase:1,deny,status:403,msg:'inbound anomaly'"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "secaction.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    // SQLi arg → detection fires → tx.anomaly = 0 + 5 = 5 ≥ 5 → blocked.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/x?id=1%27%20or%20%271%27%3D%271", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        // The SecAction-seeded constant is readable, proving it committed.
        try std.testing.expectEqualStrings("5", (try tx.collectionFirst(.tx, "critical_score")).?.value);
        try std.testing.expectEqualStrings("5", (try tx.collectionFirst(.tx, "anomaly")).?.value);
        try std.testing.expectEqual(Intervention.Action.deny, (try tx.intervention()).?.action);
    }

    // Benign arg → no detection → tx.anomaly stays 0 → allowed.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/x?id=hello", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        try std.testing.expectEqualStrings("0", (try tx.collectionFirst(.tx, "anomaly")).?.value);
        try std.testing.expect((try tx.intervention()) == null);
    }
}

test "SecAction honours disruptive and flow actions in rule order" {
    // A `SecAction deny` must block outright, and a `SecAction skipAfter` must
    // steer control flow — both are unconditional-rule behaviours CRS uses
    // (e.g. paranoia-level skips and the 949 blocking stage).
    const input =
        \\SecRule ARGS "@rx ping" "id:1,phase:1,pass,nolog,setvar:tx.flag=1"
        \\SecAction "id:2,phase:1,pass,nolog,skipAfter:END-BLOCK"
        \\SecRule ARGS "@rx ." "id:3,phase:1,pass,nolog,setvar:tx.reached=1"
        \\SecMarker "END-BLOCK"
        \\SecRule TX:flag "@eq 1" "id:4,phase:1,deny,status:403,msg:'reached after skip'"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "secaction-flow.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/x?a=ping", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    try tx.evaluatePhase(std.testing.allocator, .request_headers);
    // The SecAction's skipAfter jumps over rule 3, so tx.reached is never set;
    // rule 4 (after the marker) still runs and blocks on the flag rule 1 set.
    try std.testing.expect((try tx.collectionFirst(.tx, "reached")) == null);
    try std.testing.expectEqualStrings("1", (try tx.collectionFirst(.tx, "flag")).?.value);
    try std.testing.expectEqual(Intervention.Action.deny, (try tx.intervention()).?.action);
}

const TestDataProvider = struct {
    bytes: []const u8,
    seen_filename: ?[]const u8 = null,

    fn read(context: *anyopaque, allocator: std.mem.Allocator, base_dir: []const u8, filename: []const u8) anyerror![]u8 {
        _ = base_dir;
        const self: *TestDataProvider = @ptrCast(@alignCast(context));
        self.seen_filename = filename;
        return allocator.dupe(u8, self.bytes);
    }
};

test "@pmFromFile compiles its phrase set from a data provider" {
    // The compiler resolves the filename to bytes via the provider; the runtime
    // then matches ARGS against the newline-delimited phrase set — the mechanism
    // CRS rules like 932160 (unix-shell.data) depend on.
    const input =
        \\SecRule ARGS "@pmFromFile shells.data" "id:1,phase:1,deny,status:403,t:none,msg:'RCE'"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "rce.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    var data = TestDataProvider{ .bytes = "bin/cat\nbin/ls\n# a comment\n\nbin/sh\n" };
    const provider = compiled_plan.DataProvider{ .context = &data, .readFn = TestDataProvider.read };
    const plan = try compiled_plan.compileWithProvider(std.testing.allocator, &parsed.registry, &documents, .{}, provider);
    defer plan.deinit();
    // The provider was asked for the exact filename named in the rule.
    try std.testing.expectEqualStrings("shells.data", data.seen_filename.?);
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    // A value containing one of the file's phrases is blocked.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/x?c=/bin/cat%20/etc/passwd", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        try std.testing.expectEqual(Intervention.Action.deny, (try tx.intervention()).?.action);
    }

    // A value matching only the filename (not a file phrase) is NOT blocked —
    // proving the operator matches file contents, not the filename.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/x?c=shells.data", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        try std.testing.expect((try tx.intervention()) == null);
    }
}

test "@ipMatchFromFile compiles its subnet set from a data provider" {
    // Same compile-time provider path as @pmFromFile, but the file is a
    // subnet-per-line list feeding an IP matcher against REMOTE_ADDR.
    const input =
        \\SecRule REMOTE_ADDR "@ipMatchFromFile badips.data" "id:1,phase:1,deny,status:403,msg:'blocklisted'"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "ip.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    var data = TestDataProvider{ .bytes = "10.0.0.0/8\n192.168.1.5\n# comment\n203.0.113.0/24\n" };
    const provider = compiled_plan.DataProvider{ .context = &data, .readFn = TestDataProvider.read };
    const plan = try compiled_plan.compileWithProvider(std.testing.allocator, &parsed.registry, &documents, .{}, provider);
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    // A client inside a blocklisted subnet is denied.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("10.4.5.6", 1234, "198.51.100.1", 443);
        try tx.processUri("/", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        try std.testing.expectEqual(Intervention.Action.deny, (try tx.intervention()).?.action);
    }

    // A client outside every listed subnet is allowed.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("8.8.8.8", 1234, "198.51.100.1", 443);
        try tx.processUri("/", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        try std.testing.expect((try tx.intervention()) == null);
    }
}

test "@pmFromFile without a data provider does not load the file's phrases" {
    // Plain `compile` (no provider) cannot read the data file, so a real RCE
    // payload that would match a file phrase passes untouched — confirming the
    // file's contents are only available when a provider is supplied.
    const input =
        \\SecRule ARGS "@pmFromFile shells.data" "id:1,phase:1,deny,status:403,t:none"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "rce.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/x?c=/bin/cat%20/etc/passwd", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    try tx.evaluatePhase(std.testing.allocator, .request_headers);
    try std.testing.expect((try tx.intervention()) == null);
}

test "evaluatePhase autonomously runs a rule set and blocks a malicious request" {
    const input =
        \\SecRule ARGS "@rx select.*from" "id:1,phase:1,t:lowercase,deny,status:403,msg:'SQLi'"
        \\SecRule ARGS "@rx benign-never-matches-xyz" "id:2,phase:1,pass,nolog"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "phase.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    // A request whose arg contains a SQLi pattern is blocked.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/x?q=SELECT%20*%20FROM%20users", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        const decision = (try tx.intervention()).?;
        try std.testing.expectEqual(Intervention.Action.deny, decision.action);
        try std.testing.expectEqual(@as(u16, 403), decision.status);
    }

    // A benign request passes with no intervention.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/x?q=hello+world", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        try std.testing.expect((try tx.intervention()) == null);
    }
}

test "a captured regex group is available as TX.N after the rule applies" {
    const input =
        \\SecRule ARGS "@rx attack-(\d+)" "id:1,phase:1,capture,setvar:'tx.hit=%{TX.1}',pass,nolog"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "capture.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/x?p=attack-4242", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();

    var cursor = try PhaseCursor.init(&tx, .request_headers);
    _ = (try cursor.next()).?;
    // Evaluate + apply the rule; the capture group (4242) should reach TX.1,
    // and setvar copies it to TX.hit.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const match = (try tx.evaluateRule(arena.allocator(), @fromBackingInt(0))).?;
    _ = try tx.applyMatchedRule(@fromBackingInt(0), match);
    try std.testing.expectEqualStrings("4242", (try tx.collectionFirst(.tx, "1")).?.value);
    try std.testing.expectEqualStrings("4242", (try tx.collectionFirst(.tx, "hit")).?.value);
}

test "evaluateRule with multiMatch matches at an intermediate transformation stage" {
    // Without multiMatch this would only see the final (url-decoded) value; with
    // it, the operator also runs against the pre-decode stage.
    const input =
        \\SecRule ARGS "@contains %20" "id:1,phase:1,t:urlDecodeUni,multiMatch,deny"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "multimatch.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    // The raw arg value contains the literal "%20"; url-decoding turns it into a
    // space, so "@contains %20" only matches the pre-decode stage.
    try tx.processUri("/x?p=a%2520b", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();

    const match = (try tx.evaluateRule(a, @fromBackingInt(0)));
    try std.testing.expect(match != null);
    try std.testing.expect(std.mem.indexOf(u8, match.?.value, "%20") != null);
}

test "evaluateRule expands a macro in the operator argument" {
    const input =
        \\SecRule ARGS "@streq %{TX.secret}" "id:1,phase:1,deny"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "macro-op.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/x?token=hunter2", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    // The operator argument %{TX.secret} resolves to "hunter2" at match time.
    try tx.setCollectionValue(.tx, "secret", "hunter2", .{ .origin = .rule, .offset = 0, .length = 7 });

    const match = (try tx.evaluateRule(a, @fromBackingInt(0))).?;
    try std.testing.expectEqualStrings("ARGS:token", match.name);
    try std.testing.expectEqualStrings("hunter2", match.value);
}

test "evaluateRule matches a rule operator against resolved, transformed targets" {
    const input =
        \\SecRule ARGS "@rx attack" "id:1,phase:2,t:lowercase,deny"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "evaluate-rule.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    // A request whose arg contains "ATTACK" (matched after t:lowercase).
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/x?input=ATTACKER", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        const match = (try tx.evaluateRule(a, @fromBackingInt(0))).?;
        try std.testing.expectEqualStrings("ARGS:input", match.name);
        // The value is the transformed (lowercased) arg the operator matched.
        try std.testing.expectEqualStrings("attacker", match.value);
    }

    // A request with a benign arg does not match.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/x?input=hello", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try std.testing.expect((try tx.evaluateRule(a, @fromBackingInt(0))) == null);
    }
}

test "resolveTarget yields scalar values, collection entries, and counts" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/search?q=zig&q=lang&empty=", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    // Scalar variable → single value.
    const method = try tx.resolveTarget(a, "REQUEST_METHOD", null, false);
    try std.testing.expectEqual(@as(usize, 1), method.len);
    try std.testing.expectEqualStrings("GET", method[0].value);

    // Collection with a key selector → the matching entry.
    const q = try tx.resolveTarget(a, "ARGS", "q", false);
    try std.testing.expectEqual(@as(usize, 2), q.len); // q appears twice
    try std.testing.expectEqualStrings("zig", q[0].value);

    // Collection with no selector → all entries (q, q, empty).
    const all_args = try tx.resolveTarget(a, "ARGS", null, false);
    try std.testing.expectEqual(@as(usize, 3), all_args.len);

    // Count form → a single decimal cardinality.
    const count = try tx.resolveTarget(a, "ARGS", null, true);
    try std.testing.expectEqual(@as(usize, 1), count.len);
    try std.testing.expectEqualStrings("3", count[0].value);

    // A scalar count is 0/1; an absent scalar counts as 0.
    const missing = try tx.resolveTarget(a, "REQUEST_METHOD", null, true);
    try std.testing.expectEqualStrings("1", missing[0].value);

    // An unknown variable yields nothing.
    const unknown = try tx.resolveTarget(a, "NOT_A_VARIABLE", null, false);
    try std.testing.expectEqual(@as(usize, 0), unknown.len);

    // A regex key selector (ARGS:/^q$/) matches by pattern over the keys.
    const regex_sel = try tx.resolveTarget(a, "ARGS", "/^q$/", false);
    try std.testing.expectEqual(@as(usize, 2), regex_sel.len); // both "q" entries
    // A non-matching pattern yields nothing.
    const no_match = try tx.resolveTarget(a, "ARGS", "/^zzz$/", false);
    try std.testing.expectEqual(@as(usize, 0), no_match.len);
}

test "processUri populates ARGS_GET from the decoded query string" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/search?q=zig+lang&empty=&flag&name=%41lice", "GET", "HTTP/1.1");

    try std.testing.expectEqualStrings("zig lang", (try tx.collectionFirst(.args_get, "q")).?.value);
    try std.testing.expectEqualStrings("zig lang", (try tx.collectionFirst(.args, "q")).?.value);
    try std.testing.expectEqualStrings("q", (try tx.collectionFirst(.args_get_names, "q")).?.value);
    try std.testing.expectEqualStrings("", (try tx.collectionFirst(.args_get, "empty")).?.value);
    try std.testing.expectEqualStrings("", (try tx.collectionFirst(.args_get, "flag")).?.value);
    try std.testing.expectEqualStrings("Alice", (try tx.collectionFirst(.args_get, "name")).?.value);
}

test "addRequestHeader populates REQUEST_COOKIES from the Cookie header" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/", "GET", "HTTP/1.1");
    try tx.addRequestHeader("Cookie", "SESSION=abc; theme=dark; flag");

    try std.testing.expectEqualStrings("abc", (try tx.collectionFirst(.request_cookies, "SESSION")).?.value);
    try std.testing.expectEqualStrings("dark", (try tx.collectionFirst(.request_cookies, "theme")).?.value);
    try std.testing.expectEqualStrings("", (try tx.collectionFirst(.request_cookies, "flag")).?.value);
    try std.testing.expectEqualStrings("theme", (try tx.collectionFirst(.request_cookies_names, "theme")).?.value);
}

test "SecArgumentSeparator reconfigures query parsing" {
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "sep.conf", "SecArgumentSeparator \";\"", .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.buildTransferringPlan(plan);
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/p?a=1;b=2", "GET", "HTTP/1.1");

    try std.testing.expectEqualStrings("1", (try tx.collectionFirst(.args_get, "a")).?.value);
    try std.testing.expectEqualStrings("2", (try tx.collectionFirst(.args_get, "b")).?.value);
    // With ';' as the separator, no argument named "a=1;b" exists under '&'.
    try std.testing.expect((try tx.collectionFirst(.args_get, "a=1;b")) == null);
}

test "engine initializes mutates flushes and expires persistent collections" {
    var memory = persistent.InMemoryBackend.init(std.testing.allocator);
    defer memory.deinit();
    var clock: TestClock = .{ .unix_nanoseconds = 5 * std.time.ns_per_s, .awake_nanoseconds = 0 };
    var builder = Builder.init(std.testing.allocator);
    builder.setPersistentBackend(memory.backend());
    builder.setClockSource(.{ .context = &clock, .nowFn = TestClock.now });
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    var first = waf.newTransaction();
    try first.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try first.processUri("/", "GET", "HTTP/1.1");
    try std.testing.expectEqual(PersistentInitialization.loaded, try first.initializePersistentCollection(.ip, "192.0.2.20"));
    try std.testing.expectEqual(PersistentInitialization.already_initialized, try first.initializePersistentCollection(.ip, "192.0.2.20"));
    try first.setPersistentCollectionValue(.ip, "score", "not-a-number");
    try first.addPersistentCollectionValue(.ip, "score", 2);
    try first.expirePersistentCollectionValue(.ip, "score", 1);
    try std.testing.expectEqualStrings("2", (try first.collectionFirst(.ip, "SCORE")).?.value);
    try first.processLogging();
    first.deinit();

    var second = waf.newTransaction();
    try second.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try second.processUri("/", "GET", "HTTP/1.1");
    try std.testing.expectEqual(PersistentInitialization.loaded, try second.initializePersistentCollection(.ip, "192.0.2.20"));
    try std.testing.expectEqualStrings("2", (try second.collectionFirst(.ip, "score")).?.value);
    second.deinit();

    clock.unix_nanoseconds += std.time.ns_per_s;
    var expired = waf.newTransaction();
    try expired.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try expired.processUri("/", "GET", "HTTP/1.1");
    _ = try expired.initializePersistentCollection(.ip, "192.0.2.20");
    try std.testing.expect((try expired.collectionFirst(.ip, "score")) == null);
    expired.deinit();
}

test "persistent engine APIs reject absent backend explicitly" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try tx.processUri("/", "GET", "HTTP/1.1");
    try std.testing.expectError(error.PersistentBackendNotConfigured, tx.initializePersistentCollection(.ip, "192.0.2.20"));
}

test "persistent backend failure policy is explicit and observable" {
    var unavailable: UnavailablePersistence = .{};
    var open_builder = Builder.init(std.testing.allocator);
    open_builder.setPersistentBackend(unavailable.backend());
    open_builder.setPersistentFailurePolicy(.fail_open);
    const open_waf = try open_builder.build();
    defer open_waf.deinit() catch unreachable;
    var open_tx = open_waf.newTransaction();
    defer open_tx.deinit();
    try open_tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try open_tx.processUri("/", "GET", "HTTP/1.1");
    try std.testing.expectEqual(PersistentInitialization.failed_open, try open_tx.initializePersistentCollection(.ip, "192.0.2.20"));
    try std.testing.expectEqual(PersistentFailure.unavailable, open_tx.lastPersistentFailure().?);

    var closed_builder = Builder.init(std.testing.allocator);
    closed_builder.setPersistentBackend(unavailable.backend());
    closed_builder.setPersistentFailurePolicy(.fail_closed);
    const closed_waf = try closed_builder.build();
    defer closed_waf.deinit() catch unreachable;
    var closed_tx = closed_waf.newTransaction();
    defer closed_tx.deinit();
    try closed_tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try closed_tx.processUri("/", "GET", "HTTP/1.1");
    try std.testing.expectError(error.Unavailable, closed_tx.initializePersistentCollection(.ip, "192.0.2.20"));
    try std.testing.expectEqual(PersistentFailure.unavailable, closed_tx.lastPersistentFailure().?);
}

test "builder rejects missing persistent backend capabilities" {
    var unavailable: UnavailablePersistence = .{};
    var required = persistent.BackendFeatureSet.core();
    required.insert(.hard_deadlines);
    var builder = Builder.init(std.testing.allocator);
    builder.setPersistentBackend(unavailable.backend());
    builder.setPersistentRequiredFeatures(required);
    try std.testing.expectError(error.MissingPersistentBackendFeature, builder.build());
}

test "TX numeric mutation follows setvar prefix and overflow semantics" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try tx.processUri("/", "GET", "HTTP/1.1");
    const source: collections.Source = .{ .origin = .rule, .offset = 0, .length = 0 };
    try tx.setCollectionValue(.tx, "score", "  -2tail", source);
    try tx.addTransactionCollectionValue("SCORE", 5);
    try std.testing.expectEqualStrings("3", (try tx.collectionFirst(.tx, "score")).?.value);
    try tx.setCollectionValue(.tx, "bad", "not-numeric", source);
    try tx.addTransactionCollectionValue("bad", 4);
    try std.testing.expectEqualStrings("4", (try tx.collectionFirst(.tx, "bad")).?.value);
    try tx.setCollectionValue(.tx, "maximum", "9223372036854775807", source);
    try std.testing.expectError(error.CapacityExceeded, tx.addTransactionCollectionValue("maximum", 1));
    try std.testing.expectEqualStrings("9223372036854775807", (try tx.collectionFirst(.tx, "maximum")).?.value);
}

test "setsid setuid and setrsc bind keys and compatibility scalars" {
    var memory = persistent.InMemoryBackend.init(std.testing.allocator);
    defer memory.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setPersistentBackend(memory.backend());
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try tx.processUri("/account", "GET", "HTTP/1.1");
    try std.testing.expectEqual(PersistentInitialization.loaded, try tx.setSessionCollection("session-1"));
    try std.testing.expectEqual(PersistentInitialization.loaded, try tx.setUserCollection("alice"));
    try std.testing.expectEqual(PersistentInitialization.loaded, try tx.setResourceCollection("/account"));
    try std.testing.expectEqualStrings("session-1", (try tx.scalar(.session_id)).?.value);
    try std.testing.expectEqualStrings("alice", (try tx.scalar(.user_id)).?.value);
    try std.testing.expectEqualStrings("/account", (try tx.scalar(.resource)).?.value);
}

test "rule projection uses chain-head metadata and capture replacement is bounded" {
    const input =
        \\SecRule ARGS @rx "id:42,chain,msg:'head message',rev:'2',severity:CRITICAL,maturity:9,accuracy:8,ver:'test/1',tag:'one',tag:'two'"
        \\SecRule TX @rx capture
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "match-projection.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try tx.processUri("/", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();

    const projection = try tx.projectRuleMetadata(@fromBackingInt(1));
    try std.testing.expectEqual(@as(compiled_plan.RuleId, @fromBackingInt(0)), projection.chain_head);
    try std.testing.expectEqual(@as(?u64, 42), projection.external_id);
    try std.testing.expectEqual(@as(?u8, 2), projection.severity);
    try std.testing.expectEqual(@as(u32, 2), projection.tags_count);
    try std.testing.expectEqualStrings("42", (try tx.collectionFirst(.rule, "id")).?.value);
    try std.testing.expectEqualStrings("head message", (try tx.collectionFirst(.rule, "msg")).?.value);
    try std.testing.expectEqualStrings("2", (try tx.collectionFirst(.rule, "severity")).?.value);
    try std.testing.expectEqualStrings("test/1", (try tx.collectionFirst(.rule, "ver")).?.value);

    const source: collections.Source = .{ .origin = .request_body, .offset = 100, .length = 5 };
    try tx.setCollectionValue(.tx, "1", "stale", source);
    try tx.setCollectionValue(.tx, "9", "stale", source);
    const capture_ranges = [_]?CaptureRange{
        .{ .start = 0, .end = 5 },
        null,
        .{ .start = 2, .end = 3 },
        .{ .start = 4, .end = 4 },
    };
    try std.testing.expectEqual(@as(usize, 3), try tx.replaceCaptures(.{
        .name = "ARGS:value",
        .value = "ab\x00cd",
        .source = source,
        .captures = &capture_ranges,
    }));
    try std.testing.expectEqualSlices(u8, "ab\x00cd", (try tx.collectionFirst(.tx, "0")).?.value);
    try std.testing.expect((try tx.collectionFirst(.tx, "1")) == null);
    try std.testing.expectEqualSlices(u8, "\x00", (try tx.collectionFirst(.tx, "2")).?.value);
    try std.testing.expectEqualStrings("", (try tx.collectionFirst(.tx, "3")).?.value);
    try std.testing.expect((try tx.collectionFirst(.tx, "9")) == null);
    try std.testing.expectEqual(@as(usize, 102), (try tx.collectionFirst(.tx, "2")).?.source.offset);

    const invalid = [_]?CaptureRange{.{ .start = 0, .end = 6 }};
    try std.testing.expectError(error.InvalidMatchContext, tx.replaceCaptures(.{
        .name = "ARGS:value",
        .value = "ab\x00cd",
        .source = source,
        .captures = &invalid,
    }));
    try std.testing.expectEqualSlices(u8, "ab\x00cd", (try tx.collectionFirst(.tx, "0")).?.value);
    const too_many = [_]?CaptureRange{ null, null, null, null, null, null, null, null, null, null, null };
    try std.testing.expectError(error.TooManyCaptures, tx.replaceCaptures(.{
        .name = "ARGS:value",
        .value = "value",
        .source = source,
        .captures = &too_many,
    }));
}

test "compiled effect text expands typed scalar keyed and unkeyed macros" {
    var parsed = try seclang.parser.parseBytes(
        std.testing.allocator,
        "effect-expansion.conf",
        "SecRule ARGS @rx \"id:1,setenv:'RESULT=%{REQUEST_URI}-%{TX.user}-%{ARGS}-%{TX.missing}'\"",
        .{},
        .{},
    );
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try tx.processUri("/macro", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    const source: collections.Source = .{ .origin = .rule, .offset = 0, .length = 1 };
    try tx.setCollectionValue(.tx, "user", "alice", source);
    try tx.setCollectionValue(.args, "first", "value", source);
    const effect = plan.nondisruptive_effects[plan.rules[0].effects_start];
    const expanded = try tx.expandEffectText(effect.value.?, std.testing.allocator);
    defer std.testing.allocator.free(expanded);
    try std.testing.expectEqualStrings("/macro-alice-value-", expanded);

    var expression_builder = Builder.init(std.testing.allocator);
    expression_builder.setRetainedPlan(plan);
    expression_builder.setMacroMissingPolicy(.expression);
    const expression_waf = try expression_builder.build();
    defer expression_waf.deinit() catch unreachable;
    var expression_tx = expression_waf.newTransaction();
    defer expression_tx.deinit();
    try expression_tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try expression_tx.processUri("/macro", "GET", "HTTP/1.1");
    try expression_tx.processRequestHeaders();
    const preserved = try expression_tx.expandEffectText(effect.value.?, std.testing.allocator);
    defer std.testing.allocator.free(preserved);
    try std.testing.expectEqualStrings("/macro-TX.user-ARGS-TX.missing", preserved);
}

test "local matched-rule effects preflight sequential shadow state and commit atomically" {
    const input =
        \\SecDefaultAction "phase:2,log,auditlog,pass"
        \\SecRule ARGS @rx "id:42,msg:'rule %{TX.a}',logdata:'score=%{TX.b}',tag:'first',tag:'score-%{TX.a}',severity:CRITICAL,capture,nolog,setvar:'tx.a=1',setvar:'tx.b=+2',setvar:'tx.c=%{TX.a}',setvar:'tx.a=+%{TX.b}',setvar:'!tx.old',setvar:'tx.rule_msg=%{RULE.msg}',setenv:'ZIG_WAF_TEST_ENV_SHOULD_NOT_EXIST=%{TX.a}'"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "local-effects.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try tx.processUri("/", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    const source: collections.Source = .{ .origin = .request_body, .offset = 50, .length = 5 };
    try tx.setCollectionValue(.tx, "b", "3", source);
    try tx.setCollectionValue(.tx, "old", "stale", source);
    try tx.setCollectionValue(.tx, "9", "stale-capture", source);
    const captures = [_]?CaptureRange{ .{ .start = 0, .end = 5 }, null, .{ .start = 1, .end = 3 } };
    try std.testing.expect(std.c.getenv("ZIG_WAF_TEST_ENV_SHOULD_NOT_EXIST") == null);
    const outcome = try tx.applyLocalMatchedRule(@fromBackingInt(0), .{
        .name = "ARGS:value",
        .value = "value",
        .source = source,
        .captures = &captures,
    });
    try std.testing.expectEqual(@as(usize, 11), outcome.effects_applied);
    try std.testing.expectEqual(@as(usize, 2), outcome.captures_written);
    try std.testing.expect(!outcome.log);
    try std.testing.expect(outcome.audit_log);
    try std.testing.expectEqual(@as(usize, 0), outcome.pending_persistent_effects);
    try std.testing.expectEqualStrings("6", (try tx.collectionFirst(.tx, "a")).?.value);
    try std.testing.expectEqualStrings("5", (try tx.collectionFirst(.tx, "b")).?.value);
    try std.testing.expectEqualStrings("1", (try tx.collectionFirst(.tx, "c")).?.value);
    try std.testing.expect((try tx.collectionFirst(.tx, "old")) == null);
    try std.testing.expectEqualStrings("rule %{TX.a}", (try tx.collectionFirst(.tx, "rule_msg")).?.value);
    try std.testing.expectEqualStrings("6", (try tx.collectionFirst(.env, "ZIG_WAF_TEST_ENV_SHOULD_NOT_EXIST")).?.value);
    try std.testing.expectEqualStrings("rule %{TX.a}", (try tx.collectionFirst(.rule, "msg")).?.value);
    try std.testing.expectEqualStrings("value", (try tx.collectionFirst(.tx, "0")).?.value);
    try std.testing.expect((try tx.collectionFirst(.tx, "1")) == null);
    try std.testing.expectEqualStrings("al", (try tx.collectionFirst(.tx, "2")).?.value);
    try std.testing.expect((try tx.collectionFirst(.tx, "9")) == null);
    try std.testing.expect(std.c.getenv("ZIG_WAF_TEST_ENV_SHOULD_NOT_EXIST") == null);
    try std.testing.expectEqual(@as(usize, 1), tx.matchIntentCount());
    const intent = tx.matchIntent(outcome.intent).?;
    try std.testing.expectEqual(@as(?u64, 42), intent.external_id);
    try std.testing.expectEqual(@as(?u3, 2), intent.severity);
    try std.testing.expectEqualStrings("rule 6", intent.message.?);
    try std.testing.expectEqualStrings("score=5", intent.log_data.?);
    try std.testing.expectEqual(@as(usize, 2), intent.tags.len);
    try std.testing.expectEqualStrings("first", intent.tags[0]);
    try std.testing.expectEqualStrings("score-6", intent.tags[1]);
    try std.testing.expectEqualStrings("ARGS:value", intent.matched_name);
    try std.testing.expectEqualStrings("value", intent.matched_value);
    try std.testing.expect(!intent.log);
    try std.testing.expect(intent.audit_log);
    try std.testing.expectEqual(@as(usize, 11), intent.effects_applied);
}

test "failed local effect preflight preserves RULE ENV and TX state" {
    const input =
        \\SecRule ARGS @rx "id:7,msg:'new',setenv:'SHOULD_NOT_COMMIT=changed',setvar:'tx.maximum=+1'"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "failed-local-effects.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var clock: TestClock = .{ .unix_nanoseconds = 0, .awake_nanoseconds = 0 };
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    builder.setClockSource(.{ .context = &clock, .nowFn = TestClock.now });
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try tx.processUri("/", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    const source: collections.Source = .{ .origin = .rule, .offset = 0, .length = 1 };
    try tx.setCollectionValue(.rule, "msg", "old", source);
    try tx.setCollectionValue(.tx, "maximum", "9223372036854775807", source);
    clock.awake_nanoseconds = 5 * std.time.ns_per_ms;
    try std.testing.expectError(error.CapacityExceeded, tx.applyLocalMatchedRule(@fromBackingInt(0), .{
        .name = "ARGS:value",
        .value = "value",
        .source = source,
    }));
    try std.testing.expectEqualStrings("old", (try tx.collectionFirst(.rule, "msg")).?.value);
    try std.testing.expectEqualStrings("9223372036854775807", (try tx.collectionFirst(.tx, "maximum")).?.value);
    try std.testing.expect((try tx.collectionFirst(.env, "SHOULD_NOT_COMMIT")) == null);
    try std.testing.expectEqualStrings("0", tx.scalar_variables.get(.duration, .request_headers).?.value);
    try std.testing.expectEqual(@as(usize, 0), tx.matchIntentCount());
}

test "matched-rule application preserves visible state across every allocation failure" {
    const input =
        \\SecRule ARGS @rx "id:77,msg:'score=%{TX.score}',tag:'allocation-%{TX.score}',tag:'allocation-target',capture,setvar:'tx.score=+1',setenv:'SCORE=%{TX.score}',ctl:ruleRemoveById=77,ctl:ruleRemoveTargetByTag=allocation-target;ARGS:secret"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "action-allocation.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(allocator: std.mem.Allocator, retained_plan: *const compiled_plan.Plan) !void {
            var builder = Builder.init(allocator);
            builder.setRetainedPlan(retained_plan);
            const waf = try builder.build();
            defer waf.deinit() catch unreachable;
            var tx = waf.newTransaction();
            defer tx.deinit();
            try tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
            try tx.processUri("/", "POST", "HTTP/1.1");
            try tx.processRequestHeaders();
            const source: collections.Source = .{ .origin = .request_body, .offset = 0, .length = 5 };
            try tx.setCollectionValue(.tx, "score", "4", source);
            const captures = [_]?CaptureRange{.{ .start = 0, .end = 5 }};
            const outcome = tx.applyLocalMatchedRule(@fromBackingInt(0), .{
                .name = "ARGS:value",
                .value = "value",
                .source = source,
                .captures = &captures,
            }) catch |err| {
                if (err == error.OutOfMemory) {
                    try std.testing.expectEqualStrings("4", (try tx.collectionFirst(.tx, "score")).?.value);
                    try std.testing.expect((try tx.collectionFirst(.env, "SCORE")) == null);
                    try std.testing.expect((try tx.collectionFirst(.tx, "0")) == null);
                    try std.testing.expectEqual(@as(usize, 0), tx.matchIntentCount());
                    try std.testing.expect(!tx.ruleExcluded(@fromBackingInt(0)));
                    try std.testing.expect(!(try tx.targetExcluded(@fromBackingInt(0), "ARGS:secret")));
                }
                return err;
            };
            try std.testing.expectEqualStrings("5", (try tx.collectionFirst(.tx, "score")).?.value);
            try std.testing.expectEqualStrings("value", tx.matchIntent(outcome.intent).?.matched_value);
            try std.testing.expect(tx.ruleExcluded(@fromBackingInt(0)));
            try std.testing.expect(try tx.targetExcluded(@fromBackingInt(0), "ARGS:secret"));
        }
    }.run, .{plan});
}

test "regex target staging releases every induced allocation failure" {
    const input =
        \\SecRule ARGS @rx "id:77,setvar:'tx.score=+1',ctl:ruleRemoveTargetById=77;ARGS:/^sec/"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "regex-target-allocation.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();

    var application_failures: usize = 0;
    var consecutive_complete_runs: usize = 0;
    var fail_index: usize = 0;
    while (fail_index < 256 and consecutive_complete_runs < 8) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index });
        var apply_attempted = false;
        var apply_completed = false;
        const result = struct {
            fn run(
                allocator: std.mem.Allocator,
                retained_plan: *const compiled_plan.Plan,
                attempted: *bool,
                completed: *bool,
            ) !void {
                var builder = Builder.init(allocator);
                builder.setRetainedPlan(retained_plan);
                const waf = try builder.build();
                defer waf.deinit() catch unreachable;
                var tx = waf.newTransaction();
                defer tx.deinit();
                try tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
                try tx.processUri("/", "POST", "HTTP/1.1");
                try tx.processRequestHeaders();
                const source: collections.Source = .{ .origin = .request_body, .offset = 0, .length = 5 };
                try tx.setCollectionValue(.tx, "score", "4", source);
                attempted.* = true;
                _ = tx.applyLocalMatchedRule(@fromBackingInt(0), .{
                    .name = "ARGS:value",
                    .value = "value",
                    .source = source,
                }) catch |err| {
                    if (err == error.OutOfMemory) {
                        try std.testing.expectEqualStrings("4", (try tx.collectionFirst(.tx, "score")).?.value);
                        try std.testing.expectEqual(@as(usize, 0), tx.matchIntentCount());
                        try std.testing.expectEqual(@as(usize, 0), tx.regex_target_exclusions.items.len);
                    }
                    return err;
                };
                completed.* = true;
                try std.testing.expectEqualStrings("5", (try tx.collectionFirst(.tx, "score")).?.value);
                try std.testing.expectEqual(@as(usize, 1), tx.regex_target_exclusions.items.len);
            }
        }.run(failing.allocator(), plan, &apply_attempted, &apply_completed);

        if (result) |_| {
            if (failing.has_induced_failure) return error.SwallowedOutOfMemoryError;
            consecutive_complete_runs += 1;
        } else |err| switch (err) {
            error.OutOfMemory => {
                try std.testing.expect(failing.has_induced_failure);
                consecutive_complete_runs = 0;
                if (apply_attempted and !apply_completed) application_failures += 1;
            },
            else => return err,
        }
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
    }
    try std.testing.expect(application_failures != 0);
    try std.testing.expect(consecutive_complete_runs == 8);
}

test "matched-rule effects bind mutate expire and flush persistent namespaces" {
    const input =
        \\SecRule ARGS @rx "id:8,initcol:'ip=%{REMOTE_ADDR}',setvar:'ip.score=1',setvar:'ip.score=+2',deprecatevar:'ip.score=1/10',expirevar:'ip.score=60',setsid:'%{TX.sid}',setvar:'session.flag=1',setuid:'alice',setvar:'user.copy=%{SESSION.flag}',setrsc:'/account',setvar:'resource.hit'"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "persistent-effects.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var memory = persistent.InMemoryBackend.init(std.testing.allocator);
    defer memory.deinit();
    var clock: TestClock = .{ .unix_nanoseconds = 5 * std.time.ns_per_s, .awake_nanoseconds = 0 };
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    builder.setPersistentBackend(memory.backend());
    builder.setClockSource(.{ .context = &clock, .nowFn = TestClock.now });
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try tx.processUri("/", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    try tx.setCollectionValue(.tx, "sid", "session-1", .{ .origin = .rule, .offset = 0, .length = 9 });

    const outcome = try tx.applyMatchedRule(@fromBackingInt(0), .{
        .name = "ARGS:value",
        .value = "value",
        .source = .{ .origin = .request_body, .offset = 0, .length = 5 },
    });
    try std.testing.expectEqual(@as(usize, 11), outcome.effects_applied);
    try std.testing.expectEqual(@as(usize, 0), outcome.pending_persistent_effects);
    try std.testing.expectEqualStrings("3", (try tx.collectionFirst(.ip, "score")).?.value);
    try std.testing.expectEqualStrings("1", (try tx.collectionFirst(.session, "flag")).?.value);
    try std.testing.expectEqualStrings("1", (try tx.collectionFirst(.user, "copy")).?.value);
    try std.testing.expectEqualStrings("1", (try tx.collectionFirst(.resource, "hit")).?.value);
    try std.testing.expectEqualStrings("session-1", (try tx.scalar(.session_id)).?.value);
    try std.testing.expectEqualStrings("alice", (try tx.scalar(.user_id)).?.value);
    try std.testing.expectEqualStrings("/account", (try tx.scalar(.resource)).?.value);
    try std.testing.expectEqual(@as(usize, 4), try tx.flushPersistentCollections());

    var ip_before_expiry = try memory.backend().load(std.testing.allocator, .ip, "192.0.2.20", 65 * std.time.ns_per_s - 1, .{});
    defer ip_before_expiry.deinit();
    try std.testing.expectEqualStrings("3", ip_before_expiry.values.items[0].value);
    try std.testing.expectEqual(@as(i64, 5 * std.time.ns_per_s), ip_before_expiry.values.items[0].updated_at_ns.?);
    var ip_at_expiry = try memory.backend().load(std.testing.allocator, .ip, "192.0.2.20", 65 * std.time.ns_per_s, .{});
    defer ip_at_expiry.deinit();
    try std.testing.expectEqual(@as(usize, 0), ip_at_expiry.values.items.len);
}

test "matched decisions commit owned intervention and flow evidence atomically" {
    const input =
        \\SecRule ARGS @rx "id:10,setvar:'tx.path=blocked',redirect:'https://example.test/%{TX.path}',status:418"
        \\SecRule ARGS @rx "id:11,allow:request,skip:2"
        \\SecRule ARGS @rx "id:12,setvar:'tx.second=1',drop"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "runtime-decisions.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    const context: MatchContext = .{
        .name = "ARGS:value",
        .value = "value",
        .source = .{ .origin = .request_body, .offset = 0, .length = 5 },
    };

    var redirect_tx = waf.newTransaction();
    defer redirect_tx.deinit();
    try redirect_tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try redirect_tx.processUri("/", "GET", "HTTP/1.1");
    try redirect_tx.processRequestHeaders();
    const redirect_outcome = try redirect_tx.applyMatchedRule(@fromBackingInt(0), context);
    try std.testing.expectEqual(compiled_plan.DisruptiveKind.redirect, redirect_outcome.disruptive);
    try std.testing.expectEqual(@as(u16, 302), redirect_outcome.disruptive_status);
    const intervention = (try redirect_tx.intervention()).?;
    try std.testing.expectEqual(Intervention.Action.redirect, intervention.action);
    try std.testing.expectEqualStrings("https://example.test/blocked", intervention.destination.?);
    try std.testing.expect(intervention.enforced);
    try std.testing.expect(redirect_tx.isPhaseInterrupted());
    const intent = redirect_tx.matchIntent(redirect_outcome.intent).?;
    try std.testing.expectEqualStrings(intervention.destination.?, intent.disruptive_destination.?);
    try std.testing.expectError(error.InterventionAlreadyRecorded, redirect_tx.applyMatchedRule(@fromBackingInt(2), context));
    try std.testing.expect((try redirect_tx.collectionFirst(.tx, "second")) == null);
    try std.testing.expectEqual(@as(usize, 1), redirect_tx.matchIntentCount());

    var allow_tx = waf.newTransaction();
    defer allow_tx.deinit();
    try allow_tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try allow_tx.processUri("/", "GET", "HTTP/1.1");
    try allow_tx.processRequestHeaders();
    _ = try allow_tx.applyMatchedRule(@fromBackingInt(1), context);
    try std.testing.expectEqual(action_config.AllowScope.request, allow_tx.flowState().allow_scope.?);
    try std.testing.expectEqual(@as(u32, 2), allow_tx.flowState().skip);
    try std.testing.expect(allow_tx.isPhaseInterrupted());

    var detection_builder = Builder.init(std.testing.allocator);
    detection_builder.setRetainedPlan(plan);
    detection_builder.setMode(.detection_only);
    const detection_waf = try detection_builder.build();
    defer detection_waf.deinit() catch unreachable;
    var detection_tx = detection_waf.newTransaction();
    defer detection_tx.deinit();
    try detection_tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try detection_tx.processUri("/", "GET", "HTTP/1.1");
    try detection_tx.processRequestHeaders();
    _ = try detection_tx.applyMatchedRule(@fromBackingInt(0), context);
    _ = try detection_tx.applyMatchedRule(@fromBackingInt(2), context);
    try std.testing.expect(!(try detection_tx.intervention()).?.enforced);
    try std.testing.expect(!detection_tx.isPhaseInterrupted());
    try std.testing.expect(!detection_tx.isTerminated());
    try std.testing.expectEqual(@as(usize, 2), detection_tx.matchIntentCount());
    try std.testing.expectEqualStrings("1", (try detection_tx.collectionFirst(.tx, "second")).?.value);
}

test "proxy decisions require an explicitly advertised connector capability" {
    const input =
        \\SecRule ARGS @rx "id:20,setvar:'tx.proxy=1',proxy:'https://upstream.test/%{REQUEST_URI}'"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "proxy-capability.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    const context: MatchContext = .{
        .name = "ARGS:value",
        .value = "value",
        .source = .{ .origin = .request_body, .offset = 0, .length = 5 },
    };

    var disabled_builder = Builder.init(std.testing.allocator);
    disabled_builder.setRetainedPlan(plan);
    const disabled_waf = try disabled_builder.build();
    defer disabled_waf.deinit() catch unreachable;
    var disabled_tx = disabled_waf.newTransaction();
    defer disabled_tx.deinit();
    try disabled_tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try disabled_tx.processUri("/proxy", "GET", "HTTP/1.1");
    try disabled_tx.processRequestHeaders();
    try std.testing.expectError(error.UnsupportedIntervention, disabled_tx.applyMatchedRule(@fromBackingInt(0), context));
    try std.testing.expect((try disabled_tx.collectionFirst(.tx, "proxy")) == null);
    try std.testing.expectEqual(@as(usize, 0), disabled_tx.matchIntentCount());

    var enabled_builder = Builder.init(std.testing.allocator);
    enabled_builder.setRetainedPlan(plan);
    enabled_builder.setInterventionCapabilities(.{ .proxy = true });
    const enabled_waf = try enabled_builder.build();
    defer enabled_waf.deinit() catch unreachable;
    var enabled_tx = enabled_waf.newTransaction();
    defer enabled_tx.deinit();
    try enabled_tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try enabled_tx.processUri("/proxy", "GET", "HTTP/1.1");
    try enabled_tx.processRequestHeaders();
    _ = try enabled_tx.applyMatchedRule(@fromBackingInt(0), context);
    const intervention = (try enabled_tx.intervention()).?;
    try std.testing.expectEqual(Intervention.Action.proxy, intervention.action);
    try std.testing.expectEqualStrings("https://upstream.test//proxy", intervention.destination.?);
    try std.testing.expectEqualStrings("1", (try enabled_tx.collectionFirst(.tx, "proxy")).?.value);
}

test "transaction executes typed member pipelines without publishing match state" {
    const input =
        \\SecCacheTransformations On
        \\SecRule ARGS @rx "id:31,multiMatch,t:urlDecode,t:lowercase,chain"
        \\SecRule ARGS @rx "t:none,t:uppercase"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "transform-pipeline.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();

    const source: collections.Source = .{ .origin = .request_body, .offset = 41, .length = 3 };
    const head = try tx.transformRuleValue(@fromBackingInt(0), .{
        .name = "ARGS:value",
        .value = "%41",
        .source = source,
    });
    try std.testing.expectEqualStrings("a", head.value);
    try std.testing.expectEqualStrings("ARGS:value", head.name);
    try std.testing.expectEqual(source, head.source);
    try std.testing.expectEqual(@as(u32, 2), head.steps_executed);
    try std.testing.expectEqual(@as(usize, 3), head.checkpoints.len);
    try std.testing.expectEqualStrings("%41", head.checkpoints[0].bytes);
    try std.testing.expectEqualStrings("A", head.checkpoints[1].bytes);
    try std.testing.expectEqualStrings("a", head.checkpoints[2].bytes);
    try std.testing.expectEqual(@as(usize, 0), tx.matchIntentCount());
    try std.testing.expect((try tx.intervention()) == null);

    const cached_head = try tx.transformRuleValue(@fromBackingInt(0), .{
        .name = "ARGS:value",
        .value = "%41",
        .source = source,
    });
    try std.testing.expectEqual(transformations.Storage.cache, cached_head.storage);
    try std.testing.expectEqualStrings("a", cached_head.value);
    try std.testing.expectEqual(@as(usize, 3), cached_head.checkpoints.len);
    try std.testing.expectEqual(@as(u64, 1), tx.transformationCacheStats().hits);

    const member = try tx.transformRuleValue(@fromBackingInt(1), .{
        .name = "ARGS:value",
        .value = "abc",
        .source = source,
    });
    try std.testing.expectEqualStrings("ABC", member.value);
    try std.testing.expectEqual(@as(u32, 1), member.steps_executed);
    try std.testing.expectEqual(@as(usize, 2), member.checkpoints.len);
    try std.testing.expectEqualStrings("abc", member.checkpoints[0].bytes);
    try std.testing.expectEqualStrings("ABC", member.checkpoints[1].bytes);
    try std.testing.expectEqual(@as(usize, 0), tx.matchIntentCount());
}

test "builder rejects invalid transformation limits before publication" {
    var builder = Builder.init(std.testing.allocator);
    builder.setTransformationLimits(.{ .max_input_bytes = 0 });
    try std.testing.expectError(error.InvalidLimit, builder.build());
}

test "phase cursor applies skip and phase-scoped allow without allocation" {
    const input =
        \\SecRule ARGS @rx "id:1,phase:2,skip:2"
        \\SecRule ARGS @rx "id:2,phase:2"
        \\SecRule ARGS @rx "id:3,phase:2"
        \\SecRule ARGS @rx "id:4,phase:2"
        \\SecRule ARGS @rx "id:5,phase:3,allow:phase"
        \\SecRule ARGS @rx "id:6,phase:3"
        \\SecRule ARGS @rx "id:7,phase:4"
        \\SecRule ARGS @rx "id:8,phase:5"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "phase-cursor.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try tx.processUri("/", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    try tx.processRequestBody();
    const context: MatchContext = .{
        .name = "ARGS:value",
        .value = "value",
        .source = .{ .origin = .request_body, .offset = 0, .length = 5 },
    };

    var request_cursor = try PhaseCursor.init(&tx, .request_body);
    try std.testing.expectEqual(@as(compiled_plan.RuleId, @fromBackingInt(0)), (try request_cursor.next()).?);
    _ = try tx.applyMatchedRule(@fromBackingInt(0), context);
    try std.testing.expectEqual(@as(compiled_plan.RuleId, @fromBackingInt(3)), (try request_cursor.next()).?);
    try std.testing.expect((try request_cursor.next()) == null);

    try tx.processResponseHeaders(200, "HTTP/1.1");
    var response_headers_cursor = try PhaseCursor.init(&tx, .response_headers);
    try std.testing.expectEqual(@as(compiled_plan.RuleId, @fromBackingInt(4)), (try response_headers_cursor.next()).?);
    _ = try tx.applyMatchedRule(@fromBackingInt(4), context);
    try std.testing.expect((try response_headers_cursor.next()) == null);

    try tx.processResponseBody();
    var response_body_cursor = try PhaseCursor.init(&tx, .response_body);
    try std.testing.expectEqual(@as(compiled_plan.RuleId, @fromBackingInt(6)), (try response_body_cursor.next()).?);
    try tx.processLogging();
    var logging_cursor = try PhaseCursor.init(&tx, .logging);
    try std.testing.expectEqual(@as(compiled_plan.RuleId, @fromBackingInt(7)), (try logging_cursor.next()).?);
}

test "request and transaction allow scopes preserve response and logging boundaries" {
    const input =
        \\SecRule ARGS @rx "id:1,phase:1,allow:request"
        \\SecRule ARGS @rx "id:2,phase:2"
        \\SecRule ARGS @rx "id:3,phase:3"
        \\SecRule ARGS @rx "id:4,phase:3,allow"
        \\SecRule ARGS @rx "id:5,phase:4"
        \\SecRule ARGS @rx "id:6,phase:5"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "allow-scopes.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try tx.processUri("/", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    const context: MatchContext = .{
        .name = "ARGS:value",
        .value = "value",
        .source = .{ .origin = .request_header, .offset = 0, .length = 5 },
    };
    var request_headers = try PhaseCursor.init(&tx, .request_headers);
    try std.testing.expectEqual(@as(compiled_plan.RuleId, @fromBackingInt(0)), (try request_headers.next()).?);
    _ = try tx.applyMatchedRule(@fromBackingInt(0), context);
    try std.testing.expect((try request_headers.next()) == null);
    try tx.processRequestBody();
    var request_body = try PhaseCursor.init(&tx, .request_body);
    try std.testing.expect((try request_body.next()) == null);

    try tx.processResponseHeaders(200, "HTTP/1.1");
    var response_headers = try PhaseCursor.init(&tx, .response_headers);
    try std.testing.expectEqual(@as(compiled_plan.RuleId, @fromBackingInt(2)), (try response_headers.next()).?);
    try std.testing.expectEqual(@as(compiled_plan.RuleId, @fromBackingInt(3)), (try response_headers.next()).?);
    _ = try tx.applyMatchedRule(@fromBackingInt(3), context);
    try std.testing.expect((try response_headers.next()) == null);
    try tx.processResponseBody();
    var response_body = try PhaseCursor.init(&tx, .response_body);
    try std.testing.expect((try response_body.next()) == null);
    try tx.processLogging();
    var logging = try PhaseCursor.init(&tx, .logging);
    try std.testing.expectEqual(@as(compiled_plan.RuleId, @fromBackingInt(5)), (try logging.next()).?);
}

test "dynamic skipAfter resolves staged macros and resumes after marker" {
    const input =
        \\SecRule ARGS @rx "id:1,phase:2,setvar:'tx.marker=DYNAMIC',skipAfter:'%{TX.marker}'"
        \\SecRule ARGS @rx "id:2,phase:2"
        \\SecMarker DYNAMIC
        \\SecRule ARGS @rx "id:3,phase:2"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "dynamic-skip-after.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try tx.processUri("/", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    try tx.processRequestBody();
    var cursor = try PhaseCursor.init(&tx, .request_body);
    try std.testing.expectEqual(@as(compiled_plan.RuleId, @fromBackingInt(0)), (try cursor.next()).?);
    const outcome = try tx.applyMatchedRule(@fromBackingInt(0), .{
        .name = "ARGS:value",
        .value = "value",
        .source = .{ .origin = .request_body, .offset = 0, .length = 5 },
    });
    try std.testing.expect(outcome.skip_after_active);
    try std.testing.expectEqual(@as(?compiled_plan.RuleId, @fromBackingInt(2)), outcome.skip_after_resume);
    try std.testing.expectEqual(@as(compiled_plan.RuleId, @fromBackingInt(2)), (try cursor.next()).?);
    try std.testing.expect((try cursor.next()) == null);
}

test "runtime engine and request-body controls commit with match decisions" {
    const input =
        \\SecRule ARGS @rx "id:1,phase:1,setvar:'tx.mode=DetectionOnly',ctl:ruleEngine=%{TX.mode},ctl:requestBodyAccess=Off,ctl:requestBodyLimit=4,ctl:requestBodyProcessor=JSON,ctl:auditEngine=On,ctl:auditLogParts=ABCFHZ,deny"
        \\SecRule ARGS @rx "id:2,phase:1,ctl:ruleEngine=Off"
        \\SecRule ARGS @rx "id:3,phase:1"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "runtime-controls.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try tx.processUri("/", "POST", "HTTP/1.1");
    try tx.processRequestHeaders();
    const context: MatchContext = .{
        .name = "ARGS:value",
        .value = "value",
        .source = .{ .origin = .request_header, .offset = 0, .length = 5 },
    };
    var cursor = try PhaseCursor.init(&tx, .request_headers);
    try std.testing.expectEqual(@as(compiled_plan.RuleId, @fromBackingInt(0)), (try cursor.next()).?);
    const outcome = try tx.applyMatchedRule(@fromBackingInt(0), context);
    try std.testing.expectEqual(@as(usize, 6), outcome.controls_applied);
    try std.testing.expect(!outcome.decision_enforced);
    try std.testing.expect(!(try tx.intervention()).?.enforced);
    try std.testing.expect(!tx.isPhaseInterrupted());
    const state = tx.controlState();
    try std.testing.expectEqual(action_config.EngineMode.detection_only, state.rule_engine);
    try std.testing.expectEqual(action_config.AuditEngine.on, state.audit_engine);
    try std.testing.expect(state.audit_parts.has('H'));
    try std.testing.expect(!state.request_body_access);
    try std.testing.expectEqual(@as(usize, 4), state.request_body_limit);
    try std.testing.expectEqual(action_config.BodyProcessor.json, state.request_body_processor.?);
    try std.testing.expectEqual(@as(compiled_plan.RuleId, @fromBackingInt(1)), (try cursor.next()).?);
    _ = try tx.applyMatchedRule(@fromBackingInt(1), context);
    try std.testing.expectEqual(action_config.EngineMode.off, tx.controlState().rule_engine);
    try std.testing.expect((try cursor.next()) == null);
    try std.testing.expectError(error.RequestBodyLimitExceeded, tx.writeRequestBody("12345"));
}

test "invalid or late runtime controls roll back the entire match" {
    const input =
        \\SecRule ARGS @rx "id:1,phase:1,setvar:'tx.flag=1',ctl:requestBodyAccess=%{TX.missing}"
        \\SecRule ARGS @rx "id:2,phase:2,setvar:'tx.late=1',ctl:requestBodyAccess=On"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "control-rollback.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try tx.processUri("/", "POST", "HTTP/1.1");
    try tx.processRequestHeaders();
    const context: MatchContext = .{
        .name = "ARGS:value",
        .value = "value",
        .source = .{ .origin = .request_header, .offset = 0, .length = 5 },
    };
    try std.testing.expectError(error.InvalidActionValue, tx.applyMatchedRule(@fromBackingInt(0), context));
    try std.testing.expect((try tx.collectionFirst(.tx, "flag")) == null);
    try std.testing.expectEqual(@as(usize, 0), tx.matchIntentCount());
    try tx.processRequestBody();
    try std.testing.expectError(error.ControlTooLate, tx.applyMatchedRule(@fromBackingInt(1), context));
    try std.testing.expect((try tx.collectionFirst(.tx, "late")) == null);
    try std.testing.expectEqual(@as(usize, 0), tx.matchIntentCount());
}

test "runtime rule id and tag exclusions affect only subsequent cursor entries" {
    const input =
        \\SecRule ARGS @rx "id:1,phase:1,ctl:ruleRemoveById=2,ctl:ruleRemoveByTag=skip-me,ctl:ruleRemoveTargetById=4;ARGS:secret,ctl:ruleRemoveTargetByTag=group;REQUEST_HEADERS:authorization,ctl:ruleRemoveTargetById=4;ARGS:/^json\.\d+\.desc$/"
        \\SecRule ARGS @rx "id:2,phase:1"
        \\SecRule ARGS @rx "id:3,phase:1,tag:'skip-me'"
        \\SecRule ARGS @rx "id:4,phase:1,tag:'group'"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "rule-exclusions.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try tx.processUri("/", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    var cursor = try PhaseCursor.init(&tx, .request_headers);
    try std.testing.expectEqual(@as(compiled_plan.RuleId, @fromBackingInt(0)), (try cursor.next()).?);
    const outcome = try tx.applyMatchedRule(@fromBackingInt(0), .{
        .name = "ARGS:value",
        .value = "value",
        .source = .{ .origin = .request_header, .offset = 0, .length = 5 },
    });
    try std.testing.expectEqual(@as(usize, 5), outcome.controls_applied);
    try std.testing.expect(tx.ruleExcluded(@fromBackingInt(1)));
    try std.testing.expect(tx.ruleExcluded(@fromBackingInt(2)));
    try std.testing.expect(!tx.ruleExcluded(@fromBackingInt(3)));
    try std.testing.expect(try tx.targetExcluded(@fromBackingInt(3), "ARGS:secret"));
    try std.testing.expect(try tx.targetExcluded(@fromBackingInt(3), "request_headers:Authorization"));
    try std.testing.expect(!(try tx.targetExcluded(@fromBackingInt(3), "ARGS:public")));
    try std.testing.expect(try tx.targetExcluded(@fromBackingInt(3), "ARGS:json.12.desc"));
    try std.testing.expect(!(try tx.targetExcluded(@fromBackingInt(3), "ARGS:json.name.desc")));
    try std.testing.expectEqual(@as(compiled_plan.RuleId, @fromBackingInt(3)), (try cursor.next()).?);
    try std.testing.expect((try cursor.next()) == null);
}

test "failed combined effect preflight rolls back persistent session state" {
    const input =
        \\SecRule ARGS @rx "id:9,initcol:'ip=%{REMOTE_ADDR}',setvar:'ip.score=1',setvar:'tx.maximum=+1'"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "persistent-rollback.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var memory = persistent.InMemoryBackend.init(std.testing.allocator);
    defer memory.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    builder.setPersistentBackend(memory.backend());
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try tx.processUri("/", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    const source: collections.Source = .{ .origin = .rule, .offset = 0, .length = 1 };
    try tx.setCollectionValue(.tx, "maximum", "9223372036854775807", source);
    try std.testing.expectError(error.CapacityExceeded, tx.applyMatchedRule(@fromBackingInt(0), .{
        .name = "ARGS:value",
        .value = "value",
        .source = source,
    }));
    try std.testing.expect((try tx.collectionFirst(.ip, "score")) == null);
    try std.testing.expectEqualStrings("9223372036854775807", (try tx.collectionFirst(.tx, "maximum")).?.value);
    try std.testing.expectEqual(@as(usize, 0), try tx.flushPersistentCollections());
    try std.testing.expectEqual(@as(usize, 0), memory.records.items.len);
}

test "match intent count and byte limits fail before transaction publication" {
    const input =
        \\SecRule ARGS @rx "id:10,msg:'bounded',setvar:'tx.flag=1'"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "intent-limits.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();

    var count_builder = Builder.init(std.testing.allocator);
    count_builder.setRetainedPlan(plan);
    count_builder.setLimits(.{ .max_match_intents = 1 });
    const count_waf = try count_builder.build();
    defer count_waf.deinit() catch unreachable;
    var count_tx = count_waf.newTransaction();
    defer count_tx.deinit();
    try count_tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try count_tx.processUri("/", "GET", "HTTP/1.1");
    try count_tx.processRequestHeaders();
    const context: MatchContext = .{
        .name = "ARGS:value",
        .value = "value",
        .source = .{ .origin = .request_body, .offset = 0, .length = 5 },
    };
    _ = try count_tx.applyLocalMatchedRule(@fromBackingInt(0), context);
    try std.testing.expectError(error.TooManyMatchIntents, count_tx.applyLocalMatchedRule(@fromBackingInt(0), context));
    try std.testing.expectEqual(@as(usize, 1), count_tx.matchIntentCount());

    var bytes_builder = Builder.init(std.testing.allocator);
    bytes_builder.setRetainedPlan(plan);
    bytes_builder.setLimits(.{ .max_match_intent_bytes = 1 });
    const bytes_waf = try bytes_builder.build();
    defer bytes_waf.deinit() catch unreachable;
    var bytes_tx = bytes_waf.newTransaction();
    defer bytes_tx.deinit();
    try bytes_tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try bytes_tx.processUri("/", "GET", "HTTP/1.1");
    try bytes_tx.processRequestHeaders();
    try std.testing.expectError(error.MatchIntentStorageLimitExceeded, bytes_tx.applyLocalMatchedRule(@fromBackingInt(0), context));
    try std.testing.expectEqual(@as(usize, 0), bytes_tx.matchIntentCount());
    try std.testing.expect((try bytes_tx.collectionFirst(.tx, "flag")) == null);
}

test "complete chains apply member effects in order and publish one head intent" {
    const input =
        \\SecRule ARGS @rx "id:42,chain,msg:'chain %{TX.order}',logdata:'final=%{TX.order}',nolog,setvar:'tx.order=head'"
        \\SecRule TX @rx "chain,setvar:'tx.order=%{TX.order}-middle'"
        \\SecRule REQUEST_URI @rx "capture,auditlog,setvar:'tx.order=%{TX.order}-tail'"
        \\SecRule ARGS @rx "id:43,chain,setvar:'tx.should_not_commit=1'"
        \\SecRule TX @rx "setvar:'tx.maximum=+1'"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "chain-effects.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.20", 1234, "192.0.2.1", 443);
    try tx.processUri("/chain", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    const capture_ranges = [_]?CaptureRange{.{ .start = 0, .end = 4 }};
    const matches = [_]MatchedRule{
        .{ .rule = @fromBackingInt(0), .context = .{
            .name = "ARGS:first",
            .value = "head",
            .source = .{ .origin = .request_body, .offset = 0, .length = 4 },
        } },
        .{ .rule = @fromBackingInt(1), .context = .{
            .name = "TX:order",
            .value = "head",
            .source = .{ .origin = .rule, .offset = 0, .length = 4 },
        } },
        .{ .rule = @fromBackingInt(2), .context = .{
            .name = "REQUEST_URI",
            .value = "tail",
            .source = .{ .origin = .request_target, .offset = 1, .length = 4 },
            .captures = &capture_ranges,
        } },
    };

    try std.testing.expectError(error.InvalidRuleChain, tx.applyMatchedRule(@fromBackingInt(0), matches[0].context));
    try std.testing.expectError(error.InvalidRuleChain, tx.applyMatchedChain(matches[0..2]));
    const reversed = [_]MatchedRule{ matches[0], matches[2], matches[1] };
    try std.testing.expectError(error.InvalidRuleChain, tx.applyMatchedChain(&reversed));
    try std.testing.expectEqual(@as(usize, 0), tx.matchIntentCount());
    try std.testing.expect((try tx.collectionFirst(.tx, "order")) == null);

    const outcome = try tx.applyMatchedChain(&matches);
    try std.testing.expectEqual(@as(usize, 6), outcome.effects_applied);
    try std.testing.expect(!outcome.log);
    try std.testing.expect(outcome.audit_log);
    try std.testing.expectEqualStrings("head-middle-tail", (try tx.collectionFirst(.tx, "order")).?.value);
    try std.testing.expectEqualStrings("tail", (try tx.collectionFirst(.tx, "0")).?.value);
    try std.testing.expectEqual(@as(usize, 1), tx.matchIntentCount());
    const intent = tx.matchIntent(outcome.intent).?;
    try std.testing.expectEqual(@as(compiled_plan.RuleId, @fromBackingInt(0)), intent.rule);
    try std.testing.expectEqualStrings("chain head-middle-tail", intent.message.?);
    try std.testing.expectEqualStrings("final=head-middle-tail", intent.log_data.?);
    try std.testing.expectEqualStrings("REQUEST_URI", intent.matched_name);
    try std.testing.expectEqualStrings("tail", intent.matched_value);

    try tx.setCollectionValue(.tx, "maximum", "9223372036854775807", .{ .origin = .rule, .offset = 0, .length = 1 });
    const failing = [_]MatchedRule{
        .{ .rule = @fromBackingInt(3), .context = matches[0].context },
        .{ .rule = @fromBackingInt(4), .context = matches[1].context },
    };
    try std.testing.expectError(error.CapacityExceeded, tx.applyMatchedChain(&failing));
    try std.testing.expect((try tx.collectionFirst(.tx, "should_not_commit")) == null);
    try std.testing.expectEqual(@as(usize, 1), tx.matchIntentCount());
}

test "compiled feature discovery is explicit" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    const compiled = waf.features();
    try std.testing.expect(compiled.has(.transaction_lifecycle));
    try std.testing.expect(compiled.has(.scalar_variables));
    try std.testing.expect(compiled.has(.atomic_hot_reload));
    try std.testing.expect(compiled.has(.compiled_execution_plan));
}

test "builder retains or transfers compiled plans explicitly" {
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "builder.conf", "SecRule ARGS @rx id:1", .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};

    const retained_plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    var retained_builder = Builder.init(std.testing.allocator);
    retained_builder.setRetainedPlan(retained_plan);
    const retained_waf = try retained_builder.build();
    try std.testing.expectEqual(@as(usize, 2), retained_plan.sharedReferenceCount());
    retained_plan.deinit();
    try std.testing.expectEqual(@as(usize, 1), retained_waf.compiledPlan().?.sharedReferenceCount());
    try std.testing.expectEqual(@as(usize, 1), retained_waf.compiledPlan().?.rules.len);
    try std.testing.expect(retained_waf.directiveConfiguration() != null);
    try retained_waf.deinit();

    const transferred_plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    var transfer_builder = Builder.init(std.testing.allocator);
    const transferred_waf = try transfer_builder.buildTransferringPlan(transferred_plan);
    try std.testing.expectEqual(transferred_plan, transferred_waf.compiledPlan().?);
    try transferred_waf.deinit();
}

test "builder validates directive schemas and reduced build capabilities before publication" {
    var unknown_parsed = try seclang.parser.parseBytes(std.testing.allocator, "unknown.conf", "SecMystery enabled", .{}, .{});
    defer unknown_parsed.deinit();
    var unknown_documents = [_]seclang.parser.Document{unknown_parsed.document};
    const unknown_plan = try compiled_plan.compile(std.testing.allocator, &unknown_parsed.registry, &unknown_documents, .{});
    defer unknown_plan.deinit();
    var unknown_builder = Builder.init(std.testing.allocator);
    unknown_builder.setRetainedPlan(unknown_plan);
    try std.testing.expectEqual(directives.DiagnosticCode.unknown_directive, unknown_builder.validateCompiledPlan(unknown_plan).diagnostic.code);
    try std.testing.expectError(error.InvalidDirectiveConfiguration, unknown_builder.build());
    try std.testing.expectEqual(@as(usize, 1), unknown_plan.sharedReferenceCount());

    var audit_parsed = try seclang.parser.parseBytes(std.testing.allocator, "reduced.conf", "SecAuditEngine On", .{}, .{});
    defer audit_parsed.deinit();
    var audit_documents = [_]seclang.parser.Document{audit_parsed.document};
    const audit_plan = try compiled_plan.compile(std.testing.allocator, &audit_parsed.registry, &audit_documents, .{});
    defer audit_plan.deinit();
    var reduced_builder = Builder.init(std.testing.allocator);
    reduced_builder.setDirectiveCapabilities(.coreOnly());
    try std.testing.expectError(error.InvalidDirectiveConfiguration, reduced_builder.buildTransferringPlan(audit_plan));
    try std.testing.expectEqual(@as(usize, 1), audit_plan.sharedReferenceCount());
}

test "failed directive generation leaves the active runtime usable" {
    var initial_builder = Builder.init(std.testing.allocator);
    const runtime = try initial_builder.buildRuntime();
    defer runtime.deinit() catch unreachable;

    var parsed = try seclang.parser.parseBytes(
        std.testing.allocator,
        "conflict.conf",
        "SecRequestBodyLimit 100\nSecRequestBodyNoFilesLimit 101",
        .{},
        .{},
    );
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const conflicting_plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer conflicting_plan.deinit();
    var replacement_builder = Builder.init(std.testing.allocator);
    try std.testing.expectError(error.InvalidDirectiveConfiguration, replacement_builder.buildTransferringPlan(conflicting_plan));

    var transaction = try runtime.newTransaction();
    try std.testing.expectEqual(@as(usize, 1), try runtime.activeTransactionCount());
    transaction.deinit();
}

test "failed builds preserve caller plan ownership" {
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "failed-build.conf", "SecAction pass", .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const value = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer value.deinit();

    var builder = Builder.init(std.testing.allocator);
    builder.setLimits(.{ .max_header_count = 0 });
    builder.setRetainedPlan(value);
    try std.testing.expectError(error.InvalidLimit, builder.build());
    try std.testing.expectEqual(@as(usize, 1), value.sharedReferenceCount());
    try std.testing.expectError(error.InvalidLimit, builder.buildTransferringPlan(value));
    try std.testing.expectEqual(@as(usize, 1), value.sharedReferenceCount());
}

test "builder rejects unresolved static skipAfter after final source assembly" {
    var parsed = try seclang.parser.parseBytes(
        std.testing.allocator,
        "unresolved-marker.conf",
        "SecRule ARGS @rx \"id:1,skipAfter:EXTERNAL_MARKER\"",
        .{},
        .{},
    );
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const candidate = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer candidate.deinit();

    var builder = Builder.init(std.testing.allocator);
    switch (builder.validateExecutionPlan(candidate)) {
        .valid => return error.TestExpectedDiagnostic,
        .diagnostic => |diagnostic| {
            try std.testing.expectEqual(compiled_plan.DiagnosticCode.missing_static_marker, diagnostic.code);
            try std.testing.expectEqualStrings("WAF-PLAN-0114", diagnostic.code.id());
        },
    }
    try std.testing.expectError(error.InvalidExecutionPlan, builder.buildTransferringPlan(candidate));
    try std.testing.expectEqual(@as(usize, 1), candidate.sharedReferenceCount());
    const target = candidate.firstUnresolvedStaticMarker().?;
    try std.testing.expectEqualStrings("skipAfter", candidate.string(candidate.actions[target.action_index].name).?);
}

test "missing rule references are strict by default and explicit in compatibility mode" {
    var parsed = try seclang.parser.parseBytes(
        std.testing.allocator,
        "missing-rule.conf",
        "SecRuleRemoveById 99",
        .{},
        .{},
    );
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};

    const strict_candidate = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer strict_candidate.deinit();
    var strict_builder = Builder.init(std.testing.allocator);
    try std.testing.expectError(error.MissingRuleReference, strict_builder.buildTransferringPlan(strict_candidate));
    try std.testing.expectEqual(@as(usize, 1), strict_candidate.sharedReferenceCount());

    const compatible_candidate = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    var compatible_builder = Builder.init(std.testing.allocator);
    compatible_builder.setMissingRulePolicy(.compatibility);
    const compatible = try compatible_builder.buildTransferringPlan(compatible_candidate);
    defer compatible.deinit() catch unreachable;
    try std.testing.expectEqual(@as(usize, 1), compatible.compiledPlan().?.missing_rule_references.len);
    try std.testing.expectEqual(compiled_plan.MissingRuleReferenceKind.remove_by_id, compatible.compiledPlan().?.missing_rule_references[0].kind);
}

test "transactions remain pinned to their compiled plan across reload" {
    var first_parsed = try seclang.parser.parseBytes(std.testing.allocator, "first.conf", "SecRule ARGS \"@contains first\" id:1", .{}, .{});
    defer first_parsed.deinit();
    var second_parsed = try seclang.parser.parseBytes(std.testing.allocator, "second.conf", "SecRule ARGS \"@contains second\" id:2", .{}, .{});
    defer second_parsed.deinit();
    var first_documents = [_]seclang.parser.Document{first_parsed.document};
    var second_documents = [_]seclang.parser.Document{second_parsed.document};
    const first_plan = try compiled_plan.compile(std.testing.allocator, &first_parsed.registry, &first_documents, .{});
    const second_plan = try compiled_plan.compile(std.testing.allocator, &second_parsed.registry, &second_documents, .{});

    var builder = Builder.init(std.testing.allocator);
    const runtime = try Runtime.init(std.testing.allocator, try builder.buildTransferringPlan(first_plan));
    var old_transaction = try runtime.newTransaction();
    const old_fingerprint = old_transaction.compiledPlan().?.fingerprint;
    const replacement = try builder.buildTransferringPlan(second_plan);
    var retired = try runtime.reload(replacement);
    var new_transaction = try runtime.newTransaction();
    try std.testing.expectEqualSlices(u8, &old_fingerprint, &old_transaction.compiledPlan().?.fingerprint);
    try std.testing.expect(!std.mem.eql(u8, &old_transaction.compiledPlan().?.fingerprint, &new_transaction.compiledPlan().?.fingerprint));
    try std.testing.expectError(error.TransactionsActive, retired.tryReclaim());
    old_transaction.deinit();
    try retired.tryReclaim();
    new_transaction.deinit();
    try runtime.deinit();
}

test "hot reload pins requests to retired generations until drain" {
    var initial_builder = Builder.init(std.testing.allocator);
    const runtime = try initial_builder.buildRuntime();

    var old_tx = try runtime.newTransaction();
    try old_tx.processConnection("127.0.0.1", 12345, "127.0.0.1", 443);
    try old_tx.processUri("/", "GET", "HTTP/1.1");
    try old_tx.processRequestHeaders();
    try old_tx.recordIntervention(.deny, 403, 1);
    try std.testing.expect((try old_tx.intervention()).?.enforced);

    var replacement_builder = Builder.init(std.testing.allocator);
    replacement_builder.setMode(.detection_only);
    const replacement = try replacement_builder.build();
    var retired = try runtime.reload(replacement);
    try std.testing.expectEqual(@as(usize, 1), retired.activeTransactionCount());
    try std.testing.expectError(error.TransactionsActive, retired.tryReclaim());

    var new_tx = try runtime.newTransaction();
    try new_tx.processConnection("127.0.0.1", 12345, "127.0.0.1", 443);
    try new_tx.processUri("/", "GET", "HTTP/1.1");
    try new_tx.processRequestHeaders();
    try new_tx.recordIntervention(.deny, 403, 2);
    try std.testing.expect(!(try new_tx.intervention()).?.enforced);
    old_tx.deinit();
    try retired.tryReclaim();
    try std.testing.expect(retired.isReclaimed());

    try std.testing.expectError(error.TransactionsActive, runtime.deinit());
    new_tx.deinit();
    try runtime.deinit();
}

test "runtime rejects ambiguous generation ownership" {
    var builder = Builder.init(std.testing.allocator);
    const initial = try builder.build();
    const runtime = try Runtime.init(std.testing.allocator, initial);
    defer runtime.deinit() catch unreachable;

    try std.testing.expectError(error.SameGeneration, runtime.reload(initial));

    const in_use = try builder.build();
    var tx = in_use.newTransaction();
    try std.testing.expectError(error.GenerationInUse, runtime.reload(in_use));
    tx.deinit();
    try in_use.deinit();
}

test "concurrent request pinning is safe across reload" {
    var builder = Builder.init(std.testing.allocator);
    const runtime = try builder.buildRuntime();
    const replacement = try builder.build();

    var pinned = std.atomic.Value(usize).init(0);
    var release = std.atomic.Value(bool).init(false);
    var failures = std.atomic.Value(usize).init(0);
    var workers: [4]ReloadWorker = undefined;
    var threads: [workers.len]std.Thread = undefined;
    for (&workers, &threads) |*worker, *thread| {
        worker.* = .{
            .runtime = runtime,
            .pinned = &pinned,
            .release = &release,
            .failures = &failures,
        };
        thread.* = try std.Thread.spawn(.{}, ReloadWorker.run, .{worker});
    }

    while (pinned.load(.acquire) != workers.len) std.atomic.spinLoopHint();
    var retired = try runtime.reload(replacement);
    try std.testing.expectEqual(workers.len, retired.activeTransactionCount());
    release.store(true, .release);
    for (&threads) |*thread| thread.join();

    try std.testing.expectEqual(@as(usize, 0), failures.load(.acquire));
    try retired.tryReclaim();
    try runtime.deinit();
}

test "@pmFromDataset compiles its phrase set from a SecDataset block" {
    // Coraza declares pattern sets inline as a backtick block, so the dataset and
    // the rule that reads it live in one configuration and need no data provider.
    const input =
        \\SecDataset shells `
        \\bin/sh
        \\bin/bash
        \\# not a comment marker to the block, but ignored as a phrase
        \\`
        \\SecRule ARGS "@pmFromDataset shells" "id:1,phase:1,deny,status:403,t:none,msg:'RCE'"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "dataset.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    // An argument containing a dataset phrase is denied.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/x?cmd=/bin/bash%20-c", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        const decision = (try tx.intervention()).?;
        try std.testing.expectEqual(@as(u16, 403), decision.status);
    }

    // An argument matching nothing in the dataset passes.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/x?cmd=hello", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        try std.testing.expect((try tx.intervention()) == null);
    }
}

test "@ipMatchFromDataset compiles its subnet set from a SecDataset block" {
    const input =
        \\SecDataset badips `
        \\10.0.0.0/8
        \\192.168.1.5
        \\`
        \\SecRule REMOTE_ADDR "@ipMatchFromDataset badips" "id:1,phase:1,deny,status:403,msg:'blocklisted'"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "ipdataset.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("10.4.5.6", 1234, "198.51.100.1", 443);
        try tx.processUri("/", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        const decision = (try tx.intervention()).?;
        try std.testing.expectEqual(@as(u16, 403), decision.status);
    }
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("203.0.113.9", 1234, "198.51.100.1", 443);
        try tx.processUri("/", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        try std.testing.expect((try tx.intervention()) == null);
    }
}

test "a rule naming an undeclared dataset fails to compile" {
    // Compiling it as an empty set would silently disable the rule, which is the
    // worst outcome for a security control: it would look configured and match
    // nothing.
    const input =
        \\SecRule ARGS "@pmFromDataset absent" "id:1,phase:1,deny"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "missing.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    try std.testing.expectError(
        error.UnknownDataset,
        compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{}),
    );
}

test "a dataset declared after the rules that read it still resolves" {
    // A bundled ruleset may ship its data in a file included after its rules, so
    // declarations are collected before any rule is compiled.
    const input =
        \\SecRule ARGS "@pmFromDataset later" "id:1,phase:1,deny,status:403,t:none"
        \\SecDataset later `
        \\attack
        \\`
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "after.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/x?q=attack", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    try tx.evaluatePhase(std.testing.allocator, .request_headers);
    try std.testing.expect((try tx.intervention()) != null);
}

test "a capturing @detectSQLi rule stores libinjection's fingerprint in TX.0" {
    // ModSecurity 3.0.16 stores the fingerprint — not the matched input — in TX.0
    // when the rule captures (src/operators/detect_sqli.cc). The fingerprint is a
    // summary of the input's token shape, so it is derived rather than quoted.
    const input =
        \\SecRule ARGS "@detectSQLi" "id:1,phase:1,pass,nolog,capture,t:none,setvar:'tx.seen=%{TX.0}'"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "sqli.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/x?id=1'%20OR%20'1'='1", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    try tx.evaluatePhase(std.testing.allocator, .request_headers);

    // TX.0 is libinjection's fingerprint: short, and made of fingerprint
    // characters rather than being a copy of the argument.
    const captured = (try tx.collectionFirst(.tx, "0")).?.value;
    try std.testing.expect(captured.len != 0);
    try std.testing.expect(captured.len <= 8);
    try std.testing.expect(std.mem.indexOf(u8, captured, "OR") == null);
    for (captured) |byte| try std.testing.expect(std.ascii.isPrint(byte));

    // And it is the same value the detector reports for that input, rather than
    // anything reconstructed here.
    var detector: operators.SqlInjection = .{};
    const expected = detector.evaluate("1' OR '1'='1");
    try std.testing.expect(expected.matched);
    try std.testing.expectEqualStrings(expected.fingerprintBytes(), captured);

    // The setvar that read %{TX.0} saw the fingerprint too, so it is visible to
    // rule logic and not only to the audit record.
    const seen = (try tx.collectionFirst(.tx, "seen")).?.value;
    try std.testing.expectEqualStrings(expected.fingerprintBytes(), seen);
}

test "a non-capturing @detectSQLi rule leaves TX.0 alone" {
    // Upstream only stores the fingerprint when the rule has a capture action, so a
    // rule without one must not overwrite whatever TX.0 already held.
    const input =
        \\SecAction "id:1,phase:1,pass,nolog,setvar:'tx.0=previous'"
        \\SecRule ARGS "@detectSQLi" "id:2,phase:1,pass,nolog,t:none"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "nocapture.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/x?id=1'%20OR%20'1'='1", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    try tx.evaluatePhase(std.testing.allocator, .request_headers);
    try std.testing.expectEqualStrings("previous", (try tx.collectionFirst(.tx, "0")).?.value);
}

test "derived captures are bounded like any other match evidence" {
    var builder = Builder.init(std.testing.allocator);
    var limits = Limits{};
    limits.max_match_value_bytes = 8;
    limits.max_captures = 2;
    builder.setLimits(limits);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();

    // An operator is not a trusted source of unbounded text, so a derived capture
    // is measured against the same ceiling as a matched value.
    const too_long = [_][]const u8{"0123456789"};
    try std.testing.expectError(error.InvalidMatchContext, tx.replaceCaptures(.{
        .name = "ARGS:id",
        .value = "1' OR '1'='1",
        .source = .{ .origin = .rule, .offset = 0, .length = 12 },
        .derived_captures = &too_long,
    }));

    // And more derived captures than TX slots the configuration allows is a
    // rejection rather than a silent truncation.
    const too_many = [_][]const u8{ "a", "b", "c" };
    try std.testing.expectError(error.TooManyCaptures, tx.replaceCaptures(.{
        .name = "ARGS:id",
        .value = "x",
        .source = .{ .origin = .rule, .offset = 0, .length = 1 },
        .derived_captures = &too_many,
    }));

    // A fingerprint-sized capture is accepted and lands in TX.0. The matched value
    // is short here because this transaction's ceiling applies to it too.
    const fingerprint = [_][]const u8{"s&1c"};
    try std.testing.expectEqual(@as(usize, 1), try tx.replaceCaptures(.{
        .name = "ARGS:id",
        .value = "1' OR 1",
        .source = .{ .origin = .rule, .offset = 0, .length = 7 },
        .derived_captures = &fingerprint,
    }));
    try std.testing.expectEqualStrings("s&1c", (try tx.collectionFirst(.tx, "0")).?.value);
}

test "@verifyCC denies a real card number and ignores a lookalike" {
    // The pattern finds candidates; the Luhn check decides which are cards. A rule
    // running the pattern alone would report every 16-digit order reference as a
    // leaked card, which is why upstream pairs the two.
    const input =
        \\SecRule ARGS "@verifyCC [0-9]{13,16}" "id:1,phase:1,deny,status:403,capture,t:none,msg:'card in request'"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "cc.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    // A card number that passes Luhn is denied, and the verified candidate — not
    // the whole argument — is what lands in TX.0.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/pay?card=4111111111111111", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        const decision = (try tx.intervention()).?;
        try std.testing.expectEqual(@as(u16, 403), decision.status);
        try std.testing.expectEqualStrings("4111111111111111", (try tx.collectionFirst(.tx, "0")).?.value);
    }

    // A 16-digit reference that fails Luhn passes: the shape matched, the checksum
    // did not.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/order?ref=1234567890123456", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        try std.testing.expect((try tx.intervention()) == null);
    }
}

test "@verifySSN and @verifyCPF gate on their own structural rules" {
    const input =
        \\SecRule ARGS:ssn "@verifySSN [0-9]{3}-?[0-9]{2}-?[0-9]{4}" "id:1,phase:1,deny,status:403,t:none"
        \\SecRule ARGS:doc "@verifyCPF [0-9]{11}" "id:2,phase:1,deny,status:406,t:none"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "id.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    // Each rule reads its own argument: an eleven-digit CPF contains a nine-digit
    // run that is itself a structurally valid SSN, so a shared target would make
    // the fixture ambiguous rather than testing either operator.
    const cases = [_]struct { query: []const u8, status: ?u16 }{
        // An issued SSN range is denied; an area that was never issued is not.
        .{ .query = "/x?ssn=123-45-6789", .status = 403 },
        .{ .query = "/x?ssn=666-45-6789", .status = null },
        .{ .query = "/x?ssn=123-00-6789", .status = null },
        // A CPF whose check digits verify is denied; one digit off is not.
        .{ .query = "/x?doc=52998224725", .status = 406 },
        .{ .query = "/x?doc=52998224726", .status = null },
        // A repeated-digit CPF satisfies the arithmetic but is not a real one.
        .{ .query = "/x?doc=11111111111", .status = null },
    };
    for (cases) |case| {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri(case.query, "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        const decision = try tx.intervention();
        if (case.status) |expected| {
            try std.testing.expectEqual(expected, decision.?.status);
        } else {
            try std.testing.expect(decision == null);
        }
    }
}

test "URLENCODED_ERROR reports a malformed escape in the query or body" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    // A well-formed query leaves the flag at 0, which the transaction publishes
    // from the start so a rule reading it never sees an absent variable.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/x?a=%41%42&b=plain+text", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try std.testing.expectEqualStrings("0", (try tx.scalar(.urlencoded_error)).?.value);
        // The well-formed escapes still decoded.
        try std.testing.expectEqualStrings("AB", (try tx.collectionFirst(.args, "a")).?.value);
        try std.testing.expectEqualStrings("plain text", (try tx.collectionFirst(.args, "b")).?.value);
    }

    // A truncated escape raises it, and the value is preserved literally rather
    // than dropped — both baselines decode non-strictly and report separately.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/x?a=%4", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try std.testing.expectEqualStrings("1", (try tx.scalar(.urlencoded_error)).?.value);
        try std.testing.expectEqualStrings("%4", (try tx.collectionFirst(.args, "a")).?.value);
    }

    // A non-hex escape raises it too, including one in the argument *name*.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/x?a%zz=1", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try std.testing.expectEqualStrings("1", (try tx.scalar(.urlencoded_error)).?.value);
    }

    // The urlencoded body path raises it as well, and once raised it stays raised:
    // a later well-formed argument does not undo a malformed one.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/submit", "POST", "HTTP/1.1");
        try tx.addRequestHeader("Content-Type", "application/x-www-form-urlencoded");
        try tx.processRequestHeaders();
        try tx.writeRequestBody("a=%GG&b=fine");
        try tx.processRequestBody();
        try std.testing.expectEqualStrings("1", (try tx.scalar(.urlencoded_error)).?.value);
        try std.testing.expectEqualStrings("fine", (try tx.collectionFirst(.args, "b")).?.value);
    }

    // And a rule can act on it, which is the point of publishing it.
    {
        const input =
            \\SecRule URLENCODED_ERROR "@eq 1" "id:1,phase:1,deny,status:400,t:none,msg:'malformed encoding'"
        ;
        var parsed = try seclang.parser.parseBytes(std.testing.allocator, "enc.conf", input, .{}, .{});
        defer parsed.deinit();
        var documents = [_]seclang.parser.Document{parsed.document};
        const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
        defer plan.deinit();
        var rule_builder = Builder.init(std.testing.allocator);
        rule_builder.setRetainedPlan(plan);
        const rule_waf = try rule_builder.build();
        defer rule_waf.deinit() catch unreachable;

        var tx = rule_waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/x?a=%zz", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        try std.testing.expectEqual(@as(u16, 400), (try tx.intervention()).?.status);
    }
}

test "duplicate and conflicting request headers stay visible to rules" {
    // A WAF's job with request smuggling is visibility: the proxy decides whether to
    // reject, but a rule can only detect a duplicated Host or a Content-Length paired
    // with Transfer-Encoding if every header reaches the collection. Collapsing
    // duplicates would hide exactly the requests worth catching.
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/", "POST", "HTTP/1.1");
    try tx.addRequestHeader("Host", "example.com");
    try tx.addRequestHeader("Host", "evil.example.net");
    try tx.addRequestHeader("Content-Length", "10");
    try tx.addRequestHeader("Transfer-Encoding", "chunked");
    try tx.processRequestHeaders();

    // Both Host values are present, so a rule counting them can act.
    try std.testing.expectEqual(@as(usize, 2), (try tx.collectionCount(.{ .collection = .request_headers, .selector = .{ .key = "Host" } }, &.{})).?);
    // And both framing headers are visible together, which is the smuggling signal.
    try std.testing.expectEqual(@as(usize, 1), (try tx.collectionCount(.{ .collection = .request_headers, .selector = .{ .key = "Content-Length" } }, &.{})).?);
    try std.testing.expectEqual(@as(usize, 1), (try tx.collectionCount(.{ .collection = .request_headers, .selector = .{ .key = "Transfer-Encoding" } }, &.{})).?);

    // A rule detecting the conflicting pair fires.
    const input =
        \\SecRule &REQUEST_HEADERS:Host "@gt 1" "id:1,phase:1,deny,status:400,t:none,msg:'duplicate Host'"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "smuggle.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var rule_builder = Builder.init(std.testing.allocator);
    rule_builder.setRetainedPlan(plan);
    const rule_waf = try rule_builder.build();
    defer rule_waf.deinit() catch unreachable;

    var rule_tx = rule_waf.newTransaction();
    defer rule_tx.deinit();
    try rule_tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try rule_tx.processUri("/", "POST", "HTTP/1.1");
    try rule_tx.addRequestHeader("Host", "example.com");
    try rule_tx.addRequestHeader("Host", "evil.example.net");
    try rule_tx.processRequestHeaders();
    try rule_tx.evaluatePhase(std.testing.allocator, .request_headers);
    try std.testing.expectEqual(@as(u16, 400), (try rule_tx.intervention()).?.status);
}

test "multipart anomalies are reported as flags a rule can act on" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    // A clean, fully conformant body raises nothing: the flags mean "this happened",
    // so a well-formed request must leave every one of them absent.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/upload", "POST", "HTTP/1.1");
        try tx.addRequestHeader("Content-Type", "multipart/form-data; boundary=X");
        try tx.processRequestHeaders();
        try tx.writeRequestBody("--X\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nvalue\r\n--X--\r\n");
        try tx.processRequestBody();
        try std.testing.expect((try tx.scalar(.multipart_strict_error)) == null);
        try std.testing.expect((try tx.scalar(.multipart_lf_line)) == null);
        try std.testing.expectEqualStrings("value", (try tx.collectionFirst(.args, "a")).?.value);
    }

    // A quoted boundary is legal but is the classic way to make two parsers
    // disagree, so it is reported while still being parsed.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/upload", "POST", "HTTP/1.1");
        try tx.addRequestHeader("Content-Type", "multipart/form-data; boundary=\"X\"");
        try tx.processRequestHeaders();
        try tx.writeRequestBody("--X\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nvalue\r\n--X--\r\n");
        try tx.processRequestBody();
        try std.testing.expectEqualStrings("1", (try tx.scalar(.multipart_boundary_quoted)).?.value);
        try std.testing.expectEqualStrings("1", (try tx.scalar(.multipart_strict_error)).?.value);
        // Parsing still succeeded — the flag reports, it does not reject.
        try std.testing.expectEqualStrings("value", (try tx.collectionFirst(.args, "a")).?.value);
    }

    // Bare-LF line endings, and a body mixing them with CRLF: two parsers most
    // easily disagree about where a part ends when the endings are inconsistent.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/upload", "POST", "HTTP/1.1");
        try tx.addRequestHeader("Content-Type", "multipart/form-data; boundary=X");
        try tx.processRequestHeaders();
        try tx.writeRequestBody("--X\nContent-Disposition: form-data; name=\"a\"\r\n\r\nvalue\r\n--X--\r\n");
        try tx.processRequestBody();
        try std.testing.expectEqualStrings("1", (try tx.scalar(.multipart_lf_line)).?.value);
        try std.testing.expectEqualStrings("1", (try tx.scalar(.multipart_crlf_lf_lines)).?.value);
        try std.testing.expectEqualStrings("1", (try tx.scalar(.multipart_strict_error)).?.value);
    }

    // A body with no closing delimiter: the last part was never terminated.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/upload", "POST", "HTTP/1.1");
        try tx.addRequestHeader("Content-Type", "multipart/form-data; boundary=X");
        try tx.processRequestHeaders();
        try tx.writeRequestBody("--X\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nvalue");
        try tx.processRequestBody();
        try std.testing.expectEqualStrings("1", (try tx.scalar(.multipart_invalid_part)).?.value);
    }

    // Obsolete header folding: parsers differ on whether the continuation belongs
    // to the previous header, which is the ambiguity worth flagging.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/upload", "POST", "HTTP/1.1");
        try tx.addRequestHeader("Content-Type", "multipart/form-data; boundary=X");
        try tx.processRequestHeaders();
        try tx.writeRequestBody("--X\r\nContent-Disposition: form-data;\r\n name=\"a\"\r\n\r\nvalue\r\n--X--\r\n");
        try tx.processRequestBody();
        try std.testing.expectEqualStrings("1", (try tx.scalar(.multipart_invalid_header_folding)).?.value);
    }

    // And a rule can act on the summary flag, which is the point of publishing it.
    {
        const input =
            \\SecRule MULTIPART_STRICT_ERROR "@eq 1" "id:1,phase:2,deny,status:400,t:none,msg:'multipart anomaly'"
        ;
        var parsed = try seclang.parser.parseBytes(std.testing.allocator, "mp.conf", input, .{}, .{});
        defer parsed.deinit();
        var documents = [_]seclang.parser.Document{parsed.document};
        const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
        defer plan.deinit();
        var rule_builder = Builder.init(std.testing.allocator);
        rule_builder.setRetainedPlan(plan);
        const rule_waf = try rule_builder.build();
        defer rule_waf.deinit() catch unreachable;

        var tx = rule_waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/upload", "POST", "HTTP/1.1");
        try tx.addRequestHeader("Content-Type", "multipart/form-data; boundary=\"X\"");
        try tx.processRequestHeaders();
        try tx.writeRequestBody("--X\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv\r\n--X--\r\n");
        try tx.processRequestBody();
        try tx.evaluatePhase(std.testing.allocator, .request_body);
        try std.testing.expectEqual(@as(u16, 400), (try tx.intervention()).?.status);
    }
}

test "a deeply nested JSON body is refused instead of overflowing the stack" {
    // Flattening descends one frame per level, and std.json happily parses a
    // hundred thousand levels, so an unbounded body is a crash any client can cause
    // with a few kilobytes of '['. The limit is what stands between the two.
    var builder = Builder.init(std.testing.allocator);
    var limits = Limits{};
    limits.max_json_depth = 32;
    builder.setLimits(limits);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    // Within the limit: flattened normally.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/api", "POST", "HTTP/1.1");
        try tx.addRequestHeader("Content-Type", "application/json");
        try tx.processRequestHeaders();
        try tx.writeRequestBody("{\"a\":{\"b\":{\"c\":\"deep enough\"}}}");
        try tx.processRequestBody();
        // The flag is published as 0 from the start, so "no error" is 0 rather than
        // an absent variable.
        try std.testing.expectEqualStrings("0", (try tx.scalar(.reqbody_processor_error)).?.value);
        try std.testing.expectEqualStrings("deep enough", (try tx.collectionFirst(.args, "json.a.b.c")).?.value);
    }

    // Past the limit: refused as a processor error, and nothing is published — a
    // half-flattened body would be worse than none, since a rule would see some
    // arguments and conclude it had seen them all.
    {
        var deep: [4096]u8 = undefined;
        @memset(deep[0..2048], '[');
        @memset(deep[2048..], ']');

        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/api", "POST", "HTTP/1.1");
        try tx.addRequestHeader("Content-Type", "application/json");
        try tx.processRequestHeaders();
        try tx.writeRequestBody(&deep);
        try tx.processRequestBody();
        try std.testing.expectEqualStrings("1", (try tx.scalar(.reqbody_processor_error)).?.value);
        try std.testing.expect((try tx.collectionFirst(.args, "json.0")) == null);
    }

    // The transaction survives it and keeps working, which is the whole point.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/api?q=1", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try std.testing.expectEqualStrings("1", (try tx.collectionFirst(.args, "q")).?.value);
    }
}

test "SecRequestBodyJsonDepthLimit overrides the build-time JSON depth" {
    const input =
        \\SecRequestBodyJsonDepthLimit 2
        \\SecRule ARGS "@rx ." "id:1,phase:2,pass,nolog"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "depth.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    // Two levels is within the configured limit; three is not.
    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/api", "POST", "HTTP/1.1");
    try tx.addRequestHeader("Content-Type", "application/json");
    try tx.processRequestHeaders();
    try tx.writeRequestBody("{\"a\":{\"b\":{\"c\":{\"d\":1}}}}");
    try tx.processRequestBody();
    try std.testing.expectEqualStrings("1", (try tx.scalar(.reqbody_processor_error)).?.value);
}

test "duplicate JSON keys publish every value rather than none" {
    // Every JSON parser accepts {"u":"guest","u":"admin"} and they disagree about
    // which value wins, so the WAF has to see both: inspecting one leaves the other
    // unfiltered for whatever the application picks. Refusing the body would be
    // worse — no argument would be inspected at all, making a single repeated key a
    // bypass.
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/api", "POST", "HTTP/1.1");
    try tx.addRequestHeader("Content-Type", "application/json");
    try tx.processRequestHeaders();
    try tx.writeRequestBody("{\"u\":\"guest\",\"u\":\"admin\",\"n\":1}");
    try tx.processRequestBody();

    // The body parsed, so the rest of it is inspected too.
    try std.testing.expectEqualStrings("0", (try tx.scalar(.reqbody_processor_error)).?.value);
    try std.testing.expectEqualStrings("1", (try tx.collectionFirst(.args, "json.n")).?.value);

    // Both values for the repeated key are present under the same argument.
    try std.testing.expectEqual(@as(usize, 2), (try tx.collectionCount(.{ .collection = .args, .selector = .{ .key = "json.u" } }, &.{})).?);

    // A rule inspecting ARGS sees the value a naive parser would have discarded.
    const input =
        \\SecRule ARGS:json.u "@streq admin" "id:1,phase:2,deny,status:403,t:none,msg:'privileged value'"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "dup.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var rule_builder = Builder.init(std.testing.allocator);
    rule_builder.setRetainedPlan(plan);
    const rule_waf = try rule_builder.build();
    defer rule_waf.deinit() catch unreachable;

    // The privileged value is second here and first in the next request; both are
    // caught, because which one a parser keeps is exactly what must not matter.
    for ([_][]const u8{
        "{\"u\":\"guest\",\"u\":\"admin\"}",
        "{\"u\":\"admin\",\"u\":\"guest\"}",
    }) |body| {
        var rule_tx = rule_waf.newTransaction();
        defer rule_tx.deinit();
        try rule_tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try rule_tx.processUri("/api", "POST", "HTTP/1.1");
        try rule_tx.addRequestHeader("Content-Type", "application/json");
        try rule_tx.processRequestHeaders();
        try rule_tx.writeRequestBody(body);
        try rule_tx.processRequestBody();
        try rule_tx.evaluatePhase(std.testing.allocator, .request_body);
        try std.testing.expectEqual(@as(u16, 403), (try rule_tx.intervention()).?.status);
    }
}

test "a truncated JSON body publishes what it read and reports the rest missing" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/api", "POST", "HTTP/1.1");
    try tx.addRequestHeader("Content-Type", "application/json");
    try tx.processRequestHeaders();
    try tx.writeRequestBody("{\"a\":\"seen\",\"b\":");
    try tx.processRequestBody();

    // Streaming means what was read is inspected, rather than a truncated body
    // hiding its own contents from every rule.
    try std.testing.expectEqualStrings("seen", (try tx.collectionFirst(.args, "json.a")).?.value);
    try std.testing.expectEqualStrings("1", (try tx.scalar(.reqbody_processor_error)).?.value);
}

/// A host GeoIP lookup, for the plugin tests: it answers from a table instead of a
/// MaxMind database, and can be switched to "database not loaded".
const TestGeoPlugin = struct {
    loaded: bool = true,

    fn evaluate(context: *anyopaque, parameter: []const u8, input: []const u8) plugin.Outcome {
        const self: *TestGeoPlugin = @ptrCast(@alignCast(context));
        if (!self.loaded) return .unavailable;
        // Everything in 203.0.113.0/24 is "SE" for the purposes of this test.
        const country = if (std.mem.startsWith(u8, input, "203.0.113.")) "SE" else "NO";
        return .{ .matched = std.mem.eql(u8, parameter, country) };
    }

    fn operator(self: *TestGeoPlugin) plugin.Operator {
        return .{ .name = "geoLookup", .context = self, .evaluateFn = evaluate };
    }
};

test "a host plugin provides an operator the engine has no built-in for" {
    var geo = TestGeoPlugin{};
    const provided = [_]plugin.Operator{geo.operator()};
    const registry = plugin.Registry{ .operators = &provided };
    try registry.validate();

    const input =
        \\SecRule REMOTE_ADDR "@geoLookup SE" "id:1,phase:1,deny,status:403,t:none,msg:'blocked country'"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "geo.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};

    // Without the plugin's name the rule cannot compile: an operator nothing
    // implements would produce a rule that never matches.
    try std.testing.expectError(
        error.UnknownOperator,
        compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{}),
    );

    var names: [4][]const u8 = undefined;
    const plan = try compiled_plan.compileWithPlugins(
        std.testing.allocator,
        &parsed.registry,
        &documents,
        .{},
        null,
        .{ .operators = registry.operatorNames(&names) },
    );
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    builder.setPluginRegistry(&registry);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    // A client the plugin places in the blocked country is denied.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("203.0.113.7", 1234, "198.51.100.1", 443);
        try tx.processUri("/", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        try std.testing.expectEqual(@as(u16, 403), (try tx.intervention()).?.status);
        try std.testing.expectEqual(@as(usize, 0), tx.pluginUnavailableCount());
    }

    // A client elsewhere passes.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("198.51.100.9", 1234, "198.51.100.1", 443);
        try tx.processUri("/", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        try std.testing.expect((try tx.intervention()) == null);
        try std.testing.expectEqual(@as(usize, 0), tx.pluginUnavailableCount());
    }

    // A plugin that cannot answer does not match — but it is counted, because a
    // database that failed to load would otherwise look exactly like a stream of
    // requests from somewhere harmless.
    {
        geo.loaded = false;
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("203.0.113.7", 1234, "198.51.100.1", 443);
        try tx.processUri("/", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        try std.testing.expect((try tx.intervention()) == null);
        try std.testing.expectEqual(@as(usize, 1), tx.pluginUnavailableCount());
    }
}

/// A host body processor for a made-up encoding: `name:value` pairs separated by
/// semicolons, which no built-in processor knows how to read.
const TestBodyProcessorPlugin = struct {
    fn process(context: *anyopaque, body: []const u8, sink: plugin.ArgumentSink) plugin.ProcessResult {
        _ = context;
        var pairs = std.mem.splitScalar(u8, body, ';');
        while (pairs.next()) |pair| {
            if (pair.len == 0) continue;
            const colon = std.mem.indexOfScalar(u8, pair, ':') orelse return .malformed;
            sink.add(pair[0..colon], pair[colon + 1 ..]) catch return .malformed;
        }
        return .processed;
    }

    fn processor(self: *TestBodyProcessorPlugin) plugin.BodyProcessor {
        return .{ .name = "PAIRS", .context = self, .processFn = process };
    }
};

test "a host body processor publishes arguments rules can inspect" {
    var host = TestBodyProcessorPlugin{};
    const processors = [_]plugin.BodyProcessor{host.processor()};
    const registry = plugin.Registry{ .body_processors = &processors };
    try registry.validate();

    const input =
        \\SecRule REQUEST_HEADERS:Host "@rx ." "id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=PAIRS"
        \\SecRule ARGS:token "@streq secret" "id:2,phase:2,deny,status:403,t:none,msg:'leaked token'"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "pairs.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    var processor_names: [4][]const u8 = undefined;
    const plan = try compiled_plan.compileWithPlugins(
        std.testing.allocator,
        &parsed.registry,
        &documents,
        .{},
        null,
        .{ .body_processors = registry.bodyProcessorNames(&processor_names) },
    );
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    builder.setPluginRegistry(&registry);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    // The host processor read a body no built-in understands, and its arguments are
    // ordinary ARGS as far as the rules are concerned.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/api", "POST", "HTTP/1.1");
        try tx.addRequestHeader("Host", "example.com");
        try tx.addRequestHeader("Content-Type", "application/x-pairs");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        try tx.writeRequestBody("user:alice;token:secret");
        try tx.processRequestBody();
        try std.testing.expectEqualStrings("alice", (try tx.collectionFirst(.args, "user")).?.value);
        try tx.evaluatePhase(std.testing.allocator, .request_body);
        try std.testing.expectEqual(@as(u16, 403), (try tx.intervention()).?.status);
        try std.testing.expectEqualStrings("PAIRS", (try tx.scalar(.reqbody_processor)).?.value);
    }

    // A body the processor cannot read raises the same error a built-in would: a
    // body nothing could parse must not look like a body with no arguments in it.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/api", "POST", "HTTP/1.1");
        try tx.addRequestHeader("Host", "example.com");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        try tx.writeRequestBody("this has no pairs at all");
        try tx.processRequestBody();
        try std.testing.expectEqualStrings("1", (try tx.scalar(.reqbody_processor_error)).?.value);
    }

    // A ctl naming a processor nothing provides fails to compile, rather than
    // leaving a body that no processor would ever read.
    {
        const bad =
            \\SecRule REQUEST_HEADERS:Host "@rx ." "id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=NOSUCH"
        ;
        var bad_parsed = try seclang.parser.parseBytes(std.testing.allocator, "bad.conf", bad, .{}, .{});
        defer bad_parsed.deinit();
        var bad_documents = [_]seclang.parser.Document{bad_parsed.document};
        var bad_names: [4][]const u8 = undefined;
        try std.testing.expectError(error.InvalidRuntimeControl, compiled_plan.compileWithPlugins(
            std.testing.allocator,
            &bad_parsed.registry,
            &bad_documents,
            .{},
            null,
            .{ .body_processors = registry.bodyProcessorNames(&bad_names) },
        ));
    }
}

test "XML entity expansion cannot read files or blow up the parser" {
    // Safety here is structural rather than configured: the tokenizer performs no
    // entity decoding and has no DTD processor, so there is no external-entity
    // resolution to disable and no expansion to bound. These assertions pin that
    // property, because the day an XML backend gains DTD support is the day XXE
    // becomes possible by default.
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    // XXE: an external entity referencing a local file. Resolving it would make the
    // WAF read /etc/passwd on the attacker's behalf and hand it to the ruleset — or,
    // with a remote SYSTEM id, make the WAF a request forwarder.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/api", "POST", "HTTP/1.1");
        try tx.addRequestHeader("Content-Type", "application/xml");
        try tx.processRequestHeaders();
        try tx.writeRequestBody(
            \\<?xml version="1.0"?>
            \\<!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
            \\<root><data>&xxe;</data></root>
        );
        try tx.processRequestBody();

        // Whatever the XML collection holds, it must not hold the file's contents.
        var found_passwd = false;
        if (try tx.collectionTarget(.{ .collection = .xml, .selector = .all }, &.{})) |iterator| {
            var it = iterator;
            while (try it.next()) |view| {
                if (std.mem.indexOf(u8, view.value, "root:x:") != null) found_passwd = true;
            }
        }
        try std.testing.expect(!found_passwd);
    }

    // Billion laughs: nested entities that expand to gigabytes if resolved.
    {
        var tx = waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/api", "POST", "HTTP/1.1");
        try tx.addRequestHeader("Content-Type", "application/xml");
        try tx.processRequestHeaders();
        try tx.writeRequestBody(
            \\<?xml version="1.0"?>
            \\<!DOCTYPE lolz [
            \\ <!ENTITY lol "lol">
            \\ <!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
            \\ <!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">
            \\ <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
            \\ <!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">
            \\]>
            \\<lolz>&lol4;</lolz>
        );
        // The transaction completes rather than expanding: an entity bomb is a body
        // that parses to little, not a body that consumes the process.
        try tx.processRequestBody();
        try std.testing.expectEqualStrings("XML", (try tx.scalar(.reqbody_processor)).?.value);
        try std.testing.expect(tx.request_body_bytes > 0);
    }
}

test "engine metrics count what the WAF actually did" {
    const input =
        \\SecRule ARGS:attack "@rx evil" "id:1,phase:1,deny,status:403,t:none"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "metrics.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    // A WAF that has done nothing still reports every series: zero is a measurement,
    // and a scrape that omitted quiet counters would make an idle WAF look like a
    // stopped one.
    {
        const snapshot = waf.metrics();
        try std.testing.expectEqual(@as(u64, 0), snapshot.transactions_total);
        try std.testing.expectEqual(@as(u64, 0), snapshot.interventions_total);
    }

    // One clean request and one that is blocked.
    {
        var tx = waf.newTransaction();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/?attack=harmless", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        try std.testing.expect((try tx.intervention()) == null);
        tx.deinit();
    }
    {
        var tx = waf.newTransaction();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri("/?attack=evil", "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        try std.testing.expectEqual(@as(u16, 403), (try tx.intervention()).?.status);
        tx.deinit();
    }

    const snapshot = waf.metrics();
    try std.testing.expectEqual(@as(u64, 2), snapshot.transactions_total);
    // Both transactions retired, so none is still in flight.
    try std.testing.expectEqual(@as(u64, 0), snapshot.transactions_active);
    try std.testing.expectEqual(@as(u64, 1), snapshot.rule_matches_total);
    try std.testing.expectEqual(@as(u64, 1), snapshot.interventions_total);

    // And it renders as a scrape.
    var buffer: [waf_metrics.max_document_bytes]u8 = undefined;
    const document = waf_metrics.render(snapshot, &buffer);
    try std.testing.expect(std.mem.indexOf(u8, document, "waf_interventions_total 1") != null);
    try std.testing.expect(std.mem.indexOf(u8, document, "waf_transactions_total 2") != null);
}

test "the debug log records what the engine did, at the configured level" {
    const input =
        \\SecRule ARGS "@rx attack" "id:942100,phase:1,deny,status:403,msg:'sqli'"
        \\SecRule ARGS "@rx benign-never-matches" "id:942101,phase:1,pass,nolog"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "debug.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();

    var recorder = debug_log.Recorder.init(std.testing.allocator, .detail, .{});
    defer recorder.deinit();

    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    builder.setDebugLog(&recorder);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/search?q=attack", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    try tx.evaluatePhase(std.testing.allocator, .request_headers);

    var buffer: [4096]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buffer);
    try recorder.render(&writer);
    const text = writer.buffered();

    // The phase is announced with how much work it has to do, and the rule that
    // matched is named by its configured id — the id an operator can find in their
    // rule file, not an internal index.
    try std.testing.expect(std.mem.indexOf(u8, text, "[4] [phase 1] phase 1 evaluating 2 rule(s)") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "[id 942100] matched") != null);
    // And the interruption is recorded, because "which rule stopped the request" is
    // the first thing anyone asks about a block.
    try std.testing.expect(std.mem.indexOf(u8, text, "interrupted") != null);
    // Nothing was dropped, so the log does not claim to be incomplete.
    try std.testing.expect(std.mem.indexOf(u8, text, "incomplete") == null);

    // Timing was not requested, so nothing pretends to have measured it. A zero
    // reported as a measurement is how a dashboard comes to show a free WAF.
    const timing = tx.ruleTiming();
    try std.testing.expect(!timing.measured);
    try std.testing.expectEqual(@as(u64, 0), timing.total_nanoseconds);
    try std.testing.expect(timing.slowest_rule_id == null);
}

test "rule timing attributes cost to a rule, and costs nothing when off" {
    const input =
        \\SecRule ARGS "@rx attack" "id:942100,phase:1,pass,nolog"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "timing.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();

    var recorder = debug_log.Recorder.init(std.testing.allocator, .detail, .{});
    defer recorder.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    builder.setDebugLog(&recorder);
    builder.setRuleTiming(true);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/search?q=attack", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    try tx.evaluatePhase(std.testing.allocator, .request_headers);

    const timing = tx.ruleTiming();
    try std.testing.expect(timing.measured);
    // The slowest rule is attributed, which is what makes a timing useful: a total
    // says something is slow, an attribution says what to look at.
    try std.testing.expectEqual(@as(?u32, 942100), timing.slowest_rule_id);
    try std.testing.expect(timing.slowest_nanoseconds <= timing.total_nanoseconds);

    // The record carries the duration.
    var buffer: [2048]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buffer);
    try recorder.render(&writer);
    try std.testing.expect(std.mem.indexOf(u8, writer.buffered(), "matched in ") != null);
    try std.testing.expect(std.mem.indexOf(u8, writer.buffered(), "ns") != null);
}

test "a transaction with no debug log configured records nothing and still runs" {
    // The sink is optional, and the engine must not depend on it: this is the
    // configuration every production deployment runs in.
    const input =
        \\SecRule ARGS "@rx attack" "id:1,phase:1,deny,status:403"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "none.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/search?q=attack", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    try tx.evaluatePhase(std.testing.allocator, .request_headers);
    try std.testing.expect((try tx.intervention()) != null);
}

test "a transaction correlates with the incoming trace, and refuses a poisoned one" {
    var builder = Builder.init(std.testing.allocator);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/checkout", "POST", "HTTP/1.1");
    try tx.addRequestHeader("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
    try tx.processRequestHeaders();

    const resolved = try tx.traceContext();
    try std.testing.expect(resolved.inherited);
    const expected = try trace.parseTraceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
    try std.testing.expectEqualSlices(u8, &expected.trace_id, &resolved.context.trace_id);
    // The WAF's span is its own, so its record is a child of the caller's rather than
    // a second report of the same span.
    try std.testing.expect(!std.mem.eql(u8, &expected.span_id, &resolved.context.span_id));

    // Asked twice, the same span: a WAF reporting two spans for one decision would
    // correlate to neither.
    const again = try tx.traceContext();
    try std.testing.expectEqualSlices(u8, &resolved.context.span_id, &again.context.span_id);

    // A client-supplied header that is not a valid traceparent is discarded, and the
    // transaction gets a trace of its own rather than one the client chose.
    var poisoned = waf.newTransaction();
    defer poisoned.deinit();
    try poisoned.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try poisoned.processUri("/checkout", "POST", "HTTP/1.1");
    try poisoned.addRequestHeader("traceparent", "00-00000000000000000000000000000000-0000000000000000-01");
    try poisoned.processRequestHeaders();
    const started = try poisoned.traceContext();
    try std.testing.expect(!started.inherited);
    try std.testing.expect(!std.mem.eql(u8, &expected.trace_id, &started.context.trace_id));

    // A request with no traceparent at all still gets a trace, so a WAF decision is
    // always addressable.
    var untraced = waf.newTransaction();
    defer untraced.deinit();
    try untraced.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try untraced.processUri("/", "GET", "HTTP/1.1");
    try untraced.processRequestHeaders();
    const fresh = try untraced.traceContext();
    try std.testing.expect(!fresh.inherited);
    try std.testing.expect(fresh.context.sampled());
}

test "a WAF compiles every literal operator once" {
    // Rule 2 runs on zig-regex's backtracking engine (the lookahead selects it),
    // which zig-waf only shares since zig-regex 0.5.1 made its searches
    // thread-safe. The test after this one runs it concurrently.
    const input =
        \\SecRule REQUEST_URI "@rx ^/plain" "id:1,phase:1,pass,nolog"
        \\SecRule REQUEST_URI "@rx (?=[a-z/]*union)[a-z/]+select" "id:2,phase:1,deny,status:403"
        \\SecRule REQUEST_URI "@pm evil attack" "id:3,phase:1,pass,nolog"
        \\SecRule REQUEST_URI "@rx %{tx.pattern}" "id:4,phase:1,pass,nolog"
        \\SecAction "id:5,phase:1,pass,nolog"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "operator-cache.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;

    const Expected = enum { compiled, none };
    const expectations = [_]struct { id: u64, cached: Expected }{
        .{ .id = 1, .cached = .compiled },
        .{ .id = 2, .cached = .compiled }, // backtracking, shared since zig-regex 0.5.1
        .{ .id = 3, .cached = .compiled },
        .{ .id = 4, .cached = .none }, // macro: expanded per transaction
        .{ .id = 5, .cached = .none }, // unconditional: no operator
    };
    const compiled = waf.compiledPlan().?;
    try std.testing.expectEqual(compiled.rules.len, waf.operators.len);
    for (expectations) |expected| {
        const index = for (compiled.rules, 0..) |rule, i| {
            if (rule.external_id == expected.id) break i;
        } else return error.TestUnexpectedResult;
        const actual: Expected = switch (waf.operators[index]) {
            .compiled => .compiled,
            .none => .none,
        };
        try std.testing.expectEqual(expected.cached, actual);
    }

    var tx = waf.newTransaction();
    defer tx.deinit();
    try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
    try tx.processUri("/aa/union/select", "GET", "HTTP/1.1");
    try tx.processRequestHeaders();
    try tx.evaluatePhase(std.testing.allocator, .request_headers);
    const decision = (try tx.intervention()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(?u32, 2), decision.rule_id);
}

const SharedBacktrackWorker = struct {
    waf: *const Waf,
    wrong: *std.atomic.Value(usize),
    errors: *std.atomic.Value(usize),

    const rounds = 500;

    fn run(self: *const SharedBacktrackWorker) void {
        for (0..rounds) |round| {
            const attack = round % 2 == 0;
            const blocked = self.isBlocked(if (attack) "/aaaaaaaa/union/select" else "/bbbbbbbb/select-union") catch {
                _ = self.errors.fetchAdd(1, .monotonic);
                continue;
            };
            if (blocked != attack) _ = self.wrong.fetchAdd(1, .monotonic);
        }
    }

    fn isBlocked(self: *const SharedBacktrackWorker, uri: []const u8) !bool {
        var tx = self.waf.newTransaction();
        defer tx.deinit();
        try tx.processConnection("192.0.2.1", 1234, "198.51.100.1", 443);
        try tx.processUri(uri, "GET", "HTTP/1.1");
        try tx.processRequestHeaders();
        try tx.evaluatePhase(std.testing.allocator, .request_headers);
        return (try tx.intervention()) != null;
    }
};

test "transactions on several threads share one backtracking regex correctly" {
    // Before zig-regex 0.5.1, sharing a backtracking pattern let concurrent
    // matches overwrite each other's state: in a C ABI race test, about one attack
    // in seven passed and most clean requests were blocked. The clean URI
    // contains both literals the pattern requires, so zig-regex's literal
    // prefilter cannot reject it and skip the engine that used to race.
    const input =
        \\SecRule REQUEST_URI "@rx (?=[a-z/]*union)[a-z/]+select" "id:1,phase:1,deny,status:403"
    ;
    var parsed = try seclang.parser.parseBytes(std.testing.allocator, "shared-backtrack.conf", input, .{}, .{});
    defer parsed.deinit();
    var documents = [_]seclang.parser.Document{parsed.document};
    const plan = try compiled_plan.compile(std.testing.allocator, &parsed.registry, &documents, .{});
    defer plan.deinit();
    var builder = Builder.init(std.testing.allocator);
    builder.setRetainedPlan(plan);
    const waf = try builder.build();
    defer waf.deinit() catch unreachable;
    try std.testing.expect(waf.operators[0] == .compiled);

    var wrong = std.atomic.Value(usize).init(0);
    var errors = std.atomic.Value(usize).init(0);
    const worker: SharedBacktrackWorker = .{ .waf = waf, .wrong = &wrong, .errors = &errors };
    var threads: [4]std.Thread = undefined;
    for (&threads) |*thread| thread.* = try std.Thread.spawn(.{}, SharedBacktrackWorker.run, .{&worker});
    for (&threads) |*thread| thread.join();

    try std.testing.expectEqual(@as(usize, 0), errors.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), wrong.load(.acquire));
}
