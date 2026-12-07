const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const enable_guardian = b.option(bool, "guardian", "Enable in-process Guardian @inspectFile operator linking zig-anti-virus (zav)") orelse false;
    const use_zigmime_multipart = b.option(bool, "zigmime-multipart", "Evaluate zig-mime as the multipart body processor (#78)") orelse false;
    const waf_options = b.addOptions();
    waf_options.addOption(bool, "use_zigmime_multipart", use_zigmime_multipart);
    const injection_dependency = b.dependency("injection", .{
        .target = target,
        .optimize = optimize,
    });
    const regex_dependency = b.dependency("regex", .{
        .target = target,
        .optimize = optimize,
    });
    const xml_dependency = b.dependency("xml", .{
        .target = target,
        .optimize = optimize,
    });
    const lmdb_translate = b.addTranslateC(.{
        .root_source_file = b.path("pantry/openldap.org/liblmdb/v0.9.35/include/lmdb.h"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    const lmdb_module = lmdb_translate.createModule();

    const waf = b.addModule("waf", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    waf.addIncludePath(b.path("pantry/openldap.org/liblmdb/v0.9.35/include"));
    waf.addObjectFile(b.path("pantry/openldap.org/liblmdb/v0.9.35/lib/liblmdb.a"));
    waf.addImport("injection", injection_dependency.module("injection"));
    waf.addImport("regex", regex_dependency.module("regex"));
    waf.addImport("xml", xml_dependency.module("xml"));
    waf.addImport("lmdb", lmdb_module);
    waf.addOptions("waf_options", waf_options);
    if (use_zigmime_multipart) {
        if (b.lazyDependency("mime", .{
            .target = target,
            .optimize = optimize,
        })) |mime_dependency| {
            waf.addImport("mime", mime_dependency.module("mime"));
        }
    }

    const cli_module = b.createModule(.{
        .root_source_file = b.path("src/cli.zig"),
        .target = target,
        .optimize = optimize,
    });
    cli_module.addImport("waf", waf);
    const cli = b.addExecutable(.{ .name = "zig-waf", .root_module = cli_module });
    b.installArtifact(cli);

    const daemon_module = b.createModule(.{
        .root_source_file = b.path("src/daemon.zig"),
        .target = target,
        .optimize = optimize,
    });
    daemon_module.addImport("waf", waf);
    const daemon = b.addExecutable(.{ .name = "zig-wafd", .root_module = daemon_module });
    b.installArtifact(daemon);

    const c_api_module = b.createModule(.{
        .root_source_file = b.path("src/c_api.zig"),
        .target = target,
        .optimize = optimize,
    });
    c_api_module.addImport("waf", waf);
    const c_api = b.addLibrary(.{
        .name = "zig-waf",
        .linkage = .static,
        .root_module = c_api_module,
    });
    c_api.installHeader(b.path("include/zig_waf.h"), "zig_waf.h");
    b.installArtifact(c_api);

    // The same ABI as a shared library, for a host that loads the engine at
    // runtime instead of linking it: Bun's FFI (`@stacksjs/waf`), Python's
    // ctypes, anything with dlopen. liblmdb is linked in as an archive, so the
    // library needs nothing else on the loader path.
    const c_api_shared = b.addLibrary(.{
        .name = "zig-waf",
        .linkage = .dynamic,
        .root_module = c_api_module,
    });
    b.installArtifact(c_api_shared);

    // Install pkg-config metadata and systemd unit assets alongside binaries and
    // C libraries so downstream packages, containers, and OS services consume a
    // single self-contained prefix.
    const pkgconfig_files = b.addWriteFiles();
    const pkgconfig_pc = pkgconfig_files.add("zig-waf.pc",
        \\prefix=/usr/local
        \\exec_prefix=${prefix}
        \\libdir=${exec_prefix}/lib
        \\includedir=${prefix}/include
        \\
        \\Name: zig-waf
        \\Description: High-performance, embeddable Zig WAF engine C ABI
        \\URL: https://github.com/zig-utils/zig-waf
        \\Version: 0.6.0
        \\Libs: -L${libdir} -lzig-waf
        \\Cflags: -I${includedir}
        \\
    );
    b.getInstallStep().dependOn(&b.addInstallFile(pkgconfig_pc, "lib/pkgconfig/zig-waf.pc").step);
    b.installFile("deploy/systemd/zig-wafd.service", "share/zig-waf/systemd/zig-wafd.service");
    b.installFile("deploy/systemd/zig-wafd.env.example", "share/zig-waf/systemd/zig-wafd.env.example");
    b.installFile("deploy/systemd/zig-waf.sysusers.conf", "share/zig-waf/systemd/zig-waf.sysusers.conf");
    b.installFile("deploy/systemd/zig-waf.tmpfiles.conf", "share/zig-waf/systemd/zig-waf.tmpfiles.conf");
    b.installFile("deploy/systemd/rules.conf.example", "share/zig-waf/systemd/rules.conf.example");

    const c_smoke = b.addExecutable(.{
        .name = "c-api-smoke",
        .root_module = b.createModule(.{
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        }),
    });
    c_smoke.root_module.addCSourceFile(.{ .file = b.path("tests/c_api_smoke.c") });
    c_smoke.root_module.addIncludePath(b.path("include"));
    c_smoke.root_module.linkLibrary(c_api);
    const run_c_smoke = b.addRunArtifact(c_smoke);

    // The same smoke test against the shared library, so `zig build test`
    // proves the dynamic build exports the whole ABI and runs, not only that
    // it links.
    const c_smoke_shared = b.addExecutable(.{
        .name = "c-api-smoke-shared",
        .root_module = b.createModule(.{
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        }),
    });
    c_smoke_shared.root_module.addCSourceFile(.{ .file = b.path("tests/c_api_smoke.c") });
    c_smoke_shared.root_module.addIncludePath(b.path("include"));
    c_smoke_shared.root_module.linkLibrary(c_api_shared);
    const run_c_smoke_shared = b.addRunArtifact(c_smoke_shared);

    const tests = b.addTest(.{ .root_module = waf });
    const run_tests = b.addRunArtifact(tests);
    const c_api_tests = b.addTest(.{ .root_module = c_api_module });
    const run_c_api_tests = b.addRunArtifact(c_api_tests);
    const transformation_evidence_module = b.createModule(.{
        .root_source_file = b.path("tests/transformation_evidence.zig"),
        .target = target,
        .optimize = optimize,
    });
    transformation_evidence_module.addImport("waf", waf);
    const transformation_evidence_tests = b.addTest(.{ .root_module = transformation_evidence_module });
    const run_transformation_evidence_tests = b.addRunArtifact(transformation_evidence_tests);
    const transformation_differential_module = b.createModule(.{
        .root_source_file = b.path("tests/transformation_differential.zig"),
        .target = target,
        .optimize = optimize,
    });
    transformation_differential_module.addImport("waf", waf);
    const transformation_differential_tests = b.addTest(.{ .root_module = transformation_differential_module });
    const run_transformation_differential_tests = b.addRunArtifact(transformation_differential_tests);
    const operator_evidence_module = b.createModule(.{
        .root_source_file = b.path("tests/operator_evidence.zig"),
        .target = target,
        .optimize = optimize,
    });
    operator_evidence_module.addImport("waf", waf);
    const operator_evidence_tests = b.addTest(.{ .root_module = operator_evidence_module });
    const run_operator_evidence_tests = b.addRunArtifact(operator_evidence_tests);
    const sts_suite_module = b.createModule(.{
        .root_source_file = b.path("tests/sts_suite.zig"),
        .target = target,
        .optimize = optimize,
    });
    sts_suite_module.addImport("waf", waf);
    const sts_suite_tests = b.addTest(.{ .root_module = sts_suite_module });
    const run_sts_suite_tests = b.addRunArtifact(sts_suite_tests);
    const modsec_diff_module = b.createModule(.{
        .root_source_file = b.path("tests/modsecurity_differential.zig"),
        .target = target,
        .optimize = optimize,
    });
    modsec_diff_module.addImport("waf", waf);
    const modsec_diff_tests = b.addTest(.{ .root_module = modsec_diff_module });
    const run_modsec_diff_tests = b.addRunArtifact(modsec_diff_tests);
    const coraza_diff_module = b.createModule(.{
        .root_source_file = b.path("tests/coraza_differential_e2e.zig"),
        .target = target,
        .optimize = optimize,
    });
    coraza_diff_module.addImport("waf", waf);
    const coraza_diff_tests = b.addTest(.{ .root_module = coraza_diff_module });
    const run_coraza_diff_tests = b.addRunArtifact(coraza_diff_tests);

    const crs_ftw_suite_module = b.createModule(.{
        .root_source_file = b.path("tests/crs_ftw_suite.zig"),
        .target = target,
        .optimize = optimize,
    });
    crs_ftw_suite_module.addImport("waf", waf);
    const crs_ftw_suite_tests = b.addTest(.{ .root_module = crs_ftw_suite_module });
    const run_crs_ftw_suite_tests = b.addRunArtifact(crs_ftw_suite_tests);

    const v1_qual_module = b.createModule(.{
        .root_source_file = b.path("tests/v1_qualification.zig"),
        .target = target,
        .optimize = optimize,
    });
    v1_qual_module.addImport("waf", waf);
    const v1_qual_tests = b.addTest(.{ .root_module = v1_qual_module });
    const run_v1_qual_tests = b.addRunArtifact(v1_qual_tests);
    const v1_qual_step = b.step("test-v1-qualification", "Run v1.0 1000-node fleet, hot-reload soak, rollback, and security qualification tests");
    v1_qual_step.dependOn(&run_v1_qual_tests.step);
    // PostgreSQL fleet-storage foundation: a libpq-backed client + migration
    // runner. Kept out of the default `test` step (it links libpq and its
    // integration tests need a live database); run it with `zig build pg-test`
    // after setting PG_TEST_DSN.
    //
    // The shared library's extension follows the host, so the same step builds on a
    // developer's macOS and on a Linux runner. Naming one of them would not fail at
    // configure time — it fails when the linker is already running, which reads as a
    // broken build rather than as an unportable path.
    const libpq_prefix = "pantry/postgresql.org/libpq/v18.0.0";
    const libpq_library = switch (target.result.os.tag) {
        .macos, .ios, .tvos, .watchos => libpq_prefix ++ "/lib/libpq.dylib",
        .windows => libpq_prefix ++ "/lib/libpq.lib",
        else => libpq_prefix ++ "/lib/libpq.so",
    };
    const pq_translate = b.addTranslateC(.{
        .root_source_file = b.path(libpq_prefix ++ "/include/libpq-fe.h"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    const pq_module = pq_translate.createModule();
    // Zstandard, for compressing a node's durable event queue (#55). Linked
    // statically, like liblmdb, so no runtime library path is needed.
    const zstd_translate = b.addTranslateC(.{
        .root_source_file = b.path("pantry/facebook.com/zstd/v1.5.7/include/zstd.h"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    const zstd_c_module = zstd_translate.createModule();
    const zstd_module = b.createModule(.{
        .root_source_file = b.path("src/zstd.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    zstd_module.addImport("zstd_c", zstd_c_module);
    zstd_module.addIncludePath(b.path("pantry/facebook.com/zstd/v1.5.7/include"));
    zstd_module.addObjectFile(b.path("pantry/facebook.com/zstd/v1.5.7/lib/libzstd.a"));
    const zstd_tests = b.addTest(.{ .root_module = zstd_module });
    const run_zstd_tests = b.addRunArtifact(zstd_tests);

    // libxml2, for the XPath/XSD/DTD operators the pure-Zig parser cannot serve
    // (#28). Kept out of the default `test` step: it links a shared library, so its
    // tests need that library on the loader path. Run with `zig build xml2-test`.
    //
    // One translated header including all of libxml2's, rather than several
    // translations, because the types are shared and separate translations would make
    // distinct Zig types for them.
    const libxml2_prefix = "pantry/gnome.org/libxml2/v2.13.9";
    const libxml2_library = switch (target.result.os.tag) {
        .macos, .ios, .tvos, .watchos => libxml2_prefix ++ "/lib/libxml2.dylib",
        .windows => libxml2_prefix ++ "/lib/libxml2.lib",
        else => libxml2_prefix ++ "/lib/libxml2.so",
    };
    const xml2_translate = b.addTranslateC(.{
        .root_source_file = b.path("src/xml2_includes.h"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    xml2_translate.addIncludePath(b.path(libxml2_prefix ++ "/include/libxml2"));
    const xml2_module = b.createModule(.{
        .root_source_file = b.path("src/xml2.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    xml2_module.addImport("xml2_c", xml2_translate.createModule());
    xml2_module.addIncludePath(b.path(libxml2_prefix ++ "/include/libxml2"));
    xml2_module.addObjectFile(b.path(libxml2_library));
    const xml2_tests = b.addTest(.{ .root_module = xml2_module });
    const run_xml2_tests = b.addRunArtifact(xml2_tests);
    const xml2_test_step = b.step("xml2-test", "Run the libxml2 adapter tests (needs libxml2 on the loader path)");
    xml2_test_step.dependOn(&run_xml2_tests.step);

    const pg_module = b.createModule(.{
        .root_source_file = b.path("src/pg.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    pg_module.addImport("pq", pq_module);
    pg_module.addImport("zstd", zstd_module);
    pg_module.addIncludePath(b.path(libpq_prefix ++ "/include"));
    pg_module.addObjectFile(b.path(libpq_library));
    const pg_tests = b.addTest(.{ .root_module = pg_module });
    const run_pg_tests = b.addRunArtifact(pg_tests);
    const pg_test_step = b.step("pg-test", "Run PostgreSQL integration tests (needs PG_TEST_DSN)");
    pg_test_step.dependOn(&run_pg_tests.step);
    pg_test_step.dependOn(&run_zstd_tests.step);

    // The ingestion benchmark links the same libpq and needs a live database, so
    // it is a separate step alongside pg-test rather than part of `bench-*` runs.
    const fleet_module = b.createModule(.{
        .root_source_file = b.path("src/fleet.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    fleet_module.addImport("pq", pq_module);
    fleet_module.addImport("zstd", zstd_module);
    fleet_module.addIncludePath(b.path(libpq_prefix ++ "/include"));
    fleet_module.addObjectFile(b.path(libpq_library));
    const ingestion_benchmark_module = b.createModule(.{
        .root_source_file = b.path("benchmarks/ingestion.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    ingestion_benchmark_module.addImport("fleet", fleet_module);
    const ingestion_benchmark = b.addExecutable(.{
        .name = "ingestion-benchmark",
        .root_module = ingestion_benchmark_module,
    });
    const run_ingestion_benchmark = b.addRunArtifact(ingestion_benchmark);
    const ingestion_benchmark_step = b.step("bench-ingestion", "Benchmark event ingestion paths (needs PG_TEST_DSN)");
    ingestion_benchmark_step.dependOn(&run_ingestion_benchmark.step);

    // SQLite embedded backend (#57): an in-process, serverless store mirroring
    // the PostgreSQL client for single-node deployments and dependency-free
    // tests. Kept out of the default `test` step (it links libsqlite3); run it
    // with `zig build sqlite-test`. libsqlite3 resolves from the platform SDK.
    const sqlite_translate = b.addTranslateC(.{
        .root_source_file = b.path("src/sqlite_c.h"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    const sqlite_c_module = sqlite_translate.createModule();
    const sqlite_module = b.createModule(.{
        .root_source_file = b.path("src/sqlite.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    sqlite_module.addImport("sqlite3", sqlite_c_module);
    sqlite_module.linkSystemLibrary("sqlite3", .{});
    const sqlite_tests = b.addTest(.{ .root_module = sqlite_module });
    const run_sqlite_tests = b.addRunArtifact(sqlite_tests);
    const sqlite_test_step = b.step("sqlite-test", "Run SQLite backend tests");
    sqlite_test_step.dependOn(&run_sqlite_tests.step);

    const cli_tests = b.addTest(.{ .root_module = cli_module });
    const run_cli_tests = b.addRunArtifact(cli_tests);
    const daemon_tests = b.addTest(.{ .root_module = daemon_module });
    const run_daemon_tests = b.addRunArtifact(daemon_tests);

    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_tests.step);
    test_step.dependOn(&run_cli_tests.step);
    test_step.dependOn(&run_daemon_tests.step);
    test_step.dependOn(&run_c_api_tests.step);
    test_step.dependOn(&run_c_smoke.step);
    test_step.dependOn(&run_c_smoke_shared.step);
    test_step.dependOn(&run_transformation_evidence_tests.step);
    test_step.dependOn(&run_transformation_differential_tests.step);
    test_step.dependOn(&run_operator_evidence_tests.step);
    test_step.dependOn(&run_sts_suite_tests.step);
    test_step.dependOn(&run_modsec_diff_tests.step);
    test_step.dependOn(&run_coraza_diff_tests.step);
    test_step.dependOn(&run_crs_ftw_suite_tests.step);
    test_step.dependOn(&run_v1_qual_tests.step);

    // Optional Guardian @inspectFile operator (#76). Builds without `-Dguardian`
    // never touch the lazy `zav` dependency and remain byte-identical.
    if (enable_guardian) {
        if (b.lazyDependency("zav", .{
            .target = target,
            .optimize = optimize,
        })) |zav_dependency| {
            const guardian_module = b.addModule("guardian", .{
                .root_source_file = b.path("src/guardian_inspect.zig"),
                .target = target,
                .optimize = optimize,
                .link_libc = true,
            });
            guardian_module.addImport("waf", waf);
            guardian_module.addImport("zav", zav_dependency.module("zav"));

            const guardian_tests = b.addTest(.{ .root_module = guardian_module });
            const run_guardian_tests = b.addRunArtifact(guardian_tests);
            const guardian_test_step = b.step("guardian-test", "Run Guardian @inspectFile in-process zav operator tests");
            guardian_test_step.dependOn(&run_guardian_tests.step);
            test_step.dependOn(&run_guardian_tests.step);
        }
    }

    const check_step = b.step("check", "Compile libraries and executables");
    check_step.dependOn(&cli.step);
    check_step.dependOn(&daemon.step);
    check_step.dependOn(&c_api.step);
    check_step.dependOn(&c_api_shared.step);
    check_step.dependOn(&tests.step);
    check_step.dependOn(&transformation_evidence_tests.step);
    check_step.dependOn(&transformation_differential_tests.step);
    check_step.dependOn(&operator_evidence_tests.step);
    check_step.dependOn(&sts_suite_tests.step);
    check_step.dependOn(&modsec_diff_tests.step);
    check_step.dependOn(&coraza_diff_tests.step);
    check_step.dependOn(&crs_ftw_suite_tests.step);

    const parser_corpus_module = b.createModule(.{
        .root_source_file = b.path("tools/parser_corpus.zig"),
        .target = target,
        .optimize = optimize,
    });
    parser_corpus_module.addImport("waf", waf);
    const parser_corpus = b.addExecutable(.{
        .name = "parser-corpus",
        .root_module = parser_corpus_module,
    });
    const run_parser_corpus = b.addRunArtifact(parser_corpus);
    if (b.option([]const []const u8, "parser-corpus", "SecLang corpus file or directory (repeatable)")) |corpus_roots|
        run_parser_corpus.addArgs(corpus_roots);
    const parser_corpus_step = b.step("test-parser-corpus", "Parse SecLang files beneath corpus roots");
    parser_corpus_step.dependOn(&run_parser_corpus.step);

    const run_plan_corpus = b.addRunArtifact(parser_corpus);
    run_plan_corpus.addArg("--compile-plan");
    // Files expected to fail because they use an operator zig-waf deliberately does
    // not implement. Declaring them keeps that boundary tested rather than hidden:
    // the corpus fails if such a file compiles after all.
    if (b.option([]const []const u8, "plan-corpus-unsupported", "Corpus file expected to use an unimplemented operator (repeatable)")) |unsupported|
        for (unsupported) |path| {
            run_plan_corpus.addArg("--expect-unsupported");
            run_plan_corpus.addArg(path);
        };
    if (b.option([]const []const u8, "plan-corpus", "SecLang structural plan corpus file or directory (repeatable)")) |corpus_roots|
        run_plan_corpus.addArgs(corpus_roots);
    const plan_corpus_step = b.step("test-plan-corpus", "Compile structural plans beneath corpus roots");
    plan_corpus_step.dependOn(&run_plan_corpus.step);

    const run_directive_corpus = b.addRunArtifact(parser_corpus);
    run_directive_corpus.addArg("--validate-directives");
    // The directive corpus compiles plans too, so it needs the same declared
    // boundary as the plan corpus.
    if (b.option([]const []const u8, "directive-corpus-unsupported", "Corpus file expected to use an unimplemented operator (repeatable)")) |unsupported|
        for (unsupported) |path| {
            run_directive_corpus.addArg("--expect-unsupported");
            run_directive_corpus.addArg(path);
        };
    if (b.option([]const []const u8, "directive-corpus", "SecLang directive corpus file or directory (repeatable)")) |corpus_roots|
        run_directive_corpus.addArgs(corpus_roots);
    const directive_corpus_step = b.step("test-directive-corpus", "Validate stable directives beneath corpus roots");
    directive_corpus_step.dependOn(&run_directive_corpus.step);

    const directive_inventory_module = b.createModule(.{
        .root_source_file = b.path("tools/directive_inventory.zig"),
        .target = target,
        .optimize = optimize,
    });
    directive_inventory_module.addImport("waf", waf);
    const directive_inventory = b.addExecutable(.{
        .name = "directive-inventory",
        .root_module = directive_inventory_module,
    });
    const run_directive_inventory = b.addRunArtifact(directive_inventory);
    if (b.option([]const u8, "modsecurity-scanner", "Pinned ModSecurity seclang-scanner.ll")) |path|
        run_directive_inventory.addArg(path);
    if (b.option([]const u8, "modsecurity-parser", "Pinned ModSecurity seclang-parser.yy")) |path|
        run_directive_inventory.addArg(path);
    if (b.option([]const u8, "coraza-directives", "Pinned Coraza directivesmap.gen.go")) |path|
        run_directive_inventory.addArg(path);
    const directive_inventory_step = b.step("test-directive-inventory", "Compare the registry with pinned upstream inventories");
    directive_inventory_step.dependOn(&run_directive_inventory.step);

    const transformation_inventory_module = b.createModule(.{
        .root_source_file = b.path("tools/transformation_inventory.zig"),
        .target = target,
        .optimize = optimize,
    });
    transformation_inventory_module.addImport("waf", waf);
    const transformation_inventory = b.addExecutable(.{
        .name = "transformation-inventory",
        .root_module = transformation_inventory_module,
    });
    const run_transformation_inventory = b.addRunArtifact(transformation_inventory);
    if (b.option([]const u8, "modsecurity-transformation-scanner", "Pinned ModSecurity seclang-scanner.ll")) |path|
        run_transformation_inventory.addArg(path);
    if (b.option([]const u8, "modsecurity-transformation-parser", "Pinned ModSecurity seclang-parser.yy")) |path|
        run_transformation_inventory.addArg(path);
    if (b.option([]const u8, "coraza-transformations", "Pinned Coraza transformations.go")) |path|
        run_transformation_inventory.addArg(path);
    const transformation_inventory_step = b.step("test-transformation-inventory", "Compare the typed transformation registry with pinned upstream inventories");
    transformation_inventory_step.dependOn(&run_transformation_inventory.step);

    const crs_configuration_module = b.createModule(.{
        .root_source_file = b.path("tools/crs_configuration.zig"),
        .target = target,
        .optimize = optimize,
    });
    crs_configuration_module.addImport("waf", waf);
    const crs_configuration = b.addExecutable(.{
        .name = "crs-configuration",
        .root_module = crs_configuration_module,
    });
    const run_crs_configuration = b.addRunArtifact(crs_configuration);
    if (b.option([]const []const u8, "crs-configuration", "Ordered CRS configuration root (repeatable)")) |roots|
        run_crs_configuration.addArgs(roots);
    const crs_configuration_step = b.step("test-crs-configuration", "Compile CRS as one ordered directive configuration");
    crs_configuration_step.dependOn(&run_crs_configuration.step);

    const crs_ftw_module = b.createModule(.{
        .root_source_file = b.path("tools/crs_ftw.zig"),
        .target = target,
        .optimize = optimize,
    });
    crs_ftw_module.addImport("waf", waf);
    const crs_ftw = b.addExecutable(.{
        .name = "crs-ftw",
        .root_module = crs_ftw_module,
    });
    const run_crs_ftw = b.addRunArtifact(crs_ftw);
    if (b.option([]const u8, "crs-ftw-suite", "Exported CRS FTW JSON suite path")) |path|
        run_crs_ftw.addArgs(&.{ "--suite", path });
    if (b.option([]const u8, "crs-ftw-crs", "Unmodified OWASP CRS checkout directory")) |path|
        run_crs_ftw.addArgs(&.{ "--crs", path });
    if (b.option([]const u8, "crs-ftw-filter-rule", "Run only tests for one CRS rule ID")) |rule_id|
        run_crs_ftw.addArgs(&.{ "--filter-rule", rule_id });
    if (b.option(bool, "crs-ftw-strict", "Fail the step on any unexpected FTW test failure") orelse false)
        run_crs_ftw.addArg("--strict");
    if (b.option(bool, "crs-ftw-multiphase", "Enable CRS early-blocking multiphase evaluation") orelse false)
        run_crs_ftw.addArg("--multiphase");
    if (b.option([]const u8, "crs-ftw-max-failures", "Max individual failures to print")) |max_f|
        run_crs_ftw.addArgs(&.{ "--max-failures", max_f });
    const crs_ftw_step = b.step("test-crs-ftw", "Run OWASP CRS FTW regression suite against zig-waf");
    crs_ftw_step.dependOn(&run_crs_ftw.step);

    const parser_fuzz_module = b.createModule(.{
        .root_source_file = b.path("tools/parser_fuzz.zig"),
        .target = target,
        .optimize = optimize,
    });
    parser_fuzz_module.addImport("waf", waf);
    const parser_fuzz = b.addExecutable(.{
        .name = "parser-fuzz",
        .root_module = parser_fuzz_module,
    });
    const run_parser_fuzz = b.addRunArtifact(parser_fuzz);
    const parser_fuzz_iterations = b.option(usize, "parser-fuzz-iterations", "Deterministic parser fuzz case count") orelse 10_000;
    const parser_fuzz_seed = b.option(u64, "parser-fuzz-seed", "Deterministic parser fuzz seed") orelse 6_840_335_614_489_015_467;
    run_parser_fuzz.addArgs(&.{ b.fmt("{d}", .{parser_fuzz_iterations}), b.fmt("{d}", .{parser_fuzz_seed}) });
    const parser_fuzz_step = b.step("fuzz-parser", "Run deterministic SecLang parser fuzz cases");
    parser_fuzz_step.dependOn(&run_parser_fuzz.step);

    const plan_fuzz_module = b.createModule(.{
        .root_source_file = b.path("tools/plan_fuzz.zig"),
        .target = target,
        .optimize = optimize,
    });
    plan_fuzz_module.addImport("waf", waf);
    const plan_fuzz = b.addExecutable(.{
        .name = "plan-fuzz",
        .root_module = plan_fuzz_module,
    });
    const run_plan_fuzz = b.addRunArtifact(plan_fuzz);
    const plan_fuzz_iterations = b.option(usize, "plan-fuzz-iterations", "Deterministic plan fuzz case count") orelse 10_000;
    const plan_fuzz_seed = b.option(u64, "plan-fuzz-seed", "Deterministic plan fuzz seed") orelse 11_936_128_518_282_651_045;
    run_plan_fuzz.addArgs(&.{ b.fmt("{d}", .{plan_fuzz_iterations}), b.fmt("{d}", .{plan_fuzz_seed}) });
    const plan_fuzz_step = b.step("fuzz-plan", "Run deterministic structural plan fuzz cases");
    plan_fuzz_step.dependOn(&run_plan_fuzz.step);

    const run_directive_fuzz = b.addRunArtifact(plan_fuzz);
    const directive_fuzz_iterations = b.option(usize, "directive-fuzz-iterations", "Deterministic directive fuzz case count") orelse 10_000;
    const directive_fuzz_seed = b.option(u64, "directive-fuzz-seed", "Deterministic directive fuzz seed") orelse 15_781_766_438_473_941_791;
    run_directive_fuzz.addArgs(&.{ b.fmt("{d}", .{directive_fuzz_iterations}), b.fmt("{d}", .{directive_fuzz_seed}) });
    const directive_fuzz_step = b.step("fuzz-directives", "Run deterministic typed directive fuzz cases");
    directive_fuzz_step.dependOn(&run_directive_fuzz.step);

    const body_fuzz_module = b.createModule(.{
        .root_source_file = b.path("tools/body_fuzz.zig"),
        .target = target,
        .optimize = optimize,
    });
    body_fuzz_module.addImport("waf", waf);
    const body_fuzz = b.addExecutable(.{
        .name = "body-fuzz",
        .root_module = body_fuzz_module,
    });
    const run_body_fuzz = b.addRunArtifact(body_fuzz);
    const body_fuzz_iterations = b.option(usize, "body-fuzz-iterations", "Deterministic body-processor fuzz case count") orelse 5_000;
    const body_fuzz_seed = b.option(u64, "body-fuzz-seed", "Deterministic body-processor fuzz seed") orelse 9_151_314_442_816_847_872;
    run_body_fuzz.addArgs(&.{ b.fmt("{d}", .{body_fuzz_iterations}), b.fmt("{d}", .{body_fuzz_seed}) });
    const body_fuzz_step = b.step("fuzz-bodies", "Run deterministic request-body processor fuzz cases");
    body_fuzz_step.dependOn(&run_body_fuzz.step);

    // Request-path release gate (#40): throughput, tail latency, and peak RSS.
    const request_path_module = b.createModule(.{
        .root_source_file = b.path("benchmarks/request_path.zig"),
        .target = target,
        .optimize = optimize,
    });
    request_path_module.addImport("waf", waf);
    const request_path_gate = b.addExecutable(.{
        .name = "request-path-gate",
        .root_module = request_path_module,
    });
    const run_request_path_gate = b.addRunArtifact(request_path_gate);
    const gate_iterations = b.option(usize, "gate-iterations", "Request-path gate iteration count") orelse 20_000;
    // Zero disables a threshold, so the same binary measures and enforces.
    const gate_p99 = b.option(u64, "gate-max-p99-ns", "Fail when p99 request latency exceeds this") orelse 0;
    const gate_throughput = b.option(u64, "gate-min-throughput", "Fail when throughput falls below this (requests/second)") orelse 0;
    const gate_rss = b.option(u64, "gate-max-rss-bytes", "Fail when peak RSS exceeds this") orelse 0;
    run_request_path_gate.addArgs(&.{
        b.fmt("{d}", .{gate_iterations}),
        b.fmt("{d}", .{gate_p99}),
        b.fmt("{d}", .{gate_throughput}),
        b.fmt("{d}", .{gate_rss}),
    });
    const gate_step = b.step("gate-request-path", "Enforce request-path throughput, p99, and RSS thresholds");
    gate_step.dependOn(&run_request_path_gate.step);

    // The C ABI picks its own allocator, which no Zig-API benchmark sees (#82), so
    // the cost of a fired rule is measured through the ABI a connector calls.
    const c_abi_benchmark = b.addExecutable(.{
        .name = "c-abi-benchmark",
        .root_module = b.createModule(.{
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        }),
    });
    c_abi_benchmark.root_module.addCSourceFile(.{ .file = b.path("benchmarks/c_abi.c") });
    c_abi_benchmark.root_module.addIncludePath(b.path("include"));
    c_abi_benchmark.root_module.linkLibrary(c_api);
    const run_c_abi_benchmark = b.addRunArtifact(c_abi_benchmark);
    const c_abi_iterations = b.option(usize, "c-abi-iterations", "C ABI benchmark transaction count") orelse 5_000;
    // Zero measures without enforcing, like the request-path gate.
    const c_abi_max_rule_ns = b.option(u64, "c-abi-max-fired-rule-ns", "Fail when a fired rule costs more than this through the C ABI") orelse 0;
    const c_abi_max_inspecting_ns = b.option(u64, "c-abi-max-inspecting-rule-ns", "Fail when a non-matching @rx/@pm rule costs more than this through the C ABI") orelse 0;
    run_c_abi_benchmark.addArgs(&.{
        b.fmt("{d}", .{c_abi_iterations}),
        b.fmt("{d}", .{c_abi_max_rule_ns}),
        b.fmt("{d}", .{c_abi_max_inspecting_ns}),
    });
    const c_abi_benchmark_step = b.step("bench-c-abi", "Benchmark the cost of a fired rule through the C ABI");
    c_abi_benchmark_step.dependOn(&run_c_abi_benchmark.step);

    // The comparative lab (#6): zig-waf, ModSecurity and Coraza on the same rules
    // and requests, each driven by its own program in benchmarks/lab. It needs a
    // CRS checkout, libmodsecurity built and installed under a prefix, and Go on
    // PATH. zig-bench samples each driver's memory; it is a lazy dependency
    // fetched only when the lab's options are given, so no other step needs it
    // (or the newer Zig it requires).
    const lab_step = b.step("lab", "Benchmark zig-waf against ModSecurity and Coraza (see docs/benchmark-lab.md)");
    const lab_crs = b.option([]const u8, "lab-crs", "OWASP CRS checkout the lab loads");
    const lab_modsecurity = b.option([]const u8, "lab-modsecurity", "Install prefix of a built libmodsecurity (with include/ and lib/)");
    const lab_iterations = b.option(u32, "lab-iterations", "Timed requests per lab run") orelse 2_000;
    const lab_output = b.option([]const u8, "lab-output", "Directory the lab writes its rule files and results to") orelse "zig-out/lab";
    const lab_version = b.option([]const u8, "lab-zig-waf-version", "Label for zig-waf in the lab results, such as a commit") orelse "dev";
    if (lab_crs == null or lab_modsecurity == null) {
        lab_step.dependOn(&b.addFail("lab: pass -Dlab-crs=<CRS checkout> and -Dlab-modsecurity=<libmodsecurity prefix>").step);
    } else if (b.lazyDependency("bench", .{ .target = target, .optimize = optimize })) |bench| {
        const lab_driver_module = struct {
            fn create(owner: *std.Build, t: std.Build.ResolvedTarget, o: std.builtin.OptimizeMode, source: []const u8) *std.Build.Module {
                const module = owner.createModule(.{ .target = t, .optimize = o, .link_libc = true });
                module.addCSourceFile(.{ .file = owner.path(source), .flags = &.{ "-Wall", "-Wextra", "-Werror" } });
                module.addIncludePath(owner.path("benchmarks/lab"));
                return module;
            }
        }.create;

        const zig_waf_driver_module = lab_driver_module(b, target, optimize, "benchmarks/lab/zig_waf_driver.c");
        zig_waf_driver_module.addIncludePath(b.path("include"));
        zig_waf_driver_module.addCMacro("ZIG_WAF_LAB_VERSION", b.fmt("\"{s}\"", .{lab_version}));
        zig_waf_driver_module.linkLibrary(c_api);
        const zig_waf_driver = b.addExecutable(.{ .name = "lab-zig-waf", .root_module = zig_waf_driver_module });

        const modsecurity_driver_module = lab_driver_module(b, target, optimize, "benchmarks/lab/modsecurity_driver.c");
        const modsecurity_lib = b.pathJoin(&.{ lab_modsecurity.?, "lib" });
        modsecurity_driver_module.addSystemIncludePath(.{ .cwd_relative = b.pathJoin(&.{ lab_modsecurity.?, "include" }) });
        modsecurity_driver_module.addLibraryPath(.{ .cwd_relative = modsecurity_lib });
        modsecurity_driver_module.addRPath(.{ .cwd_relative = modsecurity_lib });
        modsecurity_driver_module.linkSystemLibrary("modsecurity", .{});
        const modsecurity_driver = b.addExecutable(.{ .name = "lab-modsecurity", .root_module = modsecurity_driver_module });

        const alloc_counter_module = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true });
        alloc_counter_module.addCSourceFile(.{ .file = b.path("benchmarks/lab/alloc_count.c"), .flags = &.{ "-Wall", "-Wextra", "-Werror" } });
        const alloc_counter = b.addLibrary(.{ .name = "lab_alloc_count", .linkage = .dynamic, .root_module = alloc_counter_module });

        // Go builds Coraza and its driver from the module pinned in go.sum.
        const coraza_build = b.addSystemCommand(&.{ "go", "build", "-trimpath", "-o" });
        coraza_build.setCwd(b.path("benchmarks/lab/coraza"));
        const coraza_driver = coraza_build.addOutputFileArg("lab-coraza");
        coraza_build.addArg(".");
        for ([_][]const u8{ "main.go", "go.mod", "go.sum" }) |input|
            coraza_build.addFileInput(b.path(b.fmt("benchmarks/lab/coraza/{s}", .{input})));

        const lab_module = b.createModule(.{
            .root_source_file = b.path("tools/lab.zig"),
            .target = target,
            .optimize = optimize,
        });
        lab_module.addImport("process", bench.module("process"));
        const lab = b.addExecutable(.{ .name = "lab", .root_module = lab_module });
        const run_lab = b.addRunArtifact(lab);
        run_lab.has_side_effects = true;
        run_lab.addArgs(&.{ lab_crs.?, "benchmarks/lab", lab_output, b.fmt("{d}", .{lab_iterations}), @tagName(optimize) });
        run_lab.addArtifactArg(zig_waf_driver);
        run_lab.addArtifactArg(modsecurity_driver);
        run_lab.addFileArg(coraza_driver);
        run_lab.addArtifactArg(alloc_counter);
        lab_step.dependOn(&run_lab.step);
    }

    const matrix_module = b.createModule(.{
        .root_source_file = b.path("tools/matrix.zig"),
        .target = target,
        .optimize = optimize,
    });
    matrix_module.addImport("waf", waf);
    const matrix_tool = b.addExecutable(.{ .name = "matrix", .root_module = matrix_module });
    const run_matrix = b.addRunArtifact(matrix_tool);
    const matrix_step = b.step("matrix", "Emit the per-item compatibility matrix from the engine registries");
    matrix_step.dependOn(&run_matrix.step);

    const sbom_module = b.createModule(.{
        .root_source_file = b.path("tools/sbom.zig"),
        .target = target,
        .optimize = optimize,
    });
    const sbom_tool = b.addExecutable(.{ .name = "sbom", .root_module = sbom_module });
    const run_sbom = b.addRunArtifact(sbom_tool);
    run_sbom.addArgs(&.{ "build.zig.zon", "pantry.lock" });
    // The timestamp is an input, not the clock: an SBOM that changes on every run
    // cannot be compared between builds, which is the property it exists to support.
    if (b.option([]const u8, "sbom-timestamp", "ISO-8601 timestamp recorded in the SBOM")) |stamp|
        run_sbom.addArg(stamp);
    const sbom_step = b.step("sbom", "Generate a CycloneDX SBOM from the pinned manifests");
    sbom_step.dependOn(&run_sbom.step);

    const audit_fuzz_module = b.createModule(.{
        .root_source_file = b.path("tools/audit_fuzz.zig"),
        .target = target,
        .optimize = optimize,
    });
    audit_fuzz_module.addImport("waf", waf);
    const audit_fuzz = b.addExecutable(.{
        .name = "audit-fuzz",
        .root_module = audit_fuzz_module,
    });
    const run_audit_fuzz = b.addRunArtifact(audit_fuzz);
    const audit_fuzz_iterations = b.option(usize, "audit-fuzz-iterations", "Deterministic audit-serialization fuzz case count") orelse 5_000;
    const audit_fuzz_seed = b.option(u64, "audit-fuzz-seed", "Deterministic audit-serialization fuzz seed") orelse 7_043_215_681_320_074_321;
    run_audit_fuzz.addArgs(&.{ b.fmt("{d}", .{audit_fuzz_iterations}), b.fmt("{d}", .{audit_fuzz_seed}) });
    const audit_fuzz_step = b.step("fuzz-audit", "Run deterministic audit-serialization fuzz cases");
    audit_fuzz_step.dependOn(&run_audit_fuzz.step);

    const action_fuzz_module = b.createModule(.{
        .root_source_file = b.path("tools/action_fuzz.zig"),
        .target = target,
        .optimize = optimize,
    });
    action_fuzz_module.addImport("waf", waf);
    const action_fuzz = b.addExecutable(.{
        .name = "action-fuzz",
        .root_module = action_fuzz_module,
    });
    const run_action_fuzz = b.addRunArtifact(action_fuzz);
    const action_fuzz_iterations = b.option(usize, "action-fuzz-iterations", "Deterministic action runtime fuzz case count") orelse 10_000;
    const action_fuzz_seed = b.option(u64, "action-fuzz-seed", "Deterministic action runtime fuzz seed") orelse 13_907_095_936_298_285_211;
    run_action_fuzz.addArgs(&.{ b.fmt("{d}", .{action_fuzz_iterations}), b.fmt("{d}", .{action_fuzz_seed}) });
    const action_fuzz_step = b.step("fuzz-actions", "Run deterministic SecLang action runtime fuzz cases");
    action_fuzz_step.dependOn(&run_action_fuzz.step);

    const transformation_fuzz_module = b.createModule(.{
        .root_source_file = b.path("tools/transformation_fuzz.zig"),
        .target = target,
        .optimize = optimize,
    });
    transformation_fuzz_module.addImport("waf", waf);
    const transformation_fuzz = b.addExecutable(.{
        .name = "transformation-fuzz",
        .root_module = transformation_fuzz_module,
    });
    const run_transformation_fuzz = b.addRunArtifact(transformation_fuzz);
    const transformation_fuzz_iterations = b.option(usize, "transformation-fuzz-iterations", "Deterministic transformation fuzz case count") orelse 10_000;
    const transformation_fuzz_seed = b.option(u64, "transformation-fuzz-seed", "Deterministic transformation fuzz seed") orelse 16_045_690_984_503_098_046;
    run_transformation_fuzz.addArgs(&.{ b.fmt("{d}", .{transformation_fuzz_iterations}), b.fmt("{d}", .{transformation_fuzz_seed}) });
    const transformation_fuzz_step = b.step("fuzz-transformations", "Run deterministic transformation and pipeline fuzz cases");
    transformation_fuzz_step.dependOn(&run_transformation_fuzz.step);

    const operator_fuzz_module = b.createModule(.{
        .root_source_file = b.path("tools/operator_fuzz.zig"),
        .target = target,
        .optimize = optimize,
    });
    operator_fuzz_module.addImport("waf", waf);
    const operator_fuzz = b.addExecutable(.{
        .name = "operator-fuzz",
        .root_module = operator_fuzz_module,
    });
    const run_operator_fuzz = b.addRunArtifact(operator_fuzz);
    const operator_fuzz_iterations = b.option(usize, "operator-fuzz-iterations", "Deterministic operator fuzz case count") orelse 10_000;
    const operator_fuzz_seed = b.option(u64, "operator-fuzz-seed", "Deterministic operator fuzz seed") orelse 11_400_714_819_323_198_485;
    run_operator_fuzz.addArgs(&.{ b.fmt("{d}", .{operator_fuzz_iterations}), b.fmt("{d}", .{operator_fuzz_seed}) });
    const operator_fuzz_step = b.step("fuzz-operators", "Run deterministic scalar and regex operator fuzz cases");
    operator_fuzz_step.dependOn(&run_operator_fuzz.step);

    const ownership_benchmark_module = b.createModule(.{
        .root_source_file = b.path("benchmarks/ownership.zig"),
        .target = target,
        .optimize = optimize,
    });
    ownership_benchmark_module.addImport("waf", waf);
    const ownership_benchmark = b.addExecutable(.{
        .name = "ownership-benchmark",
        .root_module = ownership_benchmark_module,
    });
    const run_ownership_benchmark = b.addRunArtifact(ownership_benchmark);
    const benchmark_step = b.step("bench-ownership", "Benchmark transaction ownership and generation pinning");
    benchmark_step.dependOn(&run_ownership_benchmark.step);

    const lifecycle_benchmark_module = b.createModule(.{
        .root_source_file = b.path("benchmarks/lifecycle.zig"),
        .target = target,
        .optimize = optimize,
    });
    lifecycle_benchmark_module.addImport("waf", waf);
    const lifecycle_benchmark = b.addExecutable(.{
        .name = "lifecycle-benchmark",
        .root_module = lifecycle_benchmark_module,
    });
    const run_lifecycle_benchmark = b.addRunArtifact(lifecycle_benchmark);
    const lifecycle_benchmark_step = b.step("bench-lifecycle", "Benchmark the complete connector lifecycle");
    lifecycle_benchmark_step.dependOn(&run_lifecycle_benchmark.step);

    const scalar_benchmark_module = b.createModule(.{
        .root_source_file = b.path("benchmarks/scalars.zig"),
        .target = target,
        .optimize = optimize,
    });
    scalar_benchmark_module.addImport("waf", waf);
    const scalar_benchmark = b.addExecutable(.{
        .name = "scalar-benchmark",
        .root_module = scalar_benchmark_module,
    });
    const run_scalar_benchmark = b.addRunArtifact(scalar_benchmark);
    const scalar_benchmark_step = b.step("bench-scalars", "Benchmark populated scalar transaction state");
    scalar_benchmark_step.dependOn(&run_scalar_benchmark.step);

    const collection_benchmark_module = b.createModule(.{
        .root_source_file = b.path("benchmarks/collections.zig"),
        .target = target,
        .optimize = optimize,
    });
    collection_benchmark_module.addImport("waf", waf);
    const collection_benchmark = b.addExecutable(.{
        .name = "collection-benchmark",
        .root_module = collection_benchmark_module,
    });
    const run_collection_benchmark = b.addRunArtifact(collection_benchmark);
    const collection_benchmark_step = b.step("bench-collections", "Benchmark collection targets and runtime macros");
    collection_benchmark_step.dependOn(&run_collection_benchmark.step);

    const persistence_benchmark_module = b.createModule(.{
        .root_source_file = b.path("benchmarks/persistence.zig"),
        .target = target,
        .optimize = optimize,
    });
    persistence_benchmark_module.addImport("waf", waf);
    const persistence_benchmark = b.addExecutable(.{
        .name = "persistence-benchmark",
        .root_module = persistence_benchmark_module,
    });
    const run_persistence_benchmark = b.addRunArtifact(persistence_benchmark);
    const persistence_benchmark_step = b.step("bench-persistence", "Benchmark disabled and initialized persistent collection paths");
    persistence_benchmark_step.dependOn(&run_persistence_benchmark.step);

    const action_benchmark_module = b.createModule(.{
        .root_source_file = b.path("benchmarks/actions.zig"),
        .target = target,
        .optimize = optimize,
    });
    action_benchmark_module.addImport("waf", waf);
    const action_benchmark = b.addExecutable(.{
        .name = "action-benchmark",
        .root_module = action_benchmark_module,
    });
    const run_action_benchmark = b.addRunArtifact(action_benchmark);
    const action_benchmark_step = b.step("bench-actions", "Benchmark bounded non-disruptive action application");
    action_benchmark_step.dependOn(&run_action_benchmark.step);

    const parser_benchmark_module = b.createModule(.{
        .root_source_file = b.path("benchmarks/parser.zig"),
        .target = target,
        .optimize = optimize,
    });
    parser_benchmark_module.addImport("waf", waf);
    const parser_benchmark = b.addExecutable(.{
        .name = "parser-benchmark",
        .root_module = parser_benchmark_module,
    });
    const run_parser_benchmark = b.addRunArtifact(parser_benchmark);
    if (b.option([]const u8, "parser-benchmark", "Optional SecLang file for the parser benchmark")) |benchmark_path|
        run_parser_benchmark.addArg(benchmark_path);
    const parser_benchmark_step = b.step("bench-parser", "Benchmark SecLang parsing throughput and ownership");
    parser_benchmark_step.dependOn(&run_parser_benchmark.step);

    const plan_benchmark_module = b.createModule(.{
        .root_source_file = b.path("benchmarks/plan.zig"),
        .target = target,
        .optimize = optimize,
    });
    plan_benchmark_module.addImport("waf", waf);
    const plan_benchmark = b.addExecutable(.{
        .name = "plan-benchmark",
        .root_module = plan_benchmark_module,
    });
    const run_plan_benchmark = b.addRunArtifact(plan_benchmark);
    if (b.option([]const u8, "plan-benchmark", "Optional SecLang file for the plan benchmark")) |benchmark_path|
        run_plan_benchmark.addArg(benchmark_path);
    const plan_benchmark_step = b.step("bench-plan", "Benchmark structural plan compilation, traversal, reuse, and publication");
    plan_benchmark_step.dependOn(&run_plan_benchmark.step);

    const directive_benchmark_module = b.createModule(.{
        .root_source_file = b.path("benchmarks/directives.zig"),
        .target = target,
        .optimize = optimize,
    });
    directive_benchmark_module.addImport("waf", waf);
    const directive_benchmark = b.addExecutable(.{
        .name = "directive-benchmark",
        .root_module = directive_benchmark_module,
    });
    const run_directive_benchmark = b.addRunArtifact(directive_benchmark);
    if (b.option([]const u8, "directive-benchmark", "Optional SecLang file for the directive benchmark")) |benchmark_path|
        run_directive_benchmark.addArg(benchmark_path);
    const directive_benchmark_step = b.step("bench-directives", "Benchmark validation and typed configuration throughput");
    directive_benchmark_step.dependOn(&run_directive_benchmark.step);

    const transformation_benchmark_module = b.createModule(.{
        .root_source_file = b.path("benchmarks/transformations.zig"),
        .target = target,
        .optimize = optimize,
    });
    transformation_benchmark_module.addImport("waf", waf);
    const transformation_benchmark = b.addExecutable(.{
        .name = "transformation-benchmark",
        .root_module = transformation_benchmark_module,
    });
    const run_transformation_benchmark = b.addRunArtifact(transformation_benchmark);
    const transformation_benchmark_step = b.step("bench-transformations", "Benchmark borrowed steps, decoder pipelines, digests, multiMatch, and cache behavior");
    transformation_benchmark_step.dependOn(&run_transformation_benchmark.step);

    const operator_benchmark_module = b.createModule(.{
        .root_source_file = b.path("benchmarks/operators.zig"),
        .target = target,
        .optimize = optimize,
    });
    operator_benchmark_module.addImport("waf", waf);
    const operator_benchmark = b.addExecutable(.{
        .name = "operator-benchmark",
        .root_module = operator_benchmark_module,
    });
    const run_operator_benchmark = b.addRunArtifact(operator_benchmark);
    const operator_benchmark_step = b.step("bench-operators", "Benchmark scalar comparison, regex match/capture, rxGlobal, and memoized operators");
    operator_benchmark_step.dependOn(&run_operator_benchmark.step);

    const request_benchmark_module = b.createModule(.{
        .root_source_file = b.path("benchmarks/request.zig"),
        .target = target,
        .optimize = optimize,
    });
    request_benchmark_module.addImport("waf", waf);
    const request_benchmark = b.addExecutable(.{
        .name = "request-benchmark",
        .root_module = request_benchmark_module,
    });
    const run_request_benchmark = b.addRunArtifact(request_benchmark);
    const request_benchmark_step = b.step("bench-request", "Benchmark query-string and cookie parsing throughput");
    request_benchmark_step.dependOn(&run_request_benchmark.step);

    // Compile every corpus, inventory, fuzz, and benchmark executable under
    // `zig build check` so an API change that breaks a tool or benchmark fails
    // locally instead of only in the hosted corpus and benchmark steps.
    for ([_]*std.Build.Step.Compile{
        parser_corpus,
        directive_inventory,
        transformation_inventory,
        crs_configuration,
        crs_ftw,
        parser_fuzz,
        plan_fuzz,
        action_fuzz,
        transformation_fuzz,
        operator_fuzz,
        ownership_benchmark,
        lifecycle_benchmark,
        scalar_benchmark,
        collection_benchmark,
        persistence_benchmark,
        action_benchmark,
        parser_benchmark,
        plan_benchmark,
        directive_benchmark,
        transformation_benchmark,
        operator_benchmark,
        request_benchmark,
    }) |artifact| check_step.dependOn(&artifact.step);
}
