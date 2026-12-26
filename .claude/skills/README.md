# Project skills

Packaged workflows for developing and verifying `zig-waf`. Each directory holds
a `SKILL.md` whose frontmatter `description` triggers it automatically.

| Skill | Use it for |
| --- | --- |
| [`waf-development`](waf-development/SKILL.md) | Core SecLang engine, silent no-op audits, fuzzers, Zig test-caching pitfall, commit conventions. |
| [`crs-conformance`](crs-conformance/SKILL.md) | OWASP CRS 4.28 FTW suite, ModSecurity/Coraza upstream inventories, compatibility matrix, lab benchmarks. |
| [`fleet-postgres-storage`](fleet-postgres-storage/SKILL.md) | PostgreSQL 18 fleet storage, `pg-test`, `DYLD_LIBRARY_PATH` for `libpq`/`libxml2`, SQLite backend, ingestion benchmarks. |
| [`c-abi-and-connectors`](c-abi-and-connectors/SKILL.md) | Public C ABI (`include/zig_waf.h`), Nginx/Caddy connectors, Guardian `@inspectFile` (`-Dguardian`), v1 qualification, SBOM. |

`.agents/skills` symlinks to this directory so Claude Code, Antigravity, Codex,
and other agent tools share one authoritative copy.
