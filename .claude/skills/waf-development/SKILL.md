---
name: waf-development
description: Develop and debug the core zig-waf SecLang engine, phases, directives, actions, operators, transformations, collections, request-body parsers, and HTTP/1.1 + HTTP/2 daemon. Use when editing src/engine.zig, src/directives.zig, src/collections.zig, src/action_config.zig, src/multipart*.zig, src/daemon.zig, or investigating silent no-ops, fuzzing, or build caching in zig-waf.
---

# zig-waf core engine development

`zig-waf` is a high-performance, embeddable Web Application Firewall targeting
ModSecurity 3.0.16 and Coraza 3.7.0 semantics with OWASP CRS 4.28.0
compatibility.

## 1. Architecture and key files

- Compiled immutable `Waf` and isolated per-request `Transaction`: [`src/engine.zig`](../../../src/engine.zig), [`src/api.zig`](../../../src/api.zig)
- SecLang directives & actions: [`src/directives.zig`](../../../src/directives.zig), [`src/action_config.zig`](../../../src/action_config.zig), [`src/collections.zig`](../../../src/collections.zig), [`src/macros.zig`](../../../src/macros.zig)
- Body & multipart parsing: [`src/multipart.zig`](../../../src/multipart.zig), [`src/multipart_zigmime.zig`](../../../src/multipart_zigmime.zig) (`-Dzigmime-multipart=true`), [`src/html_entities.zig`](../../../src/html_entities.zig)
- Daemon & protocol layer: [`src/daemon.zig`](../../../src/daemon.zig), [`src/http2.zig`](../../../src/http2.zig), [`src/audit.zig`](../../../src/audit.zig), [`src/audit_writer.zig`](../../../src/audit_writer.zig)
- Embedded STX operations console: `console/`, [`src/console_assets.zig`](../../../src/console_assets.zig)
- Dependencies (`build.zig.zon`, `deps.yaml`): Zig `0.17.0-dev` (pinned `0.17.0-dev.1441+d5181a9c9`), `zig-injection`, `zig-regex`, `zig-tls`, `zstd`, `libxml2`, `liblmdb`, `postgres`/`libpq`. Local dev also uses sibling checkouts and pinned manifests in `build.zig.zon` / `src/compatibility/features.json` (no git submodules).

## 2. Recurring bug class: silent no-ops

**The highest-value invariant in `zig-waf`:** never let a directive, action,
variable, or operator parse/validate cleanly and then silently do nothing at
runtime. A security control that appears configured while doing nothing is worse
than rejecting it explicitly.

- When adding or auditing a directive/action/operator, trace it end-to-end:
  parser -> structural plan -> runtime execution -> evidence/audit log -> test.
- Always check `SecAction` and phase-level execution paths, not just `SecRule`.

## 3. Build, test, and fuzz commands (beware Zig test caching!)

```bash
pantry install
zig build check
zig build test --summary all
zig build fuzz-parser
zig build fuzz-plan
zig build fuzz-directives
zig build fuzz-bodies
zig build fuzz-actions
zig build fuzz-transformations
zig build fuzz-operators
zig build fuzz-audit
zig build gate-request-path -Doptimize=ReleaseFast
```

> **Test-caching pitfall:** `zig build <test-step>` caches successful test runs.
> Re-running without a source change exits 0 without executing tests. Always pass
> `--summary all` to verify `N passed` instead of `cached`, or execute the built
> test binary directly.

## 4. Commit conventions

- Push small conventional commits directly to `origin/main` as the human author
  (no PR branches, no `Co-Authored-By` trailers).
- Reference the tracking GitHub issue in every commit (e.g. `Refs #18` or `Closes #N`)
  so work cross-links cleanly with the roadmap (`zig-utils/zig-waf#1`).
