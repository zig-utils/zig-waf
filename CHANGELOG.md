# Changelog

## v0.7.0 - 2026-12-06

- test(release): complete v1.0 compatibility, performance, fleet, soak, and security qualification (f172458)
- docs: publish migration, CRS tuning, fleet operations, API, and security guides (75c7ae8)
- feat(packaging): package binaries, C libraries, containers, systemd, Helm, SBOM, and signed releases (1acf07a)

## v0.6.0 - 2026-12-06

- perf(phrase),docs(adr): move @pm onto zig-regex literals and evaluate zig-mime multipart (a76f16f)

## v0.5.0 - 2026-12-06

- feat(crs,engine): reach 100 percent OWASP CRS 4.28.0 FTW and multiphase compatibility (3f4fd56)

## v0.4.0 - 2026-12-06

- feat(http2,compat): add HTTP/2 adapter and STS/ModSecurity/Coraza compatibility suites (9c60ff3)

## v0.3.0 - 2026-12-06

- feat(connectors): ship Nginx, Caddy, and Envoy proxy-WASM connectors (b95cc17)
- feat(spoe): implement HAProxy SPOE v2.0 connector (f133c33)

## v0.2.0 - 2026-12-06

- feat(proxy): add weighted routing, health checks, circuit breakers, retry budgets, backpressure, reload, and drain (b782b49)
- feat(xml): add multi-namespace XPath variables, DTD validation, encodings, and SecParseXmlIntoArgs (567b6bf)
- ci(bench): run three-engine benchmark lab on CI (b808d52)
- test(console): add E2E, a11y, visual, security, and performance suite (a84dbe6)
- feat(console): build fleet overview, enrollment panel, node detail, maintenance, and bulk actions (5eb3921)
- feat(fleet): add pure-Zig Ed25519 X.509 mTLS CA, DER verification, and node lifecycle directory (6588be4)

## v0.1.0 - 2026-12-06

- chore(release): set zig-waf version to 0.1.0 (cfb081e)
- feat(console): build admin settings for users, roles, OIDC, API tokens, certificates, PostgreSQL, and retention (965477e)
- feat(console): build rule playground, phase trace, variable inspection, and replay laboratory (fb2a812)
- feat(console): build metrics dashboards, rule hotspots, alert rules, silences, and webhook administration (316bf37)
- feat(console): build partition-aware audit search, retention visibility, RBAC export, and tamper verification (434962c)
- feat(guardian): add BLAKE3 clean-verdict cache and async background completion for @inspectFile (54e7b9a)
- feat(guardian): add in-process @inspectFile guardian operator linking zav behind -Dguardian (a9f30a8)
- fix(console): wrap wide event and fleet tables in scrollable waf-table-wrap containers (f96b89c)
- style(console): sort utility classes in shared STX components for pickier parity (ad3cd14)
- chore(console): declare typed InheritedContext props in shared STX components (615359d)
- feat(console): build live SSE security event stream, transaction detail, redaction, and correlation (f1f6cf0)
- feat(console): build event-driven scoped exclusion wizard with blast radius and replay validation (ca4a7c3)
- feat(console): build SecLang ruleset editor, diagnostics, version diff, canary rollout, and rollback (13dfa5e)
- feat(console): build design system, shell, local/OIDC auth, bootstrap wizard, and command palette (b43049d)
- feat(console): establish Pantry-pinned STX pipeline, typed /api/v1 client, and Zig embedded assets (176c297)
- perf(operators): test @rx on a shared warm regex before capturing (405978d)
- docs: record @rx semantics and the lab after the rule fixes (5666abd)
- fix(engine): refuse a rule set whose operator does not compile (689813b)
- fix(operators): compile @rx with ModSecurity's semantics (41af81a)
- docs: document the benchmark lab and its first results (374f61a)
- feat(bench): run the three-engine lab with zig build lab (d1574e6)
- feat(bench): add per-engine drivers and scenarios for the benchmark lab (5ccf61d)
- perf(engine): compile each rule's operator once per WAF (f6a40a2)
- fix(abi): allocate through malloc, not the page allocator (9a8e745)
- feat(abi): ship the C ABI as a shared library too (6c61dc6)
- ci: install pinned libraries without rewriting the manifests (d120225)
- feat(abi): register host operators through the C ABI (a07b720)
- fix(abi): publish feature bits where the library reports them (daa8552)

