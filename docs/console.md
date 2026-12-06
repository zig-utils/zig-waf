# Operations Console Asset Pipeline

The `zig-waf` operations console lives under `console/` (`@zig-utils/waf-console`)
and is compiled at build time into static, fingerprinted, pre-compressed assets
embedded directly into Zig binaries via `src/console_assets.zig`.

## Design invariants

1. **Zero Bun or STX runtime in production.** `zig-wafd` serves embedded slices
   from `.rodata` (`@embedFile`) with zero heap allocations and zero filesystem
   I/O on the serving path.
2. **Request-path isolation.** The WAF inspection engine has no dependency on the
   console assets, PostgreSQL, or blocking audit I/O.
3. **Pantry-pinned STX with local checkout support.** `@stacksjs/stx` is installed
   through Pantry (`console/package.json`, `console/stx.pin.json`) and checked in
   CI; setting `STX_USE_LOCAL=1` or `STX_LOCAL_PATH` lets developers iterate
   against a local `~/Code/Tools/stx` checkout.
4. **Contract-generated `/api/v1` client.** `console/scripts/generate-client.ts`
   reads `src/api-v1.json` (which `src/api.zig` tests keep synchronized) and
   emits `console/src/api/client.ts` covering every control-plane operation.
5. **Strict CSP and content negotiation.** Build-time STX compilation collects
   SHA-256 hashes for any generated `<style>` blocks, forbids `unsafe-inline` and
   `unsafe-eval`, fingerprints immutable `/assets/*` files, and pre-compresses
   both `zstd` and `gzip` payloads so `console_assets.selectEncoding` negotiates
   responses without runtime compression cost.
6. **Bounded untrusted inputs.** `console_assets.lookup` bounds path length to
   256 bytes, rejects traversal (`..`), NUL bytes, control characters, and
   backslashes, and never shadows `/api/*` or missing `/assets/*` paths.
