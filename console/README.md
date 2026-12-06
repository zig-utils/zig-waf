# STX Operations Console (`@zig-utils/waf-console`)

Reusable STX operations console, typed `/api/v1` client, and zero-runtime
embedded-asset pipeline for `zig-waf` and host integrations such as Guardian.

## Dependencies and STX pinning

- `@stacksjs/stx` is installed through Pantry (`pantry install` inside `console/`)
  and pinned in `console/package.json` and `console/stx.pin.json`.
- For local STX development against `~/Code/Tools/stx`, set `STX_USE_LOCAL=1`
  (or `STX_LOCAL_PATH=/path/to/stx`) when running build scripts outside CI.
- CI verifies the pinned STX commit in `.github/workflows/ci.yml` and the Pantry
  package version in `console/stx.pin.json`.

## Commands

```bash
cd console
pantry install
bun run check:pin
bun run generate:client
bun run build
bun test
```

## Production embedding (zero Bun runtime)

`bun run build` compiles the STX entry view with `@stacksjs/stx`, bundles browser
code, fingerprints CSS and JS by SHA-256 hash, pre-compresses each asset with
both gzip and zstd, computes strict CSP SHA-256 hashes, and writes:

- `console/dist/` (local build artifact, gitignored)
- `src/console_assets/` and `src/console_assets_generated.zig` (committed and
  embedded into Zig via `@embedFile` in `src/console_assets.zig`)

Production `zig-wafd` binaries serve the console from read-only memory with zero
Bun or STX runtime dependency.
