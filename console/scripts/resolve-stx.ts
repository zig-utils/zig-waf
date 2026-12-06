import { existsSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'

export interface StxPinConfig {
  schema_version: number
  stx: {
    package: string
    pantry_version: string
    ci_repository: string
    ci_commit: string
    local_checkout_default: string
  }
  openapi: {
    spec_path: string
    generated_client_path: string
  }
  embedded_assets: {
    dist_dir: string
    zig_asset_dir: string
    zig_manifest_path: string
  }
}

export interface ResolvedStx {
  source: 'local-checkout' | 'pantry'
  modulePath: string
  version: string
  ciCommit: string
}

export const CONSOLE_DIR = resolve(dirname(import.meta.dir))
export const REPO_ROOT = resolve(CONSOLE_DIR, '..')

export function readPinConfig(): StxPinConfig {
  return JSON.parse(readFileSync(join(CONSOLE_DIR, 'stx.pin.json'), 'utf8')) as StxPinConfig
}

function expandHome(input: string): string {
  if (input.startsWith('~/')) {
    return join(homedir(), input.slice(2))
  }
  return input
}

/**
 * Resolve STX for build-time template compilation and CSP hashing.
 *
 * - When `STX_USE_LOCAL=1` or `STX_LOCAL_PATH` is explicitly set outside CI,
 *   resolves the developer's local STX checkout (`~/Code/Tools/stx/packages/stx`).
 * - Otherwise resolves the Pantry-installed `@stacksjs/stx` package in
 *   `console/node_modules/@stacksjs/stx`, which is pinned in `console/package.json`
 *   and `console/stx.pin.json`.
 */
export function resolveStx(): ResolvedStx {
  const pin = readPinConfig()
  const isCi = Boolean(process.env.CI)

  if (!isCi && (process.env.STX_LOCAL_PATH || process.env.STX_USE_LOCAL === '1')) {
    const base = expandHome(process.env.STX_LOCAL_PATH || pin.stx.local_checkout_default)
    const candidates = [
      join(base, 'packages', 'stx', 'dist', 'index.js'),
      join(base, 'dist', 'index.js'),
    ]
    for (const candidate of candidates) {
      if (existsSync(candidate)) {
        const pkgPath = resolve(dirname(candidate), '..', 'package.json')
        const pkg = existsSync(pkgPath)
          ? (JSON.parse(readFileSync(pkgPath, 'utf8')) as { version?: string })
          : {}
        return {
          source: 'local-checkout',
          modulePath: candidate,
          version: pkg.version ?? 'local-dev',
          ciCommit: pin.stx.ci_commit,
        }
      }
    }
    throw new Error(
      `STX local checkout requested (${base}), but no built dist/index.js was found. Build STX or unset STX_LOCAL_PATH/STX_USE_LOCAL to use the Pantry-installed @stacksjs/stx.`,
    )
  }

  const pantryEntry = join(CONSOLE_DIR, 'node_modules', '@stacksjs', 'stx', 'dist', 'index.js')
  if (!existsSync(pantryEntry)) {
    throw new Error(
      `Pantry-installed @stacksjs/stx not found at ${pantryEntry}. Run 'pantry install' inside console/.`,
    )
  }
  const pkgPath = join(CONSOLE_DIR, 'node_modules', '@stacksjs', 'stx', 'package.json')
  const pkg = JSON.parse(readFileSync(pkgPath, 'utf8')) as { version: string }
  return {
    source: 'pantry',
    modulePath: pantryEntry,
    version: pkg.version,
    ciCommit: pin.stx.ci_commit,
  }
}

export async function loadStx(): Promise<{
  resolved: ResolvedStx
  mod: typeof import('@stacksjs/stx')
}> {
  const resolved = resolveStx()
  const mod = (await import(resolved.modulePath)) as typeof import('@stacksjs/stx')
  return { resolved, mod }
}
