import { describe, expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { buildConsoleAssets } from '../scripts/build-assets.ts'
import { verifyStxPin } from '../scripts/check-pin.ts'
import { runGenerateClient } from '../scripts/generate-client.ts'
import { CONSOLE_DIR, REPO_ROOT } from '../scripts/resolve-stx.ts'
import {
  API_OPERATIONS,
  API_VERSION_PREFIX,
  createWafApiClient,
  WafApiError,
} from '../src/api/client.ts'

describe('WAF-60 STX pipeline, typed client, and embedded assets', () => {
  test('STX Pantry pin and CI commit stay aligned', () => {
    const pin = verifyStxPin()
    expect(pin.pantryVersion).toBe('0.2.1017')
    expect(pin.ciCommit).toBe('38b8e9bfd8079dd3987427894b74608bf4d47876')
  })

  test('generated /api/v1 client matches src/api-v1.json and src/api.zig operations', () => {
    const check = runGenerateClient(true)
    expect(check.changed).toBe(false)
    expect(check.operationCount).toBe(API_OPERATIONS.length)
    expect(API_VERSION_PREFIX).toBe('/api/v1')

    const apiZig = readFileSync(join(REPO_ROOT, 'src', 'api.zig'), 'utf8')
    const zigOps = Array.from(apiZig.matchAll(/\.operation\s*=\s*"([^"]+)"/g)).map((m) => m[1])
    expect(zigOps.length).toBe(API_OPERATIONS.length)
    for (const op of zigOps) {
      expect(API_OPERATIONS).toContain(op as (typeof API_OPERATIONS)[number])
    }
  })

  test('typed WafApiClient serializes params, auth headers, and normalizes API errors + 401 expiry', async () => {
    const seen: Array<{ url: string; method: string; auth?: string; body?: string }> = []
    let unauthorizedCount = 0

    const mockFetch: typeof fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
      const headers = new Headers(init?.headers)
      seen.push({
        url,
        method: init?.method ?? 'GET',
        auth: headers.get('Authorization') ?? undefined,
        body: typeof init?.body === 'string' ? init.body : undefined,
      })

      if (url.endsWith('/nodes')) {
        return new Response(
          JSON.stringify({
            nodes: [
              {
                node_id: 'edge-01',
                hostname: 'edge-01.example',
                version: '0.0.3',
                status: 'active',
                last_seen_at: '2026-12-06T00:00:00Z',
              },
            ],
            active: 1,
            retired: 0,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }

      if (url.includes('/events?')) {
        return new Response(
          JSON.stringify({ events: [], next_cursor: null }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }

      if (url.endsWith('/auth/whoami')) {
        return new Response(
          JSON.stringify({
            code: 'unauthenticated',
            message: 'Session expired',
            detail: 'Sign in again to continue.',
          }),
          { status: 401, headers: { 'Content-Type': 'application/json' } },
        )
      }

      return new Response(null, { status: 204 })
    }) as typeof fetch

    const client = createWafApiClient({
      baseUrl: 'https://waf.local/api/v1/',
      token: 'tok-test',
      fetch: mockFetch,
      onUnauthorized: () => {
        unauthorizedCount += 1
      },
    })

    const nodes = await client.listNodes()
    expect(nodes.nodes).toHaveLength(1)
    expect(nodes.nodes[0]?.node_id).toBe('edge-01')
    expect(seen[0]?.auth).toBe('Bearer tok-test')
    expect(seen[0]?.url).toBe('https://waf.local/api/v1/nodes')

    const events = await client.searchEvents({ query: { node_id: 'edge-01', limit: 25 } })
    expect(events.events).toEqual([])
    expect(seen[1]?.url).toBe('https://waf.local/api/v1/events?node_id=edge-01&limit=25')

    await expect(client.getCurrentIdentity()).rejects.toBeInstanceOf(WafApiError)
    expect(unauthorizedCount).toBe(1)

    await client.endSession()
    expect(seen[3]?.method).toBe('DELETE')
  })

  test('asset pipeline fingerprints, pre-compresses gzip+zstd, generates CSP hashes, and matches Zig embed', async () => {
    const result = await buildConsoleAssets({ checkOnly: true })
    expect(result.manifest.assets.length).toBeGreaterThanOrEqual(3)
    expect(result.manifest.csp_header).toContain("default-src 'self'")
    expect(result.manifest.csp_header).not.toContain('unsafe-inline')
    expect(result.manifest.csp_header).not.toContain('unsafe-eval')
    expect(result.manifest.csp_hashes.styles.length).toBeGreaterThan(0)

    for (const asset of result.manifest.assets) {
      const basePath = resolve(CONSOLE_DIR, '../src/console_assets', asset.fileName)
      const raw = readFileSync(basePath)
      const gz = readFileSync(`${basePath}.gz`)
      const zst = readFileSync(`${basePath}.zst`)

      expect(raw.byteLength).toBe(asset.rawSize)
      expect(gz.byteLength).toBe(asset.gzipSize)
      expect(zst.byteLength).toBe(asset.zstdSize)

      const ungz = Bun.gunzipSync(gz)
      const unzst = Bun.zstdDecompressSync(zst)
      expect(Buffer.compare(Buffer.from(ungz), raw)).toBe(0)
      expect(Buffer.compare(Buffer.from(unzst), raw)).toBe(0)
    }
  })
})
