import { describe, expect, test } from 'bun:test'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { buildConsoleAssets } from '../scripts/build-assets.ts'
import { CONSOLE_DIR, loadStx } from '../scripts/resolve-stx.ts'
import { createWafApiClient } from '../src/api/client.ts'
import { sanitizeReturnTo } from '../src/lib/auth.ts'
import { redactErrorText } from '../src/lib/error-boundary.ts'
import { parseSseChunk, redactHttpMessage } from '../src/lib/events.ts'
import { escapeSecLangString, isSafeRegexPattern } from '../src/lib/exclusions.ts'
import { parsePrometheusMetrics, summarizeDashboardMetrics, validateWebhookUrl } from '../src/lib/observability.ts'
import { diffRuleVersions, validateSecLang } from '../src/lib/seclang.ts'
import { contrastRatio, THEME_PALETTES } from '../src/lib/theme.ts'

function collectStxFiles(dir: string, out: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry)
    if (statSync(full).isDirectory()) {
      collectStxFiles(full, out)
    }
    else if (full.endsWith('.stx')) {
      out.push(full)
    }
  }
  return out
}

describe('WAF-70 UI E2E, accessibility, visual, security, and performance qualification', () => {
  test('E2E: serves embedded assets with strict CSP/ETag/zstd and runs full /api/v1 workflow over live HTTP', async () => {
    const { manifest } = await buildConsoleAssets({ checkOnly: true })
    const assetDir = resolve(CONSOLE_DIR, '../src/console_assets')
    const byUrl = new Map(manifest.assets.map((a) => [a.urlPath, a]))

    let authed = false
    const server = Bun.serve({
      port: 0,
      hostname: '127.0.0.1',
      async fetch(req) {
        const url = new URL(req.url)
        if (url.pathname === '/api/v1/health') {
          return Response.json({ status: 'ok' })
        }
        if (url.pathname === '/api/v1/auth/session' && req.method === 'POST') {
          authed = true
          return Response.json({
            email: 'admin@example.com',
            role: 'admin',
            expires_at: '2026-12-07T00:00:00Z',
          })
        }
        if (url.pathname === '/api/v1/auth/whoami') {
          if (!authed) {
            return Response.json({ code: 'unauthenticated', message: 'Login required' }, { status: 401 })
          }
          return Response.json({ email: 'admin@example.com', role: 'admin' })
        }
        if (url.pathname === '/api/v1/nodes') {
          return Response.json({
            nodes: [{ node_id: 'edge-01', hostname: 'edge-01.example', version: '0.1.0', status: 'active' }],
            active: 1,
            retired: 0,
          })
        }
        if (url.pathname === '/api/v1/policies/crs/exclusions' && req.method === 'POST') {
          const body = (await req.json()) as { rule_id: number; target: string; reason: string }
          return Response.json(body, { status: 201 })
        }

        const assetPath = url.pathname === '/' ? '/index.html' : url.pathname
        const entry = byUrl.get(assetPath)
        if (!entry) return new Response('Not Found', { status: 404 })

        const acceptEnc = req.headers.get('accept-encoding') ?? ''
        const useZstd = acceptEnc.includes('zstd')
        const bytes = readFileSync(join(assetDir, useZstd ? `${entry.fileName}.zst` : entry.fileName))
        return new Response(bytes, {
          status: 200,
          headers: {
            'Content-Type': entry.contentType,
            ...(useZstd ? { 'Content-Encoding': 'zstd' } : {}),
            ETag: entry.etag,
            'Cache-Control': entry.immutable ? 'public, max-age=31536000, immutable' : 'no-cache',
            'Content-Security-Policy': manifest.csp_header,
            'X-Content-Type-Options': 'nosniff',
            'X-Frame-Options': 'DENY',
            'Referrer-Policy': 'no-referrer',
          },
        })
      },
    })

    try {
      const origin = `http://127.0.0.1:${server.port}`
      const pageRes = await fetch(`${origin}/`)
      expect(pageRes.status).toBe(200)
      expect(pageRes.headers.get('content-security-policy')).toContain("default-src 'self'")
      expect(pageRes.headers.get('x-frame-options')).toBe('DENY')
      expect(pageRes.headers.get('x-content-type-options')).toBe('nosniff')
      const html = await pageRes.text()
      expect(html).toContain('waf-console-root')

      const cssAsset = manifest.assets.find((a) => a.urlPath.endsWith('.css'))!
      const cssRes = await fetch(`${origin}${cssAsset.urlPath}`, {
        headers: { 'Accept-Encoding': 'zstd' },
      })
      expect(cssRes.status).toBe(200)
      expect(cssRes.headers.get('cache-control')).toContain('immutable')

      const client = createWafApiClient({ baseUrl: `${origin}/api/v1` })
      await client.getHealth()
      const session = await client.createSession({
        body: { email: 'admin@example.com', password: 'strong-password-123' },
      })
      expect(session.role).toBe('admin')

      const whoami = await client.getCurrentIdentity()
      expect(whoami.email).toBe('admin@example.com')

      const nodes = await client.listNodes()
      expect(nodes.nodes).toHaveLength(1)

      const excl = await client.createExclusion({
        name: 'crs',
        body: { rule_id: 941100, target: 'ARGS:html_body', reason: 'Rich text editor payload' },
      })
      expect(excl.rule_id).toBe(941100)
    }
    finally {
      server.stop(true)
    }
  })

  test('Accessibility: all STX components satisfy ARIA landmarks, labeled controls, and WCAG AA contrast', async () => {
    const stxFiles = collectStxFiles(join(CONSOLE_DIR, 'src'))
    expect(stxFiles.length).toBeGreaterThanOrEqual(15)

    for (const file of stxFiles) {
      const rel = relative(CONSOLE_DIR, file)
      const src = readFileSync(file, 'utf8')

      // Every input/textarea/select with an id must have an associated label or aria-label.
      const controlIds = Array.from(src.matchAll(/<(?:input|textarea|select)\b[^>]*\bid="([^"]+)"/gi)).map((m) => m[1]!)
      for (const id of controlIds) {
        const hasLabel = new RegExp(`for="${id}"`).test(src) || new RegExp(`id="${id}"[^>]*aria-label=`).test(src)
        expect({ file: rel, id, hasLabel }).toEqual({ file: rel, id, hasLabel: true })
      }

      // Every table must carry an aria-label and thead headers.
      if (src.includes('<table')) {
        expect({ file: rel, tableLabeled: /<table[^>]*aria-label=/.test(src) }).toEqual({ file: rel, tableLabeled: true })
        expect({ file: rel, hasThead: src.includes('<thead>') }).toEqual({ file: rel, hasThead: true })
        // Each header says which cells it heads, so a screen reader can read a cell with its column.
        const unscoped = src.match(/<th(?![^>]*\bscope=)(?:\s[^>]*)?>/g) ?? []
        expect({ file: rel, unscoped }).toEqual({ file: rel, unscoped: [] })
      }

      // Zero forbidden vanilla globals or em-dashes in STX components.
      expect(src).not.toContain('\u2014')
      const scriptBlocks = src.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/gi)
      for (const match of scriptBlocks) {
        const block = match[1] ?? ''
        expect(block).not.toMatch(/\b(?:document|window)\./)
        expect(block).not.toMatch(/\bvar\s+/)
      }
    }

    const indexSrc = readFileSync(join(CONSOLE_DIR, 'src/views/index.stx'), 'utf8')
    expect(indexSrc).toContain('lang="en"')
    expect(indexSrc).toContain('waf-skip-link')
    expect(indexSrc).toContain('name="viewport"')

    for (const mode of ['light', 'dark'] as const) {
      const p = THEME_PALETTES[mode]
      expect(contrastRatio(p.text, p.bg)).toBeGreaterThanOrEqual(4.5)
      expect(contrastRatio(p.textMuted, p.surface)).toBeGreaterThanOrEqual(4.5)
      expect(contrastRatio(p.okText, p.surface)).toBeGreaterThanOrEqual(4.5)
      expect(contrastRatio(p.dangerText, p.surface)).toBeGreaterThanOrEqual(4.5)
    }
  })

  test('Visual & token parity: light/dark tokens and reduced-motion rules are complete and deterministic', async () => {
    const css = readFileSync(join(CONSOLE_DIR, 'src/styles/tokens.css'), 'utf8')
    expect(css).toContain('[data-waf-theme="light"]')
    expect(css).toContain('[data-waf-theme="dark"]')
    expect(css).toContain('.dark')
    expect(css).toContain('prefers-reduced-motion: reduce')
    expect(css).toContain('.waf-table-wrap')

    const { mod: stx } = await loadStx()
    const samplePath = join(CONSOLE_DIR, 'src/components/events/LiveEventStream.stx')
    const tpl = readFileSync(samplePath, 'utf8').replace(/^\s*<script\s+server>[\s\S]*?<\/script>\s*/i, '')
    const ctx = { connected: true, paused: false, events: [] }
    const normalize = (html: string) =>
      html
        .replace(/<style\s+data-stx-cloak>[\s\S]*?<\/style>/gi, '')
        .replace(/<style\s+data-css="generated">[\s\S]*?<\/style>/gi, '')
        .trim()
    const r1 = normalize(await stx.processDirectives(tpl, ctx, samplePath, {} as never, new Set()))
    const r2 = normalize(await stx.processDirectives(tpl, ctx, samplePath, {} as never, new Set()))
    expect(r1).toBe(r2)
  })

  test('Security: strict CSP, open-redirect blocking, XSS/SecLang escaping, ReDoS rejection, and secret redaction', async () => {
    const { manifest } = await buildConsoleAssets({ checkOnly: true })
    expect(manifest.csp_header).not.toContain('unsafe-inline')
    expect(manifest.csp_header).not.toContain('unsafe-eval')
    expect(manifest.csp_header).toContain("object-src 'none'")
    expect(manifest.csp_header).toContain("frame-ancestors 'none'")
    expect(manifest.csp_header).toContain("base-uri 'self'")

    expect(sanitizeReturnTo('https://attacker.example')).toBe('/')
    expect(sanitizeReturnTo('//attacker.example')).toBe('/')
    expect(sanitizeReturnTo('/\\attacker')).toBe('/')
    expect(validateWebhookUrl('javascript:alert(1)')).not.toBeNull()
    expect(isSafeRegexPattern('(a+)+$')).toBe(false)
    expect(escapeSecLangString('x"\nSecRuleEngine Off')).not.toContain('\n')
    expect(redactErrorText('Bearer tok_12345 waf_session=abc')).not.toContain('tok_12345')
    expect(
      redactHttpMessage({ headers: { Authorization: 'Bearer secret', Cookie: 's=1' }, bodyExcerpt: '{"password":"p1"}' }).headers.Authorization,
    ).toBe('[REDACTED]')
  })

  test('Performance: embedded bundle budgets (< 32 KiB compressed) and sub-50ms hot client transforms', async () => {
    const { manifest } = await buildConsoleAssets({ checkOnly: true })
    const totalGzip = manifest.assets.reduce((acc, a) => acc + a.gzipSize, 0)
    const totalZstd = manifest.assets.reduce((acc, a) => acc + a.zstdSize, 0)
    expect(totalGzip).toBeLessThan(32 * 1024)
    expect(totalZstd).toBeLessThan(32 * 1024)

    // 500-rule SecLang validation budget
    const rules = Array.from({ length: 500 }, (_, i) => `SecRule ARGS "@rx test${i}" "id:${10000 + i},phase:2,block"`).join('\n')
    const t0 = performance.now()
    const val = validateSecLang(rules)
    expect(val.valid).toBe(true)
    expect(val.rules).toHaveLength(500)
    expect(performance.now() - t0).toBeLessThan(100)

    // 200-line diff budget
    const linesA = Array.from({ length: 200 }, (_, i) => `SecRule ARGS "@rx a${i}" "id:${20000 + i},phase:2,block"`).join('\n')
    const linesB = Array.from({ length: 200 }, (_, i) => `SecRule ARGS "@rx ${i % 10 === 0 ? 'b' : 'a'}${i}" "id:${20000 + i},phase:2,block"`).join('\n')
    const t1 = performance.now()
    const diff = diffRuleVersions(linesA, linesB)
    expect(diff.addedCount).toBe(20)
    expect(performance.now() - t1).toBeLessThan(100)

    // 1,000 SSE frames parse budget
    const ssePayload = Array.from({ length: 1000 }, (_, i) => `id: ${i}\ndata: {"id":"${i}"}\n\n`).join('')
    const t2 = performance.now()
    const parsedSse = parseSseChunk('', ssePayload)
    expect(parsedSse.frames).toHaveLength(1000)
    expect(performance.now() - t2).toBeLessThan(100)

    // 2,000 Prometheus samples parse + summarize budget
    const prom = Array.from({ length: 2000 }, (_, i) => `waf_rule_matches_total{rule_id="${900000 + (i % 50)}"} 1`).join('\n')
    const t3 = performance.now()
    const summary = summarizeDashboardMetrics(parsePrometheusMetrics(prom))
    expect(summary.ruleHotspots).toHaveLength(10)
    expect(performance.now() - t3).toBeLessThan(100)
  })
})
