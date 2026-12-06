import { describe, expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { CONSOLE_DIR, loadStx } from '../scripts/resolve-stx.ts'
import {
  canExportAudits,
  clampAuditLimit,
  computeAuditLinkHash,
  formatAuditExport,
  resolveAuditPartitions,
  sanitizeAuditFields,
  verifyAuditChain,
} from '../src/lib/audits.ts'

describe('WAF-66 partition-aware audit search and export', () => {
  test('resolves daily PostgreSQL partition window and flags retention overflow', () => {
    const now = Date.parse('2026-12-10T12:00:00Z')
    const win = resolveAuditPartitions('2026-12-08T00:00:00Z', '2026-12-10T23:59:59Z', 30, now)
    expect(win.partitions).toEqual(['events_2026_12_08', 'events_2026_12_09', 'events_2026_12_10'])
    expect(win.spansDays).toBe(3)
    expect(win.exceedsRetention).toBe(false)

    const oldWin = resolveAuditPartitions('2026-10-01T00:00:00Z', '2026-10-02T00:00:00Z', 30, now)
    expect(oldWin.exceedsRetention).toBe(true)
    expect(clampAuditLimit(5000)).toBe(1000)
  })

  test('enforces export RBAC authorization and formats projected NDJSON and CSV', () => {
    expect(canExportAudits('viewer')).toBe(false)
    expect(canExportAudits('operator')).toBe(true)
    expect(canExportAudits('admin')).toBe(true)

    const recs = [
      { id: '1', occurred_at: '2026-12-06T00:00:00Z', node_id: 'edge-01', action: 'blocked', uri: '/login', message: 'SQLi, "quoted"' },
    ]
    expect(() => formatAuditExport(recs, ['id'], 'csv', 'viewer')).toThrow(/Forbidden/)

    const fields = sanitizeAuditFields(['occurred_at', 'node_id', 'message', 'not_a_real_field'])
    expect(fields).toEqual(['occurred_at', 'node_id', 'message'])

    const csv = formatAuditExport(recs, fields, 'csv', 'operator')
    expect(csv).toContain('occurred_at,node_id,message')
    expect(csv).toContain('"SQLi, ""quoted"""')

    const ndjson = formatAuditExport(recs, ['id', 'action'], 'ndjson', 'admin')
    expect(JSON.parse(ndjson)).toEqual({ id: '1', action: 'blocked' })
  })

  test('verifies SHA-256 tamper-evident audit chain and detects mutations', async () => {
    const r1 = { id: 'a1', occurred_at: '2026-12-06T00:00:00Z', node_id: 'edge-01', action: 'blocked', uri: '/a' }
    const h1 = await computeAuditLinkHash('genesis', r1)
    const r2 = { id: 'a2', occurred_at: '2026-12-06T00:00:01Z', node_id: 'edge-01', action: 'logged', uri: '/b', prev_hash: h1 }
    const h2 = await computeAuditLinkHash(h1, r2)

    const ok = await verifyAuditChain([
      { ...r1, prev_hash: 'genesis', sha256_chain: h1 },
      { ...r2, sha256_chain: h2 },
    ])
    expect(ok).toEqual({ valid: true, checkedCount: 2, brokenIndex: null })

    const tampered = await verifyAuditChain([
      { ...r1, prev_hash: 'genesis', sha256_chain: h1 },
      { ...r2, action: 'allowed', sha256_chain: h2 },
    ])
    expect(tampered.valid).toBe(false)
    expect(tampered.brokenIndex).toBe(1)
  })

  test('AuditSearch STX component compiles cleanly', async () => {
    const { mod: stx } = await loadStx()
    const p = join(CONSOLE_DIR, 'src/components/audits/AuditSearch.stx')
    const raw = readFileSync(p, 'utf8').replace(/^\s*<script\s+server>[\s\S]*?<\/script>\s*/i, '')
    const html = await stx.processDirectives(
      raw,
      {
        partitions: ['events_2026_12_06'],
        exceedsRetention: true,
        tamperValid: true,
        records: [{ id: '1', occurred_at: '2026-12-06T00:00:00Z', node_id: 'edge-01', action: 'blocked', uri: '/x' }],
      },
      p,
      {} as never,
      new Set<string>(),
    )
    expect(html).toContain('Chain intact')
    expect(html).toContain('retention')
  })
})
