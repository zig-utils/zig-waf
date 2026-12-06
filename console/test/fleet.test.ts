import { describe, expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { CONSOLE_DIR, loadStx } from '../scripts/resolve-stx.ts'
import {
  buildEnrollmentCommand,
  buildFleetView,
  planBulkAction,
  validateEnrollmentTokenDraft,
} from '../src/lib/fleet.ts'

describe('WAF-62 fleet overview, enrollment, node detail, maintenance, and bulk actions', () => {
  test('classifies healthy, stale, retired, drifted, and maintenance nodes', () => {
    const now = Date.parse('2026-12-06T20:05:00Z')
    const view = buildFleetView(
      [
        { node_id: 'edge-1', hostname: 'h1', version: '0.1.0', status: 'active', last_seen_at: '2026-12-06T20:04:30Z' },
        { node_id: 'edge-2', hostname: 'h2', version: '0.1.0', status: 'active', last_seen_at: '2026-12-06T19:50:00Z' },
        { node_id: 'edge-3', hostname: 'h3', version: '0.0.3', status: 'retired', last_seen_at: null },
      ],
      [{ node_id: 'edge-2', assigned_version: 4, running_version: 3 }],
      { nowMs: now, maintenanceIds: new Set(['edge-2']) },
    )

    expect(view.summary).toEqual({
      total: 3,
      healthy: 1,
      stale: 1,
      retired: 1,
      drifted: 1,
      inMaintenance: 1,
    })

    // Bulk action enforces RBAC, rationale, and skips retired nodes.
    expect(() => planBulkAction('viewer', 'enter_maintenance', ['edge-1'], view.nodes, 'Planned maintenance')).toThrow(/Forbidden/)
    expect(() => planBulkAction('operator', 'rotate_certificate', ['edge-1'], view.nodes, 'Rotate mTLS certs')).toThrow(/Forbidden/)

    const plan = planBulkAction('admin', 'rotate_certificate', ['edge-1', 'edge-3'], view.nodes, 'Quarterly mTLS rotation')
    expect(plan.targetNodeIds).toEqual(['edge-1'])
    expect(plan.skippedNodeIds).toEqual(['edge-3'])
  })

  test('validates one-time enrollment token drafts and generates safe CLI command', () => {
    expect(
      validateEnrollmentTokenDraft({ label: 'us-east-edge', ttlSeconds: 900, controllerUrl: 'https://waf.example' }),
    ).toEqual([])
    expect(
      validateEnrollmentTokenDraft({ label: 'x', ttlSeconds: 10, controllerUrl: 'http://waf.example' }).length,
    ).toBe(3)

    const cmd = buildEnrollmentCommand('https://waf.example', 'us-east-edge')
    expect(cmd).toContain('ZIG_WAF_ENROLL_TOKEN')
    expect(cmd).toContain('--label \'us-east-edge\'')
  })

  test('NodeDetail and EnrollmentPanel STX components compile cleanly', async () => {
    const { mod: stx } = await loadStx()
    const detailPath = join(CONSOLE_DIR, 'src/components/fleet/NodeDetail.stx')
    const detailHtml = await stx.processDirectives(
      readFileSync(detailPath, 'utf8').replace(/^\s*<script\s+server>[\s\S]*?<\/script>\s*/i, ''),
      {
        nodeId: 'edge-1',
        hostname: 'edge-1.example',
        version: '0.1.0',
        liveness: 'healthy',
        maintenance: true,
        drifted: true,
        lastSeenAt: '2026-12-06T20:04:30Z',
        certificates: [{ fingerprint: 'aabbcc', status: 'healthy', daysRemaining: 25 }],
      },
      detailPath,
      {} as never,
      new Set<string>(),
    )
    expect(detailHtml).toContain('maintenance mode')
    expect(detailHtml).toContain('Policy drift detected')

    const enrollPath = join(CONSOLE_DIR, 'src/components/fleet/EnrollmentPanel.stx')
    const enrollHtml = await stx.processDirectives(
      readFileSync(enrollPath, 'utf8').replace(/^\s*<script\s+server>[\s\S]*?<\/script>\s*/i, ''),
      { label: 'rack-7', ttlSeconds: 600, command: "zig-wafd enroll --controller 'https://waf.example' --label 'rack-7'" },
      enrollPath,
      {} as never,
      new Set<string>(),
    )
    expect(enrollHtml).toContain('rack-7')
  })
})
