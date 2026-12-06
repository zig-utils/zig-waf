import { describe, expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { CONSOLE_DIR, loadStx } from '../scripts/resolve-stx.ts'
import {
  canManageAdminSettings,
  classifyCertificates,
  validateOidcSettings,
  validateRetentionAndRedaction,
  validateTokenIssuance,
} from '../src/lib/admin-settings.ts'

describe('WAF-69 admin settings: users, roles, OIDC, tokens, certs, PostgreSQL, and retention', () => {
  test('enforces admin RBAC and bounded TTLs on token issuance and safe OIDC defaults', () => {
    expect(canManageAdminSettings('admin')).toBe(true)
    expect(canManageAdminSettings('operator')).toBe(false)

    expect(
      validateTokenIssuance('admin', { name: 'ci-deploy', role: 'operator', expires_in_seconds: 86_400 }),
    ).toEqual([])
    expect(
      validateTokenIssuance('operator', { name: 'escalate', role: 'admin', expires_in_seconds: 3600 }).length,
    ).toBeGreaterThan(0)
    expect(
      validateTokenIssuance('admin', { name: 'too-short', role: 'viewer', expires_in_seconds: 10 }).length,
    ).toBeGreaterThan(0)

    expect(
      validateOidcSettings({
        enabled: true,
        issuerUrl: 'https://idp.example',
        clientId: 'zig-waf',
        defaultRole: 'viewer',
        allowedDomains: ['example.com'],
      }),
    ).toEqual([])
    expect(
      validateOidcSettings({
        enabled: true,
        issuerUrl: 'http://idp.example',
        clientId: 'zig-waf',
        defaultRole: 'admin',
        allowedDomains: [],
      }).length,
    ).toBeGreaterThanOrEqual(2)
  })

  test('classifies mTLS certificates and enforces mandatory header redaction and retention bounds', () => {
    const now = Date.parse('2026-12-06T00:00:00Z')
    const classified = classifyCertificates(
      [
        { nodeId: 'edge-01', fingerprint: 'aa:bb', expiresAt: '2026-12-01T00:00:00Z' },
        { nodeId: 'edge-02', fingerprint: 'cc:dd', expiresAt: '2026-12-20T00:00:00Z' },
        { nodeId: 'edge-03', fingerprint: 'ee:ff', expiresAt: '2027-06-01T00:00:00Z' },
      ],
      30,
      now,
    )
    expect(classified.map((c) => c.status)).toEqual(['expired', 'rotation_due', 'healthy'])

    expect(
      validateRetentionAndRedaction({
        auditRetentionDays: 90,
        eventRetentionDays: 30,
        redactedHeaders: ['Authorization', 'Cookie', 'Set-Cookie', 'X-Api-Key'],
        exportSinkUrl: 'https://siem.example/ingest',
        proxyMaxBodyBytes: 16 * 1024 * 1024,
      }),
    ).toEqual([])

    expect(
      validateRetentionAndRedaction({
        auditRetentionDays: 90,
        eventRetentionDays: 30,
        redactedHeaders: ['Cookie'],
        exportSinkUrl: 'http://siem.example/ingest',
        proxyMaxBodyBytes: 512,
      }).length,
    ).toBeGreaterThanOrEqual(3)
  })

  test('AdminSettings STX component compiles cleanly', async () => {
    const { mod: stx } = await loadStx()
    const p = join(CONSOLE_DIR, 'src/components/settings/AdminSettings.stx')
    const html = await stx.processDirectives(
      readFileSync(p, 'utf8').replace(/^\s*<script\s+server>[\s\S]*?<\/script>\s*/i, ''),
      {
        usersCount: 4,
        oidcEnabled: true,
        rotationDueCount: 1,
        auditRetentionDays: 90,
        postgresVersion: '18.4',
        postgresHealthy: true,
        certificates: [{ nodeId: 'edge-02', fingerprint: 'cc:dd', status: 'rotation_due', daysRemaining: 14 }],
      },
      p,
      {} as never,
      new Set<string>(),
    )
    expect(html).toContain('PostgreSQL 18.4: Healthy')
    expect(html).toContain('rotation_due')
  })
})
