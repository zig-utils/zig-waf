import { describe, expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { CONSOLE_DIR, loadStx } from '../scripts/resolve-stx.ts'
import { createWafApiClient, WafApiError } from '../src/api/client.ts'
import {
  createInitialAuthState,
  createOidcChallenge,
  isSessionExpiringSoon,
  loginWithLocalCredentials,
  markSessionExpired,
  roleAtLeast,
  sanitizeReturnTo,
  validateLocalCredentials,
  verifyOidcCallback,
} from '../src/lib/auth.ts'
import {
  advanceBootstrapWizard,
  createBootstrapState,
  retreatBootstrapWizard,
  validateBootstrapStep,
} from '../src/lib/bootstrap.ts'
import { buildCommandList, filterCommands } from '../src/lib/command-palette.ts'
import { normalizeBoundaryError, redactErrorText } from '../src/lib/error-boundary.ts'
import { getVisibleNavItems, matchRouteFromPath } from '../src/lib/navigation.ts'
import { contrastRatio, resolveTheme, THEME_PALETTES, toggleTheme } from '../src/lib/theme.ts'

describe('WAF-61 design system, shell, auth, onboarding, and command palette', () => {
  test('light and dark palettes satisfy WCAG AA contrast (>= 4.5:1) for text and muted text', () => {
    for (const mode of ['light', 'dark'] as const) {
      const p = THEME_PALETTES[mode]
      expect(contrastRatio(p.text, p.bg)).toBeGreaterThanOrEqual(4.5)
      expect(contrastRatio(p.text, p.surface)).toBeGreaterThanOrEqual(4.5)
      expect(contrastRatio(p.textMuted, p.surface)).toBeGreaterThanOrEqual(4.5)
    }
    expect(resolveTheme('system', true)).toBe('dark')
    expect(resolveTheme('system', false)).toBe('light')
    expect(toggleTheme('dark')).toBe('light')
  })

  test('local login validation, session establishment, expiry, and safe returnTo paths', async () => {
    expect(validateLocalCredentials('bad-email', 'secret1234')).not.toBeNull()
    expect(validateLocalCredentials('ops@example.com', 'short')).not.toBeNull()
    expect(validateLocalCredentials('ops@example.com', 'valid-pass-123')).toBeNull()

    expect(sanitizeReturnTo('/events?node=1')).toBe('/events?node=1')
    expect(sanitizeReturnTo('https://evil.example/phish')).toBe('/')
    expect(sanitizeReturnTo('//evil.example/phish')).toBe('/')
    expect(sanitizeReturnTo('/api/v1/auth/session')).toBe('/')

    const mockFetch: typeof fetch = (async () =>
      new Response(
        JSON.stringify({
          email: 'ops@example.com',
          role: 'operator',
          expires_at: '2026-12-06T22:00:00Z',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      )) as typeof fetch

    const client = createWafApiClient({ baseUrl: '/api/v1', fetch: mockFetch })
    const login = await loginWithLocalCredentials(client, 'ops@example.com', 'valid-pass-123', '/rulesets')
    expect(login.state.phase).toBe('authenticated')
    expect(login.state.identity?.role).toBe('operator')
    expect(login.state.returnTo).toBe('/rulesets')

    const expMs = Date.parse('2026-12-06T22:00:00Z')
    expect(isSessionExpiringSoon(login.state.expiresAt, 5 * 60 * 1000, expMs - 120_000)).toBe(true)
    expect(isSessionExpiringSoon(login.state.expiresAt, 5 * 60 * 1000, expMs - 600_000)).toBe(false)

    const expired = markSessionExpired(login.state, '/events')
    expect(expired.phase).toBe('expired')
    expect(expired.identity).toBeNull()
    expect(expired.returnTo).toBe('/events')
    expect(createInitialAuthState('/fleet').phase).toBe('checking')
  })

  test('OIDC PKCE S256 challenge enforces HTTPS and verifies callback state and expiry', async () => {
    await expect(
      createOidcChallenge({
        issuer: 'http://idp.example',
        authorizationEndpoint: 'http://idp.example/authorize',
        clientId: 'waf-console',
        redirectUri: 'https://waf.example/callback',
      }),
    ).rejects.toThrow(/HTTPS/)

    const challenge = await createOidcChallenge(
      {
        issuer: 'https://idp.example',
        authorizationEndpoint: 'https://idp.example/authorize',
        clientId: 'waf-console',
        redirectUri: 'https://waf.example/callback',
      },
      1_000_000,
    )
    expect(challenge.authorizeUrl).toContain('code_challenge_method=S256')
    expect(challenge.authorizeUrl).toContain(`state=${encodeURIComponent(challenge.state)}`)

    expect(verifyOidcCallback(challenge, 'wrong-state', 'code123', { nowMs: 1_005_000 }).ok).toBe(false)
    expect(verifyOidcCallback(challenge, challenge.state, '', { nowMs: 1_005_000 }).ok).toBe(false)
    expect(verifyOidcCallback(challenge, challenge.state, 'code123', { nowMs: 2_000_000 }).ok).toBe(false)

    const ok = verifyOidcCallback(challenge, challenge.state, 'auth-code-42', { nowMs: 1_005_000 })
    expect(ok).toEqual({ ok: true, code: 'auth-code-42' })
  })

  test('bootstrap wizard validates each step and completes cleanly', () => {
    let state = createBootstrapState()
    expect(validateBootstrapStep(state)).not.toBeNull()

    state = { ...state, controlPlaneHealthy: true }
    let step = advanceBootstrapWizard(state)
    expect(step.error).toBeNull()
    expect(step.next.currentIndex).toBe(1)

    // Invalid admin email rejected
    expect(advanceBootstrapWizard(step.next).error).not.toBeNull()
    state = { ...step.next, adminEmail: 'admin@example.com' }
    step = advanceBootstrapWizard(state)
    expect(step.error).toBeNull()
    expect(step.next.currentIndex).toBe(2)

    // Back navigation works
    expect(retreatBootstrapWizard(step.next).currentIndex).toBe(1)

    // Step 3 -> Step 4 -> Complete
    step = advanceBootstrapWizard(step.next)
    expect(step.error).toBeNull()
    expect(step.finished).toBe(false)
    step = advanceBootstrapWizard(step.next)
    expect(step.error).toBeNull()
    expect(step.finished).toBe(true)
    expect(step.next.steps.every((s) => s.completed)).toBe(true)
  })

  test('RBAC navigation and command palette enforce least privilege and rank matches', () => {
    expect(roleAtLeast('viewer', 'operator')).toBe(false)
    expect(roleAtLeast('operator', 'operator')).toBe(true)
    expect(roleAtLeast('admin', 'operator')).toBe(true)

    const viewerNav = getVisibleNavItems('viewer').map((i) => i.id)
    expect(viewerNav).toContain('events')
    expect(viewerNav).not.toContain('exclusions')
    expect(viewerNav).not.toContain('settings')

    const adminNav = getVisibleNavItems('admin').map((i) => i.id)
    expect(adminNav).toContain('settings')
    expect(matchRouteFromPath('/rulesets/crs/v3')).toBe('rulesets')

    const viewerCmds = buildCommandList('viewer')
    expect(viewerCmds.some((c) => c.id === 'action.open-bootstrap')).toBe(false)
    const adminCmds = buildCommandList('admin')
    expect(adminCmds.some((c) => c.id === 'action.open-bootstrap')).toBe(true)

    const filtered = filterCommands(adminCmds, 'theme')
    expect(filtered[0]?.id).toBe('action.toggle-theme')
  })

  test('error boundary normalizes API errors and redacts credentials', () => {
    const raw = 'Authorization failed for Bearer supersecret.token.value and waf_session=abc123'
    const redacted = redactErrorText(raw)
    expect(redacted).not.toContain('supersecret')
    expect(redacted).not.toContain('abc123')

    const apiErr = new WafApiError(401, {
      code: 'unauthenticated',
      message: 'Token rejected: Bearer secret123',
    })
    const normalized = normalizeBoundaryError(apiErr)
    expect(normalized.requiresReauth).toBe(true)
    expect(normalized.message).not.toContain('secret123')
  })

  test('STX primitive and shell components compile cleanly through @stacksjs/stx', async () => {
    const { mod: stx } = await loadStx()
    const files: Array<[string, Record<string, unknown>, string]> = [
      ['src/components/primitives/Badge.stx', { tone: 'ok', label: 'Healthy' }, 'waf-badge-ok'],
      ['src/components/primitives/Button.stx', { variant: 'primary', label: 'Deploy' }, 'waf-btn-primary'],
      ['src/components/primitives/Card.stx', { title: 'Fleet', subtitle: '3 active', body: 'ok' }, 'Fleet'],
      ['src/components/primitives/EmptyState.stx', { title: 'No alerts', description: 'All quiet' }, 'No alerts'],
      ['src/components/primitives/ErrorBoundary.stx', { code: 'forbidden', title: 'Denied', message: 'No access' }, 'role="alert"'],
      ['src/components/primitives/Modal.stx', { title: 'Confirm', body: 'Proceed?' }, 'aria-modal="true"'],
      ['src/components/shell/AppShell.stx', { theme: 'dark', navItems: getVisibleNavItems('admin'), activeRoute: 'events', pageTitle: 'Live events' }, 'Live events'],
      ['src/components/shell/LoginView.stx', { oidcEnabled: true, oidcDisplayName: 'Okta', oidcAuthorizeUrl: 'https://idp.example/auth' }, 'Continue with Okta'],
      ['src/components/shell/BootstrapWizard.stx', { steps: createBootstrapState().steps }, 'Verify control plane'],
      ['src/components/shell/CommandPalette.stx', { commands: buildCommandList('admin') }, 'role="listbox"'],
    ]

    for (const [rel, ctx, expected] of files) {
      const fullPath = join(CONSOLE_DIR, rel)
      const tpl = readFileSync(fullPath, 'utf8')
      const out = await stx.processDirectives(tpl, ctx, fullPath, {} as never, new Set<string>())
      expect(out).toContain(expected)
    }
  })
})
