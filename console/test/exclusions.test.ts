import { describe, expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { CONSOLE_DIR, loadStx } from '../scripts/resolve-stx.ts'
import {
  draftExclusionFromEvent,
  escapeSecLangString,
  estimateBlastRadius,
  generateExclusionSecLang,
  isSafeRegexPattern,
  toExclusionRequest,
  validateExclusionDraft,
  validateExclusionReplay,
} from '../src/lib/exclusions.ts'

describe('WAF-64 event-driven exclusion wizard', () => {
  test('rejects ReDoS patterns and escapes SecLang directive injection attempts', () => {
    expect(isSafeRegexPattern('^/api/posts/[0-9]+$')).toBe(true)
    expect(isSafeRegexPattern('(a+)+$')).toBe(false)
    expect(isSafeRegexPattern('[unclosed')).toBe(false)
    expect(isSafeRegexPattern('a'.repeat(300))).toBe(false)

    const escaped = escapeSecLangString('foo" "id:1\nSecRuleEngine Off')
    expect(escaped).not.toContain('\n')
    expect(escaped).toContain('\\"')
  })

  test('prefills scoped exclusion from a real WAF event and validates rationale', () => {
    const draft = draftExclusionFromEvent(
      {
        id: 'ev-1',
        ruleId: 941100,
        uri: '/api/editor/drafts?id=42',
        matchedVariable: 'ARGS:html_body',
        action: 'blocked',
      },
      'crs-prod',
    )
    expect(draft.scope).toBe('path-and-target')
    expect(draft.target).toBe('ARGS:html_body')
    expect(draft.pathPattern).toBe('^/api/editor/drafts$')
    expect(validateExclusionDraft(draft).length).toBeGreaterThan(0)

    const completed = { ...draft, reason: 'Rich text editor submits sanitized HTML markup' }
    expect(validateExclusionDraft(completed)).toEqual([])

    const seclang = generateExclusionSecLang(completed, 900901)
    expect(seclang).toContain('SecRule REQUEST_URI "@rx ^/api/editor/drafts$"')
    expect(seclang).toContain('ctl:ruleRemoveTargetById=941100;ARGS:html_body')

    const req = toExclusionRequest(completed)
    expect(req.rule_id).toBe(941100)
    expect(req.target).toBe('ARGS:html_body @ ^/api/editor/drafts$')
  })

  test('blast radius preview flags broad/global exclusions and replay catches true-positive regressions', () => {
    const events = [
      { id: '1', ruleId: 941100, uri: '/api/editor/drafts', matchedVariable: 'ARGS:html_body', action: 'blocked' },
      { id: '2', ruleId: 941100, uri: '/api/comments', matchedVariable: 'ARGS:comment', action: 'blocked' },
      { id: '3', ruleId: 942100, uri: '/api/login', matchedVariable: 'ARGS:user', action: 'blocked' },
      { id: '4', ruleId: 941100, uri: '/api/search', matchedVariable: 'ARGS:q', action: 'blocked' },
    ]

    const narrow = {
      policyName: 'crs-prod',
      ruleId: 941100,
      scope: 'path-and-target' as const,
      target: 'ARGS:html_body',
      pathPattern: '^/api/editor/drafts$',
      reason: 'Editor endpoint rich HTML payload',
    }
    const narrowBlast = estimateBlastRadius(narrow, events)
    expect(narrowBlast.risk).toBe('low')
    expect(narrowBlast.wouldSuppressCount).toBe(1)
    expect(narrowBlast.unaffectedCount).toBe(3)

    const broad = { ...narrow, scope: 'global-rule' as const }
    const broadBlast = estimateBlastRadius(broad, events)
    expect(broadBlast.risk).toBe('high')
    expect(broadBlast.wouldSuppressCount).toBe(3)

    const samples = [
      { id: 's1', label: 'Editor HTML save', expected: 'false_positive' as const, ruleId: 941100, uri: '/api/editor/drafts', matchedVariable: 'ARGS:html_body' },
      { id: 's2', label: 'Reflected XSS in search', expected: 'true_positive' as const, ruleId: 941100, uri: '/api/search', matchedVariable: 'ARGS:q' },
    ]
    const narrowReplay = validateExclusionReplay(narrow, samples)
    expect(narrowReplay.passed).toBe(true)
    expect(narrowReplay.falsePositivesResolved).toBe(1)
    expect(narrowReplay.truePositivesRegressed).toBe(0)

    const broadReplay = validateExclusionReplay(broad, samples)
    expect(broadReplay.passed).toBe(false)
    expect(broadReplay.truePositivesRegressed).toBe(1)
  })

  test('exclusion STX components compile cleanly through @stacksjs/stx', async () => {
    const { mod: stx } = await loadStx()
    const wizPath = join(CONSOLE_DIR, 'src/components/exclusions/ExclusionWizard.stx')
    const wizOut = await stx.processDirectives(
      readFileSync(wizPath, 'utf8'),
      { ruleId: 941100, target: 'ARGS:html_body', pathPattern: '^/api/editor$', reason: 'Editor HTML', risk: 'low', seclangPreview: 'SecRule ...' },
      wizPath,
      {} as never,
      new Set<string>(),
    )
    expect(wizOut).toContain('941100')
    expect(wizOut).toContain('SecRule ...')

    const blastPath = join(CONSOLE_DIR, 'src/components/exclusions/BlastRadiusPreview.stx')
    const blastOut = await stx.processDirectives(
      readFileSync(blastPath, 'utf8'),
      { risk: 'high', wouldSuppressCount: 3, totalEvaluated: 4, unaffectedCount: 1, warnings: ['Global rule removal'] },
      blastPath,
      {} as never,
      new Set<string>(),
    )
    expect(blastOut).toContain('Global rule removal')

    const repPath = join(CONSOLE_DIR, 'src/components/exclusions/ReplayValidation.stx')
    const repOut = await stx.processDirectives(
      readFileSync(repPath, 'utf8'),
      { passed: true, falsePositivesResolved: 1, truePositivesRegressed: 0, outcomes: [{ label: 'Editor HTML', expected: 'false_positive', suppressed: true, passed: true }] },
      repPath,
      {} as never,
      new Set<string>(),
    )
    expect(repOut).toContain('Replay passed')
  })
})
