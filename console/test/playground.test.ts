import { describe, expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { CONSOLE_DIR, loadStx } from '../scripts/resolve-stx.ts'
import {
  buildSyntheticTransaction,
  comparePolicySimulations,
  parsePlaygroundRules,
  simulateRuleset,
} from '../src/lib/playground.ts'

describe('WAF-68 rule playground, phase trace, and replay laboratory', () => {
  test('simulates SecLang rules across phases with variable inspection and performance estimates', () => {
    const rules = parsePlaygroundRules([
      'SecRule REQUEST_URI "@rx ^/admin" "id:1001,phase:1,deny,msg:\'Admin path\'"',
      'SecRule ARGS "@contains union select" "id:1002,phase:2,block,msg:\'SQLi probe\'"',
    ].join('\n'))
    expect(rules).toHaveLength(2)

    const tx = buildSyntheticTransaction({
      id: 'tx-1',
      method: 'GET',
      uri: '/search?q=union%20select%201',
    })
    const result = simulateRuleset(rules, tx, { mode: 'detection_only' })
    expect(result.wouldBlock).toBe(true)
    expect(result.matchedRuleIds).toEqual([1002])
    expect(result.trace.map((t) => t.phase)).toEqual([1, 2])
    expect(result.variables['TX:ANOMALY_SCORE']).toBe('5')
    expect(result.estimatedTotalMicros).toBeGreaterThan(0)
  })

  test('compares before and after policies across a captured transaction corpus', () => {
    const baseline = parsePlaygroundRules('SecRule ARGS "@contains <script>" "id:941100,phase:2,block"')
    const candidate = parsePlaygroundRules([
      'SecRule ARGS "@contains <script>" "id:941100,phase:2,block"',
      'SecRule REQUEST_URI "@streq /internal/debug" "id:900500,phase:1,deny"',
    ].join('\n'))

    const corpus = [
      buildSyntheticTransaction({ id: 't1', uri: '/home' }),
      buildSyntheticTransaction({ id: 't2', uri: '/internal/debug' }),
      buildSyntheticTransaction({ id: 't3', uri: '/search?q=<script>' }),
    ]

    const cmp = comparePolicySimulations(baseline, candidate, corpus)
    expect(cmp.totalTransactions).toBe(3)
    expect(cmp.newlyBlockedCount).toBe(1)
    expect(cmp.newlyAllowedCount).toBe(0)
    expect(cmp.unchangedCount).toBe(2)
    expect(cmp.entries[1]?.newlyMatchedRules).toEqual([900500])
  })

  test('RulePlayground STX component compiles cleanly', async () => {
    const { mod: stx } = await loadStx()
    const p = join(CONSOLE_DIR, 'src/components/playground/RulePlayground.stx')
    const html = await stx.processDirectives(
      readFileSync(p, 'utf8').replace(/^\s*<script\s+server>[\s\S]*?<\/script>\s*/i, ''),
      {
        transactionId: 'tx-1',
        wouldBlock: true,
        anomalyScore: 5,
        estimatedTotalMicros: 5,
        trace: [{ phase: 2, ruleId: 1002, variable: 'ARGS', matched: true, action: 'block', estimatedMicros: 1 }],
      },
      p,
      {} as never,
      new Set<string>(),
    )
    expect(html).toContain('Would block')
    expect(html).toContain('Phase 2')
  })
})
