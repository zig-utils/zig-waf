import { describe, expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { CONSOLE_DIR, loadStx } from '../scripts/resolve-stx.ts'
import {
  completeSecLang,
  computeRolloutProgress,
  diffRuleVersions,
  planRolloutStages,
  selectRollbackVersion,
  validateSecLang,
} from '../src/lib/seclang.ts'

describe('WAF-63 ruleset authoring, validation, diff, rollout, and rollback', () => {
  test('SecLang validator reports source locations for duplicate IDs, bad phases, missing IDs, and unclosed quotes', () => {
    const clean = [
      '# Baseline CRS rule',
      'SecRuleEngine DetectionOnly',
      'SecRule REQUEST_URI "@rx ^/admin" \\',
      '  "id:900100,phase:1,deny,status:403,t:none,t:lowercase,log"',
      'SecRule ARGS "@detectSQLi" "id:900101,phase:2,block,log"',
    ].join('\n')

    const cleanRes = validateSecLang(clean)
    expect(cleanRes.valid).toBe(true)
    expect(cleanRes.diagnostics).toHaveLength(0)
    expect(cleanRes.rules.map((r) => r.id)).toEqual([900100, 900101])
    expect(cleanRes.rules[0]?.line).toBe(3)

    const broken = [
      'SecRule ARGS "@rx foo" "id:1001,phase:2,deny"',
      'SecRule ARGS "@rx bar" "id:1001,phase:7,deny"',
      'SecRule ARGS "@rx baz" "phase:2,deny"',
      'SecRule ARGS "@rx unclosed',
      'SecUnknownDirective 123',
    ].join('\n')

    const badRes = validateSecLang(broken)
    expect(badRes.valid).toBe(false)
    const codes = badRes.diagnostics.map((d) => d.code)
    expect(codes).toContain('duplicate_rule_id')
    expect(codes).toContain('invalid_phase')
    expect(codes).toContain('missing_rule_id')
    expect(codes).toContain('unclosed_quote')
    expect(codes).toContain('unknown_directive')
    expect(badRes.diagnostics.find((d) => d.code === 'duplicate_rule_id')?.line).toBe(2)
  })

  test('context-aware completion suggests directives, variables, operators, transforms, and actions', () => {
    const dirHits = completeSecLang('SecR', 4)
    expect(dirHits.some((c) => c.label === 'SecRule')).toBe(true)

    const varHits = completeSecLang('SecRule REQUEST_', 16)
    expect(varHits.some((c) => c.label === 'REQUEST_URI')).toBe(true)

    const opHits = completeSecLang('SecRule ARGS "@det', 18)
    expect(opHits.some((c) => c.label === '@detectSQLi')).toBe(true)

    const tfHits = completeSecLang('SecRule ARGS "@rx x" "id:1,t:url', 32)
    expect(tfHits.some((c) => c.label === 't:urlDecodeUni')).toBe(true)

    const actHits = completeSecLang('SecRule ARGS "@rx x" "id:1,ph', 29)
    expect(actHits.some((c) => c.label === 'phase:2')).toBe(true)
  })

  test('version diff computes line hunks and added/removed rule IDs', () => {
    const v1 = [
      'SecRuleEngine DetectionOnly',
      'SecRule ARGS "@detectSQLi" "id:942100,phase:2,block"',
    ].join('\n')
    const v2 = [
      'SecRuleEngine On',
      'SecRule ARGS "@detectSQLi" "id:942100,phase:2,block"',
      'SecRule ARGS "@detectXSS" "id:941100,phase:2,block"',
    ].join('\n')

    const diff = diffRuleVersions(v1, v2)
    expect(diff.addedCount).toBe(2)
    expect(diff.removedCount).toBe(1)
    expect(diff.addedRuleIds).toEqual([941100])
    expect(diff.removedRuleIds).toEqual([])
  })

  test('canary stage planning, rollout progress, and rollback target selection', () => {
    const nodes = [
      { node_id: 'edge-01', hostname: 'h1', version: '0.0.3', status: 'active' as const },
      { node_id: 'edge-02', hostname: 'h2', version: '0.0.3', status: 'active' as const },
      { node_id: 'edge-03', hostname: 'h3', version: '0.0.3', status: 'active' as const },
      { node_id: 'edge-04', hostname: 'h4', version: '0.0.3', status: 'active' as const },
      { node_id: 'edge-old', hostname: 'h5', version: '0.0.2', status: 'retired' as const },
    ]
    const stages = planRolloutStages(nodes, [25, 50, 100])
    expect(stages).toHaveLength(3)
    expect(stages[0]?.targetNodeIds).toEqual(['edge-01'])
    expect(stages[1]?.targetNodeIds).toEqual(['edge-01', 'edge-02'])
    expect(stages[2]?.targetNodeIds).toHaveLength(4)

    const progress = computeRolloutProgress(
      { name: 'crs', version: 3, assigned: 4, unresponsive: 0, unconfirmed: 0, healthy: true },
      [{ node_id: 'edge-04', assigned_version: 3, running_version: 2 }],
      [1, 2, 3],
    )
    expect(progress.convergedNodes).toBe(3)
    expect(progress.percentComplete).toBe(75)
    expect(progress.canAdvance).toBe(false)
    expect(progress.canRollback).toBe(true)

    const rollback = selectRollbackVersion(
      [
        { name: 'crs', version: 1, content: 'SecRuleEngine DetectionOnly' },
        { name: 'crs', version: 2, content: 'SecRuleEngine On' },
        { name: 'crs', version: 3, content: 'SecRuleEngine On' },
      ],
      3,
    )
    expect(rollback?.version).toBe(2)
  })

  test('ruleset STX components compile cleanly through @stacksjs/stx', async () => {
    const { mod: stx } = await loadStx()
    const editorPath = join(CONSOLE_DIR, 'src/components/rulesets/RulesetEditor.stx')
    const editorOut = await stx.processDirectives(
      readFileSync(editorPath, 'utf8'),
      {
        policyName: 'crs-prod',
        version: 4,
        ruleCount: 2,
        signed: true,
        valid: false,
        source: 'SecRule ARGS "@rx test" "phase:2"',
        diagnostics: [{ line: 1, column: 1, severity: 'error', code: 'missing_rule_id', message: 'id required' }],
      },
      editorPath,
      {} as never,
      new Set<string>(),
    )
    expect(editorOut).toContain('Ed25519 signed')
    expect(editorOut).toContain('missing_rule_id')

    const diffPath = join(CONSOLE_DIR, 'src/components/rulesets/VersionDiff.stx')
    const diffOut = await stx.processDirectives(
      readFileSync(diffPath, 'utf8'),
      { fromVersion: 2, toVersion: 3, addedCount: 1, removedCount: 0, lines: [{ kind: 'added', oldLine: null, newLine: 1, text: 'SecRuleEngine On' }] },
      diffPath,
      {} as never,
      new Set<string>(),
    )
    expect(diffOut).toContain('v2 to v3')

    const rolloutPath = join(CONSOLE_DIR, 'src/components/rulesets/RolloutProgress.stx')
    const rolloutOut = await stx.processDirectives(
      readFileSync(rolloutPath, 'utf8'),
      {
        policyName: 'crs-prod',
        targetVersion: 3,
        convergedNodes: 4,
        totalNodes: 4,
        percentComplete: 100,
        driftedNodes: 0,
        stages: [{ stage: 'canary-25pct', percentage: 25, targetNodeIds: ['edge-01'] }],
      },
      rolloutPath,
      {} as never,
      new Set<string>(),
    )
    expect(rolloutOut).toContain('Converged')
  })
})
