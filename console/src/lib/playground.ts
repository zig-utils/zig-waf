import { isSafeRegexPattern } from './exclusions.ts'

export interface SyntheticTransaction {
  id: string
  method: string
  uri: string
  headers: Record<string, string>
  query: Record<string, string>
  body: string
}

export interface PlaygroundRule {
  id: number
  phase: 1 | 2 | 3 | 4 | 5
  variable: 'REQUEST_URI' | 'ARGS' | 'REQUEST_HEADERS' | 'REQUEST_BODY'
  operator: '@rx' | '@contains' | '@streq'
  pattern: string
  action: 'deny' | 'block' | 'pass'
  score: number
  message: string
}

export interface PhaseTraceEntry {
  phase: 1 | 2 | 3 | 4 | 5
  ruleId: number
  variable: string
  matched: boolean
  matchedValue?: string
  action: string
  estimatedMicros: number
}

export interface SimulationResult {
  transactionId: string
  mode: 'detection_only' | 'enforcing'
  wouldBlock: boolean
  anomalyScore: number
  matchedRuleIds: number[]
  trace: PhaseTraceEntry[]
  variables: Record<string, string>
  estimatedTotalMicros: number
}

export interface PolicyComparisonEntry {
  transactionId: string
  beforeBlocked: boolean
  afterBlocked: boolean
  newlyMatchedRules: number[]
  newlySuppressedRules: number[]
  outcome: 'unchanged' | 'newly_blocked' | 'newly_allowed' | 'rules_changed'
}

export interface PolicyComparisonSummary {
  totalTransactions: number
  newlyBlockedCount: number
  newlyAllowedCount: number
  unchangedCount: number
  entries: PolicyComparisonEntry[]
}

export function buildSyntheticTransaction(
  partial: Partial<SyntheticTransaction> & { uri: string },
): SyntheticTransaction {
  const url = new URL(partial.uri, 'https://playground.local')
  const query: Record<string, string> = { ...(partial.query ?? {}) }
  url.searchParams.forEach((v, k) => {
    if (!(k in query)) query[k] = v
  })
  return {
    id: partial.id ?? 'tx-synthetic-1',
    method: (partial.method ?? 'GET').toUpperCase(),
    uri: `${url.pathname}${url.search}`,
    headers: { Host: 'playground.local', ...(partial.headers ?? {}) },
    query,
    body: partial.body ?? '',
  }
}

/** Parse basic SecRule lines from a playground buffer into executable simulation rules. */
export function parsePlaygroundRules(seclang: string): PlaygroundRule[] {
  const rules: PlaygroundRule[] = []
  const re = /^\s*SecRule\s+(REQUEST_URI|ARGS|REQUEST_HEADERS|REQUEST_BODY)\s+"(@rx|@contains|@streq)\s+([^"]+)"\s+"([^"]+)"/i
  for (const rawLine of seclang.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith('#')) continue
    const m = line.match(re)
    if (!m) continue
    const actions = m[4]!
    const idMatch = actions.match(/\bid:(\d+)/i)
    if (!idMatch) continue
    const phaseMatch = actions.match(/\bphase:([1-5])/i)
    const msgMatch = actions.match(/\bmsg:'([^']*)'/i)
    const action: PlaygroundRule['action'] = /\bdeny\b/i.test(actions)
      ? 'deny'
      : /\bblock\b/i.test(actions)
        ? 'block'
        : 'pass'
    rules.push({
      id: Number(idMatch[1]),
      phase: (phaseMatch ? Number(phaseMatch[1]) : 2) as PlaygroundRule['phase'],
      variable: m[1]!.toUpperCase() as PlaygroundRule['variable'],
      operator: m[2]!.toLowerCase() as PlaygroundRule['operator'],
      pattern: m[3]!,
      action,
      score: action === 'pass' ? 0 : 5,
      message: msgMatch ? msgMatch[1]! : `Rule ${idMatch[1]}`,
    })
  }
  return rules
}

function collectVariableValues(tx: SyntheticTransaction, variable: PlaygroundRule['variable']): string[] {
  switch (variable) {
    case 'REQUEST_URI':
      return [tx.uri]
    case 'REQUEST_BODY':
      return tx.body ? [tx.body] : []
    case 'REQUEST_HEADERS':
      return Object.entries(tx.headers).map(([k, v]) => `${k}: ${v}`)
    case 'ARGS':
      return Object.values(tx.query)
  }
}

function evalOperator(op: PlaygroundRule['operator'], pattern: string, value: string): boolean {
  if (op === '@streq') return value === pattern
  if (op === '@contains') return value.includes(pattern)
  if (!isSafeRegexPattern(pattern)) return false
  return new RegExp(pattern).test(value)
}

/** Run a detection-only or enforcing phase trace over one synthetic or captured transaction. */
export function simulateRuleset(
  rules: readonly PlaygroundRule[],
  tx: SyntheticTransaction,
  options: { mode?: 'detection_only' | 'enforcing'; anomalyThreshold?: number } = {},
): SimulationResult {
  const mode = options.mode ?? 'detection_only'
  const threshold = options.anomalyThreshold ?? 5
  const sorted = [...rules].sort((a, b) => a.phase - b.phase || a.id - b.id)

  const trace: PhaseTraceEntry[] = []
  const matchedRuleIds: number[] = []
  let anomalyScore = 0
  let directDeny = false
  let estimatedTotalMicros = 0

  for (const rule of sorted) {
    const candidates = collectVariableValues(tx, rule.variable)
    const estimatedMicros = rule.operator === '@rx' ? 4 : 1
    estimatedTotalMicros += estimatedMicros * Math.max(1, candidates.length)

    let hitVal: string | undefined
    for (const c of candidates) {
      if (evalOperator(rule.operator, rule.pattern, c)) {
        hitVal = c
        break
      }
    }
    const matched = hitVal !== undefined
    trace.push({
      phase: rule.phase,
      ruleId: rule.id,
      variable: rule.variable,
      matched,
      matchedValue: hitVal,
      action: rule.action,
      estimatedMicros: estimatedMicros * Math.max(1, candidates.length),
    })

    if (matched) {
      matchedRuleIds.push(rule.id)
      anomalyScore += rule.score
      if (rule.action === 'deny') directDeny = true
    }
  }

  const variables: Record<string, string> = {
    REQUEST_METHOD: tx.method,
    REQUEST_URI: tx.uri,
    ARGS_COUNT: String(Object.keys(tx.query).length),
    REQUEST_BODY_LENGTH: String(tx.body.length),
    'TX:ANOMALY_SCORE': String(anomalyScore),
  }

  return {
    transactionId: tx.id,
    mode,
    wouldBlock: directDeny || anomalyScore >= threshold,
    anomalyScore,
    matchedRuleIds,
    trace,
    variables,
    estimatedTotalMicros,
  }
}

/** Compare baseline vs candidate rulesets across a corpus of captured transactions. */
export function comparePolicySimulations(
  baselineRules: readonly PlaygroundRule[],
  candidateRules: readonly PlaygroundRule[],
  corpus: readonly SyntheticTransaction[],
): PolicyComparisonSummary {
  const entries: PolicyComparisonEntry[] = []
  let newlyBlockedCount = 0
  let newlyAllowedCount = 0
  let unchangedCount = 0

  for (const tx of corpus) {
    const before = simulateRuleset(baselineRules, tx)
    const after = simulateRuleset(candidateRules, tx)
    const beforeSet = new Set(before.matchedRuleIds)
    const afterSet = new Set(after.matchedRuleIds)
    const newlyMatchedRules = after.matchedRuleIds.filter((id) => !beforeSet.has(id))
    const newlySuppressedRules = before.matchedRuleIds.filter((id) => !afterSet.has(id))

    let outcome: PolicyComparisonEntry['outcome'] = 'unchanged'
    if (!before.wouldBlock && after.wouldBlock) {
      outcome = 'newly_blocked'
      newlyBlockedCount += 1
    }
    else if (before.wouldBlock && !after.wouldBlock) {
      outcome = 'newly_allowed'
      newlyAllowedCount += 1
    }
    else if (newlyMatchedRules.length > 0 || newlySuppressedRules.length > 0) {
      outcome = 'rules_changed'
    }
    else {
      unchangedCount += 1
    }

    entries.push({
      transactionId: tx.id,
      beforeBlocked: before.wouldBlock,
      afterBlocked: after.wouldBlock,
      newlyMatchedRules,
      newlySuppressedRules,
      outcome,
    })
  }

  return {
    totalTransactions: corpus.length,
    newlyBlockedCount,
    newlyAllowedCount,
    unchangedCount,
    entries,
  }
}
