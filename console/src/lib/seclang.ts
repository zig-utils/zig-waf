import type { Drift, Node, PolicyVersion, RolloutState } from '../api/client.ts'

export type DiagnosticSeverity = 'error' | 'warning' | 'info'

export interface SecLangDiagnostic {
  line: number
  column: number
  endColumn: number
  severity: DiagnosticSeverity
  code: string
  message: string
}

export interface SecLangRuleLocation {
  id: number
  line: number
  phase?: number
  directive: string
}

export interface SecLangValidationResult {
  valid: boolean
  diagnostics: SecLangDiagnostic[]
  rules: SecLangRuleLocation[]
  lineCount: number
}

export interface CompletionItem {
  label: string
  kind: 'directive' | 'variable' | 'operator' | 'transformation' | 'action'
  detail: string
  insertText: string
}

export interface DiffLine {
  kind: 'context' | 'added' | 'removed'
  oldLine: number | null
  newLine: number | null
  text: string
}

export interface VersionDiffResult {
  lines: DiffLine[]
  addedCount: number
  removedCount: number
  addedRuleIds: number[]
  removedRuleIds: number[]
}

export interface RolloutStagePlan {
  stage: string
  percentage: number
  targetNodeIds: string[]
}

export interface RolloutProgressSummary {
  policyName: string
  targetVersion: number
  totalNodes: number
  convergedNodes: number
  driftedNodes: number
  percentComplete: number
  canAdvance: boolean
  canRollback: boolean
}

const MAX_SECLANG_BYTES = 512 * 1024
const MAX_SECLANG_LINES = 10_000

export const SECLANG_DIRECTIVES = [
  'SecRule',
  'SecAction',
  'SecDefaultAction',
  'SecRuleEngine',
  'SecRequestBodyAccess',
  'SecResponseBodyAccess',
  'SecRequestBodyLimit',
  'SecRequestBodyNoFilesLimit',
  'SecRequestBodyLimitAction',
  'SecRuleRemoveById',
  'SecRuleRemoveByTag',
  'SecRuleUpdateTargetById',
  'SecRuleUpdateActionById',
  'SecMarker',
  'SecAuditEngine',
  'SecAuditLogParts',
  'SecCollectionTimeout',
  'SecComponentSignature',
  'Include',
] as const

export const SECLANG_VARIABLES = [
  'ARGS',
  'ARGS_GET',
  'ARGS_POST',
  'ARGS_NAMES',
  'REQUEST_URI',
  'REQUEST_FILENAME',
  'REQUEST_BASENAME',
  'REQUEST_HEADERS',
  'REQUEST_COOKIES',
  'REQUEST_METHOD',
  'REQUEST_BODY',
  'FILES',
  'FILES_NAMES',
  'FILES_TMPNAMES',
  'REMOTE_ADDR',
  'RESPONSE_STATUS',
  'RESPONSE_HEADERS',
  'RESPONSE_BODY',
  'TX',
  'IP',
  'SESSION',
] as const

export const SECLANG_OPERATORS = [
  '@rx',
  '@pm',
  '@pmFromFile',
  '@streq',
  '@contains',
  '@beginsWith',
  '@endsWith',
  '@within',
  '@detectSQLi',
  '@detectXSS',
  '@ipMatch',
  '@validateByteRange',
  '@validateUtf8Encoding',
  '@validateUrlEncoding',
  '@inspectFile',
  '@eq',
  '@ge',
  '@gt',
  '@le',
  '@lt',
] as const

export const SECLANG_TRANSFORMATIONS = [
  't:none',
  't:lowercase',
  't:urlDecode',
  't:urlDecodeUni',
  't:htmlEntityDecode',
  't:normalisePath',
  't:normalisePathWin',
  't:removeNulls',
  't:compressWhitespace',
  't:utf8toUnicode',
] as const

export const SECLANG_ACTIONS = [
  'id:',
  'phase:1',
  'phase:2',
  'phase:3',
  'phase:4',
  'phase:5',
  'deny',
  'block',
  'pass',
  'allow',
  'drop',
  'log',
  'nolog',
  'auditlog',
  'noauditlog',
  'capture',
  'multiMatch',
  'chain',
  'severity:',
  'msg:',
  'tag:',
  'ctl:ruleRemoveById=',
  'ctl:ruleRemoveTargetById=',
  'ctl:ruleEngine=',
  'setvar:',
] as const

const DIRECTIVE_SET = new Set<string>(SECLANG_DIRECTIVES.map((d) => d.toLowerCase()))

function hasUnclosedQuote(line: string): number | null {
  let inQuote = false
  let quoteStart = 0
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]
    if (ch === '\\' && inQuote) {
      i += 1
      continue
    }
    if (ch === '"') {
      if (!inQuote) {
        inQuote = true
        quoteStart = i + 1
      }
      else {
        inQuote = false
      }
    }
  }
  return inQuote ? quoteStart : null
}

/** Validate SecLang bundle text with bounded work and source-located diagnostics. */
export function validateSecLang(source: string): SecLangValidationResult {
  const diagnostics: SecLangDiagnostic[] = []
  const rules: SecLangRuleLocation[] = []

  if (source.length > MAX_SECLANG_BYTES) {
    diagnostics.push({
      line: 1,
      column: 1,
      endColumn: 1,
      severity: 'error',
      code: 'bundle_too_large',
      message: `SecLang bundle exceeds ${MAX_SECLANG_BYTES} byte authoring limit.`,
    })
    return { valid: false, diagnostics, rules, lineCount: 0 }
  }

  const rawLines = source.split(/\r?\n/)
  if (rawLines.length > MAX_SECLANG_LINES) {
    diagnostics.push({
      line: MAX_SECLANG_LINES,
      column: 1,
      endColumn: 1,
      severity: 'error',
      code: 'too_many_lines',
      message: `SecLang bundle exceeds ${MAX_SECLANG_LINES} lines.`,
    })
    return { valid: false, diagnostics, rules, lineCount: rawLines.length }
  }

  // Merge backslash-continued logical statements while preserving start line.
  const logicalStatements: Array<{ line: number; text: string }> = []
  let buffer = ''
  let startLine = 1

  for (let idx = 0; idx < rawLines.length; idx += 1) {
    const lineNum = idx + 1
    const trimmed = rawLines[idx]!.trim()
    if (!buffer) {
      if (trimmed.length === 0 || trimmed.startsWith('#')) continue
      startLine = lineNum
    }
    if (trimmed.endsWith('\\')) {
      buffer += `${trimmed.slice(0, -1)} `
    }
    else {
      buffer += trimmed
      logicalStatements.push({ line: startLine, text: buffer.trim() })
      buffer = ''
    }
  }
  if (buffer.trim().length > 0) {
    logicalStatements.push({ line: startLine, text: buffer.trim() })
  }

  const seenIds = new Map<number, number>()
  let chainedRule = false

  for (const stmt of logicalStatements) {
    const unclosed = hasUnclosedQuote(stmt.text)
    if (unclosed !== null) {
      diagnostics.push({
        line: stmt.line,
        column: unclosed,
        endColumn: stmt.text.length + 1,
        severity: 'error',
        code: 'unclosed_quote',
        message: 'Unclosed double-quoted string in directive.',
      })
      continue
    }

    const directiveMatch = stmt.text.match(/^([A-Za-z][A-Za-z0-9_]*)/)
    if (!directiveMatch) {
      diagnostics.push({
        line: stmt.line,
        column: 1,
        endColumn: Math.min(stmt.text.length + 1, 20),
        severity: 'error',
        code: 'invalid_syntax',
        message: 'Expected a SecLang directive at the start of the statement.',
      })
      continue
    }

    const directive = directiveMatch[1]!
    if (!DIRECTIVE_SET.has(directive.toLowerCase())) {
      diagnostics.push({
        line: stmt.line,
        column: 1,
        endColumn: directive.length + 1,
        severity: 'warning',
        code: 'unknown_directive',
        message: `Unrecognized directive '${directive}'. Verify compatibility before publishing.`,
      })
      continue
    }

    if (directive.toLowerCase() === 'secrule' || directive.toLowerCase() === 'secaction') {
      const idMatch = stmt.text.match(/\bid\s*:\s*(\d+)\b/i)
      const phaseMatch = stmt.text.match(/\bphase\s*:\s*(\d+)\b/i)
      const isChainStarter = /\bchain\b/i.test(stmt.text)

      if (phaseMatch) {
        const phase = Number(phaseMatch[1])
        if (phase < 1 || phase > 5) {
          const col = (phaseMatch.index ?? 0) + 1
          diagnostics.push({
            line: stmt.line,
            column: col,
            endColumn: col + phaseMatch[0].length,
            severity: 'error',
            code: 'invalid_phase',
            message: `Rule phase ${phase} is out of range (must be 1..5).`,
          })
        }
      }

      if (idMatch) {
        const ruleId = Number(idMatch[1])
        if (ruleId <= 0) {
          diagnostics.push({
            line: stmt.line,
            column: (idMatch.index ?? 0) + 1,
            endColumn: (idMatch.index ?? 0) + 1 + idMatch[0].length,
            severity: 'error',
            code: 'invalid_rule_id',
            message: 'Rule id must be a positive integer.',
          })
        }
        else if (seenIds.has(ruleId)) {
          diagnostics.push({
            line: stmt.line,
            column: (idMatch.index ?? 0) + 1,
            endColumn: (idMatch.index ?? 0) + 1 + idMatch[0].length,
            severity: 'error',
            code: 'duplicate_rule_id',
            message: `Duplicate rule id ${ruleId} (first declared on line ${seenIds.get(ruleId)}).`,
          })
        }
        else {
          seenIds.set(ruleId, stmt.line)
          rules.push({
            id: ruleId,
            line: stmt.line,
            phase: phaseMatch ? Number(phaseMatch[1]) : undefined,
            directive,
          })
        }
      }
      else if (!chainedRule) {
        diagnostics.push({
          line: stmt.line,
          column: 1,
          endColumn: directive.length + 1,
          severity: 'error',
          code: 'missing_rule_id',
          message: `${directive} requires a unique numeric id:<n> action.`,
        })
      }

      chainedRule = isChainStarter
    }
    else {
      chainedRule = false
    }
  }

  const hasError = diagnostics.some((d) => d.severity === 'error')
  return {
    valid: !hasError,
    diagnostics,
    rules,
    lineCount: rawLines.length,
  }
}

/** Context-aware SecLang completion at a given character offset. */
export function completeSecLang(source: string, cursorOffset: number): CompletionItem[] {
  const clamped = Math.max(0, Math.min(cursorOffset, source.length))
  const lineStart = source.lastIndexOf('\n', clamped - 1) + 1
  const prefixLine = source.slice(lineStart, clamped)
  const tokenMatch = prefixLine.match(/([A-Za-z0-9_:@.-]*)$/)
  const token = tokenMatch ? tokenMatch[1]! : ''
  const lowerToken = token.toLowerCase()

  if (token.startsWith('@')) {
    return SECLANG_OPERATORS.filter((op) => op.toLowerCase().startsWith(lowerToken)).map((op) => ({
      label: op,
      kind: 'operator',
      detail: 'SecLang operator',
      insertText: op,
    }))
  }

  if (token.startsWith('t:')) {
    return SECLANG_TRANSFORMATIONS.filter((t) => t.toLowerCase().startsWith(lowerToken)).map((t) => ({
      label: t,
      kind: 'transformation',
      detail: 'SecLang transformation',
      insertText: t,
    }))
  }

  // First token on the line -> directives
  if (/^\s*[A-Za-z0-9_]*$/.test(prefixLine)) {
    return SECLANG_DIRECTIVES.filter((d) => d.toLowerCase().startsWith(lowerToken)).map((d) => ({
      label: d,
      kind: 'directive',
      detail: 'SecLang directive',
      insertText: `${d} `,
    }))
  }

  // Inside an action list (after second quoted argument) -> actions & transforms
  const quoteCount = (prefixLine.match(/"/g) || []).length
  if (quoteCount >= 3) {
    const items: CompletionItem[] = [
      ...SECLANG_ACTIONS.map((a) => ({
        label: a,
        kind: 'action' as const,
        detail: 'Rule action',
        insertText: a,
      })),
      ...SECLANG_TRANSFORMATIONS.map((t) => ({
        label: t,
        kind: 'transformation' as const,
        detail: 'Transformation',
        insertText: t,
      })),
    ]
    return items.filter((item) => item.label.toLowerCase().startsWith(lowerToken))
  }

  // Otherwise variables (target selector position)
  return SECLANG_VARIABLES.filter((v) => v.toLowerCase().startsWith(lowerToken)).map((v) => ({
    label: v,
    kind: 'variable',
    detail: 'Transaction variable or collection',
    insertText: v,
  }))
}

/** Deterministic LCS line diff between two policy bundle versions. */
export function diffRuleVersions(oldContent: string, newContent: string): VersionDiffResult {
  const a = oldContent.length === 0 ? [] : oldContent.split(/\r?\n/)
  const b = newContent.length === 0 ? [] : newContent.split(/\r?\n/)

  const m = a.length
  const n = b.length
  const dp: Uint32Array[] = Array.from({ length: m + 1 }, () => new Uint32Array(n + 1))

  for (let i = m - 1; i >= 0; i -= 1) {
    for (let j = n - 1; j >= 0; j -= 1) {
      if (a[i] === b[j]) {
        dp[i]![j] = dp[i + 1]![j + 1]! + 1
      }
      else {
        dp[i]![j] = Math.max(dp[i + 1]![j]!, dp[i]![j + 1]!)
      }
    }
  }

  const lines: DiffLine[] = []
  let i = 0
  let j = 0
  let addedCount = 0
  let removedCount = 0

  while (i < m && j < n) {
    if (a[i] === b[j]) {
      lines.push({ kind: 'context', oldLine: i + 1, newLine: j + 1, text: a[i]! })
      i += 1
      j += 1
    }
    else if (dp[i + 1]![j]! >= dp[i]![j + 1]!) {
      lines.push({ kind: 'removed', oldLine: i + 1, newLine: null, text: a[i]! })
      removedCount += 1
      i += 1
    }
    else {
      lines.push({ kind: 'added', oldLine: null, newLine: j + 1, text: b[j]! })
      addedCount += 1
      j += 1
    }
  }
  while (i < m) {
    lines.push({ kind: 'removed', oldLine: i + 1, newLine: null, text: a[i]! })
    removedCount += 1
    i += 1
  }
  while (j < n) {
    lines.push({ kind: 'added', oldLine: null, newLine: j + 1, text: b[j]! })
    addedCount += 1
    j += 1
  }

  const oldIds = new Set(validateSecLang(oldContent).rules.map((r) => r.id))
  const newIds = new Set(validateSecLang(newContent).rules.map((r) => r.id))
  const addedRuleIds = Array.from(newIds).filter((id) => !oldIds.has(id)).sort((x, y) => x - y)
  const removedRuleIds = Array.from(oldIds).filter((id) => !newIds.has(id)).sort((x, y) => x - y)

  return { lines, addedCount, removedCount, addedRuleIds, removedRuleIds }
}

/** Split active nodes into canary and full rollout waves deterministically. */
export function planRolloutStages(
  nodes: Node[],
  percentages: number[] = [10, 50, 100],
): RolloutStagePlan[] {
  const active = nodes
    .filter((n) => n.status === 'active')
    .map((n) => n.node_id)
    .sort()

  const clampedPcts = percentages
    .map((p) => Math.max(1, Math.min(100, Math.round(p))))
    .sort((a, b) => a - b)

  return clampedPcts.map((pct, index) => {
    const count = active.length === 0 ? 0 : Math.max(1, Math.ceil((active.length * pct) / 100))
    return {
      stage: index === clampedPcts.length - 1 ? 'full' : `canary-${pct}pct`,
      percentage: pct,
      targetNodeIds: active.slice(0, count),
    }
  })
}

export function computeRolloutProgress(
  state: RolloutState,
  drifted: Drift[],
  availableVersions: number[],
): RolloutProgressSummary {
  const total = Math.max(state.assigned, drifted.length)
  const driftedCount = drifted.length
  const convergedNodes = Math.max(0, total - driftedCount - state.unconfirmed - state.unresponsive)
  const percentComplete = total === 0 ? 100 : Math.round((convergedNodes / total) * 100)
  const hasPreviousVersion = availableVersions.some((v) => v < state.version)

  return {
    policyName: state.name,
    targetVersion: state.version,
    totalNodes: total,
    convergedNodes,
    driftedNodes: driftedCount,
    percentComplete,
    canAdvance: state.healthy && driftedCount === 0 && state.unconfirmed === 0 && total > 0,
    canRollback: hasPreviousVersion,
  }
}

export function selectRollbackVersion(
  versions: PolicyVersion[],
  currentVersion: number,
): PolicyVersion | null {
  const candidates = versions
    .filter((v) => v.version < currentVersion)
    .sort((a, b) => b.version - a.version)
  return candidates[0] ?? null
}
