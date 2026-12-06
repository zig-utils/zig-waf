import type { ExclusionRequest } from '../api/client.ts'

export type ExclusionScopeKind = 'target-only' | 'path-and-target' | 'path-and-rule' | 'global-rule'

export interface ExclusionSourceEvent {
  id: string
  ruleId: number
  uri: string
  method?: string
  matchedVariable?: string
  action: string
  site?: string
}

export interface ExclusionDraft {
  policyName: string
  ruleId: number
  scope: ExclusionScopeKind
  target: string
  pathPattern?: string
  reason: string
  expiresAt?: string
}

export interface BlastRadiusReport {
  risk: 'low' | 'medium' | 'high'
  totalEvaluated: number
  wouldSuppressCount: number
  unaffectedCount: number
  suppressionRatio: number
  warnings: string[]
}

export interface ReplaySample {
  id: string
  label: string
  expected: 'false_positive' | 'true_positive'
  ruleId: number
  uri: string
  matchedVariable?: string
}

export interface ReplaySampleOutcome {
  id: string
  label: string
  expected: 'false_positive' | 'true_positive'
  suppressed: boolean
  passed: boolean
}

export interface ReplayValidationResult {
  passed: boolean
  outcomes: ReplaySampleOutcome[]
  falsePositivesResolved: number
  truePositivesRegressed: number
}

const MAX_PATTERN_LEN = 256
const MAX_TARGET_LEN = 128
const MAX_REASON_LEN = 512

const ALLOWED_TARGET_RE = /^[A-Z0-9_]+(?::[A-Za-z0-9._-]+)?$/

/** Reject empty, overlong, invalid, or catastrophic-backtracking regex patterns. */
export function isSafeRegexPattern(pattern: string): boolean {
  if (pattern.length === 0 || pattern.length > MAX_PATTERN_LEN) return false
  if (/[\x00-\x1f\x7f]/.test(pattern)) return false
  // Guard against common nested quantifiers (ReDoS).
  if (/\([^)]*[+*][^)]*\)[+*?]/.test(pattern)) return false
  if (/\(\?:[^)]*[+*][^)]*\)[+*?]/.test(pattern)) return false
  try {
    // eslint-disable-next-line no-new
    new RegExp(pattern)
    return true
  }
  catch {
    return false
  }
}

/** Escape untrusted text before embedding inside double-quoted SecLang strings. */
export function escapeSecLangString(input: string): string {
  return input
    .replace(/[\x00-\x1f\x7f]/g, '')
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
}

/** Escape a literal URI path into an anchored exact-match regex pattern. */
export function escapePathToAnchoredRegex(uriPath: string): string {
  const clean = uriPath.split(/[?#]/)[0] || '/'
  const escaped = clean.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  return `^${escaped}$`
}

/** Pre-populate a least-privilege exclusion draft directly from a real WAF event. */
export function draftExclusionFromEvent(
  event: ExclusionSourceEvent,
  policyName: string,
): ExclusionDraft {
  const target = event.matchedVariable && ALLOWED_TARGET_RE.test(event.matchedVariable)
    ? event.matchedVariable
    : 'ARGS'
  const pathPattern = escapePathToAnchoredRegex(event.uri)
  return {
    policyName,
    ruleId: event.ruleId,
    scope: event.matchedVariable ? 'path-and-target' : 'path-and-rule',
    target,
    pathPattern,
    reason: '',
  }
}

export function validateExclusionDraft(draft: ExclusionDraft): string[] {
  const errors: string[] = []
  if (!Number.isInteger(draft.ruleId) || draft.ruleId <= 0) {
    errors.push('Rule ID must be a positive integer.')
  }
  if (!draft.reason || draft.reason.trim().length < 8) {
    errors.push('Provide a review rationale of at least 8 characters.')
  }
  else if (draft.reason.length > MAX_REASON_LEN) {
    errors.push(`Rationale exceeds ${MAX_REASON_LEN} characters.`)
  }

  if (draft.scope === 'target-only' || draft.scope === 'path-and-target') {
    if (!draft.target || draft.target.length > MAX_TARGET_LEN || !ALLOWED_TARGET_RE.test(draft.target)) {
      errors.push('Target must be a valid SecLang variable selector (for example ARGS:content).')
    }
  }

  if (draft.scope === 'path-and-target' || draft.scope === 'path-and-rule') {
    if (!draft.pathPattern || !isSafeRegexPattern(draft.pathPattern)) {
      errors.push('Path pattern must be a valid, safe regular expression.')
    }
  }
  return errors
}

function matchesExclusionDraft(
  draft: ExclusionDraft,
  sample: { ruleId: number; uri: string; matchedVariable?: string },
): boolean {
  if (sample.ruleId !== draft.ruleId) return false
  if (draft.scope === 'global-rule') return true

  const targetMatches =
    draft.scope === 'path-and-rule' ||
    !draft.target ||
    sample.matchedVariable === draft.target ||
    (sample.matchedVariable ? sample.matchedVariable.startsWith(`${draft.target}:`) : false)

  if (!targetMatches) return false
  if (draft.scope === 'target-only') return true

  if (!draft.pathPattern || !isSafeRegexPattern(draft.pathPattern)) return false
  const pathOnly = sample.uri.split(/[?#]/)[0] || '/'
  return new RegExp(draft.pathPattern).test(pathOnly)
}

/** Preview how many recent events a drafted exclusion would suppress and flag broad scopes. */
export function estimateBlastRadius(
  draft: ExclusionDraft,
  recentEvents: ExclusionSourceEvent[],
): BlastRadiusReport {
  const warnings: string[] = []
  let wouldSuppressCount = 0

  for (const ev of recentEvents) {
    if (matchesExclusionDraft(draft, ev)) {
      wouldSuppressCount += 1
    }
  }

  const totalEvaluated = recentEvents.length
  const unaffectedCount = totalEvaluated - wouldSuppressCount
  const suppressionRatio = totalEvaluated === 0 ? 0 : wouldSuppressCount / totalEvaluated

  if (draft.scope === 'global-rule') {
    warnings.push('Global rule removal disables this rule across every endpoint and parameter.')
  }
  if (draft.scope === 'target-only') {
    warnings.push('Target-only exclusion applies across all URI paths; prefer scoping to a path pattern.')
  }
  if (draft.pathPattern && (!draft.pathPattern.startsWith('^') || draft.pathPattern === '.*')) {
    warnings.push('Unanchored or wildcard path regex may match unintended routes.')
  }
  if (suppressionRatio > 0.5 && totalEvaluated >= 4) {
    warnings.push('Exclusion suppresses more than 50% of sampled events. Narrow target or path scope.')
  }

  const risk: BlastRadiusReport['risk'] =
    draft.scope === 'global-rule' || warnings.length >= 2
      ? 'high'
      : warnings.length === 1
        ? 'medium'
        : 'low'

  return {
    risk,
    totalEvaluated,
    wouldSuppressCount,
    unaffectedCount,
    suppressionRatio,
    warnings,
  }
}

/** Replay false-positive and true-positive traffic samples against a drafted exclusion. */
export function validateExclusionReplay(
  draft: ExclusionDraft,
  samples: ReplaySample[],
): ReplayValidationResult {
  const outcomes: ReplaySampleOutcome[] = []
  let falsePositivesResolved = 0
  let truePositivesRegressed = 0

  for (const sample of samples) {
    const suppressed = matchesExclusionDraft(draft, sample)
    const passed =
      sample.expected === 'false_positive' ? suppressed : !suppressed
    if (sample.expected === 'false_positive' && suppressed) {
      falsePositivesResolved += 1
    }
    if (sample.expected === 'true_positive' && suppressed) {
      truePositivesRegressed += 1
    }
    outcomes.push({
      id: sample.id,
      label: sample.label,
      expected: sample.expected,
      suppressed,
      passed,
    })
  }

  return {
    passed: outcomes.every((o) => o.passed),
    outcomes,
    falsePositivesResolved,
    truePositivesRegressed,
  }
}

/** Generate an escaped SecLang exclusion directive from a validated draft. */
export function generateExclusionSecLang(draft: ExclusionDraft, exclusionRuleId = 900900): string {
  const errors = validateExclusionDraft(draft)
  if (errors.length > 0) {
    throw new Error(errors.join(' '))
  }
  const safeReason = escapeSecLangString(draft.reason.trim())
  const comment = `# Exclusion rationale: ${safeReason}`

  if (draft.scope === 'global-rule') {
    return `${comment}\nSecRuleRemoveById ${draft.ruleId}`
  }
  if (draft.scope === 'target-only') {
    return `${comment}\nSecRuleUpdateTargetById ${draft.ruleId} "!${draft.target}"`
  }

  const safePattern = escapeSecLangString(draft.pathPattern!)
  const ctl =
    draft.scope === 'path-and-target'
      ? `ctl:ruleRemoveTargetById=${draft.ruleId};${draft.target}`
      : `ctl:ruleRemoveById=${draft.ruleId}`

  return [
    comment,
    `SecRule REQUEST_URI "@rx ${safePattern}" "id:${exclusionRuleId},phase:1,pass,nolog,t:none,${ctl}"`,
  ].join('\n')
}

/** Convert a validated draft into the OpenAPI ExclusionRequest payload. */
export function toExclusionRequest(draft: ExclusionDraft): ExclusionRequest {
  const errors = validateExclusionDraft(draft)
  if (errors.length > 0) {
    throw new Error(errors.join(' '))
  }
  const targetSpec =
    draft.scope === 'path-and-target'
      ? `${draft.target} @ ${draft.pathPattern}`
      : draft.scope === 'path-and-rule'
        ? `REQUEST_URI:${draft.pathPattern}`
        : draft.scope === 'target-only'
          ? draft.target
          : '*'
  return {
    rule_id: draft.ruleId,
    target: targetSpec,
    reason: draft.reason.trim(),
  }
}
