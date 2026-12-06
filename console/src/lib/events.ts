export type SecuritySeverity = 'critical' | 'error' | 'warning' | 'notice' | 'info'

export interface MatchedRuleDetail {
  ruleId: number
  phase: 1 | 2 | 3 | 4 | 5
  severity: SecuritySeverity
  message: string
  matchedVariable: string
  matchedValue: string
  tags?: string[]
  anomalyScore?: number
}

export interface RedactedHttpMessage {
  method?: string
  uri?: string
  status?: number
  headers: Record<string, string>
  bodyExcerpt?: string
}

export interface SecurityEventItem {
  id: string
  transactionId?: string
  nodeId: string
  site?: string
  occurredAt: string
  action: 'blocked' | 'logged' | 'allowed' | 'dropped' | string
  severity: SecuritySeverity
  anomalyScore: number
  method: string
  uri: string
  clientIp?: string
  ruleId?: number
  message?: string
  matchedRules?: MatchedRuleDetail[]
  request?: RedactedHttpMessage
  response?: RedactedHttpMessage
  nodeAuditRef?: string
}

export interface EventFilter {
  nodeId?: string
  action?: string
  severity?: SecuritySeverity | ''
  ruleId?: number
  query?: string
}

export interface SseFrame {
  id?: string
  event: string
  data: string
  retryMs?: number
}

export interface LiveStreamState {
  connected: boolean
  paused: boolean
  reconnectAttempt: number
  lastEventId: string | null
  events: SecurityEventItem[]
  bufferedWhilePaused: SecurityEventItem[]
  maxItems: number
}

const DEFAULT_MAX_EVENTS = 500
const MAX_SSE_BUFFER_BYTES = 1024 * 1024

const SENSITIVE_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-auth-token',
  'x-csrf-token',
])

const SENSITIVE_BODY_RE = /("(?:password|passwd|secret|token|api_key|apiKey|access_token|refresh_token)"\s*:\s*")([^"]*)(")/gi

/** Redact sensitive HTTP headers and secret JSON fields before rendering transaction detail. */
export function redactHttpMessage(msg: RedactedHttpMessage): RedactedHttpMessage {
  const redactedHeaders: Record<string, string> = {}
  for (const [key, value] of Object.entries(msg.headers)) {
    redactedHeaders[key] = SENSITIVE_HEADERS.has(key.toLowerCase()) ? '[REDACTED]' : value
  }
  const bodyExcerpt = msg.bodyExcerpt
    ? msg.bodyExcerpt.slice(0, 4096).replace(SENSITIVE_BODY_RE, '$1[REDACTED]$3')
    : undefined

  return {
    ...msg,
    headers: redactedHeaders,
    bodyExcerpt,
  }
}

/** Parse incremental Server-Sent Events chunks with bounded remainder buffering. */
export function parseSseChunk(
  pendingBuffer: string,
  chunk: string,
): { frames: SseFrame[]; remainder: string } {
  const combined = pendingBuffer + chunk
  if (combined.length > MAX_SSE_BUFFER_BYTES) {
    throw new Error('SSE frame buffer exceeded 1 MiB safety limit.')
  }

  const normalized = combined.replace(/\r\n/g, '\n')
  const blocks = normalized.split('\n\n')
  const remainder = blocks.pop() ?? ''
  const frames: SseFrame[] = []

  for (const block of blocks) {
    if (!block.trim()) continue
    let id: string | undefined
    let event = 'message'
    let retryMs: number | undefined
    const dataLines: string[] = []

    for (const line of block.split('\n')) {
      if (line.startsWith(':')) continue // comment / keepalive
      const colonIdx = line.indexOf(':')
      const field = colonIdx === -1 ? line : line.slice(0, colonIdx)
      const rawVal = colonIdx === -1 ? '' : line.slice(colonIdx + 1)
      const value = rawVal.startsWith(' ') ? rawVal.slice(1) : rawVal

      if (field === 'id') id = value
      else if (field === 'event') event = value || 'message'
      else if (field === 'data') dataLines.push(value)
      else if (field === 'retry') {
        const parsed = Number.parseInt(value, 10)
        if (Number.isFinite(parsed) && parsed >= 100 && parsed <= 60_000) {
          retryMs = parsed
        }
      }
    }

    if (dataLines.length > 0) {
      frames.push({ id, event, data: dataLines.join('\n'), retryMs })
    }
  }

  return { frames, remainder }
}

/** Bounded exponential reconnect delay (1s .. 30s). */
export function computeReconnectDelayMs(attempt: number, baseMs = 1000, maxMs = 30_000): number {
  const clamped = Math.max(0, Math.min(attempt, 10))
  return Math.min(maxMs, baseMs * 2 ** clamped)
}

export function createLiveStreamState(maxItems = DEFAULT_MAX_EVENTS): LiveStreamState {
  return {
    connected: false,
    paused: false,
    reconnectAttempt: 0,
    lastEventId: null,
    events: [],
    bufferedWhilePaused: [],
    maxItems: Math.max(10, Math.min(maxItems, 5000)),
  }
}

export function ingestLiveEvent(
  state: LiveStreamState,
  event: SecurityEventItem,
  sseEventId?: string,
): LiveStreamState {
  const lastEventId = sseEventId ?? event.id ?? state.lastEventId
  if (state.paused) {
    const buffered = [event, ...state.bufferedWhilePaused].slice(0, state.maxItems)
    return { ...state, lastEventId, bufferedWhilePaused: buffered }
  }
  const events = [event, ...state.events].slice(0, state.maxItems)
  return { ...state, lastEventId, events }
}

export function toggleStreamPause(state: LiveStreamState): LiveStreamState {
  if (!state.paused) {
    return { ...state, paused: true }
  }
  const merged = [...state.bufferedWhilePaused, ...state.events].slice(0, state.maxItems)
  return {
    ...state,
    paused: false,
    events: merged,
    bufferedWhilePaused: [],
  }
}

export function filterSecurityEvents(
  events: SecurityEventItem[],
  filter: EventFilter,
): SecurityEventItem[] {
  const q = filter.query?.trim().toLowerCase() ?? ''
  return events.filter((ev) => {
    if (filter.nodeId && ev.nodeId !== filter.nodeId) return false
    if (filter.action && ev.action !== filter.action) return false
    if (filter.severity && ev.severity !== filter.severity) return false
    if (filter.ruleId !== undefined) {
      const ruleHit =
        ev.ruleId === filter.ruleId ||
        Boolean(ev.matchedRules?.some((r) => r.ruleId === filter.ruleId))
      if (!ruleHit) return false
    }
    if (q) {
      const haystack = `${ev.uri} ${ev.message ?? ''} ${ev.clientIp ?? ''} ${ev.nodeId} ${ev.site ?? ''}`.toLowerCase()
      if (!haystack.includes(q)) return false
    }
    return true
  })
}

export function groupMatchesByPhase(
  matches: MatchedRuleDetail[],
): Array<{ phase: number; label: string; rules: MatchedRuleDetail[] }> {
  const labels: Record<number, string> = {
    1: 'Phase 1: Request headers',
    2: 'Phase 2: Request body',
    3: 'Phase 3: Response headers',
    4: 'Phase 4: Response body',
    5: 'Phase 5: Logging',
  }
  const grouped = new Map<number, MatchedRuleDetail[]>()
  for (const m of matches) {
    const bucket = grouped.get(m.phase) ?? []
    bucket.push(m)
    grouped.set(m.phase, bucket)
  }
  return Array.from(grouped.entries())
    .sort((a, b) => a[0] - b[0])
    .map(([phase, rules]) => ({ phase, label: labels[phase] ?? `Phase ${phase}`, rules }))
}

/** Correlate sibling events sharing a transactionId or clientIp within a sliding set. */
export function correlateEvents(
  target: SecurityEventItem,
  allEvents: SecurityEventItem[],
): SecurityEventItem[] {
  return allEvents.filter((ev) => {
    if (ev.id === target.id) return false
    if (target.transactionId && ev.transactionId === target.transactionId) return true
    if (target.clientIp && ev.clientIp === target.clientIp && ev.nodeId === target.nodeId) return true
    return false
  })
}
