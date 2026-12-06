export interface MetricSample {
  name: string
  labels: Record<string, string>
  value: number
}

export interface RuleHotspot {
  ruleId: string
  hits: number
}

export interface DashboardMetricsSummary {
  totalRequests: number
  blockedRequests: number
  blockRatePercent: number
  p95LatencyMs: number | null
  p99LatencyMs: number | null
  activeNodes: number
  dbPoolInUse: number
  dbPoolMax: number
  ruleHotspots: RuleHotspot[]
}

export interface AlertRuleDraft {
  name: string
  metric: string
  threshold: number
  windowSeconds: number
  webhookUrl: string
  channelName: string
}

export interface SilenceWindowDraft {
  alertName: string
  durationMinutes: number
  reason: string
}

const MAX_PROM_BYTES = 1024 * 1024

function parseLabels(raw: string): Record<string, string> {
  const labels: Record<string, string> = {}
  const re = /([a-zA-Z_][a-zA-Z0-9_]*)="((?:\\.|[^"\\])*)"/g
  let match: RegExpExecArray | null = re.exec(raw)
  while (match !== null) {
    labels[match[1]!] = match[2]!.replace(/\\"/g, '"').replace(/\\\\/g, '\\')
    match = re.exec(raw)
  }
  return labels
}

/** Parse Prometheus text exposition format with bounded input size. */
export function parsePrometheusMetrics(text: string): MetricSample[] {
  if (text.length > MAX_PROM_BYTES) {
    throw new Error(`Prometheus payload exceeds ${MAX_PROM_BYTES} byte limit.`)
  }
  const samples: MetricSample[] = []
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith('#')) continue
    const match = line.match(/^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+([-+0-9.eE]+|NaN|\+Inf|-Inf)(?:\s+\d+)?$/)
    if (!match) continue
    const value = Number(match[3])
    if (!Number.isFinite(value)) continue
    samples.push({
      name: match[1]!,
      labels: match[2] ? parseLabels(match[2]) : {},
      value,
    })
  }
  return samples
}

/** Estimate quantile from cumulative Prometheus histogram `_bucket{le="..."}` samples. */
export function histogramQuantile(
  buckets: Array<{ le: number; count: number }>,
  quantile: number,
): number | null {
  if (buckets.length === 0) return null
  const sorted = [...buckets].sort((a, b) => a.le - b.le)
  const total = sorted[sorted.length - 1]!.count
  if (total <= 0) return null
  const target = quantile * total
  let prevLe = 0
  let prevCount = 0
  for (const b of sorted) {
    if (b.count >= target) {
      if (!Number.isFinite(b.le)) return prevLe
      const span = b.count - prevCount
      if (span <= 0) return b.le
      const frac = (target - prevCount) / span
      return prevLe + (b.le - prevLe) * frac
    }
    prevLe = b.le
    prevCount = b.count
  }
  return prevLe
}

/** Build fleet throughput, latency, block rate, hotspot, and DB pool summaries. */
export function summarizeDashboardMetrics(samples: readonly MetricSample[]): DashboardMetricsSummary {
  let totalRequests = 0
  let blockedRequests = 0
  let activeNodes = 0
  let dbPoolInUse = 0
  let dbPoolMax = 0
  const latencyBuckets: Array<{ le: number; count: number }> = []
  const ruleCounts = new Map<string, number>()

  for (const s of samples) {
    if (s.name === 'waf_requests_total') {
      totalRequests += s.value
      if (s.labels.action === 'blocked' || s.labels.action === 'denied') {
        blockedRequests += s.value
      }
    }
    else if (s.name === 'waf_request_duration_ms_bucket' && s.labels.le) {
      const le = s.labels.le === '+Inf' ? Number.POSITIVE_INFINITY : Number(s.labels.le)
      latencyBuckets.push({ le, count: s.value })
    }
    else if (s.name === 'waf_rule_matches_total' && s.labels.rule_id) {
      ruleCounts.set(s.labels.rule_id, (ruleCounts.get(s.labels.rule_id) ?? 0) + s.value)
    }
    else if (s.name === 'waf_fleet_nodes_active') {
      activeNodes = s.value
    }
    else if (s.name === 'waf_db_pool_in_use') {
      dbPoolInUse = s.value
    }
    else if (s.name === 'waf_db_pool_max') {
      dbPoolMax = s.value
    }
  }

  const blockRatePercent =
    totalRequests > 0 ? Math.round((blockedRequests / totalRequests) * 10000) / 100 : 0
  const ruleHotspots: RuleHotspot[] = Array.from(ruleCounts.entries())
    .map(([ruleId, hits]) => ({ ruleId, hits }))
    .sort((a, b) => b.hits - a.hits)
    .slice(0, 10)

  const p95 = histogramQuantile(latencyBuckets, 0.95)
  const p99 = histogramQuantile(latencyBuckets, 0.99)

  return {
    totalRequests,
    blockedRequests,
    blockRatePercent,
    p95LatencyMs: p95 === null ? null : Math.round(p95 * 100) / 100,
    p99LatencyMs: p99 === null ? null : Math.round(p99 * 100) / 100,
    activeNodes,
    dbPoolInUse,
    dbPoolMax,
    ruleHotspots,
  }
}

export function validateWebhookUrl(rawUrl: string): string | null {
  let parsed: URL
  try {
    parsed = new URL(rawUrl.trim())
  }
  catch {
    return 'Webhook URL must be a valid URL.'
  }
  if (parsed.username || parsed.password) {
    return 'Webhook URL must not embed credentials.'
  }
  const isLocal = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1'
  if (parsed.protocol !== 'https:' && !isLocal) {
    return 'Webhook URL must use HTTPS.'
  }
  return null
}

export function validateAlertRule(draft: AlertRuleDraft): string[] {
  const errors: string[] = []
  if (!/^[a-zA-Z0-9._-]{3,64}$/.test(draft.name.trim())) {
    errors.push('Alert name must be 3 to 64 alphanumeric, dot, dash, or underscore characters.')
  }
  if (!Number.isFinite(draft.threshold) || draft.threshold <= 0) {
    errors.push('Alert threshold must be a positive number.')
  }
  if (!Number.isInteger(draft.windowSeconds) || draft.windowSeconds < 10 || draft.windowSeconds > 86_400) {
    errors.push('Alert window must be between 10 and 86400 seconds.')
  }
  const urlErr = validateWebhookUrl(draft.webhookUrl)
  if (urlErr) errors.push(urlErr)
  return errors
}

export function validateSilenceWindow(draft: SilenceWindowDraft): string[] {
  const errors: string[] = []
  if (!draft.alertName.trim()) errors.push('Alert name is required.')
  if (!Number.isInteger(draft.durationMinutes) || draft.durationMinutes < 1 || draft.durationMinutes > 43_200) {
    errors.push('Silence duration must be between 1 minute and 30 days.')
  }
  if (draft.reason.trim().length < 6) {
    errors.push('Provide a silence rationale of at least 6 characters.')
  }
  return errors
}
