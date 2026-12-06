import type { Role } from './auth.ts'
import { roleAtLeast } from './auth.ts'

export interface AuditSearchQuery {
  fromIso: string
  toIso: string
  nodeId?: string
  action?: string
  ruleId?: number
  uriPrefix?: string
  clientIp?: string
  cursor?: string | null
  limit?: number
}

export interface PartitionWindow {
  partitions: string[]
  spansDays: number
  exceedsRetention: boolean
  oldestRetainedIso: string
}

export type AuditFieldName =
  | 'id'
  | 'occurred_at'
  | 'node_id'
  | 'action'
  | 'rule_id'
  | 'uri'
  | 'client_ip'
  | 'message'
  | 'sha256_chain'

export const DEFAULT_AUDIT_FIELDS: readonly AuditFieldName[] = [
  'occurred_at',
  'node_id',
  'action',
  'rule_id',
  'uri',
  'message',
] as const

export const ALL_AUDIT_FIELDS: readonly AuditFieldName[] = [
  'id',
  'occurred_at',
  'node_id',
  'action',
  'rule_id',
  'uri',
  'client_ip',
  'message',
  'sha256_chain',
] as const

export interface AuditRecord {
  id: string
  occurred_at: string
  node_id: string
  action: string
  rule_id?: number
  uri: string
  client_ip?: string
  message?: string
  prev_hash?: string
  sha256_chain?: string
}

export interface SavedAuditSearch {
  name: string
  query: AuditSearchQuery
  fields: AuditFieldName[]
}

export interface TamperVerificationResult {
  valid: boolean
  checkedCount: number
  brokenIndex: number | null
  reason?: string
}

const MAX_PARTITION_DAYS = 366
const MAX_LIMIT = 1000

function formatPartitionDate(ms: number): string {
  const d = new Date(ms)
  const y = d.getUTCFullYear()
  const m = String(d.getUTCMonth() + 1).padStart(2, '0')
  const day = String(d.getUTCDate()).padStart(2, '0')
  return `events_${y}_${m}_${day}`
}

/**
 * Compute daily PostgreSQL partition names intersected by `[fromIso, toIso]`
 * and warn when a query extends past the configured retention horizon.
 */
export function resolveAuditPartitions(
  fromIso: string,
  toIso: string,
  retentionDays: number,
  nowMs = Date.now(),
): PartitionWindow {
  const fromMs = Date.parse(fromIso)
  const toMs = Date.parse(toIso)
  if (!Number.isFinite(fromMs) || !Number.isFinite(toMs) || fromMs > toMs) {
    throw new Error('Invalid audit search time range.')
  }

  const dayMs = 24 * 60 * 60 * 1000
  const startDay = Math.floor(fromMs / dayMs) * dayMs
  const endDay = Math.floor(toMs / dayMs) * dayMs
  const spansDays = Math.floor((endDay - startDay) / dayMs) + 1
  if (spansDays > MAX_PARTITION_DAYS) {
    throw new Error(`Audit query span (${spansDays} days) exceeds ${MAX_PARTITION_DAYS}-day bound.`)
  }

  const partitions: string[] = []
  for (let cur = startDay; cur <= endDay; cur += dayMs) {
    partitions.push(formatPartitionDate(cur))
  }

  const oldestRetainedMs = nowMs - Math.max(1, retentionDays) * dayMs
  return {
    partitions,
    spansDays,
    exceedsRetention: fromMs < oldestRetainedMs,
    oldestRetainedIso: new Date(oldestRetainedMs).toISOString(),
  }
}

export function clampAuditLimit(limit?: number): number {
  if (limit === undefined || !Number.isFinite(limit) || limit <= 0) return 100
  return Math.min(Math.floor(limit), MAX_LIMIT)
}

export function canExportAudits(role: Role | null | undefined): boolean {
  return roleAtLeast(role, 'operator')
}

export function sanitizeAuditFields(requested: readonly string[]): AuditFieldName[] {
  const allowed = new Set<string>(ALL_AUDIT_FIELDS)
  const filtered = requested.filter((f): f is AuditFieldName => allowed.has(f))
  return filtered.length > 0 ? filtered : [...DEFAULT_AUDIT_FIELDS]
}

function csvEscape(value: string): string {
  if (/[",\r\n]/.test(value)) {
    return `"${value.replace(/"/g, '""')}"`
  }
  return value
}

/** Format projected audit records as NDJSON or CSV after enforcing export authorization. */
export function formatAuditExport(
  records: readonly AuditRecord[],
  fields: readonly AuditFieldName[],
  format: 'ndjson' | 'csv',
  role: Role | null | undefined,
): string {
  if (!canExportAudits(role)) {
    throw new Error('Forbidden: exporting audit logs requires operator or admin role.')
  }
  const activeFields = sanitizeAuditFields(fields)

  if (format === 'ndjson') {
    return records
      .map((rec) => {
        const projected: Record<string, unknown> = {}
        for (const f of activeFields) {
          if (rec[f] !== undefined) projected[f] = rec[f]
        }
        return JSON.stringify(projected)
      })
      .join('\n')
  }

  const header = activeFields.join(',')
  const rows = records.map((rec) =>
    activeFields
      .map((f) => csvEscape(rec[f] === undefined ? '' : String(rec[f])))
      .join(','),
  )
  return [header, ...rows].join('\n')
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
}

/** Compute the expected tamper-evident hash link for an audit record. */
export async function computeAuditLinkHash(prevHash: string, rec: AuditRecord): Promise<string> {
  const canonical = `${prevHash}|${rec.id}|${rec.occurred_at}|${rec.node_id}|${rec.action}|${rec.uri}`
  return sha256Hex(canonical)
}

/** Verify a contiguous slice of hash-chained audit records for tamper status. */
export async function verifyAuditChain(
  records: readonly AuditRecord[],
  initialPrevHash = 'genesis',
): Promise<TamperVerificationResult> {
  let prev = initialPrevHash
  for (let i = 0; i < records.length; i += 1) {
    const rec = records[i]!
    if (!rec.sha256_chain) {
      return {
        valid: false,
        checkedCount: i,
        brokenIndex: i,
        reason: `Record ${rec.id} is missing sha256_chain digest.`,
      }
    }
    if (rec.prev_hash !== undefined && rec.prev_hash !== prev) {
      return {
        valid: false,
        checkedCount: i,
        brokenIndex: i,
        reason: `Record ${rec.id} prev_hash does not match preceding link.`,
      }
    }
    const expected = await computeAuditLinkHash(prev, rec)
    if (rec.sha256_chain !== expected) {
      return {
        valid: false,
        checkedCount: i,
        brokenIndex: i,
        reason: `Record ${rec.id} digest mismatch (possible tampering).`,
      }
    }
    prev = rec.sha256_chain
  }
  return { valid: true, checkedCount: records.length, brokenIndex: null }
}
