import type { Drift, Node } from '../api/client.ts'
import type { Role } from './auth.ts'
import { roleAtLeast } from './auth.ts'

export type NodeLiveness = 'healthy' | 'stale' | 'retired'

export interface EnrichedFleetNode {
  nodeId: string
  hostname: string
  version: string
  status: Node['status']
  liveness: NodeLiveness
  lastSeenAt: string | null
  drifted: boolean
  assignedVersion: number | null
  runningVersion: number | null
  maintenance: boolean
  labels: Record<string, string>
}

export interface FleetSummary {
  total: number
  healthy: number
  stale: number
  retired: number
  drifted: number
  inMaintenance: number
}

export type BulkActionKind = 'rotate_certificate' | 'enter_maintenance' | 'exit_maintenance' | 'assign_policy'

export interface BulkActionPlan {
  action: BulkActionKind
  targetNodeIds: string[]
  skippedNodeIds: string[]
  reason: string
}

export interface EnrollmentTokenDraft {
  label: string
  ttlSeconds: number
  controllerUrl: string
}

export function classifyNodeLiveness(
  node: Node,
  staleAfterSeconds = 120,
  nowMs = Date.now(),
): NodeLiveness {
  if (node.status === 'retired') return 'retired'
  if (!node.last_seen_at) return 'stale'
  const seenMs = Date.parse(node.last_seen_at)
  if (!Number.isFinite(seenMs)) return 'stale'
  return nowMs - seenMs > staleAfterSeconds * 1000 ? 'stale' : 'healthy'
}

export function buildFleetView(
  nodes: readonly Node[],
  drifts: readonly Drift[],
  options: {
    staleAfterSeconds?: number
    nowMs?: number
    maintenanceIds?: ReadonlySet<string>
    labelsByNode?: Record<string, Record<string, string>>
  } = {},
): { nodes: EnrichedFleetNode[]; summary: FleetSummary } {
  const driftByNode = new Map<string, Drift>()
  for (const d of drifts) driftByNode.set(d.node_id, d)

  const staleAfter = options.staleAfterSeconds ?? 120
  const nowMs = options.nowMs ?? Date.now()
  const maintenanceIds = options.maintenanceIds ?? new Set<string>()
  const labelsByNode = options.labelsByNode ?? {}

  const enriched: EnrichedFleetNode[] = nodes.map((n) => {
    const liveness = classifyNodeLiveness(n, staleAfter, nowMs)
    const drift = driftByNode.get(n.node_id)
    return {
      nodeId: n.node_id,
      hostname: n.hostname,
      version: n.version,
      status: n.status,
      liveness,
      lastSeenAt: n.last_seen_at ?? null,
      drifted: Boolean(drift),
      assignedVersion: drift ? drift.assigned_version : null,
      runningVersion: drift ? (drift.running_version ?? null) : null,
      maintenance: maintenanceIds.has(n.node_id),
      labels: labelsByNode[n.node_id] ?? {},
    }
  })

  const summary: FleetSummary = {
    total: enriched.length,
    healthy: enriched.filter((n) => n.liveness === 'healthy').length,
    stale: enriched.filter((n) => n.liveness === 'stale').length,
    retired: enriched.filter((n) => n.liveness === 'retired').length,
    drifted: enriched.filter((n) => n.drifted).length,
    inMaintenance: enriched.filter((n) => n.maintenance).length,
  }
  return { nodes: enriched, summary }
}

export function validateEnrollmentTokenDraft(draft: EnrollmentTokenDraft): string[] {
  const errors: string[] = []
  if (!/^[a-zA-Z0-9._-]{3,64}$/.test(draft.label.trim())) {
    errors.push('Enrollment token label must be 3 to 64 alphanumeric, dot, dash, or underscore characters.')
  }
  if (!Number.isInteger(draft.ttlSeconds) || draft.ttlSeconds < 60 || draft.ttlSeconds > 86_400) {
    errors.push('One-time enrollment token TTL must be between 60 seconds and 24 hours.')
  }
  let parsed: URL | null = null
  try {
    parsed = new URL(draft.controllerUrl.trim())
  }
  catch {
    errors.push('Controller URL must be a valid URL.')
  }
  if (parsed && parsed.protocol !== 'https:' && parsed.hostname !== 'localhost' && parsed.hostname !== '127.0.0.1') {
    errors.push('Controller URL must use HTTPS.')
  }
  return errors
}

export function buildEnrollmentCommand(controllerUrl: string, label: string): string {
  const cleanUrl = controllerUrl.trim().replace(/'/g, '')
  const cleanLabel = label.trim().replace(/[^a-zA-Z0-9._-]/g, '')
  return `zig-wafd enroll --controller '${cleanUrl}' --label '${cleanLabel}' --token-env ZIG_WAF_ENROLL_TOKEN`
}

/** Plan a bulk fleet operation, skipping retired nodes and enforcing RBAC + rationale. */
export function planBulkAction(
  role: Role | null | undefined,
  action: BulkActionKind,
  selectedIds: readonly string[],
  nodes: readonly EnrichedFleetNode[],
  reason: string,
): BulkActionPlan {
  const requiredRole: Role = action === 'rotate_certificate' ? 'admin' : 'operator'
  if (!roleAtLeast(role, requiredRole)) {
    throw new Error(`Forbidden: bulk action '${action}' requires ${requiredRole} role.`)
  }
  if (reason.trim().length < 6) {
    throw new Error('Bulk fleet actions require an audit rationale of at least 6 characters.')
  }

  const byId = new Map<string, EnrichedFleetNode>()
  for (const n of nodes) byId.set(n.nodeId, n)

  const targetNodeIds: string[] = []
  const skippedNodeIds: string[] = []
  for (const id of Array.from(new Set(selectedIds))) {
    const node = byId.get(id)
    if (!node || node.status === 'retired') {
      skippedNodeIds.push(id)
    }
    else {
      targetNodeIds.push(id)
    }
  }
  return { action, targetNodeIds, skippedNodeIds, reason: reason.trim() }
}
