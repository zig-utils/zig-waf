import type { TokenRequest } from '../api/client.ts'
import type { Role } from './auth.ts'
import { roleAtLeast } from './auth.ts'
import { validateWebhookUrl } from './observability.ts'

export interface ManagedUser {
  email: string
  role: Role
  provider: 'local' | 'oidc'
  active: boolean
}

export interface OidcSettingsDraft {
  enabled: boolean
  issuerUrl: string
  clientId: string
  defaultRole: Role
  allowedDomains: string[]
}

export interface NodeCertificateSummary {
  nodeId: string
  fingerprint: string
  expiresAt: string
}

export interface ClassifiedCertificate extends NodeCertificateSummary {
  status: 'expired' | 'rotation_due' | 'healthy'
  daysRemaining: number
}

export interface RetentionRedactionSettings {
  auditRetentionDays: number
  eventRetentionDays: number
  redactedHeaders: string[]
  exportSinkUrl?: string
  proxyMaxBodyBytes: number
}

const MIN_TOKEN_TTL_SECONDS = 60
const MAX_TOKEN_TTL_SECONDS = 365 * 24 * 60 * 60
const MANDATORY_REDACTED_HEADERS = ['authorization', 'cookie', 'set-cookie'] as const

export function canManageAdminSettings(role: Role | null | undefined): boolean {
  return role === 'admin'
}

/** Validate API token issuance request, preventing privilege escalation beyond issuer role. */
export function validateTokenIssuance(
  issuerRole: Role | null | undefined,
  req: TokenRequest,
): string[] {
  const errors: string[] = []
  if (!canManageAdminSettings(issuerRole)) {
    errors.push('Admin role is required to issue API tokens.')
  }
  if (!/^[a-zA-Z0-9._-]{3,64}$/.test(req.name.trim())) {
    errors.push('Token name must be 3 to 64 alphanumeric, dot, dash, or underscore characters.')
  }
  if (issuerRole && !roleAtLeast(issuerRole, req.role)) {
    errors.push('Token role cannot exceed the issuer role.')
  }
  if (
    !Number.isInteger(req.expires_in_seconds) ||
    req.expires_in_seconds < MIN_TOKEN_TTL_SECONDS ||
    req.expires_in_seconds > MAX_TOKEN_TTL_SECONDS
  ) {
    errors.push(`Token expiry must be between ${MIN_TOKEN_TTL_SECONDS} and ${MAX_TOKEN_TTL_SECONDS} seconds.`)
  }
  return errors
}

export function validateOidcSettings(draft: OidcSettingsDraft): string[] {
  if (!draft.enabled) return []
  const errors: string[] = []
  if (!draft.issuerUrl.trim().startsWith('https://')) {
    errors.push('OIDC issuer URL must use https://.')
  }
  if (draft.clientId.trim().length < 2) {
    errors.push('OIDC client ID is required.')
  }
  if (draft.defaultRole === 'admin') {
    errors.push('Default OIDC role must not grant admin automatically; assign admin via explicit role mapping.')
  }
  return errors
}

/** Classify fleet mTLS certificates by remaining validity against the rotation threshold. */
export function classifyCertificates(
  certs: readonly NodeCertificateSummary[],
  warnWithinDays = 30,
  nowMs = Date.now(),
): ClassifiedCertificate[] {
  const dayMs = 24 * 60 * 60 * 1000
  return certs.map((cert) => {
    const expMs = Date.parse(cert.expiresAt)
    const daysRemaining = Number.isFinite(expMs) ? Math.floor((expMs - nowMs) / dayMs) : -1
    const status: ClassifiedCertificate['status'] =
      daysRemaining <= 0 ? 'expired' : daysRemaining <= warnWithinDays ? 'rotation_due' : 'healthy'
    return { ...cert, status, daysRemaining }
  })
}

export function validateRetentionAndRedaction(settings: RetentionRedactionSettings): string[] {
  const errors: string[] = []
  if (!Number.isInteger(settings.auditRetentionDays) || settings.auditRetentionDays < 1 || settings.auditRetentionDays > 3650) {
    errors.push('Audit retention must be between 1 and 3650 days.')
  }
  if (!Number.isInteger(settings.eventRetentionDays) || settings.eventRetentionDays < 1 || settings.eventRetentionDays > 3650) {
    errors.push('Event retention must be between 1 and 3650 days.')
  }
  const lowerHeaders = new Set(settings.redactedHeaders.map((h) => h.trim().toLowerCase()))
  for (const required of MANDATORY_REDACTED_HEADERS) {
    if (!lowerHeaders.has(required)) {
      errors.push(`Header '${required}' must remain in the mandatory redaction list.`)
    }
  }
  if (settings.exportSinkUrl && settings.exportSinkUrl.trim().length > 0) {
    const sinkErr = validateWebhookUrl(settings.exportSinkUrl)
    if (sinkErr) errors.push(`Export sink: ${sinkErr}`)
  }
  if (!Number.isInteger(settings.proxyMaxBodyBytes) || settings.proxyMaxBodyBytes < 1024 || settings.proxyMaxBodyBytes > 1024 * 1024 * 1024) {
    errors.push('Proxy max body limit must be between 1 KiB and 1 GiB.')
  }
  return errors
}
