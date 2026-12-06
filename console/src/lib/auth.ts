import type { Identity, Session, WafApiClient } from '../api/client.ts'
import { WafApiError } from '../api/client.ts'

export type Role = Identity['role']

export type AuthPhase = 'checking' | 'unauthenticated' | 'authenticated' | 'expired'

export interface OidcProviderConfig {
  issuer: string
  authorizationEndpoint: string
  clientId: string
  redirectUri: string
  scopes?: string[]
  displayName?: string
}

export interface OidcChallenge {
  state: string
  nonce: string
  codeVerifier: string
  codeChallenge: string
  authorizeUrl: string
  createdAtMs: number
}

export interface AuthState {
  phase: AuthPhase
  identity: Identity | null
  expiresAt: string | null
  returnTo: string
  errorMessage: string | null
}

const ROLE_ORDER: Record<Role, number> = {
  viewer: 1,
  operator: 2,
  admin: 3,
}

export function roleAtLeast(role: Role | null | undefined, minimum: Role): boolean {
  if (!role) return false
  return ROLE_ORDER[role] >= ROLE_ORDER[minimum]
}

export function createInitialAuthState(returnTo = '/'): AuthState {
  return {
    phase: 'checking',
    identity: null,
    expiresAt: null,
    returnTo: sanitizeReturnTo(returnTo),
    errorMessage: null,
  }
}

/** Prevent open redirects by only permitting same-origin relative console paths. */
export function sanitizeReturnTo(path: string): string {
  const trimmed = path.trim()
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.includes('\\')) {
    return '/'
  }
  if (trimmed.startsWith('/api/') || trimmed === '/api') {
    return '/'
  }
  return trimmed
}

export function validateLocalCredentials(email: string, password: string): string | null {
  const trimmedEmail = email.trim()
  if (!trimmedEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) {
    return 'Enter a valid account email address.'
  }
  if (!password || password.length < 8) {
    return 'Password must be at least 8 characters.'
  }
  if (password.length > 256) {
    return 'Password exceeds maximum accepted length.'
  }
  return null
}

export async function loginWithLocalCredentials(
  client: WafApiClient,
  email: string,
  password: string,
  returnTo = '/',
): Promise<{ state: AuthState; session?: Session }> {
  const validationError = validateLocalCredentials(email, password)
  if (validationError) {
    return {
      state: {
        phase: 'unauthenticated',
        identity: null,
        expiresAt: null,
        returnTo: sanitizeReturnTo(returnTo),
        errorMessage: validationError,
      },
    }
  }

  try {
    const session = await client.createSession({
      body: { email: email.trim(), password },
    })
    return {
      session,
      state: {
        phase: 'authenticated',
        identity: { email: session.email, role: session.role },
        expiresAt: session.expires_at,
        returnTo: sanitizeReturnTo(returnTo),
        errorMessage: null,
      },
    }
  }
  catch (err) {
    const message =
      err instanceof WafApiError
        ? err.message
        : 'Unable to reach the control plane. Check connectivity and try again.'
    return {
      state: {
        phase: 'unauthenticated',
        identity: null,
        expiresAt: null,
        returnTo: sanitizeReturnTo(returnTo),
        errorMessage: message,
      },
    }
  }
}

export function markSessionExpired(prev: AuthState, currentPath: string, reason?: string): AuthState {
  return {
    phase: 'expired',
    identity: null,
    expiresAt: null,
    returnTo: sanitizeReturnTo(currentPath || prev.returnTo),
    errorMessage: reason || 'Your session expired. Sign in again to continue.',
  }
}

export function sessionRemainingMs(expiresAt: string | null, nowMs = Date.now()): number | null {
  if (!expiresAt) return null
  const parsed = Date.parse(expiresAt)
  if (!Number.isFinite(parsed)) return null
  return parsed - nowMs
}

export function isSessionExpiringSoon(
  expiresAt: string | null,
  thresholdMs = 5 * 60 * 1000,
  nowMs = Date.now(),
): boolean {
  const remaining = sessionRemainingMs(expiresAt, nowMs)
  if (remaining === null) return false
  return remaining > 0 && remaining <= thresholdMs
}

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = ''
  for (const b of bytes) binary += String.fromCharCode(b)
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function randomToken(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength)
  crypto.getRandomValues(bytes)
  return base64UrlEncode(bytes)
}

export async function createOidcChallenge(
  provider: OidcProviderConfig,
  nowMs = Date.now(),
): Promise<OidcChallenge> {
  const endpoint = new URL(provider.authorizationEndpoint)
  if (endpoint.protocol !== 'https:' && endpoint.hostname !== 'localhost' && endpoint.hostname !== '127.0.0.1') {
    throw new Error('OIDC authorization endpoint must use HTTPS.')
  }

  const state = randomToken(24)
  const nonce = randomToken(24)
  const codeVerifier = randomToken(32)
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(codeVerifier))
  const codeChallenge = base64UrlEncode(new Uint8Array(digest))

  const scopes = provider.scopes && provider.scopes.length > 0 ? provider.scopes : ['openid', 'email', 'profile']
  endpoint.searchParams.set('response_type', 'code')
  endpoint.searchParams.set('client_id', provider.clientId)
  endpoint.searchParams.set('redirect_uri', provider.redirectUri)
  endpoint.searchParams.set('scope', scopes.join(' '))
  endpoint.searchParams.set('state', state)
  endpoint.searchParams.set('nonce', nonce)
  endpoint.searchParams.set('code_challenge', codeChallenge)
  endpoint.searchParams.set('code_challenge_method', 'S256')

  return {
    state,
    nonce,
    codeVerifier,
    codeChallenge,
    authorizeUrl: endpoint.toString(),
    createdAtMs: nowMs,
  }
}

export function verifyOidcCallback(
  challenge: OidcChallenge,
  returnedState: string | null,
  returnedCode: string | null,
  options: { nowMs?: number; maxAgeMs?: number } = {},
): { ok: true; code: string } | { ok: false; error: string } {
  const nowMs = options.nowMs ?? Date.now()
  const maxAgeMs = options.maxAgeMs ?? 10 * 60 * 1000
  if (nowMs - challenge.createdAtMs > maxAgeMs) {
    return { ok: false, error: 'OIDC login attempt expired. Start sign-in again.' }
  }
  if (!returnedState || returnedState !== challenge.state) {
    return { ok: false, error: 'OIDC state mismatch. Sign-in was rejected for safety.' }
  }
  if (!returnedCode || returnedCode.trim().length === 0) {
    return { ok: false, error: 'OIDC provider did not return an authorization code.' }
  }
  return { ok: true, code: returnedCode.trim() }
}
