import { WafApiError } from '../api/client.ts'

export interface NormalizedBoundaryError {
  code: string
  title: string
  message: string
  detail?: string
  retryable: boolean
  requiresReauth: boolean
}

const SECRET_PATTERNS: RegExp[] = [
  /Bearer\s+[A-Za-z0-9._~+/=-]+/gi,
  /waf_session=[^;\s]+/gi,
  /password["']?\s*[:=]\s*["']?[^"'\s,}]+/gi,
]

export function redactErrorText(input: string): string {
  let out = input.slice(0, 512)
  for (const pattern of SECRET_PATTERNS) {
    out = out.replace(pattern, '[REDACTED]')
  }
  return out
}

export function normalizeBoundaryError(err: unknown): NormalizedBoundaryError {
  if (err instanceof WafApiError) {
    const requiresReauth = err.status === 401 || err.code === 'unauthenticated'
    const retryable = err.status >= 500 || err.status === 429 || err.status === 408
    return {
      code: err.code,
      title: requiresReauth
        ? 'Authentication required'
        : err.status === 403
          ? 'Permission denied'
          : 'Control-plane request failed',
      message: redactErrorText(err.message),
      detail: err.detail ? redactErrorText(err.detail) : undefined,
      retryable,
      requiresReauth,
    }
  }

  if (err instanceof Error) {
    const isAbort = err.name === 'AbortError' || err.message.includes('timed out')
    return {
      code: isAbort ? 'timeout' : 'runtime_error',
      title: isAbort ? 'Request timed out' : 'Unexpected console error',
      message: redactErrorText(err.message || 'An unexpected error occurred.'),
      retryable: true,
      requiresReauth: false,
    }
  }

  return {
    code: 'unknown_error',
    title: 'Unexpected console error',
    message: 'An unexpected error occurred while rendering this view.',
    retryable: true,
    requiresReauth: false,
  }
}
