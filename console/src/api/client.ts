// AUTO-GENERATED FROM src/api-v1.json BY console/scripts/generate-client.ts.
// Do not edit by hand. Run `bun run generate:client` inside console/.

export const API_VERSION_PREFIX = "/api/v1" as const
export const OPENAPI_VERSION = "3.1.0" as const

export interface Error {
  code: string
  message: string
  detail?: string
}

export interface Identity {
  email: string
  role: "viewer" | "operator" | "admin"
}

export interface SessionRequest {
  email: string
  password: string
}

export interface Session {
  email: string
  role: "viewer" | "operator" | "admin"
  expires_at: string
}

export interface TokenRequest {
  name: string
  role: "viewer" | "operator" | "admin"
  expires_in_seconds: number
}

export interface Token {
  name: string
  secret: string
  role: "viewer" | "operator" | "admin"
  expires_at: string
}

export interface Node {
  node_id: string
  hostname: string
  version: string
  status: "active" | "retired"
  last_seen_at?: string | null
}

export interface NodeList {
  nodes: Node[]
  active?: number
  retired?: number
}

export interface EnrollmentRequest {
  node_id: string
  hostname: string
  version: string
}

export interface Heartbeat {
  last_seen_at: string
}

export interface LabelRequest {
  value: string
}

export interface Policy {
  name: string
  latest_version: number
}

export interface PolicyList {
  policies: Policy[]
}

export interface PolicyPublication {
  name: string
  version: number
  content: string
  signature?: string
}

export interface PolicyVersion {
  name: string
  version: number
  content: string
  signature?: string | null
}

export interface Rule {
  id: number
  phase: number
  message?: string
  source?: string
}

export interface RuleList {
  rules: Rule[]
}

export interface SignatureVerification {
  verified: boolean
  reason?: string
}

export interface Exclusion {
  rule_id: number
  target: string
  reason?: string
}

export interface ExclusionRequest {
  rule_id: number
  target: string
  reason: string
}

export interface ExclusionList {
  exclusions: Exclusion[]
}

export interface RolloutState {
  name: string
  version: number
  assigned: number
  unresponsive: number
  unconfirmed: number
  healthy: boolean
}

export interface RolloutAssignment {
  version: number
  node_ids: string[]
}

export interface Drift {
  node_id: string
  assigned_version: number
  running_version?: number | null
}

export interface DriftList {
  drifted: Drift[]
  count: number
}

export interface Event {
  id: string
  node_id: string
  occurred_at: string
  action: string
  uri: string
  message?: string
}

export interface EventPage {
  events: Event[]
  next_occurred_at?: string | null
  next_id?: string | null
}

export interface EventSubmission {
  node_id: string
  occurred_at: string
  action: string
  uri: string
  message?: string
  key?: string
}

export interface EventBatch {
  events: EventSubmission[]
}

export interface IngestionResult {
  received: number
  inserted: number
  deduplicated: number
}

export interface SavedSearch {
  name: string
  query: Record<string, unknown>
}

export interface SavedSearchRequest {
  query: Record<string, unknown>
}

export interface SavedSearchList {
  searches: SavedSearch[]
}

export interface Alert {
  name: string
  event_action: string
  webhook_url: string
  enabled: boolean
  signed?: boolean
  silenced_until?: string | null
}

export interface AlertRequest {
  name: string
  event_action: string
  webhook_url: string
  secret?: string
}

export interface AlertList {
  alerts: Alert[]
}

export interface SilenceRequest {
  until: string
  reason?: string
}

export interface FailingChannel {
  name: string
  webhook_url: string
  consecutive_failures: number
  last_error?: string
}

export interface FailingChannelList {
  channels: FailingChannel[]
}

export interface Setting {
  key: string
  value: string
}

export interface SettingList {
  settings: Setting[]
}

export interface SettingRequest {
  value: string
}

export interface Health {
  status: "ok" | "degraded"
  schema_version: number
  detail?: string
}

export interface EnrollmentTokenRequest {
  label: string
  ttl_seconds: number
}

export interface EnrollmentToken {
  secret: string
  label: string
  expires_at: string
}

export interface Certificate {
  fingerprint: string
  serial: string
  not_before: string
  not_after: string
  issued_at: string
  revoked_at?: string | null
  revocation_reason?: string | null
}

export interface CertificateList {
  certificates: Certificate[]
  active: number
}

export interface CertificateRotation {
  fingerprint: string
  serial: string
  lifetime_seconds: number
}

export interface CapabilityReport {
  capabilities: string[]
  protocol_version: number
}

export interface NegotiatedProtocol {
  protocol_version: number
}

export interface RotationDueList {
  node_ids: string[]
  within_seconds: number
}

export class WafApiError extends globalThis.Error {
  readonly status: number
  readonly code: string
  readonly detail?: string

  constructor(status: number, body: Error) {
    super(body.message)
    this.name = 'WafApiError'
    this.status = status
    this.code = body.code
    this.detail = body.detail
  }
}

export interface WafApiClientOptions {
  /** Base URL including version prefix, e.g. '/api/v1' or 'https://waf.internal/api/v1'. */
  baseUrl?: string
  /** Optional bearer token for API token auth; omit to rely on session cookies. */
  token?: string
  /** Custom fetch implementation for testing or server-side calls. */
  fetch?: typeof fetch
  /** Request timeout in milliseconds (bounded, default 15000). */
  timeoutMs?: number
  /** Extra headers merged onto every request. */
  headers?: Record<string, string>
  /** Invoked whenever the server answers 401 so shells can show session-expiry recovery. */
  onUnauthorized?: (error: WafApiError) => void
}

export interface RequestOptions {
  signal?: AbortSignal
  headers?: Record<string, string>
  timeoutMs?: number
}

const DEFAULT_TIMEOUT_MS = 15_000
const MAX_TIMEOUT_MS = 120_000

function clampTimeout(ms?: number): number {
  if (ms === undefined || !Number.isFinite(ms) || ms <= 0) return DEFAULT_TIMEOUT_MS
  return Math.min(Math.floor(ms), MAX_TIMEOUT_MS)
}

function appendQuery(base: string, query?: Record<string, string | number | boolean | undefined | null>): string {
  if (!query) return base
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(query)) {
    if (value !== undefined && value !== null && value !== '') {
      params.set(key, String(value))
    }
  }
  const encoded = params.toString()
  return encoded.length > 0 ? `${base}?${encoded}` : base
}

export const API_OPERATIONS = [
  "listAlerts",
  "createAlert",
  "listFailingAlertChannels",
  "silenceAlert",
  "listSavedSearches",
  "saveSearch",
  "createSession",
  "endSession",
  "issueToken",
  "revokeToken",
  "getCurrentIdentity",
  "searchEvents",
  "ingestEvents",
  "exportEvents",
  "getHealth",
  "getMetrics",
  "listNodes",
  "enrollNode",
  "getNode",
  "recordHeartbeat",
  "setNodeLabel",
  "listPolicies",
  "publishPolicy",
  "listExclusions",
  "createExclusion",
  "getPolicyVersion",
  "listPolicyRules",
  "verifyPolicySignature",
  "getRolloutState",
  "advanceRollout",
  "assignRollout",
  "listRolloutDrift",
  "listSettings",
  "setSetting",
  "reportNodeCapabilities",
  "listNodeCertificates",
  "rotateNodeCertificate",
  "revokeNodeCertificate",
  "issueEnrollmentToken",
  "withdrawEnrollmentToken",
  "listRotationDue",
] as const

export type ApiOperationId = (typeof API_OPERATIONS)[number]

export class WafApiClient {
  private readonly baseUrl: string
  private readonly token?: string
  private readonly fetchImpl: typeof fetch
  private readonly timeoutMs: number
  private readonly defaultHeaders: Record<string, string>
  private readonly onUnauthorized?: (error: WafApiError) => void

  constructor(options: WafApiClientOptions = {}) {
    this.baseUrl = (options.baseUrl ?? API_VERSION_PREFIX).replace(/\/+$/, '')
    this.token = options.token
    this.fetchImpl = options.fetch ?? globalThis.fetch
    this.timeoutMs = clampTimeout(options.timeoutMs)
    this.defaultHeaders = options.headers ?? {}
    this.onUnauthorized = options.onUnauthorized
  }

  private async request<T>(
    method: string,
    path: string,
    params: {
      query?: Record<string, string | number | boolean | undefined | null>
      body?: unknown
      responseKind: 'json' | 'text' | 'void'
      options?: RequestOptions
    },
  ): Promise<T> {
    const url = appendQuery(`${this.baseUrl}${path}`, params.query)
    const headers: Record<string, string> = {
      Accept: params.responseKind === 'text' ? 'text/plain, application/x-ndjson, */*' : 'application/json',
      ...this.defaultHeaders,
      ...(params.options?.headers ?? {}),
    }
    if (this.token) {
      headers.Authorization = `Bearer ${this.token}`
    }
    let bodyPayload: string | undefined
    if (params.body !== undefined) {
      headers['Content-Type'] = 'application/json'
      bodyPayload = JSON.stringify(params.body)
    }

    const controller = new AbortController()
    const timeoutMs = clampTimeout(params.options?.timeoutMs ?? this.timeoutMs)
    const timer = setTimeout(() => controller.abort(new globalThis.Error('Request timed out')), timeoutMs)
    const externalSignal = params.options?.signal
    const onExternalAbort = () => controller.abort(externalSignal?.reason)
    if (externalSignal) {
      if (externalSignal.aborted) {
        clearTimeout(timer)
        controller.abort(externalSignal.reason)
      }
      else {
        externalSignal.addEventListener('abort', onExternalAbort, { once: true })
      }
    }

    try {
      const response = await this.fetchImpl(url, {
        method,
        headers,
        body: bodyPayload,
        credentials: 'same-origin',
        signal: controller.signal,
      })

      if (!response.ok) {
        let errBody: Error = {
          code: response.status === 401 ? 'unauthenticated' : response.status === 403 ? 'forbidden' : 'http_error',
          message: response.statusText || `HTTP ${response.status}`,
        }
        try {
          const parsed = (await response.json()) as Partial<Error>
          if (parsed && typeof parsed.code === 'string' && typeof parsed.message === 'string') {
            errBody = {
              code: parsed.code,
              message: parsed.message,
              detail: typeof parsed.detail === 'string' ? parsed.detail : undefined,
            }
          }
        }
        catch {
          // Non-JSON error body; keep normalized error envelope.
        }
        const apiError = new WafApiError(response.status, errBody)
        if (response.status === 401 && this.onUnauthorized) {
          this.onUnauthorized(apiError)
        }
        throw apiError
      }

      if (params.responseKind === 'void' || response.status === 204) {
        return undefined as T
      }
      if (params.responseKind === 'text') {
        return (await response.text()) as T
      }
      return (await response.json()) as T
    }
    finally {
      clearTimeout(timer)
      if (externalSignal) {
        externalSignal.removeEventListener('abort', onExternalAbort)
      }
    }
  }

  async listAlerts(options?: RequestOptions): Promise<AlertList> {
    return this.request<AlertList>("GET", "/alerts", {
      query: undefined,
      body: undefined,
      responseKind: "json",
      options,
    })
  }

  async createAlert(args: { body: AlertRequest }, options?: RequestOptions): Promise<Alert> {
    return this.request<Alert>("POST", "/alerts", {
      query: undefined,
      body: args.body,
      responseKind: "json",
      options,
    })
  }

  async listFailingAlertChannels(options?: RequestOptions): Promise<FailingChannelList> {
    return this.request<FailingChannelList>("GET", "/alerts/failing", {
      query: undefined,
      body: undefined,
      responseKind: "json",
      options,
    })
  }

  async silenceAlert(args: { name: string; body: SilenceRequest }, options?: RequestOptions): Promise<void> {
    return this.request<void>("POST", `/alerts/${encodeURIComponent(String(args.name))}/silence`, {
      query: undefined,
      body: args.body,
      responseKind: "void",
      options,
    })
  }

  async listSavedSearches(options?: RequestOptions): Promise<SavedSearchList> {
    return this.request<SavedSearchList>("GET", "/audits/searches", {
      query: undefined,
      body: undefined,
      responseKind: "json",
      options,
    })
  }

  async saveSearch(args: { name: string; body: SavedSearchRequest }, options?: RequestOptions): Promise<void> {
    return this.request<void>("PUT", `/audits/searches/${encodeURIComponent(String(args.name))}`, {
      query: undefined,
      body: args.body,
      responseKind: "void",
      options,
    })
  }

  async createSession(args: { body: SessionRequest }, options?: RequestOptions): Promise<Session> {
    return this.request<Session>("POST", "/auth/session", {
      query: undefined,
      body: args.body,
      responseKind: "json",
      options,
    })
  }

  async endSession(options?: RequestOptions): Promise<void> {
    return this.request<void>("DELETE", "/auth/session", {
      query: undefined,
      body: undefined,
      responseKind: "void",
      options,
    })
  }

  async issueToken(args: { body: TokenRequest }, options?: RequestOptions): Promise<Token> {
    return this.request<Token>("POST", "/auth/tokens", {
      query: undefined,
      body: args.body,
      responseKind: "json",
      options,
    })
  }

  async revokeToken(args: { name: string }, options?: RequestOptions): Promise<void> {
    return this.request<void>("DELETE", `/auth/tokens/${encodeURIComponent(String(args.name))}`, {
      query: undefined,
      body: undefined,
      responseKind: "void",
      options,
    })
  }

  async getCurrentIdentity(options?: RequestOptions): Promise<Identity> {
    return this.request<Identity>("GET", "/auth/whoami", {
      query: undefined,
      body: undefined,
      responseKind: "json",
      options,
    })
  }

  async searchEvents(args: { query: { node_id: string; after_occurred_at?: string; after_id?: string; limit?: number } }, options?: RequestOptions): Promise<EventPage> {
    return this.request<EventPage>("GET", "/events", {
      query: args.query,
      body: undefined,
      responseKind: "json",
      options,
    })
  }

  async ingestEvents(args: { body: EventBatch }, options?: RequestOptions): Promise<IngestionResult> {
    return this.request<IngestionResult>("POST", "/events", {
      query: undefined,
      body: args.body,
      responseKind: "json",
      options,
    })
  }

  async exportEvents(args: { query: { node_id: string } }, options?: RequestOptions): Promise<string> {
    return this.request<string>("GET", "/events/export", {
      query: args.query,
      body: undefined,
      responseKind: "text",
      options,
    })
  }

  async getHealth(options?: RequestOptions): Promise<Health> {
    return this.request<Health>("GET", "/health", {
      query: undefined,
      body: undefined,
      responseKind: "json",
      options,
    })
  }

  async getMetrics(options?: RequestOptions): Promise<string> {
    return this.request<string>("GET", "/metrics", {
      query: undefined,
      body: undefined,
      responseKind: "text",
      options,
    })
  }

  async listNodes(args: { query?: { status?: "active" | "retired" } } = {}, options?: RequestOptions): Promise<NodeList> {
    return this.request<NodeList>("GET", "/nodes", {
      query: args.query,
      body: undefined,
      responseKind: "json",
      options,
    })
  }

  async enrollNode(args: { body: EnrollmentRequest }, options?: RequestOptions): Promise<Node> {
    return this.request<Node>("POST", "/nodes", {
      query: undefined,
      body: args.body,
      responseKind: "json",
      options,
    })
  }

  async getNode(args: { nodeId: string }, options?: RequestOptions): Promise<Node> {
    return this.request<Node>("GET", `/nodes/${encodeURIComponent(String(args.nodeId))}`, {
      query: undefined,
      body: undefined,
      responseKind: "json",
      options,
    })
  }

  async recordHeartbeat(args: { nodeId: string }, options?: RequestOptions): Promise<Heartbeat> {
    return this.request<Heartbeat>("POST", `/nodes/${encodeURIComponent(String(args.nodeId))}/heartbeat`, {
      query: undefined,
      body: undefined,
      responseKind: "json",
      options,
    })
  }

  async setNodeLabel(args: { nodeId: string; key: string; body: LabelRequest }, options?: RequestOptions): Promise<void> {
    return this.request<void>("PUT", `/nodes/${encodeURIComponent(String(args.nodeId))}/labels/${encodeURIComponent(String(args.key))}`, {
      query: undefined,
      body: args.body,
      responseKind: "void",
      options,
    })
  }

  async listPolicies(options?: RequestOptions): Promise<PolicyList> {
    return this.request<PolicyList>("GET", "/policies", {
      query: undefined,
      body: undefined,
      responseKind: "json",
      options,
    })
  }

  async publishPolicy(args: { body: PolicyPublication }, options?: RequestOptions): Promise<PolicyVersion> {
    return this.request<PolicyVersion>("POST", "/policies", {
      query: undefined,
      body: args.body,
      responseKind: "json",
      options,
    })
  }

  async listExclusions(args: { name: string }, options?: RequestOptions): Promise<ExclusionList> {
    return this.request<ExclusionList>("GET", `/policies/${encodeURIComponent(String(args.name))}/exclusions`, {
      query: undefined,
      body: undefined,
      responseKind: "json",
      options,
    })
  }

  async createExclusion(args: { name: string; body: ExclusionRequest }, options?: RequestOptions): Promise<Exclusion> {
    return this.request<Exclusion>("POST", `/policies/${encodeURIComponent(String(args.name))}/exclusions`, {
      query: undefined,
      body: args.body,
      responseKind: "json",
      options,
    })
  }

  async getPolicyVersion(args: { name: string; version: number }, options?: RequestOptions): Promise<PolicyVersion> {
    return this.request<PolicyVersion>("GET", `/policies/${encodeURIComponent(String(args.name))}/versions/${encodeURIComponent(String(args.version))}`, {
      query: undefined,
      body: undefined,
      responseKind: "json",
      options,
    })
  }

  async listPolicyRules(args: { name: string; version: number }, options?: RequestOptions): Promise<RuleList> {
    return this.request<RuleList>("GET", `/policies/${encodeURIComponent(String(args.name))}/versions/${encodeURIComponent(String(args.version))}/rules`, {
      query: undefined,
      body: undefined,
      responseKind: "json",
      options,
    })
  }

  async verifyPolicySignature(args: { name: string; version: number }, options?: RequestOptions): Promise<SignatureVerification> {
    return this.request<SignatureVerification>("POST", `/policies/${encodeURIComponent(String(args.name))}/versions/${encodeURIComponent(String(args.version))}/verify`, {
      query: undefined,
      body: undefined,
      responseKind: "json",
      options,
    })
  }

  async getRolloutState(args: { name: string }, options?: RequestOptions): Promise<RolloutState> {
    return this.request<RolloutState>("GET", `/rollouts/${encodeURIComponent(String(args.name))}`, {
      query: undefined,
      body: undefined,
      responseKind: "json",
      options,
    })
  }

  async advanceRollout(args: { name: string }, options?: RequestOptions): Promise<RolloutState> {
    return this.request<RolloutState>("POST", `/rollouts/${encodeURIComponent(String(args.name))}/advance`, {
      query: undefined,
      body: undefined,
      responseKind: "json",
      options,
    })
  }

  async assignRollout(args: { name: string; body: RolloutAssignment }, options?: RequestOptions): Promise<RolloutState> {
    return this.request<RolloutState>("POST", `/rollouts/${encodeURIComponent(String(args.name))}/assign`, {
      query: undefined,
      body: args.body,
      responseKind: "json",
      options,
    })
  }

  async listRolloutDrift(args: { name: string }, options?: RequestOptions): Promise<DriftList> {
    return this.request<DriftList>("GET", `/rollouts/${encodeURIComponent(String(args.name))}/drift`, {
      query: undefined,
      body: undefined,
      responseKind: "json",
      options,
    })
  }

  async listSettings(options?: RequestOptions): Promise<SettingList> {
    return this.request<SettingList>("GET", "/settings", {
      query: undefined,
      body: undefined,
      responseKind: "json",
      options,
    })
  }

  async setSetting(args: { key: string; body: SettingRequest }, options?: RequestOptions): Promise<void> {
    return this.request<void>("PUT", `/settings/${encodeURIComponent(String(args.key))}`, {
      query: undefined,
      body: args.body,
      responseKind: "void",
      options,
    })
  }

  async reportNodeCapabilities(args: { nodeId: string; body: CapabilityReport }, options?: RequestOptions): Promise<NegotiatedProtocol> {
    return this.request<NegotiatedProtocol>("POST", `/nodes/${encodeURIComponent(String(args.nodeId))}/capabilities`, {
      query: undefined,
      body: args.body,
      responseKind: "json",
      options,
    })
  }

  async listNodeCertificates(args: { nodeId: string }, options?: RequestOptions): Promise<CertificateList> {
    return this.request<CertificateList>("GET", `/nodes/${encodeURIComponent(String(args.nodeId))}/certificates`, {
      query: undefined,
      body: undefined,
      responseKind: "json",
      options,
    })
  }

  async rotateNodeCertificate(args: { nodeId: string; body: CertificateRotation }, options?: RequestOptions): Promise<Certificate> {
    return this.request<Certificate>("POST", `/nodes/${encodeURIComponent(String(args.nodeId))}/certificates`, {
      query: undefined,
      body: args.body,
      responseKind: "json",
      options,
    })
  }

  async revokeNodeCertificate(args: { nodeId: string; fingerprint: string; query: { reason: string } }, options?: RequestOptions): Promise<void> {
    return this.request<void>("DELETE", `/nodes/${encodeURIComponent(String(args.nodeId))}/certificates/${encodeURIComponent(String(args.fingerprint))}`, {
      query: args.query,
      body: undefined,
      responseKind: "void",
      options,
    })
  }

  async issueEnrollmentToken(args: { body: EnrollmentTokenRequest }, options?: RequestOptions): Promise<EnrollmentToken> {
    return this.request<EnrollmentToken>("POST", "/enrollment-tokens", {
      query: undefined,
      body: args.body,
      responseKind: "json",
      options,
    })
  }

  async withdrawEnrollmentToken(args: { label: string }, options?: RequestOptions): Promise<void> {
    return this.request<void>("DELETE", `/enrollment-tokens/${encodeURIComponent(String(args.label))}`, {
      query: undefined,
      body: undefined,
      responseKind: "void",
      options,
    })
  }

  async listRotationDue(args: { query?: { within_seconds?: number } } = {}, options?: RequestOptions): Promise<RotationDueList> {
    return this.request<RotationDueList>("GET", "/certificates/rotation-due", {
      query: args.query,
      body: undefined,
      responseKind: "json",
      options,
    })
  }
}

export function createWafApiClient(options?: WafApiClientOptions): WafApiClient {
  return new WafApiClient(options)
}
