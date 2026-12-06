import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { CONSOLE_DIR, readPinConfig } from './resolve-stx.ts'

interface OpenApiSchema {
  type?: string | string[]
  description?: string
  enum?: string[]
  required?: string[]
  properties?: Record<string, OpenApiSchema>
  additionalProperties?: boolean | OpenApiSchema
  items?: OpenApiSchema
  $ref?: string
  nullable?: boolean
  oneOf?: OpenApiSchema[]
  anyOf?: OpenApiSchema[]
}

interface OpenApiParameter {
  name: string
  in: 'path' | 'query' | 'header' | 'cookie'
  required?: boolean
  description?: string
  schema?: OpenApiSchema
}

interface OpenApiMediaType {
  schema?: OpenApiSchema
}

interface OpenApiOperation {
  operationId: string
  summary?: string
  description?: string
  parameters?: OpenApiParameter[]
  requestBody?: {
    required?: boolean
    content?: Record<string, OpenApiMediaType>
  }
  responses?: Record<
    string,
    {
      description?: string
      content?: Record<string, OpenApiMediaType>
    }
  >
}

interface OpenApiSpec {
  openapi: string
  info: { title: string; version: string }
  servers?: Array<{ url: string }>
  components?: {
    schemas?: Record<string, OpenApiSchema>
  }
  paths: Record<string, Record<string, OpenApiOperation>>
}

function refName(ref: string): string {
  const parts = ref.split('/')
  return parts[parts.length - 1] || 'unknown'
}

function toTsType(schema: OpenApiSchema | undefined, indent = 0): string {
  if (!schema) return 'unknown'
  if (schema.$ref) return refName(schema.$ref)
  if (schema.oneOf && schema.oneOf.length > 0) {
    return schema.oneOf.map((s) => toTsType(s, indent)).join(' | ')
  }
  if (schema.anyOf && schema.anyOf.length > 0) {
    return schema.anyOf.map((s) => toTsType(s, indent)).join(' | ')
  }
  if (schema.enum && schema.enum.length > 0) {
    const union = schema.enum.map((v) => JSON.stringify(v)).join(' | ')
    return schema.nullable ? `${union} | null` : union
  }

  if (Array.isArray(schema.type)) {
    const parts = schema.type.map((t) => toTsType({ ...schema, type: t }, indent))
    return Array.from(new Set(parts)).join(' | ')
  }

  switch (schema.type) {
    case 'null':
      return 'null'
    case 'string':
      return 'string'
    case 'integer':
    case 'number':
      return 'number'
    case 'boolean':
      return 'boolean'
    case 'array': {
      const inner = toTsType(schema.items, indent)
      return inner.includes(' | ') ? `Array<${inner}>` : `${inner}[]`
    }
    case 'object': {
      const pad = '  '.repeat(indent)
      const innerPad = '  '.repeat(indent + 1)
      if (schema.properties && Object.keys(schema.properties).length > 0) {
        const requiredSet = new Set(schema.required ?? [])
        const lines = Object.entries(schema.properties).map(([key, prop]) => {
          const opt = requiredSet.has(key) ? '' : '?'
          const safeKey = /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(key) ? key : JSON.stringify(key)
          return `${innerPad}${safeKey}${opt}: ${toTsType(prop, indent + 1)}`
        })
        if (schema.additionalProperties && typeof schema.additionalProperties === 'object') {
          lines.push(`${innerPad}[key: string]: ${toTsType(schema.additionalProperties, indent + 1)}`)
        }
        return `{\n${lines.join('\n')}\n${pad}}`
      }
      if (schema.additionalProperties && typeof schema.additionalProperties === 'object') {
        return `Record<string, ${toTsType(schema.additionalProperties, indent)}>`
      }
      return 'Record<string, unknown>'
    }
    default:
      return 'unknown'
  }
}

function toCamelCase(input: string): string {
  return input.replace(/[-_]([a-zA-Z0-9])/g, (_, ch: string) => ch.toUpperCase())
}

function pickSuccessResponse(op: OpenApiOperation): {
  kind: 'json' | 'text' | 'void'
  tsType: string
} {
  const responses = op.responses ?? {}
  const successCode = Object.keys(responses)
    .filter((code) => /^2\d\d$/.test(code))
    .sort()[0]
  if (!successCode) return { kind: 'void', tsType: 'void' }
  if (successCode === '204') return { kind: 'void', tsType: 'void' }

  const resp = responses[successCode]
  const content = resp?.content
  if (!content) return { kind: 'void', tsType: 'void' }

  if (content['application/json']?.schema) {
    return { kind: 'json', tsType: toTsType(content['application/json'].schema, 1) }
  }
  const textMedia = Object.keys(content).find(
    (ct) => ct.startsWith('text/') || ct.includes('ndjson') || ct.includes('plain'),
  )
  if (textMedia) {
    return { kind: 'text', tsType: 'string' }
  }
  return { kind: 'void', tsType: 'void' }
}

function pickRequestBody(op: OpenApiOperation): {
  required: boolean
  tsType: string
  contentType: string
} | null {
  const body = op.requestBody
  if (!body?.content) return null
  if (body.content['application/json']?.schema) {
    return {
      required: body.required ?? true,
      tsType: toTsType(body.content['application/json'].schema, 1),
      contentType: 'application/json',
    }
  }
  const firstMedia = Object.keys(body.content)[0]
  if (!firstMedia) return null
  return {
    required: body.required ?? true,
    tsType: toTsType(body.content[firstMedia]?.schema, 1),
    contentType: firstMedia,
  }
}

export function generateClientSource(spec: OpenApiSpec): string {
  const lines: string[] = []
  lines.push('// AUTO-GENERATED FROM src/api-v1.json BY console/scripts/generate-client.ts.')
  lines.push('// Do not edit by hand. Run `bun run generate:client` inside console/.')
  lines.push('')
  lines.push(`export const API_VERSION_PREFIX = ${JSON.stringify(spec.servers?.[0]?.url ?? '/api/v1')} as const`)
  lines.push(`export const OPENAPI_VERSION = ${JSON.stringify(spec.openapi)} as const`)
  lines.push('')

  const schemas = spec.components?.schemas ?? {}
  for (const [name, schema] of Object.entries(schemas)) {
    const rendered = toTsType(schema, 0)
    if (rendered.startsWith('{')) {
      lines.push(`export interface ${name} ${rendered}`)
    }
    else {
      lines.push(`export type ${name} = ${rendered}`)
    }
    lines.push('')
  }

  lines.push(`export class WafApiError extends globalThis.Error {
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
  return encoded.length > 0 ? \`\${base}?\${encoded}\` : base
}
`)

  const operationNames: string[] = []
  const methodDefs: string[] = []

  const httpMethods = ['get', 'post', 'put', 'delete', 'patch']
  for (const [rawPath, pathItem] of Object.entries(spec.paths)) {
    for (const method of httpMethods) {
      const op = pathItem[method]
      if (!op || !op.operationId) continue
      operationNames.push(op.operationId)

      const params = op.parameters ?? []
      const pathParams = params.filter((p) => p.in === 'path')
      const queryParams = params.filter((p) => p.in === 'query')
      const reqBody = pickRequestBody(op)
      const success = pickSuccessResponse(op)

      const argFields: string[] = []
      const pathArgs: Array<{ raw: string; prop: string }> = []
      for (const p of pathParams) {
        const prop = toCamelCase(p.name)
        pathArgs.push({ raw: p.name, prop })
        argFields.push(`${prop}: ${toTsType(p.schema, 1)}`)
      }
      if (queryParams.length > 0) {
        const qFields = queryParams.map((q) => {
          const opt = q.required ? '' : '?'
          const safeKey = /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(q.name) ? q.name : JSON.stringify(q.name)
          return `${safeKey}${opt}: ${toTsType(q.schema, 2)}`
        })
        const queryRequired = queryParams.some((q) => q.required)
        argFields.push(`query${queryRequired ? '' : '?'}: { ${qFields.join('; ')} }`)
      }
      if (reqBody) {
        argFields.push(`body${reqBody.required ? '' : '?'}: ${reqBody.tsType}`)
      }

      const needsArgs = argFields.length > 0
      const allArgsOptional =
        pathParams.length === 0 &&
        !queryParams.some((q) => q.required) &&
        (!reqBody || !reqBody.required)

      let signature: string
      if (!needsArgs) {
        signature = `options?: RequestOptions`
      }
      else if (allArgsOptional) {
        signature = `args: { ${argFields.join('; ')} } = {}, options?: RequestOptions`
      }
      else {
        signature = `args: { ${argFields.join('; ')} }, options?: RequestOptions`
      }

      let pathExpr = JSON.stringify(rawPath)
      if (pathArgs.length > 0) {
        let tpl = rawPath
        for (const p of pathArgs) {
          tpl = tpl.replace(`{${p.raw}}`, `\${encodeURIComponent(String(args.${p.prop}))}`)
        }
        pathExpr = `\`${tpl}\``
      }

      const queryExpr = queryParams.length > 0 ? 'args.query' : 'undefined'
      const bodyExpr = reqBody ? 'args.body' : 'undefined'

      methodDefs.push(`  async ${op.operationId}(${signature}): Promise<${success.tsType}> {
    return this.request<${success.tsType}>(${JSON.stringify(method.toUpperCase())}, ${pathExpr}, {
      query: ${queryExpr},
      body: ${bodyExpr},
      responseKind: ${JSON.stringify(success.kind)},
      options,
    })
  }`)
    }
  }

  lines.push(`export const API_OPERATIONS = [`)
  for (const name of operationNames) {
    lines.push(`  ${JSON.stringify(name)},`)
  }
  lines.push(`] as const`)
  lines.push('')
  lines.push(`export type ApiOperationId = (typeof API_OPERATIONS)[number]`)
  lines.push('')

  lines.push(`export class WafApiClient {
  private readonly baseUrl: string
  private readonly token?: string
  private readonly fetchImpl: typeof fetch
  private readonly timeoutMs: number
  private readonly defaultHeaders: Record<string, string>
  private readonly onUnauthorized?: (error: WafApiError) => void

  constructor(options: WafApiClientOptions = {}) {
    this.baseUrl = (options.baseUrl ?? API_VERSION_PREFIX).replace(/\\/+$/, '')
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
    const url = appendQuery(\`\${this.baseUrl}\${path}\`, params.query)
    const headers: Record<string, string> = {
      Accept: params.responseKind === 'text' ? 'text/plain, application/x-ndjson, */*' : 'application/json',
      ...this.defaultHeaders,
      ...(params.options?.headers ?? {}),
    }
    if (this.token) {
      headers.Authorization = \`Bearer \${this.token}\`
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
          message: response.statusText || \`HTTP \${response.status}\`,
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

${methodDefs.join('\n\n')}
}

export function createWafApiClient(options?: WafApiClientOptions): WafApiClient {
  return new WafApiClient(options)
}
`)

  return lines.join('\n')
}

export function runGenerateClient(checkOnly: boolean): {
  changed: boolean
  outputPath: string
  operationCount: number
} {
  const pin = readPinConfig()
  const specPath = resolve(CONSOLE_DIR, pin.openapi.spec_path)
  const outputPath = resolve(CONSOLE_DIR, pin.openapi.generated_client_path)
  const spec = JSON.parse(readFileSync(specPath, 'utf8')) as OpenApiSpec
  const generated = generateClientSource(spec)
  const operationCount = Object.values(spec.paths).reduce((acc, item) => {
    return acc + Object.values(item).filter((op) => Boolean(op?.operationId)).length
  }, 0)

  const existing = existsSync(outputPath) ? readFileSync(outputPath, 'utf8') : ''
  const changed = existing !== generated

  if (checkOnly) {
    if (changed) {
      throw new Error(
        `Generated API client ${outputPath} is out of date with ${specPath}. Run 'bun run generate:client' inside console/.`,
      )
    }
    return { changed: false, outputPath, operationCount }
  }

  mkdirSync(dirname(outputPath), { recursive: true })
  writeFileSync(outputPath, generated, 'utf8')
  return { changed, outputPath, operationCount }
}

if (import.meta.main) {
  const checkOnly = process.argv.includes('--check')
  const result = runGenerateClient(checkOnly)
  console.log(
    `${checkOnly ? 'Verified' : 'Generated'} ${result.outputPath} (${result.operationCount} operations, changed=${result.changed})`,
  )
}
