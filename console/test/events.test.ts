import { describe, expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { CONSOLE_DIR, loadStx } from '../scripts/resolve-stx.ts'
import {
  computeReconnectDelayMs,
  correlateEvents,
  createLiveStreamState,
  filterSecurityEvents,
  groupMatchesByPhase,
  ingestLiveEvent,
  parseSseChunk,
  redactHttpMessage,
  toggleStreamPause,
} from '../src/lib/events.ts'

describe('WAF-65 live security event stream and transaction detail', () => {
  test('SSE chunk parser handles partial frames, keepalives, retry hints, and multiline data', () => {
    const part1 = ': keepalive\n\nid: evt-1\nevent: waf.event\nretry: 2500\ndata: {"id":"evt-1"}\n\nid: evt-2\ndata: {"id":'
    const res1 = parseSseChunk('', part1)
    expect(res1.frames).toHaveLength(1)
    expect(res1.frames[0]).toEqual({
      id: 'evt-1',
      event: 'waf.event',
      data: '{"id":"evt-1"}',
      retryMs: 2500,
    })

    const res2 = parseSseChunk(res1.remainder, '"evt-2"}\n\n')
    expect(res2.frames).toHaveLength(1)
    expect(res2.frames[0]?.id).toBe('evt-2')
    expect(res2.frames[0]?.data).toBe('{"id":"evt-2"}')
    expect(res2.remainder).toBe('')

    expect(computeReconnectDelayMs(0)).toBe(1000)
    expect(computeReconnectDelayMs(3)).toBe(8000)
    expect(computeReconnectDelayMs(9)).toBe(30_000)
  })

  test('live stream supports pause buffering, resume flush, filtering, phase grouping, and correlation', () => {
    let stream = createLiveStreamState(10)
    const ev1 = {
      id: 'e1',
      transactionId: 'tx-99',
      nodeId: 'edge-01',
      occurredAt: '2026-12-06T20:00:00Z',
      action: 'blocked',
      severity: 'critical' as const,
      anomalyScore: 15,
      method: 'POST',
      uri: '/api/login',
      clientIp: '198.51.100.10',
      ruleId: 942100,
      matchedRules: [
        { ruleId: 942100, phase: 2 as const, severity: 'critical' as const, message: 'SQLi detected', matchedVariable: 'ARGS:user', matchedValue: "' OR 1=1--" },
        { ruleId: 920350, phase: 1 as const, severity: 'warning' as const, message: 'Numeric Host header', matchedVariable: 'REQUEST_HEADERS:Host', matchedValue: '198.51.100.1' },
      ],
    }
    const ev2 = {
      id: 'e2',
      transactionId: 'tx-99',
      nodeId: 'edge-01',
      occurredAt: '2026-12-06T20:00:01Z',
      action: 'logged',
      severity: 'warning' as const,
      anomalyScore: 5,
      method: 'GET',
      uri: '/api/profile',
      clientIp: '198.51.100.10',
      ruleId: 941100,
    }

    stream = ingestLiveEvent(stream, ev1, 'sse-1')
    expect(stream.events).toHaveLength(1)
    expect(stream.lastEventId).toBe('sse-1')

    stream = toggleStreamPause(stream)
    stream = ingestLiveEvent(stream, ev2, 'sse-2')
    expect(stream.events).toHaveLength(1)
    expect(stream.bufferedWhilePaused).toHaveLength(1)

    stream = toggleStreamPause(stream)
    expect(stream.events).toHaveLength(2)
    expect(stream.bufferedWhilePaused).toHaveLength(0)

    expect(filterSecurityEvents(stream.events, { ruleId: 942100 })).toHaveLength(1)
    expect(filterSecurityEvents(stream.events, { severity: 'warning', query: 'profile' })).toHaveLength(1)

    const phases = groupMatchesByPhase(ev1.matchedRules!)
    expect(phases.map((p) => p.phase)).toEqual([1, 2])
    expect(correlateEvents(ev1, stream.events).map((e) => e.id)).toEqual(['e2'])
  })

  test('redacts sensitive HTTP headers and body secrets before rendering transaction detail', () => {
    const safe = redactHttpMessage({
      method: 'POST',
      uri: '/api/auth',
      headers: {
        Authorization: 'Bearer topsecret-jwt',
        Cookie: 'waf_session=xyz',
        'Content-Type': 'application/json',
      },
      bodyExcerpt: '{"email":"ops@example.com","password":"my-password-123","api_key":"k_secret"}',
    })
    expect(safe.headers.Authorization).toBe('[REDACTED]')
    expect(safe.headers.Cookie).toBe('[REDACTED]')
    expect(safe.headers['Content-Type']).toBe('application/json')
    expect(safe.bodyExcerpt).not.toContain('my-password-123')
    expect(safe.bodyExcerpt).not.toContain('k_secret')
    expect(safe.bodyExcerpt).toContain('ops@example.com')
  })

  test('live event, transaction detail, and fleet STX components compile cleanly through @stacksjs/stx', async () => {
    const { mod: stx } = await loadStx()

    const streamPath = join(CONSOLE_DIR, 'src/components/events/LiveEventStream.stx')
    const streamOut = await stx.processDirectives(
      readFileSync(streamPath, 'utf8'),
      {
        connected: true,
        paused: false,
        events: [
          {
            occurredAt: '2026-12-06T20:00:00Z',
            nodeId: 'edge-01',
            severity: 'critical',
            ruleId: 942100,
            anomalyScore: 15,
            action: 'blocked',
            method: 'POST',
            uri: '/api/login',
            clientIp: '198.51.100.10',
          },
        ],
      },
      streamPath,
      {} as never,
      new Set<string>(),
    )
    expect(streamOut).toContain('Streaming')
    expect(streamOut).toContain('942100')

    const txPath = join(CONSOLE_DIR, 'src/components/events/TransactionDetail.stx')
    const txOut = await stx.processDirectives(
      readFileSync(txPath, 'utf8'),
      {
        transactionId: 'tx-99',
        nodeId: 'edge-01',
        method: 'POST',
        uri: '/api/login',
        anomalyScore: 15,
        severity: 'critical',
        nodeAuditRef: 'audit/20261206/tx-99.json',
        phases: [
          {
            phase: 2,
            label: 'Phase 2: Request body',
            rules: [{ ruleId: 942100, matchedVariable: 'ARGS:user', message: 'SQLi detected' }],
          },
        ],
      },
      txPath,
      {} as never,
      new Set<string>(),
    )
    expect(txOut).toContain('Phase 2: Request body')
    expect(txOut).toContain('audit/20261206/tx-99.json')

    const fleetPath = join(CONSOLE_DIR, 'src/components/fleet/FleetOverview.stx')
    const fleetOut = await stx.processDirectives(
      readFileSync(fleetPath, 'utf8'),
      {
        activeCount: 1,
        retiredCount: 0,
        nodes: [{ node_id: 'edge-01', hostname: 'edge-01.example', version: '0.0.3', status: 'active', last_seen_at: '2026-12-06T20:00:00Z' }],
      },
      fleetPath,
      {} as never,
      new Set<string>(),
    )
    expect(fleetOut).toContain('edge-01.example')
  })
})
