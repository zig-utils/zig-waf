import { describe, expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { CONSOLE_DIR, loadStx } from '../scripts/resolve-stx.ts'
import {
  parsePrometheusMetrics,
  summarizeDashboardMetrics,
  validateAlertRule,
  validateSilenceWindow,
  validateWebhookUrl,
} from '../src/lib/observability.ts'

describe('WAF-67 metrics, dashboards, alerts, and webhook management', () => {
  test('parses Prometheus metrics and computes throughput, block rate, p95/p99 latency, and hotspots', () => {
    const prom = [
      '# TYPE waf_requests_total counter',
      'waf_requests_total{action="allowed"} 950',
      'waf_requests_total{action="blocked"} 50',
      'waf_request_duration_ms_bucket{le="0.5"} 700',
      'waf_request_duration_ms_bucket{le="1.0"} 950',
      'waf_request_duration_ms_bucket{le="5.0"} 995',
      'waf_request_duration_ms_bucket{le="+Inf"} 1000',
      'waf_rule_matches_total{rule_id="942100"} 35',
      'waf_rule_matches_total{rule_id="941100"} 15',
      'waf_fleet_nodes_active 6',
      'waf_db_pool_in_use 4',
      'waf_db_pool_max 16',
    ].join('\n')

    const samples = parsePrometheusMetrics(prom)
    const summary = summarizeDashboardMetrics(samples)
    expect(summary.totalRequests).toBe(1000)
    expect(summary.blockedRequests).toBe(50)
    expect(summary.blockRatePercent).toBe(5)
    expect(summary.p95LatencyMs).toBe(1)
    expect(summary.p99LatencyMs).toBeGreaterThan(1)
    expect(summary.activeNodes).toBe(6)
    expect(summary.dbPoolInUse).toBe(4)
    expect(summary.ruleHotspots[0]).toEqual({ ruleId: '942100', hits: 35 })
  })

  test('validates alert rules, HTTPS webhooks, and bounded silences', () => {
    expect(validateWebhookUrl('https://hooks.example/waf')).toBeNull()
    expect(validateWebhookUrl('http://hooks.example/waf')).not.toBeNull()
    expect(validateWebhookUrl('https://user:pass@hooks.example/waf')).not.toBeNull()

    expect(
      validateAlertRule({
        name: 'high-block-rate',
        metric: 'waf_requests_total',
        threshold: 100,
        windowSeconds: 300,
        webhookUrl: 'https://hooks.example/waf',
        channelName: 'secops',
      }),
    ).toEqual([])

    expect(
      validateSilenceWindow({
        alertName: 'high-block-rate',
        durationMinutes: 60,
        reason: 'Scheduled penetration test window',
      }),
    ).toEqual([])
    expect(
      validateSilenceWindow({ alertName: 'high-block-rate', durationMinutes: 0, reason: 'bad' }).length,
    ).toBeGreaterThan(0)
  })

  test('MetricsDashboard and AlertsManager STX components compile cleanly', async () => {
    const { mod: stx } = await loadStx()
    const mPath = join(CONSOLE_DIR, 'src/components/observability/MetricsDashboard.stx')
    const mHtml = await stx.processDirectives(
      readFileSync(mPath, 'utf8').replace(/^\s*<script\s+server>[\s\S]*?<\/script>\s*/i, ''),
      { totalRequests: 1000, blockedRequests: 50, blockRatePercent: 5, p99LatencyMs: 4.5, activeNodes: 6, dbPoolInUse: 4, dbPoolMax: 16, ruleHotspots: [{ ruleId: '942100', hits: 35 }] },
      mPath,
      {} as never,
      new Set<string>(),
    )
    expect(mHtml).toContain('942100')
    expect(mHtml).toContain('4.5 ms')

    const aPath = join(CONSOLE_DIR, 'src/components/observability/AlertsManager.stx')
    const aHtml = await stx.processDirectives(
      readFileSync(aPath, 'utf8').replace(/^\s*<script\s+server>[\s\S]*?<\/script>\s*/i, ''),
      { alerts: [{ name: 'sqli-spike', metric: 'waf_requests_total', threshold: 50, silenced: false }], failingChannels: [{ name: 'pager', lastError: '503', retries: 3 }] },
      aPath,
      {} as never,
      new Set<string>(),
    )
    expect(aHtml).toContain('sqli-spike')
    expect(aHtml).toContain('failing delivery')
  })
})
