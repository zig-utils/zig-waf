#!/usr/bin/env bun
/**
 * Export OWASP CRS FTW regression YAML test suites (and optional override YAML)
 * to deterministic JSON for `tools/crs_ftw.zig`.
 *
 * Uses Bun's native YAML 1.2 parser so every single escape sequence, chomped
 * block scalar, and quoted attack payload in CRS 4.28.0 is preserved verbatim.
 *
 * Usage:
 *   bun tools/crs_ftw_export.ts <crs-tests-dir> <output-json> [overrides-yaml]
 */
import { readdirSync, readFileSync, statSync, writeFileSync } from "fs";
import { join, relative } from "path";

interface HeaderKV {
  name: string;
  value: string;
}

interface ExportStage {
  method: string;
  uri: string;
  version: string;
  dest_addr: string;
  port: number;
  headers: HeaderKV[];
  data: string | null;
  encoded_request: string | null;
  autocomplete_headers: boolean;
  expect_ids: number[];
  no_expect_ids: number[];
  match_regex: string | null;
  no_match_regex: string | null;
  status: number | null;
  expect_error: boolean;
}

interface ExportTest {
  file: string;
  rule_id: number;
  test_id: number;
  desc: string;
  stages: ExportStage[];
}

interface ExportOverride {
  rule_id: number;
  test_ids: number[];
  reason: string;
  skip: boolean;
  status: number | null;
  expect_ids: number[] | null;
  no_expect_ids: number[] | null;
}

function walkYaml(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir).sort()) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      out.push(...walkYaml(full));
    } else if (entry.endsWith(".yaml") || entry.endsWith(".yml")) {
      out.push(full);
    }
  }
  return out;
}

function toStringValue(v: unknown): string {
  if (v === null || v === undefined) return "";
  if (typeof v === "string") return v;
  return String(v);
}

function toNumberList(v: unknown): number[] {
  if (!Array.isArray(v)) return [];
  return v.map((x) => Number(x)).filter((n) => Number.isFinite(n));
}

const args = process.argv.slice(2);
if (args.length < 2) {
  console.error("Usage: bun tools/crs_ftw_export.ts <crs-tests-dir> <output-json> [overrides-yaml]");
  process.exit(2);
}

const testsDir = args[0]!;
const outputJson = args[1]!;
const overridesPath = args[2];

const yamlFiles = walkYaml(testsDir);
const tests: ExportTest[] = [];

for (const file of yamlFiles) {
  const rel = relative(testsDir, file);
  const raw = readFileSync(file, "utf8");
  const doc = Bun.YAML.parse(raw) as any;
  if (!doc || !Array.isArray(doc.tests)) continue;
  const ruleId = Number(doc.rule_id ?? 0);

  for (const t of doc.tests) {
    const testId = Number(t.test_id ?? 0);
    const desc = typeof t.desc === "string" ? t.desc : "";
    const stages: ExportStage[] = [];

    for (const s of t.stages ?? []) {
      const inp = s?.input ?? {};
      const out = s?.output ?? {};
      const log = out?.log ?? {};

      const headers: HeaderKV[] = [];
      if (inp.headers && typeof inp.headers === "object") {
        for (const [k, v] of Object.entries(inp.headers)) {
          headers.push({ name: k, value: toStringValue(v) });
        }
      }

      let data: string | null = null;
      if (typeof inp.data === "string") {
        data = inp.data;
      } else if (Array.isArray(inp.data)) {
        data = inp.data.map(toStringValue).join("\r\n");
      } else if (inp.data !== undefined && inp.data !== null) {
        data = String(inp.data);
      }

      let status: number | null = null;
      if (typeof out.status === "number") {
        status = out.status;
      } else if (Array.isArray(out.status) && out.status.length > 0) {
        status = Number(out.status[0]);
      }

      stages.push({
        method: typeof inp.method === "string" ? inp.method : "GET",
        uri: typeof inp.uri === "string" ? inp.uri : "/",
        version: typeof inp.version === "string" ? inp.version : "HTTP/1.1",
        dest_addr: typeof inp.dest_addr === "string" ? inp.dest_addr : "127.0.0.1",
        port: typeof inp.port === "number" ? inp.port : 80,
        headers,
        data,
        encoded_request: typeof inp.encoded_request === "string" ? inp.encoded_request : null,
        autocomplete_headers: inp.autocomplete_headers !== false,
        expect_ids: toNumberList(log.expect_ids),
        no_expect_ids: toNumberList(log.no_expect_ids),
        match_regex: typeof log.match_regex === "string" ? log.match_regex : null,
        no_match_regex: typeof log.no_match_regex === "string" ? log.no_match_regex : null,
        status,
        expect_error: Boolean(out.expect_error),
      });
    }

    tests.push({ file: rel, rule_id: ruleId, test_id: testId, desc, stages });
  }
}

const overrides: ExportOverride[] = [];
if (overridesPath) {
  const ovDoc = Bun.YAML.parse(readFileSync(overridesPath, "utf8")) as any;
  for (const ov of ovDoc?.test_overrides ?? []) {
    const out = ov.output ?? {};
    const log = out.log ?? {};
    overrides.push({
      rule_id: Number(ov.rule_id),
      test_ids: toNumberList(ov.test_ids),
      reason: String(ov.reason ?? ""),
      skip: ov.output === undefined || Boolean(ov.skip),
      status: typeof out.status === "number" ? out.status : null,
      expect_ids: Array.isArray(log.expect_ids) ? toNumberList(log.expect_ids) : null,
      no_expect_ids: Array.isArray(log.no_expect_ids) ? toNumberList(log.no_expect_ids) : null,
    });
  }
}

writeFileSync(outputJson, JSON.stringify({ tests, overrides }));
console.log(`exported ${tests.length} tests (${overrides.length} overrides) from ${yamlFiles.length} YAML files to ${outputJson}`);
