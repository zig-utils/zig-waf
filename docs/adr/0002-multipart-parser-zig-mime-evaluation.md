# ADR 0002: Evaluation of zig-mime for HTTP multipart/form-data parsing

- Status: Accepted (Keep current `src/multipart.zig`; do not switch until upstream gaps close)
- Date: 2026-12-06
- Issue: [Guardian P9.10](https://github.com/zig-utils/zig-waf/issues/78)
- Upstream gap issue: [zig-utils/zig-mime#9](https://github.com/zig-utils/zig-mime/issues/9)

## Context

Guardian runs three consumers of MIME/multipart parsing: the mail server, `zig-anti-virus` (`zav`), and `zig-waf`. Mail and anti-virus scanners intentionally use a tolerant streaming MIME parser (`zig-mime`) so obfuscated attachments cannot hide from inspection. A web application firewall has the opposite requirement on strictness: HTTP `multipart/form-data` (RFC 7578) parsing must flag every ModSecurity 3.0.16 / Coraza 3.7.0 / OWASP CRS 4.28.0 evasion anomaly (`MULTIPART_STRICT_ERROR` and its component flags) and preserve verbatim raw part header lines (`MULTIPART_PART_HEADERS`).

Under the identical-evidence rule for P9.10, we prototyped a `zig-mime` v0.1.0 adapter in `src/multipart_zigmime.zig` behind the optional build flag `-Dzigmime-multipart` (leaving default builds byte-identical and lazy-fetching `zig-mime` only when enabled) and ran the full test suites against both parsers.

## Measured Evidence

| Suite | Native `src/multipart.zig` (`-Dzigmime-multipart=false`) | Prototype `zig-mime` v0.1.0 (`-Dzigmime-multipart=true`) |
|---|---|---|
| OWASP CRS 4.28.0 FTW (`5003` tests, `REQUEST-922-MULTIPART-ATTACK` included) | **5003 / 5003 (100.00%, 0 failures)** | **4999 / 5003 (99.92%, 4 failures)** on `922130-1`, `922130-2`, `922130-4`, `922130-7` |
| `zig-waf` engine, STS, ModSecurity 3.0.16, and Coraza 3.7.0 suites (`zig build test`) | **505 / 505 pass (0 failures)** | **504 / 505 pass (1 failure)** on `engine.test.multipart anomalies are reported as flags a rule can act on` |

## Strictness Flag Comparison

| ModSecurity / CRS Variable | Native `src/multipart.zig` | `zig-mime` v0.1.0 (`Walker` + `DiagnosticKind`) | Gap Summary |
|---|---|---|---|
| `MULTIPART_STRICT_ERROR` | Computed as logical OR of all 8 anomaly flags plus missing/invalid boundary | Only triggered via coarse diagnostics (`missing_close_delimiter`, `boundary_invalid`, etc.) | Misses 7 of 8 evasion classes below. |
| `MULTIPART_BOUNDARY_QUOTED` | Detected in `boundaryWithAnomalies` | Not reported | `zig-mime` silently unquotes `boundary="..."` per RFC 2046. |
| `MULTIPART_BOUNDARY_WHITESPACE` | Detected in `boundaryWithAnomalies` | Not reported | `zig-mime` silently trims whitespace around boundary parameters. |
| `MULTIPART_LF_LINE` | Detected in `scanAnomalies` | Not reported | `zig-mime` tolerates bare LF line endings without a diagnostic. |
| `MULTIPART_CRLF_LF_LINES` | Detected in `scanAnomalies` | Not reported | `zig-mime` does not track mixed CRLF and bare-LF endings. |
| `MULTIPART_INVALID_HEADER_FOLDING` | Detected via `headersUseFolding` | Not reported | `zig-mime` unfolds obsolete RFC 5322 header folding in place before invoking the sink. |
| `MULTIPART_INVALID_QUOTING` | Detected in `scanAnomalies` | Not reported | `zig-mime` tolerates unclosed quotes in parameter lists. |
| `MULTIPART_INVALID_PART` | Detected on unterminated / malformed part | Partial (`missing_close_delimiter`, `boundary_suffix`, `part_after_close`) | `zig-mime` reopens after close delimiter and accepts prefix delimiters for mail compatibility. |
| `MULTIPART_UNMATCHED_BOUNDARY` | Detected in `scanAnomalies` | Not reported | `zig-mime` does not flag boundary-like strings inside part bodies. |
| `MULTIPART_PART_HEADERS` (verbatim raw lines) | Zero-copy slices from original body (`Part.rawHeaderLines`) | Normalized unfolded `Headers.block` | Drops/rewrites invalid part header lines, breaking CRS rule `922130` (4 FTW failures). |
| `Content-Disposition` `name` parameter | Parsed directly (`Part.name`) | `Part.name` is `Content-Type` `name=`, not `Content-Disposition` `name=` | Requires secondary header parameter parsing in the WAF adapter. |

## Decision

**Keep `src/multipart.zig` as the production multipart body processor in `zig-waf`.**

Do not switch to `zig-mime` unless and until [zig-utils/zig-mime#9](https://github.com/zig-utils/zig-mime/issues/9) adds strict HTTP `multipart/form-data` diagnostics and verbatim raw part header preservation, and re-running `-Dzigmime-multipart=true` achieves identical 5003/5003 CRS 4.28.0 FTW and 100% anomaly-flag parity with no allocation or latency regression.

The evaluation prototype remains available behind `-Dzigmime-multipart=true` (zero footprint in default builds) so parity can be re-verified in one command whenever `zig-mime` adds those diagnostics.
