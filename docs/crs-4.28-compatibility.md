# OWASP CRS 4.28.0 FTW and Multiphase Compatibility

`zig-waf` compiles the unmodified pinned OWASP CRS 4.28.0 ruleset (`coreruleset/coreruleset` commit `55b09f5acfd16413e7b31041100711ceb7adc89c`, 30 files, 794 directives, 703 rules) and runs the full 5,003-test FTW regression suite in both standard mode and multiphase (`tx.early_blocking=1`) mode.

## Results

| Suite | Mode | Total | Passed | Failed | Skipped | Pass Rate |
|---|---|---:|---:|---:|---:|---:|
| OWASP CRS 4.28.0 FTW (`323` YAML files) | Standard | 5003 | 5003 | 0 | 0 | 100.00% |
| OWASP CRS 4.28.0 FTW (`323` YAML files) | Multiphase (`early_blocking=1`) | 5003 | 5003 | 0 | 0 | 100.00% |
| Offline CRS FTW regression (`tests/crs_ftw_suite.zig`) | `zig build test` | 4 | 4 | 0 | 0 | 100.00% |

## Documented Upstream Harness Exceptions

Only 5 tests out of 5,003 use overrides in [compatibility/crs-4.28-overrides.yaml](../compatibility/crs-4.28-overrides.yaml). Zero tests are skipped; every override asserts a concrete expectation and corresponds directly to an upstream CRS `httpd-overrides.yaml`, `nginx-overrides.yaml`, or `coraza-overrides.yaml` exception:

| Rule-Test | Upstream Reference | Reason |
|---|---|---|
| `920181-1` | `nginx-overrides.yaml` | Apache strips `Content-Length` when `Transfer-Encoding: chunked` is present; `zig-waf` preserves both headers and fires `920181`. |
| `920360-1` | `httpd-overrides.yaml` | Requires `ARG_NAME_LENGTH` to be set (unset in CRS `tests/docker-compose.yml`). |
| `920380-1` | `httpd-overrides.yaml` | Requires `MAX_NUM_ARGS` to be set (unset in CRS `tests/docker-compose.yml`). |
| `920430-8` | `nginx-overrides.yaml`, `coraza-overrides.yaml` | `HTTP/4.0` is rejected at protocol validation before WAF phase evaluation. |
| `920620-1` | `nginx-overrides.yaml` | Apache concatenates duplicate `Content-Type` headers; `zig-waf` (like nginx) preserves separate headers and fires `920620`. |

## Running Locally

```bash
# Export the pinned CRS 4.28.0 FTW YAML suite with the documented overrides
bun tools/crs_ftw_export.ts ../owasp-crs/tests/regression/tests /tmp/crs-ftw-suite.json compatibility/crs-4.28-overrides.yaml

# Run standard FTW suite (strict regression gate)
zig build test-crs-ftw -Doptimize=ReleaseFast \
  -Dcrs-ftw-suite=/tmp/crs-ftw-suite.json \
  -Dcrs-ftw-crs=../owasp-crs \
  -Dcrs-ftw-strict=true

# Run multiphase FTW suite (strict regression gate)
zig build test-crs-ftw -Doptimize=ReleaseFast \
  -Dcrs-ftw-suite=/tmp/crs-ftw-suite.json \
  -Dcrs-ftw-crs=../owasp-crs \
  -Dcrs-ftw-multiphase=true \
  -Dcrs-ftw-strict=true
```
