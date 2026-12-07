# OWASP CRS 4.28.0 Deployment and Tuning

`zig-waf` runs unmodified OWASP Core Rule Set 4.28.0 with 100.00% FTW compatibility in both standard and multiphase (`tx.early_blocking=1`) execution modes.

## 1. Recommended Baseline Configuration

Load configuration files in strict order:

1. Engine baseline (`zig-waf.conf`: `SecRuleEngine`, body limits, audit redaction)
2. `crs-setup.conf` (paranoia level, anomaly thresholds, early blocking)
3. Pre-CRS exclusions (`REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf`)
4. CRS rules (`rules/*.conf` in lexical order)
5. Post-CRS exclusions (`RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf`)

Minimal production `crs-setup.conf` tuning snippet:

```apache
SecAction \
 "id:900000,\
  phase:1,\
  pass,\
  t:none,\
  nolog,\
  setvar:tx.blocking_paranoia_level=1,\
  setvar:tx.detection_paranoia_level=2,\
  setvar:tx.inbound_anomaly_score_threshold=5,\
  setvar:tx.outbound_anomaly_score_threshold=4,\
  setvar:tx.early_blocking=1"
```

Enabling `tx.early_blocking=1` evaluates anomaly thresholds at the end of phase 1 (request headers) as well as phase 2 (request body), stopping malicious header probes before spending CPU parsing large bodies.

## 2. Paranoia Levels and Progressive Hardening

- **PL1 (default)**: minimal false positives for public APIs and web apps.
- **PL2**: recommended for authentication, billing, and admin endpoints; run in `detection_paranoia_level=2` first to observe matches before raising `blocking_paranoia_level`.
- **PL3 / PL4**: high-assurance internal/regulated APIs; expect targeted per-field exclusions for rich-text, JSON, or GraphQL parameters.

## 3. Writing Safe False-Positive Exclusions

Always prefer the narrowest exclusion scope:

1. **Best**: exclude one parameter from one rule on one path at runtime:
   ```apache
   SecRule REQUEST_FILENAME "@beginsWith /api/v1/posts" \
     "id:100100,phase:1,pass,nolog,ctl:ruleRemoveTargetById=941100;ARGS:markdown_body"
   ```
2. **Good**: exclude one parameter from a rule globally after CRS loads:
   ```apache
   SecRuleUpdateTargetById 942100 "!ARGS:search_filter"
   ```
3. **Last resort**: disable a single rule ID for a specific route:
   ```apache
   SecRule REQUEST_FILENAME "@streq /webhooks/stripe" \
     "id:100101,phase:1,pass,nolog,ctl:ruleRemoveById=920420"
   ```

Never disable entire rule groups (`942xxx`, `941xxx`) or set `SecRuleEngine Off` for a false positive on a single field.

## 4. Body Processors and Resource Limits

Bound untrusted request bodies explicitly:

```apache
SecRequestBodyAccess On
SecRequestBodyLimit 13107200
SecRequestBodyNoFilesLimit 131072
SecRequestBodyLimitAction Reject
SecArgumentsLimit 1000
SecRequestBodyJsonDepthLimit 64
```

Remember that `JSON`, `XML`, and `MULTIPART` body processors populate structured variables (`ARGS`, `XML`, `FILES*`) and intentionally isolate `REQUEST_BODY` unless a rule enables `ctl:forceRequestBodyVariable=On`.

## 5. CI Regression Gating

Keep a repository of benign application requests and expected attack payloads and run them on every rule change:

```bash
zig-waf validate /etc/zig-waf/rules.conf
zig-waf test /etc/zig-waf/rules.conf POST /api/v1/login '{"user":"alice"}' application/json
zig-waf test /etc/zig-waf/rules.conf GET "/search?q=' OR 1=1--"
```

For full CRS engine verification against the pinned CRS 4.28.0 FTW corpus, see [docs/crs-4.28-compatibility.md](crs-4.28-compatibility.md).
