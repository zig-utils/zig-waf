# Guardian `@inspectFile guardian` Operator

When built with `-Dguardian`, `zig-waf` links `zig-anti-virus` (`zav`) directly
in process so multipart uploads can be scanned at the HTTP edge without an
external daemon round trip.

## Build option and byte-identical default guarantee

- Default builds (`zig build`, `zig build test`) do not evaluate the lazy `zav`
  dependency in `build.zig.zon` and produce byte-identical artifacts.
- Opt-in builds (`zig build guardian-test -Dguardian` or importing the
  `guardian` module with `-Dguardian`) compile `src/guardian_inspect.zig`
  against `zav`.

## Example CRS-compatible SecLang rule

```seclang
SecRuleEngine On
SecRequestBodyAccess On

# Inspect spooled multipart upload files with Guardian (zav) in process.
SecRule FILES_TMPNAMES "@inspectFile guardian" \
    "id:900810,\
    phase:2,\
    deny,\
    status:403,\
    t:none,\
    log,\
    msg:'Malware detected in uploaded file by Guardian',\
    tag:'attack-malware',\
    tag:'guardian-zav',\
    severity:'CRITICAL'"
```

Connectors that pass raw in-memory file bytes rather than a spooled file path
can use `@inspectFile guardian:buffer`.

## Resource budgets and unavailability accounting

`GuardianInspector.Config` enforces explicit per-scan bounds:

- `max_file_bytes` (default 16 MiB): files or buffers exceeding this limit are
  not scanned and return `waf.plugin.Outcome.unavailable`.
- `max_scan_bytes` (default 32 MiB): caps archive and container layer extraction.
- `max_scan_ns` (default 250 ms): bounds wall-clock scan time per inspection.

Returning `.unavailable` never silently treats an unscanned file as clean:
`Transaction.pluginUnavailableCount()` and `GuardianInspector.stats()` count
every budget-exceeded or failed inspection so operators can alert or fail closed
according to site policy.

## Zero-pause database reloads

`GuardianInspector.reload(db_path)` delegates to `zav.capi.core.EngineHandle.reload`,
swapping the immutable read-only `.zavdb` snapshot atomically. Per-thread
scratch pipelines refresh on the next scan without pausing in-flight requests.
