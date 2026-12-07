# Fleet Operations, Incident Recovery, and Storage Sizing

This guide covers running `zig-waf` at fleet scale (1 to 1,000+ edge nodes) while keeping the request path strictly independent of UI, PostgreSQL, and control-plane availability.

## 1. Architectural Separation (Blast-Radius Boundary)

- **Data plane (`zig-wafd` / embedded connector)**: compiles rules into an immutable `waf.Runtime` generation, inspects HTTP traffic in-process, emits metrics via `/metrics`, and spools audit batches locally with zstd compression. It never queries PostgreSQL or calls the console UI on the request path.
- **Control plane (`src/fleet.zig`, `src/api.zig`, PostgreSQL)**: manages node enrollment, mTLS CA certificates, signed rule bundle publication, audit ingestion, saved searches, and alert routing.
- **Failure invariant**: if PostgreSQL or the control plane goes offline completely, every edge node continues enforcing its last-known-good compiled generation with zero latency impact and buffers compressed audit batches up to its configured local spool cap.

## 2. Node Enrollment and mTLS Rotation

1. Issue a short-lived one-time enrollment token via `POST /api/v1/nodes/enroll-tokens` (admin role).
2. The edge node submits its Ed25519 public key and CSR metadata (`src/mtls_ca.zig`); the CA issues a leaf certificate scoped to that node ID.
3. Rotate node certificates before 50% of lifetime elapses; keep both active and previous CA roots trusted during CA rollover windows.
4. Revoke compromised nodes immediately via the control plane revocation list (`DELETE /api/v1/nodes/{id}`), preventing further policy fetches or audit uploads.

## 3. Policy Rollout and Atomic Reloads

1. Validate candidate rule bundles in CI (`zig-waf validate` + `zig-wafd --check`).
2. Promote to canary ring (`1%` to `5%` of nodes) in `DetectionOnly` or `On` mode and watch `waf_interventions_total`, `waf_body_processor_errors_total`, and `/readyz` (`generation`, `reload_failures`).
3. Roll out progressively across rings (`10% -> 50% -> 100%`).
4. Each node swaps generations atomically via `waf.Runtime.reload`; in-flight transactions complete on their pinned generation and retired generations reclaim immediately once active count reaches 0.

## 4. Incident Recovery Playbooks

### Playbook A: Bad Rule Deployment Causing False Positives

1. Check `/metrics` (`waf_interventions_total` spike) and audit events by top `rule_id`.
2. Immediately roll back to the previous rule bundle revision:
   - Control plane: re-publish prior bundle version to affected ring.
   - Helm: `helm -n zig-waf rollback zig-waf <PREV_REV> --wait`.
   - systemd: restore prior `/etc/zig-waf/rules.conf` and `sudo systemctl reload zig-wafd`.
3. Verify `/readyz` reports the restored generation and `reload_failures: 0`.
4. Capture the offending request as a regression fixture for `zig-waf replay` before re-deploying a fix.

### Playbook B: Control Plane or PostgreSQL Outage

1. Confirm data-plane nodes are unaffected (`GET /healthz` and `GET /readyz` remain `200 OK`).
2. Monitor local node zstd spool utilization; if outage exceeds local spool budget, nodes drop oldest spooled audit records deterministically rather than blocking requests.
3. Restore PostgreSQL following [docs/postgres-operations.md](postgres-operations.md) (PITR / `pg_restore` drill).
4. Once control plane returns, nodes drain queued compressed audit batches with backoff and resume normal heartbeats.

### Playbook C: Compromised API Token or Edge Node

1. Revoke the token (`DELETE /api/v1/auth/tokens/{name}`) or node certificate immediately.
2. Audit control-plane mutations in the immutable `audit_events` log.
3. Rotate signing/enrollment secrets and re-enroll affected nodes with fresh keypairs.

## 5. Storage Sizing Guide

### Edge Node Memory and Disk

| Component | Baseline | Sizing Formula |
|---|---|---|
| Engine + OWASP CRS 4.28.0 compiled plan | ~18 to 30 MiB RSS | Fixed per active generation; budget 2x during atomic reload (`~60 MiB`) |
| Per-worker transaction arena | ~64 to 256 KiB | `workers * 256 KiB` (plus bounded request body limit when buffering) |
| LMDB persistent store (`SecDataDir`) | 64 MiB default map | Size to `expected_active_ip_keys * 2 KiB * 2` |
| Local zstd audit spool | 256 MiB to 2 GiB | `peak_blocked_rps * avg_event_bytes_compressed (~350 B) * outage_buffer_seconds` |

### Control Plane PostgreSQL Sizing

Assuming an average compressed JSON audit event of ~1.2 KiB in PostgreSQL (including indexes and GIN/B-tree overhead):

| Fleet Size | Peak Security Events/sec (fleet total) | Daily Storage (30d retention) | Recommended PostgreSQL Allocation |
|---|---|---|---|
| 10 nodes | 50 events/s | ~5.2 GiB/day (~155 GiB / 30d) | 4 vCPU, 16 GiB RAM, 500 GiB NVMe, daily partitions |
| 100 nodes | 500 events/s | ~52 GiB/day (~1.5 TiB / 30d) | 8 vCPU, 32 GiB RAM, 3 TiB NVMe, daily partitions + pg_partman |
| 1,000 nodes | 5,000 events/s | ~520 GiB/day (~15.5 TiB / 30d) | 16 to 32 vCPU, 64 to 128 GiB RAM, hourly/daily partitions, separate WAL NVMe, object-store archival after 7d |

For detailed partitioning, autovacuum, backup, and restore verification procedures, see [docs/postgres-operations.md](postgres-operations.md) and [docs/fleet-storage.md](fleet-storage.md).
