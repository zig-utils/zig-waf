# Packaging, Deployment, Verification, and Upgrades

This document covers every supported distribution artifact for `zig-waf`, how to verify checksums, signatures, and SBOMs, and how to perform zero-downtime upgrades and rollbacks.

## 1. Release Artifacts

Each tagged release (`v*`) builds native artifacts on matching architecture runners (never cross-linked against foreign static archives):

| Target | Archive | Contents |
|---|---|---|
| Linux `x86_64` | `zig-waf-x86_64-linux.tar.gz` | `bin/zig-waf`, `bin/zig-wafd`, `lib/libzig-waf.a`, `lib/libzig-waf.so`, `include/zig_waf.h`, `lib/pkgconfig/zig-waf.pc`, `share/zig-waf/sbom.cdx.json`, `share/zig-waf/systemd/*` |
| Linux `aarch64` | `zig-waf-aarch64-linux.tar.gz` | Same layout for ARM64 Linux |
| macOS `x86_64` | `zig-waf-x86_64-macos.tar.gz` | Development binaries + `libzig-waf.a` + `libzig-waf.dylib` + headers + `zig-waf.pc` |
| macOS `aarch64` | `zig-waf-aarch64-macos.tar.gz` | Apple Silicon development binaries + libraries + headers + `zig-waf.pc` |
| Container image | `ghcr.io/zig-utils/zig-waf:<tag>` | Multi-arch (`linux/amd64`, `linux/arm64`), non-root UID `65532`, read-only rootfs ready, SLSA provenance + SBOM |
| Helm chart | `zig-waf-<version>.tgz` | Hardened Deployment, Service, ServiceAccount, ConfigMap, PDB, HPA, NetworkPolicy, ServiceMonitor |
| SBOM | `zig-waf-<target>.cdx.json` | Deterministic CycloneDX 1.5 JSON generated from `build.zig.zon` and `pantry.lock` via `zig build sbom` |
| Checksums & Signatures | `SHA256SUMS.txt` + `*.sigstore.json` | SHA-256 digests signed with Sigstore Cosign keyless OIDC bundles |

## 2. Verifying Artifacts Before Deployment

```bash
# 1. Verify SHA-256 checksums
sha256sum -c SHA256SUMS.txt

# 2. Verify Sigstore Cosign keyless signature on SHA256SUMS.txt
cosign verify-blob \
  --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-identity-regexp "^https://github.com/zig-utils/zig-waf/.github/workflows/release.yml@" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  SHA256SUMS.txt

# 3. Inspect CycloneDX 1.5 SBOM components
jq '.components[] | {name, version, scope}' zig-waf-x86_64-linux.cdx.json
```

## 3. Installing C Libraries (`pkg-config`)

```bash
tar -xzf zig-waf-x86_64-linux.tar.gz -C /usr/local
sudo ldconfig
pkg-config --cflags --libs zig-waf
```

Connectors and host integrations (`@stacksjs/waf`, Nginx, Caddy, rpx) link against `libzig-waf` using `include/zig_waf.h` and `ZIG_WAF_ABI_VERSION`.

## 4. Installing and Running with systemd

```bash
sudo tar -xzf zig-waf-x86_64-linux.tar.gz -C /usr/local
sudo install -m 0644 /usr/local/share/zig-waf/systemd/zig-waf.sysusers.conf /usr/lib/sysusers.d/zig-waf.conf
sudo install -m 0644 /usr/local/share/zig-waf/systemd/zig-waf.tmpfiles.conf /usr/lib/tmpfiles.d/zig-waf.conf
sudo systemd-sysusers
sudo systemd-tmpfiles --create

sudo install -m 0640 -o root -g zig-waf /usr/local/share/zig-waf/systemd/rules.conf.example /etc/zig-waf/rules.conf
sudo install -m 0640 -o root -g zig-waf /usr/local/share/zig-waf/systemd/zig-wafd.env.example /etc/zig-waf/zig-wafd.env
sudo install -m 0644 /usr/local/share/zig-waf/systemd/zig-wafd.service /etc/systemd/system/zig-wafd.service

sudo systemctl daemon-reload
sudo systemctl enable --now zig-wafd
```

Reloading rules without dropping traffic:

```bash
# Always pre-validate rules before sending SIGHUP
/usr/local/bin/zig-wafd --check --rules /etc/zig-waf/rules.conf
sudo systemctl reload zig-wafd
curl -sf http://127.0.0.1:8080/readyz
```

`zig-wafd` compiles the candidate rule set into an immutable generation and atomically swaps it into `waf.Runtime`. In-flight requests finish on their pinned generation. If compilation fails, the previous generation remains active and `reload_failures` increments on `/readyz`.

## 5. Containers and Kubernetes (Helm)

### Docker / Compose

```bash
docker compose -f deploy/docker/docker-compose.yml up -d zig-wafd
curl -sf http://127.0.0.1:8080/healthz
curl -sf http://127.0.0.1:8080/metrics
```

The request path has zero dependency on UI or PostgreSQL. Enable the optional `fleet` Compose profile only when running the control plane database.

### Helm

```bash
helm upgrade --install zig-waf deploy/helm/zig-waf \
  --namespace zig-waf --create-namespace \
  --set image.tag=0.6.0
```

Security defaults enabled out of the box:
- `runAsNonRoot: true` (`65532:65532`), `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile.type: RuntimeDefault`
- `automountServiceAccountToken: false`
- `NetworkPolicy` enabled with `egress: []` (the request-path pod needs no outbound network connections)
- `PodDisruptionBudget` (`minAvailable: 1`) and rolling update (`maxUnavailable: 0, maxSurge: 1`)

## 6. Upgrades and Rollbacks

### Upgrade Checklist

1. Validate existing rules against the target binary before rollout:
   ```bash
   zig-waf validate /etc/zig-waf/rules.conf
   zig-wafd --check --rules /etc/zig-waf/rules.conf
   ```
2. Check C ABI compatibility (`zig_waf_abi_version()`) if linking shared libraries from Nginx, Caddy, or Bun FFI.
3. For fleet deployments, run PostgreSQL schema migrations before upgrading control-plane API nodes (`docs/postgres-operations.md`). Request-path nodes keep serving independently during database maintenance.
4. Roll out incrementally (canary node or Helm rolling update) while monitoring `/readyz` and `/metrics` (`waf_interventions_total`, `waf_body_processor_errors_total`, `waf_plugin_unavailable_total`).

### Rollback Procedure

- **systemd / host binary**: restore the previous verified tarball into `/usr/local`, run `zig-wafd --check --rules /etc/zig-waf/rules.conf`, and `sudo systemctl restart zig-wafd`.
- **Helm**:
  ```bash
  helm -n zig-waf history zig-waf
  helm -n zig-waf rollback zig-waf <PREVIOUS_REVISION> --wait
  ```
- **Rule-only rollback**: restore the previous `/etc/zig-waf/rules.conf` and run `sudo systemctl reload zig-wafd` (or revert the rules ConfigMap).
