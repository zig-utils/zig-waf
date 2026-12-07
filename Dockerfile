# syntax=docker/dockerfile:1.7

ARG ZIG_VERSION=0.17.0-dev.2384
ARG PANTRY_VERSION=0.11.212

FROM debian:bookworm-slim AS builder

ARG ZIG_VERSION
ARG PANTRY_VERSION

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        git \
        xz-utils \
    && rm -rf /var/lib/apt/lists/*

ENV PATH="/root/.local/bin:${PATH}"

WORKDIR /src
COPY . .

RUN curl -fsSL https://pantry.dev | PANTRY_VERSION="${PANTRY_VERSION}" bash \
    && pantry install --no-save openldap.org/liblmdb@0.9.35 \
    && pantry install --no-save gnome.org/libxml2@2.13.9 \
    && ARCH="$(uname -m)" \
    && case "${ARCH}" in \
         x86_64) ZIG_ARCH="x86_64" ;; \
         aarch64|arm64) ZIG_ARCH="aarch64" ;; \
         *) echo "Unsupported arch: ${ARCH}" >&2; exit 1 ;; \
       esac \
    && ZIG_BIN="$(find pantry -path '*/ziglang.org/*/bin/zig' -type f | head -n 1 || true)" \
    && if [ -z "${ZIG_BIN}" ]; then \
         pantry install --no-save "ziglang.org@${ZIG_VERSION}"; \
         ZIG_BIN="$(find pantry -path '*/ziglang.org/*/bin/zig' -type f | head -n 1)"; \
       fi \
    && "${ZIG_BIN}" build -Doptimize=ReleaseFast -p /out \
    && "${ZIG_BIN}" build sbom -Dsbom-timestamp="1970-01-01T00:00:00Z" > /out/share/zig-waf/sbom.cdx.json

FROM debian:bookworm-slim AS runtime

LABEL org.opencontainers.image.title="zig-waf" \
      org.opencontainers.image.description="High-performance, embeddable Zig WAF engine and standalone inspection daemon" \
      org.opencontainers.image.source="https://github.com/zig-utils/zig-waf" \
      org.opencontainers.image.licenses="MIT"

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 65532 --system zigwaf \
    && useradd --uid 65532 --gid 65532 --system --home-dir /nonexistent --shell /usr/sbin/nologin zigwaf \
    && mkdir -p /etc/zig-waf /var/lib/zig-waf /run/zig-waf \
    && chown -R 65532:65532 /etc/zig-waf /var/lib/zig-waf /run/zig-waf

COPY --from=builder /out/bin/zig-waf /usr/local/bin/zig-waf
COPY --from=builder /out/bin/zig-wafd /usr/local/bin/zig-wafd
COPY --from=builder /out/lib/ /usr/local/lib/
COPY --from=builder /out/include/zig_waf.h /usr/local/include/zig_waf.h
COPY --from=builder /out/share/zig-waf/ /usr/local/share/zig-waf/
COPY deploy/systemd/rules.conf.example /etc/zig-waf/rules.conf

RUN ldconfig

USER 65532:65532

EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/zig-wafd", "--check", "--rules", "/etc/zig-waf/rules.conf"]

ENTRYPOINT ["/usr/local/bin/zig-wafd"]
CMD ["--listen", "0.0.0.0:8080", "--rules", "/etc/zig-waf/rules.conf"]
