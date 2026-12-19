# syntax=docker/dockerfile:1

# Optional BuildKit context supplied by --build-context cargo-vendor=...
FROM scratch AS cargo-vendor

FROM rust:1.93.1-bookworm AS builder
WORKDIR /app

ARG CARGO_BUILD_JOBS
ARG TARGETARCH
ARG BUILDARCH
ARG REQUIRE_NATIVE=0

RUN echo "Builder ${BUILDARCH}, target ${TARGETARCH}" \
    && { [ "${REQUIRE_NATIVE}" != "1" ] || [ "${BUILDARCH}" = "${TARGETARCH}" ]; }

COPY Cargo.toml Cargo.lock ./
COPY src ./src

# A checkout may predate a cached Cargo fingerprint. Keep the compiled
# dependencies but always rebuild the local crate on a new source layer.
RUN --mount=type=bind,from=cargo-vendor,target=/vendor \
    --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,id=matrix-proxy-target-${TARGETARCH},target=/app/target,sharing=locked \
    set -eu; \
    if [ -n "$(ls -A /vendor)" ]; then \
      mkdir -p .cargo; \
      printf '%s\n' '[source.crates-io]' 'replace-with = "vendored"' '[source.vendored]' 'directory = "/vendor"' > .cargo/config.toml; \
      export CARGO_NET_OFFLINE=true; \
    fi; \
    cargo clean --locked --release --package matrix-proxy; \
    if [ -n "${CARGO_BUILD_JOBS:-}" ]; then \
      cargo build --release --locked --bin matrix-proxy -j "${CARGO_BUILD_JOBS}"; \
    else \
      cargo build --release --locked --bin matrix-proxy; \
    fi \
    && cp /app/target/release/matrix-proxy /tmp/matrix-proxy

FROM debian:bookworm-slim AS runtime

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
RUN groupadd --gid 1000 matrixproxy \
    && useradd --uid 1000 --gid matrixproxy --no-create-home matrixproxy

WORKDIR /app
ARG APP_VERSION=2.6.0
LABEL org.opencontainers.image.title="matrix-proxy" \
      org.opencontainers.image.description="Rust reverse proxy for Matrix, WebDAV and HTTPS services with HTTP/2, WebSocket, SSE and PROXY Protocol support" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.source="https://github.com/utoptop/matrix-proxy" \
      org.opencontainers.image.licenses="MIT"
COPY --from=builder /tmp/matrix-proxy /usr/local/bin/matrix-proxy
COPY config.example.toml /app/config.example.toml
COPY config.https-web.example.toml /app/config.https-web.example.toml

USER 1000:1000
EXPOSE 8080

ENV LISTEN_ADDR=0.0.0.0:8080 \
    RUST_LOG=matrix_proxy=info \
    MIMALLOC_ALLOW_THP=0 \
    MIMALLOC_PURGE_DELAY=0 \
    MIMALLOC_PURGE_DECOMMITS=1 \
    MIMALLOC_EAGER_COMMIT=0 \
    MIMALLOC_ARENA_EAGER_COMMIT=0 \
    MIMALLOC_SHOW_ERRORS=0

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["matrix-proxy", "--health-check"]

ENTRYPOINT ["matrix-proxy"]
