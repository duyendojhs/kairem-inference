# syntax=docker/dockerfile:1.7
# Multi-stage hardened build for kairem-gateway (ADR-010 S6 target).

FROM rust:1.101-slim AS builder

WORKDIR /build/rust

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY rust/ ./

RUN cargo build --release --locked -p kairem-gateway --bin kairem-gateway

FROM debian:12.11-slim AS runtime

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 --system kairem \
    && useradd --uid 10001 --gid 10001 --system --no-create-home --shell /usr/sbin/nologin kairem \
    && chown 10001:10001 /app

COPY --from=builder /build/rust/target/release/kairem-gateway /usr/local/bin/kairem-gateway

ENV KAIREM_GATEWAY_BIND_ADDR=0.0.0.0:8080

EXPOSE 8080

USER 10001:10001

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD ["curl", "-fsS", "http://127.0.0.1:8080/healthz"]

ENTRYPOINT ["/usr/local/bin/kairem-gateway"]
