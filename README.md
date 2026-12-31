# Kairem Universal AI Inference Mesh

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/19123/badge)](https://www.bestpractices.dev/projects/19123)

Kairem is a unified, multi-provider AI inference router and observability mesh designed for deterministic cost accounting, adaptive model routing, and cryptographic auditability.

## Domains & Surfaces

| Surface | Domain | Purpose |
| :--- | :--- | :--- |
| Public Web | `https://kairem.com` | Landing page, documentation, and pricing |
| Control Plane | `https://app.kairem.com` | Dashboard, API key management, routing policies, and analytics |
| Inference API | `https://api.kairem.com` | OpenAI-compatible universal inference gateway |

## Architecture Stack

- **Core Gateway & Control Plane:** Rust Modular Monolith (Tokio / Axum)
- **Primary Store:** PostgreSQL 16 (ledger, tenant config, encrypted provider keys, audit log)
- **Hot Cache & Rate Limiting:** Redis 7 (token-bucket quota, circuit-breaker state, response cache)
- **ML & Pricing Oracle:** Python ML/Oracle service (latency/quality scoring & provider pricing sync)
- **Frontend:** Next.js (`app.kairem.com` & `kairem.com`)

## Documentation

- [Build Contract (`docs/BUILD-CONTRACT.md`)](docs/BUILD-CONTRACT.md) — System invariants (`I-01..I-19`), module boundaries, and API/schema contracts
- [Architecture Decision Records (`docs/adr/`)](docs/adr/) — Immutable design decisions and rationale
- [Changelog (`CHANGELOG.md`)](CHANGELOG.md) — Release history and security fix notes

## Quick Start (Bootstrap)

1. Copy `.env.example` to `.env` and populate local PostgreSQL 16, Redis 7, and CSPRNG secrets.
2. Follow `docs/BUILD-CONTRACT.md` for local service startup and verification commands.

## Ownership

Maintained by `@duyendojhs`. See [`.github/CODEOWNERS`](.github/CODEOWNERS).
